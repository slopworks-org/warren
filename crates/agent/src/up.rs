//! `warren up`: one-time registration with a token.

use crate::cli::{Args, UpOptions};
use crate::error::{Error, Result};
use crate::state::{self, DEFAULT_MTU, Saved};
use crate::{http, tunnel};
use std::io::{self, Read};
use std::time::Duration;
use warren_proto::register::{self, RegToken};
use warren_proto::{AgentConfig, Kv, REGISTER_PATH, codec};

/// Splits a `--server` value into the address to connect to and the Host
/// header. Registration is plain HTTP: port 80 unless an `http://` URL names
/// another port (an `https://` port is the TLS port and is ignored).
pub fn register_target(server: &str) -> Result<(String, String)> {
    let bad = || Error::Usage(format!("cannot parse server address {server:?}"));
    let (plain_http, rest) = match server.split_once("://") {
        Some(("http", r)) => (true, r),
        Some(("https", r)) => (false, r),
        Some(_) => return Err(bad()),
        None => (false, server),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(bad)?;
        (format!("[{h}]"), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() || host.contains('@') {
        return Err(bad());
    }
    let port = match port {
        Some(p) if plain_http => p.parse::<u16>().map_err(|_| bad())?,
        Some(p) => {
            p.parse::<u16>().map_err(|_| bad())?;
            80
        }
        None => 80,
    };
    let host_header = if port == 80 { host.clone() } else { format!("{host}:{port}") };
    Ok((format!("{host}:{port}"), host_header))
}

pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most `buf.len()` bytes into `buf`.
    let r = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..len]).trim().to_string())
        .filter(|s| r == 0 && !s.is_empty())
        .unwrap_or_else(|| "device".to_string())
}

pub fn os_tag() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn server_error(r: &http::Response) -> Error {
    let message = Kv::parse(&r.body)
        .ok()
        .and_then(|kv| kv.get("error").map(str::to_string))
        .unwrap_or_else(|| r.body.chars().take(200).collect());
    Error::Server { status: r.status, message }
}

fn enrollment_config(token: &RegToken, nonce: &str, reply: &Kv) -> Result<AgentConfig> {
    if !register::verify_reply(&token.secret, nonce, reply) {
        return Err(Error::BadReply("registration reply failed authentication"));
    }
    if !reply.get_all("e2ee").eq(["1"]) {
        return Err(Error::BadReply("registration reply did not acknowledge peer encryption"));
    }
    AgentConfig::from_kv(reply).map_err(|source| Error::Format { what: "registration reply", source })
}

fn read_token_from(mut reader: impl Read) -> Result<String> {
    let mut raw = String::new();
    reader.by_ref().take(4097).read_to_string(&mut raw).map_err(Error::io("reading registration token from stdin"))?;
    if raw.len() > 4096 {
        return Err(Error::Usage("token on stdin is too long".into()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::Usage("no token provided on stdin".into()));
    }
    Ok(trimmed.to_string())
}

pub fn run(args: &Args, opts: UpOptions) -> Result<()> {
    let Some(server) = &args.server else {
        return Err(Error::Usage("`warren up` needs --server and --token (or --token-stdin)".into()));
    };
    if args.token.is_some() && opts.token_stdin {
        return Err(Error::Usage("--token and --token-stdin cannot be used together".into()));
    }
    crate::routing::validate_overrides(opts.gateway, opts.manage_firewall, opts.fwmark, opts.advertise_exit_node)?;
    let raw_token = if opts.token_stdin {
        read_token_from(io::stdin())?
    } else if let Some(t) = &args.token {
        t.clone()
    } else {
        return Err(Error::Usage("`warren up` needs --server and --token (or --token-stdin)".into()));
    };
    let token = RegToken::parse(&raw_token).ok_or_else(|| Error::Usage("malformed token".into()))?;
    let paths = &args.paths;
    let (addr, host) = register_target(server)?;
    let _registration = crate::update_service::claim_enrollment(&paths.config_dir)?;
    if !args.force && paths.config().try_exists().map_err(Error::io("checking for a previous registration"))? {
        return Err(Error::Usage(format!(
            "already registered ({} exists); pass --force to register again",
            paths.config().display()
        )));
    }

    let effective_fwmark = opts.fwmark.unwrap_or_else(|| crate::routing::RoutingPolicy::load(paths).fwmark);

    let (private, public) = state::generate_keypair()?;
    let nonce = codec::hex_encode(&state::random_bytes::<16>()?);
    let mut req = Kv::new();
    req.push("token_id", token.id_hex());
    req.push("pubkey", codec::encode_key(&public));
    req.push("name", args.name.clone().unwrap_or_else(hostname));
    req.push("hostname", hostname());
    req.push("os", os_tag());
    req.push("version", warren_proto::VERSION);
    req.push("nonce", &nonce);
    req.push("e2ee", "1");
    register::sign_request(&token.secret, &mut req);

    if args.force {
        prepare_replacement(args)?;
    }
    crate::log!(Info, "registering", server = addr, token = token.id_hex());
    let resp = http::request_with_fwmark(
        &addr,
        &host,
        "POST",
        REGISTER_PATH,
        Some(&req.encode()),
        Duration::from_secs(30),
        effective_fwmark,
    )
    .map_err(Error::io(format!("contacting {addr}")))?;
    if resp.status != 200 {
        return Err(server_error(&resp));
    }
    let reply = Kv::parse(&resp.body).map_err(|source| Error::Format { what: "registration reply", source })?;
    let tunnel_cfg = enrollment_config(&token, &nonce, &reply)?;

    let saved =
        Saved { server: server.clone(), interface: args.interface.clone(), mtu: DEFAULT_MTU, tunnel: tunnel_cfg }
            .bootstrap()?;
    state::store_key(&paths.key(), &private)?;
    saved.store(&paths.config())?;
    if opts.gateway.is_some() || opts.accept_routes.is_some() || opts.manage_firewall.is_some() || opts.fwmark.is_some()
    {
        crate::routing::store(paths, opts.gateway, opts.accept_routes, opts.manage_firewall, opts.fwmark)?;
    }
    if opts.advertise_exit_node.is_some() {
        crate::routing::store_exit(paths, opts.advertise_exit_node, crate::routing::ExitSelection::Unchanged)?;
    }
    if opts.accept_dns.is_some() || opts.dns_manage_os.is_some() || opts.dns_listen.is_some() {
        crate::dns::store(paths, opts.accept_dns, opts.dns_manage_os, opts.dns_listen)?;
    }
    println!("Registered as {:?} with address {}.", saved.tunnel.name, saved.tunnel.address);

    match tunnel::Interfaces::default().apply(
        &saved,
        &crate::routing::EffectiveRoutes::default(),
        &private,
        &std::collections::BTreeSet::new(),
        effective_fwmark,
    ) {
        Ok(_) => println!("Interface {} is configured.", saved.interface),
        Err(e) => println!("Could not configure the interface yet: {e}"),
    }
    println!(
        "Keep the tunnel up by running the service:\n  \
         OpenWrt: /etc/init.d/warren enable && /etc/init.d/warren start\n  \
         systemd: systemctl enable --now warren\n  \
         macOS:   launchctl bootstrap system /Library/LaunchDaemons/org.slopworks.warren.plist\n  \
         other:   warren run"
    );
    Ok(())
}

/// Finish cleanup before the server can spend the token. A failed cleanup can retry with the old files.
pub(crate) fn prepare_replacement(args: &Args) -> Result<()> {
    let paths = &args.paths;
    let old = match Saved::load(&paths.config()) {
        Ok(saved) => Some(saved.interface),
        Err(Error::NotRegistered) => None,
        Err(e) => return Err(e),
    };
    let public = match state::load_key(&paths.key()) {
        Ok(key) => Some(state::public_key(&key)),
        Err(Error::NotRegistered) if old.is_none() => None,
        Err(e) => return Err(e),
    };
    let hubs = [old.as_deref().unwrap_or(&args.interface), &args.interface];
    tunnel::remove_registration(&hubs, || public.ok_or(Error::NotRegistered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_enrollment_requires_a_single_encryption_acknowledgment() {
        let token = RegToken { id: [1; 6], secret: [2; 18] };
        for acks in [&[][..], &["0"], &["1", "1"], &["1", "0"], &["1"]] {
            let mut receipt = AgentConfig::default().to_kv();
            for ack in acks {
                receipt.push("e2ee", *ack);
            }
            register::sign_reply(&token.secret, "nonce", &mut receipt);
            assert_eq!(enrollment_config(&token, "nonce", &receipt).is_ok(), acks == ["1"]);
        }
    }

    #[test]
    fn reads_and_trims_token_from_stdin() {
        assert_eq!(read_token_from("  wrt_abc123\r\n".as_bytes()).unwrap(), "wrt_abc123");
        assert!(read_token_from("   \n\t ".as_bytes()).is_err());
        assert!(read_token_from(vec![b'a'; 4097].as_slice()).is_err());
    }

    #[test]
    fn register_targets() {
        let t = |s| register_target(s).unwrap();
        assert_eq!(t("https://vpn.example.com"), ("vpn.example.com:80".into(), "vpn.example.com".into()));
        assert_eq!(t("https://vpn.example.com:8443/x"), ("vpn.example.com:80".into(), "vpn.example.com".into()));
        assert_eq!(t("http://10.0.0.1:8080"), ("10.0.0.1:8080".into(), "10.0.0.1:8080".into()));
        assert_eq!(t("vpn.example.com"), ("vpn.example.com:80".into(), "vpn.example.com".into()));
        assert_eq!(t("http://[fd00::1]:81/"), ("[fd00::1]:81".into(), "[fd00::1]:81".into()));
        assert!(register_target("ftp://x").is_err());
        assert!(register_target("http://").is_err());
        assert!(register_target("http://x:notaport").is_err());
        assert!(register_target("http://user@x").is_err());
    }
}
