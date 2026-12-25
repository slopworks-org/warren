//! Command-line parsing, by hand to keep the binary small.

use crate::dns::DnsListenSetting;
use crate::error::{Error, Result};
use crate::state::{DEFAULT_CONFIG_DIR, DEFAULT_INTERFACE, DEFAULT_RUN_DIR, Paths};
use std::path::PathBuf;
use warren_proto::UpdateChannel;

pub const HELP: &str = "\
warren — Warren agent

USAGE:
    warren up --server <URL> (--token <TOKEN> | --token-stdin) [--name <NAME>]
              [--interface <IFACE>] [--gateway] [--no-accept-routes] [--no-accept-dns]
              [--manage-firewall <on|off> | --no-manage-firewall] [--fwmark <VAL>]
              [--dns-manage-os <on|off>] [--dns-listen <ADDR|auto>] [--force]
    warren run                 keep the tunnel up (run this as a service)
    warren service <install|uninstall|restart>   manage the background service
    warren status [--json]     show the agent version and connection state
    warren routes [--gateway <on|off>] [--accept <on|off>]
                  [--manage-firewall <on|off>] [--fwmark <u32|0xHEX|off>]
                               show or update local subnet routing settings
    warren dns [--accept <on|off>] [--manage-os <on|off>]
               [--listen <127.x.x.x:port|auto>]
                               show or update local split-DNS settings
    warren update              install the latest build on the configured channel
    warren update --check [--channel <release|main>]
                               check a channel without changing settings
    warren update --channel <release|main> [--remote <on|off>]
                               select the update channel (default release)
    warren update --remote <on|off>
                               allow automatic and dashboard-requested updates (default off)
    warren down [--forget]     remove the interface; --forget also deletes the registration
    warren version

COMMON OPTIONS:
    --config-dir <DIR>    config and key directory (default /etc/warren)
    --run-dir <DIR>       runtime status directory (/var/run/warren on Linux,
                          /var/db/warren/run on macOS)
    --log-level <LEVEL>   error, warn, info or debug (default info; env WARREN_LOG)

`--server` is the server's address, e.g. https://vpn.example.com. Registration
talks plain HTTP on port 80 (or the port of an http:// URL) and is authenticated
with the token, so the agent needs no TLS stack.

Operational commands request administrator privileges through sudo when needed.
On systems without sudo, run them as root. Update checks use system curl and CA certificates.
";

pub const SERVICE_HELP: &str = "\
warren service install    enable and start the agent using this executable
warren service restart    restart the installed agent
warren service uninstall  stop and remove the service, keeping registration

Register with warren up before installing. Install accepts --config-dir <DIR>,
--run-dir <DIR> and --log-level <LEVEL> for the background agent.
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Install,
    Uninstall,
    Restart,
}

/// Optional enrollment overrides passed to `warren up`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpOptions {
    pub token_stdin: bool,
    pub gateway: Option<bool>,
    pub accept_routes: Option<bool>,
    pub manage_firewall: Option<bool>,
    pub fwmark: Option<u32>,
    pub accept_dns: Option<bool>,
    pub dns_manage_os: Option<bool>,
    pub dns_listen: Option<DnsListenSetting>,
}

/// Which subcommand to run.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Service(Service),
    ServiceHelp,
    Up(UpOptions),
    Run,
    Status { json: bool },
    Routes { gateway: Option<bool>, accept: Option<bool>, manage_firewall: Option<bool>, fwmark: Option<u32> },
    Dns { accept: Option<bool>, manage_os: Option<bool>, listen: Option<DnsListenSetting> },
    Update { check: bool, remote: Option<bool>, channel: Option<UpdateChannel> },
    Down,
    Version,
    Help,
}

/// Parsed command line.
#[derive(Debug)]
pub struct Args {
    pub command: Command,
    pub server: Option<String>,
    pub token: Option<String>,
    pub name: Option<String>,
    pub interface: String,
    pub force: bool,
    pub forget: bool,
    pub log_level: Option<String>,
    pub paths: Paths,
}

fn parse_on_off(flag: &str, value: &str) -> Result<bool> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(Error::Usage(format!("{flag} needs on or off"))),
    }
}

fn parse_command(it: &mut impl Iterator<Item = String>) -> Result<Command> {
    match it.next().as_deref() {
        Some("service") => match it.next().as_deref() {
            Some("install") => Ok(Command::Service(Service::Install)),
            Some("uninstall") => Ok(Command::Service(Service::Uninstall)),
            Some("restart") => Ok(Command::Service(Service::Restart)),
            Some("--help" | "-h" | "help") | None => Ok(Command::ServiceHelp),
            Some(other) => Err(Error::Usage(format!("unknown service command {other:?}"))),
        },
        Some("up") => Ok(Command::Up(UpOptions::default())),
        Some("run") => Ok(Command::Run),
        Some("status") => Ok(Command::Status { json: false }),
        Some("routes") => Ok(Command::Routes { gateway: None, accept: None, manage_firewall: None, fwmark: None }),
        Some("dns") => Ok(Command::Dns { accept: None, manage_os: None, listen: None }),
        Some("update") => Ok(Command::Update { check: false, remote: None, channel: None }),
        Some("down") => Ok(Command::Down),
        Some("version" | "--version" | "-V") => Ok(Command::Version),
        Some("help" | "--help" | "-h") | None => Ok(Command::Help),
        Some(other) => Err(Error::Usage(format!("unknown command {other:?}"))),
    }
}

impl Args {
    pub fn parse(words: impl IntoIterator<Item = String>) -> Result<Args> {
        let mut it = words.into_iter();
        let command = parse_command(&mut it)?;
        let mut args = Args {
            command,
            server: None,
            token: None,
            name: None,
            interface: DEFAULT_INTERFACE.to_string(),
            force: false,
            forget: false,
            log_level: None,
            paths: Paths { config_dir: DEFAULT_CONFIG_DIR.into(), run_dir: DEFAULT_RUN_DIR.into() },
        };
        while let Some(arg) = it.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v)),
                _ => (arg.as_str(), None),
            };
            args.apply_flag(flag, inline, &mut it)?;
        }
        if let Command::Up(opts) = &args.command {
            if args.token.is_some() && opts.token_stdin {
                return Err(Error::Usage("--token and --token-stdin cannot be used together".into()));
            }
            if args.server.is_none() || (args.token.is_none() && !opts.token_stdin) {
                return Err(Error::Usage("`warren up` needs --server and --token (or --token-stdin)".into()));
            }
        }
        if args.interface.is_empty() || args.interface.len() > 15 {
            return Err(Error::Usage("interface names are 1 to 15 characters".into()));
        }
        Ok(args)
    }

    fn apply_flag(&mut self, flag: &str, inline: Option<&str>, it: &mut impl Iterator<Item = String>) -> Result<()> {
        let mut value = || {
            inline.map(str::to_owned).or_else(|| it.next()).ok_or_else(|| Error::Usage(format!("{flag} needs a value")))
        };
        match flag {
            "--server" | "-s" => self.server = Some(value()?),
            "--token" | "-t" => self.token = Some(value()?),
            "--name" | "-n" => self.name = Some(value()?),
            "--interface" | "-i" => self.interface = value()?,
            "--config-dir" => self.paths.config_dir = PathBuf::from(value()?),
            "--run-dir" => self.paths.run_dir = PathBuf::from(value()?),
            "--log-level" => self.log_level = Some(value()?),
            "--force"
            | "--forget"
            | "--no-accept-routes"
            | "--no-accept-dns"
            | "--no-manage-firewall"
            | "--token-stdin"
            | "--json"
                if inline.is_some() =>
            {
                return Err(Error::Usage(format!("{flag} takes no value")));
            }
            "--force" => self.force = true,
            "--forget" => self.forget = true,
            "--help" | "-h" => self.command = Command::Help,
            _ => self.apply_command_flag(flag, inline.is_some(), value)?,
        }
        Ok(())
    }

    fn apply_command_flag(
        &mut self,
        flag: &str,
        has_inline: bool,
        mut value: impl FnMut() -> Result<String>,
    ) -> Result<()> {
        match flag {
            "--token-stdin" => match &mut self.command {
                Command::Up(opts) => opts.token_stdin = true,
                _ => return Err(Error::Usage("--token-stdin is only for `warren up`".into())),
            },
            "--json" => match &mut self.command {
                Command::Status { json } => *json = true,
                _ => return Err(Error::Usage("--json is only for `warren status`".into())),
            },
            "--gateway" => match &mut self.command {
                Command::Up(opts) => {
                    if has_inline {
                        return Err(Error::Usage("--gateway takes no value on `warren up`".into()));
                    }
                    opts.gateway = Some(true);
                }
                Command::Routes { gateway, .. } => *gateway = Some(parse_on_off("--gateway", &value()?)?),
                _ => return Err(Error::Usage("--gateway is only for `warren up` or `warren routes`".into())),
            },
            "--accept" => match &mut self.command {
                Command::Routes { accept, .. } | Command::Dns { accept, .. } => {
                    *accept = Some(parse_on_off("--accept", &value()?)?);
                }
                _ => return Err(Error::Usage("--accept is only for `warren routes` or `warren dns`".into())),
            },
            "--manage-firewall" => match &mut self.command {
                Command::Up(opts) => opts.manage_firewall = Some(parse_on_off("--manage-firewall", &value()?)?),
                Command::Routes { manage_firewall, .. } => {
                    *manage_firewall = Some(parse_on_off("--manage-firewall", &value()?)?);
                }
                _ => {
                    return Err(Error::Usage("--manage-firewall is only for `warren up` or `warren routes`".into()));
                }
            },
            "--no-manage-firewall" => match &mut self.command {
                Command::Up(opts) => opts.manage_firewall = Some(false),
                _ => return Err(Error::Usage("--no-manage-firewall is only for `warren up`".into())),
            },
            "--fwmark" => match &mut self.command {
                Command::Up(opts) => opts.fwmark = Some(crate::routing::parse_fwmark(&value()?)?),
                Command::Routes { fwmark, .. } => *fwmark = Some(crate::routing::parse_fwmark(&value()?)?),
                _ => return Err(Error::Usage("--fwmark is only for `warren up` or `warren routes`".into())),
            },
            "--manage-os" => match &mut self.command {
                Command::Dns { manage_os, .. } => *manage_os = Some(parse_on_off("--manage-os", &value()?)?),
                _ => return Err(Error::Usage("--manage-os is only for `warren dns`".into())),
            },
            "--listen" => match &mut self.command {
                Command::Dns { listen, .. } => {
                    *listen = Some(DnsListenSetting::from_option(crate::dns::parse_dns_listen(&value()?)?));
                }
                _ => return Err(Error::Usage("--listen is only for `warren dns`".into())),
            },
            "--dns-manage-os" => match &mut self.command {
                Command::Up(opts) => opts.dns_manage_os = Some(parse_on_off("--dns-manage-os", &value()?)?),
                _ => return Err(Error::Usage("--dns-manage-os is only for `warren up`".into())),
            },
            "--dns-listen" => match &mut self.command {
                Command::Up(opts) => {
                    opts.dns_listen = Some(DnsListenSetting::from_option(crate::dns::parse_dns_listen(&value()?)?));
                }
                _ => return Err(Error::Usage("--dns-listen is only for `warren up`".into())),
            },
            "--no-accept-routes" => match &mut self.command {
                Command::Up(opts) => opts.accept_routes = Some(false),
                _ => return Err(Error::Usage("--no-accept-routes is only for `warren up`".into())),
            },
            "--no-accept-dns" => match &mut self.command {
                Command::Up(opts) => opts.accept_dns = Some(false),
                _ => return Err(Error::Usage("--no-accept-dns is only for `warren up`".into())),
            },
            "--check" if !has_inline => match &mut self.command {
                Command::Update { check, remote: None, .. } => *check = true,
                _ => return Err(Error::Usage("--check is only for `warren update` without --remote".into())),
            },
            "--channel" => match &mut self.command {
                Command::Update { channel, .. } => {
                    *channel = Some(
                        UpdateChannel::parse(&value()?)
                            .ok_or_else(|| Error::Usage("--channel needs release or main".into()))?,
                    );
                }
                _ => return Err(Error::Usage("--channel is only for `warren update`".into())),
            },
            "--remote" => match &mut self.command {
                Command::Update { check: false, remote, .. } => {
                    *remote = Some(parse_on_off("--remote", &value()?)?);
                }
                _ => return Err(Error::Usage("--remote is only for `warren update` without --check".into())),
            },
            _ => return Err(Error::Usage(format!("unknown option {flag:?}"))),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args> {
        Args::parse(s.split_whitespace().map(String::from))
    }

    #[test]
    fn parses_up() {
        let a = parse("up --server=https://x --token wrt_a -n box --config-dir /tmp/w").unwrap();
        assert_eq!(a.command, Command::Up(UpOptions::default()));
        assert_eq!(a.server.as_deref(), Some("https://x"));
        assert_eq!(a.token.as_deref(), Some("wrt_a"));
        assert_eq!(a.name.as_deref(), Some("box"));
        assert_eq!(a.paths.config_dir, PathBuf::from("/tmp/w"));
        assert_eq!(a.interface, "warren0");

        let stdin = parse(
            "up --server https://x --token-stdin --fwmark 0x200000 --no-manage-firewall \
             --dns-manage-os off --dns-listen 127.0.0.1:5355",
        )
        .unwrap();
        assert_eq!(
            stdin.command,
            Command::Up(UpOptions {
                token_stdin: true,
                gateway: None,
                accept_routes: None,
                manage_firewall: Some(false),
                fwmark: Some(0x0020_0000),
                accept_dns: None,
                dns_manage_os: Some(false),
                dns_listen: Some(DnsListenSetting::Fixed("127.0.0.1:5355".parse().unwrap())),
            })
        );
        assert!(parse("up --server https://x --token wrt_a --token-stdin").is_err());
        assert!(parse("up --server https://x --token-stdin=yes").is_err());
        assert!(parse("status --token-stdin").is_err());
    }

    #[test]
    fn parses_status_json() {
        assert_eq!(parse("status").unwrap().command, Command::Status { json: false });
        assert_eq!(parse("status --json").unwrap().command, Command::Status { json: true });
        assert!(parse("status --json=true").is_err());
        assert!(parse("routes --json").is_err());
    }

    #[test]
    fn parses_update_channels() {
        assert_eq!(
            parse("update --check --channel main").unwrap().command,
            Command::Update { check: true, remote: None, channel: Some(UpdateChannel::Main) }
        );
        assert_eq!(
            parse("update --remote off --channel=release").unwrap().command,
            Command::Update { check: false, remote: Some(false), channel: Some(UpdateChannel::Release) }
        );
        for invalid in [
            "update --channel",
            "update --channel nightly",
            "status --channel main",
            "update --check --remote on",
            "update --remote off --check",
        ] {
            assert!(parse(invalid).is_err());
        }
    }

    #[test]
    fn parses_routes_and_up_routing_flags() {
        assert_eq!(
            parse("routes").unwrap().command,
            Command::Routes { gateway: None, accept: None, manage_firewall: None, fwmark: None }
        );
        assert_eq!(
            parse("routes --gateway on --accept off --manage-firewall off --fwmark 0x200000").unwrap().command,
            Command::Routes {
                gateway: Some(true),
                accept: Some(false),
                manage_firewall: Some(false),
                fwmark: Some(0x0020_0000),
            }
        );
        assert_eq!(
            parse("routes --gateway=off --accept=on --manage-firewall=on --fwmark=off").unwrap().command,
            Command::Routes { gateway: Some(false), accept: Some(true), manage_firewall: Some(true), fwmark: Some(0) }
        );

        let up = parse("up --server https://x --token wrt_a --gateway --no-accept-routes --no-accept-dns").unwrap();
        assert_eq!(
            up.command,
            Command::Up(UpOptions {
                gateway: Some(true),
                accept_routes: Some(false),
                accept_dns: Some(false),
                ..UpOptions::default()
            })
        );

        assert_eq!(parse("dns").unwrap().command, Command::Dns { accept: None, manage_os: None, listen: None });
        assert_eq!(
            parse("dns --accept off --manage-os off --listen 127.0.0.1:5355").unwrap().command,
            Command::Dns {
                accept: Some(false),
                manage_os: Some(false),
                listen: Some(DnsListenSetting::Fixed("127.0.0.1:5355".parse().unwrap())),
            }
        );
        assert_eq!(
            parse("dns --accept=on --manage-os=on --listen=auto").unwrap().command,
            Command::Dns { accept: Some(true), manage_os: Some(true), listen: Some(DnsListenSetting::Auto) }
        );

        for invalid in [
            "routes --gateway",
            "routes --gateway yes",
            "routes --accept",
            "routes --accept nope",
            "routes --manage-firewall",
            "routes --manage-firewall yes",
            "routes --fwmark",
            "routes --fwmark bogus",
            "routes --no-accept-routes",
            "routes --no-accept-dns",
            "routes --no-manage-firewall",
            "dns --accept",
            "dns --accept yes",
            "dns --manage-os",
            "dns --manage-os yes",
            "dns --listen",
            "dns --listen 0.0.0.0:5355",
            "dns --listen 127.0.0.1:0",
            "dns --gateway on",
            "dns --no-accept-dns",
            "status --gateway on",
            "status --accept off",
            "status --manage-firewall off",
            "status --fwmark 1",
            "status --manage-os off",
            "status --listen auto",
            "status --no-accept-routes",
            "status --no-accept-dns",
            "up --server https://x --token wrt_a --gateway=on",
            "up --server https://x --token wrt_a --no-accept-routes=1",
            "up --server https://x --token wrt_a --no-accept-dns=1",
            "up --server https://x --token wrt_a --no-manage-firewall=1",
            "up --server https://x --token wrt_a --accept off",
            "up --server https://x --token wrt_a --dns-listen 192.168.1.1:53",
        ] {
            assert!(parse(invalid).is_err(), "expected error for {invalid:?}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("up --server x").is_err());
        assert!(parse("run --bogus").is_err());
        assert!(parse("run --log-level").is_err());
        assert!(parse("frobnicate").is_err());
        assert!(parse("down --forget=no").is_err());
        assert!(parse("run -i averyveryverylongname").is_err());
        assert_eq!(parse("").unwrap().command, Command::Help);
    }
}
