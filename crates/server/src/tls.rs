//! Certificates and SNI-based selection.
//!
//! Only names the server actually serves get a certificate. A handshake for
//! an unknown name, or one without SNI (a bare IP address), fails, so the
//! admin host cannot be reached by guessing names or by IP.

use crate::config::TlsMode;
use crate::util::now;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use thiserror::Error;

/// A certificate that cannot be loaded or created.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Reading or writing a PEM file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A PEM file holds no usable certificate or key.
    #[error("{0}: no usable certificate or private key")]
    Pem(PathBuf),
    /// The key type is not supported by rustls.
    #[error("unsupported private key: {0}")]
    Key(#[from] rustls::Error),
    /// Generating a certificate failed.
    #[error("generating certificate: {0}")]
    Generate(#[from] rcgen::Error),
}

/// Renew ACME certificates this long after issuance (they last 90 days).
pub const RENEW_AFTER: i64 = 60 * 86_400;

/// All certificates the server can present.
pub struct CertStore {
    mode: TlsMode,
    dir: PathBuf,
    known: RwLock<HashSet<String>>,
    issued: RwLock<HashMap<String, (Arc<CertifiedKey>, i64)>>,
    generated: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    file_cert: Option<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore").field("mode", &self.mode).field("dir", &self.dir).finish_non_exhaustive()
    }
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Io { path: path.to_owned(), source })
}

fn write(path: &Path, data: &[u8], private: bool) -> Result<(), TlsError> {
    crate::secrets::write_file(path, data, private).map_err(|source| TlsError::Io { path: path.to_owned(), source })
}

fn legacy_issued(path: &Path) -> i64 {
    std::fs::read_to_string(path).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

fn bundled_issued(key: &[u8]) -> Option<i64> {
    std::str::from_utf8(key).ok()?.lines().next_back()?.strip_prefix("# warren-acme-issued ")?.parse().ok()
}

fn write_bundle(path: &Path, key: &[u8], chain: &[u8], at: i64) -> Result<(), TlsError> {
    // Keep an ordinary PEM key first so existing consumers can still read it.
    let tail = format!("\n# warren-acme-issued {at}\n");
    write(path, &[key, b"\n", chain, tail.as_bytes()].concat(), true)
}

fn preserve_legacy(pem: &Path, key: &Path, issued: &Path) -> Result<(), TlsError> {
    let missing =
        |err: &TlsError| matches!(err, TlsError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound);
    let old_key = match read(key) {
        Ok(bytes) if bundled_issued(&bytes).is_none() => bytes,
        Ok(_) => return Ok(()),
        Err(e) if missing(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    match read(pem) {
        Ok(chain) if certified_key(&chain, &old_key, pem).is_ok() => {
            write_bundle(key, &old_key, &chain, legacy_issued(issued))
        }
        Ok(_) => Ok(()),
        Err(e) if missing(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Builds a rustls key from PEM chain and key bytes.
fn certified_key(chain_pem: &[u8], key_pem: &[u8], origin: &Path) -> Result<CertifiedKey, TlsError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<_, _>>()
        .map_err(|_| TlsError::Pem(origin.to_owned()))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| TlsError::Pem(origin.to_owned()))?;
    if chain.is_empty() {
        return Err(TlsError::Pem(origin.to_owned()));
    }
    let certified = CertifiedKey::new(chain, any_supported_type(&key)?);
    certified.keys_match()?;
    Ok(certified)
}

/// Generates a self-signed certificate for `host`.
///
/// # Errors
/// When key generation fails.
pub fn self_signed(host: &str) -> Result<CertifiedKey, TlsError> {
    let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
    let key = PrivateKeyDer::Pkcs8(signing_key.serialize_der().into());
    Ok(CertifiedKey::new(vec![cert.der().clone()], any_supported_type(&key)?))
}

impl CertStore {
    /// Creates the store, loading an existing ACME certificate for `admin_host`
    /// or the configured certificate files.
    ///
    /// # Errors
    /// When configured certificate files cannot be loaded.
    pub fn new(
        mode: TlsMode,
        dir: PathBuf,
        admin_host: &str,
        cert_file: Option<&Path>,
        key_file: Option<&Path>,
    ) -> Result<CertStore, TlsError> {
        let file_cert = match (mode, cert_file, key_file) {
            (TlsMode::Files, Some(c), Some(k)) => Some(Arc::new(certified_key(&read(c)?, &read(k)?, c)?)),
            _ => None,
        };
        let store = CertStore {
            mode,
            dir,
            known: RwLock::new(HashSet::new()),
            issued: RwLock::new(HashMap::new()),
            generated: RwLock::new(HashMap::new()),
            file_cert,
        };
        if mode == TlsMode::Acme {
            store.load_issued(admin_host);
        }
        Ok(store)
    }

    fn paths(&self, host: &str) -> (PathBuf, PathBuf, PathBuf) {
        (
            self.dir.join(format!("{host}.pem")),
            self.dir.join(format!("{host}.key")),
            self.dir.join(format!("{host}.issued")),
        )
    }

    fn load_issued(&self, host: &str) {
        let (pem, key, issued) = self.paths(host);
        if !pem.exists() && !key.exists() {
            return;
        }
        let loaded = read(&key).and_then(|k| match bundled_issued(&k) {
            Some(at) => certified_key(&k, &k, &key).map(|ck| (ck, at)),
            None => certified_key(&read(&pem)?, &k, &pem).map(|ck| (ck, legacy_issued(&issued))),
        });
        match loaded {
            Ok((ck, at)) => {
                self.issued
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(host.to_string(), (Arc::new(ck), at));
            }
            Err(e) => tracing::warn!(host, error = %e, "ignoring unreadable certificate"),
        }
    }

    /// Replaces the set of host names the server answers for.
    pub fn set_known(&self, hosts: HashSet<String>) {
        *self.known.write().unwrap_or_else(PoisonError::into_inner) = hosts;
    }

    /// Whether `host` is served.
    #[must_use]
    pub fn is_known(&self, host: &str) -> bool {
        self.known.read().unwrap_or_else(PoisonError::into_inner).contains(host)
    }

    /// Hosts whose ACME certificate is missing or due for renewal.
    #[must_use]
    pub fn needing_certs(&self) -> Vec<String> {
        let issued = self.issued.read().unwrap_or_else(PoisonError::into_inner);
        let mut hosts: Vec<String> = self
            .known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|h| issued.get(*h).is_none_or(|(_, at)| now().saturating_sub(*at) > RENEW_AFTER))
            .cloned()
            .collect();
        hosts.sort();
        hosts
    }

    /// Stores and activates a certificate obtained via ACME.
    ///
    /// # Errors
    /// When the PEM data is unusable or cannot be written.
    pub fn install(&self, host: &str, chain_pem: &str, key_pem: &str) -> Result<(), TlsError> {
        let (pem, key, issued) = self.paths(host);
        let ck = certified_key(chain_pem.as_bytes(), key_pem.as_bytes(), &pem)?;
        let mut active = self.issued.write().unwrap_or_else(PoisonError::into_inner);
        // Make an existing three-file cache independently recoverable before
        // replacing its public projections. Only the final key rename commits.
        preserve_legacy(&pem, &key, &issued)?;
        write(&pem, chain_pem.as_bytes(), false)?;
        let at = now();
        write(&issued, at.to_string().as_bytes(), false)?;
        write_bundle(&key, key_pem.as_bytes(), chain_pem.as_bytes(), at)?;
        active.insert(host.to_string(), (Arc::new(ck), at));
        self.generated.write().unwrap_or_else(PoisonError::into_inner).remove(host);
        Ok(())
    }

    fn generated_for(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(c) = self.generated.read().unwrap_or_else(PoisonError::into_inner).get(host) {
            return Some(Arc::clone(c));
        }
        let mut generated = self.generated.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(cert) = generated.get(host) {
            return Some(Arc::clone(cert));
        }
        let cert = Arc::new(self_signed(host).map_err(|e| tracing::warn!(host, error = %e, "self-signed")).ok()?);
        generated.insert(host.to_owned(), Arc::clone(&cert));
        Some(cert)
    }

    /// The certificate to present for `host`, if it is served.
    #[must_use]
    pub fn lookup(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        if !self.is_known(host) {
            return None;
        }
        match self.mode {
            TlsMode::Files => self.file_cert.clone(),
            TlsMode::SelfSigned => self.generated_for(host),
            // Until ACME succeeds, a temporary self-signed certificate keeps
            // the host reachable (with a browser warning).
            TlsMode::Acme => self
                .issued
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(host)
                .map(|(c, _)| Arc::clone(c))
                .or_else(|| self.generated_for(host)),
        }
    }
}

/// rustls adapter over [`CertStore`].
#[derive(Debug)]
pub struct Resolver(pub Arc<CertStore>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.lookup(&hello.server_name()?.to_ascii_lowercase())
    }
}

/// Makes ring the process-wide rustls crypto provider. Idempotent.
pub fn install_crypto_provider() {
    // Fails only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// TLS settings for the HTTPS listener: HTTP/1.1 only (WebSocket upgrades work
/// without extended CONNECT).
#[must_use]
pub fn server_config(store: Arc<CertStore>) -> rustls::ServerConfig {
    install_crypto_provider();
    let mut cfg = rustls::ServerConfig::builder().with_no_client_auth().with_cert_resolver(Arc::new(Resolver(store)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_renewal_restores_a_complete_certificate_after_restart() {
        let host = "renewal.example";
        let dir = std::env::temp_dir().join(format!("warren-renewal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            let store = CertStore::new(TlsMode::Acme, dir.clone(), host, None, None).unwrap();
            store.set_known([host.to_owned()].into());
            store
        };
        let legacy = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let (pem, key, issued) = open().paths(host);
        std::fs::write(&key, legacy.signing_key.serialize_pem()).unwrap();
        std::fs::write(&pem, legacy.cert.pem()).unwrap();
        std::fs::write(&issued, i64::MIN.to_string()).unwrap();
        assert_eq!(open().needing_certs(), [host]);
        std::fs::write(&issued, "42").unwrap();
        let store = open();
        assert_eq!(&store.lookup(host).unwrap().cert[0], legacy.cert.der());
        assert_eq!(store.issued.read().unwrap()[host].1, 42);
        let prior = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        // Restart at the last pre-commit boundary of the first legacy renewal.
        preserve_legacy(&pem, &key, &issued).unwrap();
        std::fs::write(&pem, prior.cert.pem()).unwrap();
        std::fs::write(&issued, "1234").unwrap();
        let interrupted = open();
        assert_eq!(&interrupted.lookup(host).unwrap().cert[0], legacy.cert.der());
        assert_eq!(interrupted.issued.read().unwrap()[host].1, 42);
        store.install(host, &prior.cert.pem(), &prior.signing_key.serialize_pem()).unwrap();
        let at = store.issued.read().unwrap()[host].1;
        std::fs::remove_file(&issued).unwrap();
        std::fs::create_dir(&issued).unwrap();
        let next = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        assert!(store.install(host, &next.cert.pem(), &next.signing_key.serialize_pem()).is_err());
        let restarted = open();
        assert_eq!(&restarted.lookup(host).unwrap().cert[0], prior.cert.der());
        assert_eq!(restarted.issued.read().unwrap()[host].1, at);
        std::fs::remove_dir(&issued).unwrap();
        restarted.install(host, &next.cert.pem(), &next.signing_key.serialize_pem()).unwrap();
        assert_eq!(&open().lookup(host).unwrap().cert[0], next.cert.der());
        assert!(certified_key(&read(&pem).unwrap(), &read(&key).unwrap(), &pem).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn configured_certificate_must_match_its_key() {
        let host = vec!["warren.test".to_string()];
        let cert = rcgen::generate_simple_self_signed(host.clone()).unwrap().cert;
        let other = rcgen::generate_simple_self_signed(host).unwrap().signing_key;
        assert!(
            certified_key(cert.pem().as_bytes(), other.serialize_pem().as_bytes(), Path::new("chain.pem")).is_err()
        );
    }

    #[test]
    fn simultaneous_first_connections_share_one_certificate() {
        let store = CertStore::new(TlsMode::SelfSigned, PathBuf::new(), "warren.test", None, None).unwrap();
        store.set_known(["warren.test".into()].into());
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        store.lookup("warren.test").unwrap()
                    })
                })
                .collect();
            let certs: Vec<_> = workers.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(certs.iter().all(|c| Arc::ptr_eq(c, &certs[0])));
        });
    }

    #[test]
    fn only_known_hosts_get_certificates() {
        let store = CertStore::new(TlsMode::SelfSigned, std::env::temp_dir(), "a.example.com", None, None).unwrap();
        store.set_known(["a.example.com".to_string()].into());
        assert!(store.lookup("a.example.com").is_some());
        assert!(store.lookup("b.example.com").is_none());
        assert!(store.lookup("1.2.3.4").is_none());
    }

    #[test]
    fn acme_install_and_renewal() {
        let dir = std::env::temp_dir().join(format!("warren-tls-{}", std::process::id()));
        let store = CertStore::new(TlsMode::Acme, dir.clone(), "a.example.com", None, None).unwrap();
        store.set_known(["a.example.com".to_string(), "b.example.com".to_string()].into());
        assert_eq!(store.needing_certs(), ["a.example.com", "b.example.com"]);
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["a.example.com".to_string()]).unwrap();
        store.install("a.example.com", &cert.pem(), &signing_key.serialize_pem()).unwrap();
        assert_eq!(store.needing_certs(), ["b.example.com"]);
        let reloaded = CertStore::new(TlsMode::Acme, dir.clone(), "a.example.com", None, None).unwrap();
        reloaded.set_known(["a.example.com".to_string()].into());
        assert!(reloaded.needing_certs().is_empty(), "certificates persist");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn acme_loads_only_admin_host() {
        let dir = std::env::temp_dir().join(format!("warren-tls-admin-only-{}", std::process::id()));
        let store = CertStore::new(TlsMode::Acme, dir.clone(), "a.example.com", None, None).unwrap();
        for host in ["a.example.com", "b.example.com"] {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
            store.install(host, &cert.pem(), &signing_key.serialize_pem()).unwrap();
        }
        let reloaded = CertStore::new(TlsMode::Acme, dir.clone(), "a.example.com", None, None).unwrap();
        reloaded.set_known(["a.example.com".to_string(), "b.example.com".to_string()].into());
        assert_eq!(reloaded.needing_certs(), ["b.example.com"]);
        assert!(reloaded.issued.read().unwrap().contains_key("a.example.com"));
        assert!(!reloaded.issued.read().unwrap().contains_key("b.example.com"));
        assert!(dir.join("b.example.com.pem").exists());
        assert!(dir.join("b.example.com.key").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
