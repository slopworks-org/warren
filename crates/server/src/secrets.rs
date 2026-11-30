//! Server secrets on disk, readable only by the server's user.

use crate::util::random;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use warren_proto::codec;

/// Atomically writes a file; `private` files get mode 0600.
///
/// # Errors
/// On any I/O failure.
pub fn write_file(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    publish_file(path, data, private, |temp| fs::rename(temp, path))
}

fn publish_file(
    path: &Path,
    data: &[u8],
    private: bool,
    publish: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let mode = if private { 0o600 } else { 0o644 };
    let tmp = dir.join(format!(".warren-{}", codec::hex_encode(&random::<16>())));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()?;
        publish(&tmp)
    })();
    // rename consumes the temporary name, while link leaves it for us.
    let _ = fs::remove_file(tmp);
    result?;
    fs::File::open(dir)?.sync_all()
}

/// Loads a 32-byte key stored as base64, creating it on first use.
/// Tightens permissions that are too open.
///
/// # Errors
/// On I/O failure or a corrupt key file.
pub fn load_or_create_key(path: &Path) -> io::Result<[u8; 32]> {
    match read_key(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        result => return result,
    }
    let mut key = random::<32>();
    // Clamp so the same file also works as an X25519 private key.
    key[0] &= 0xf8;
    key[31] = (key[31] & 0x7f) | 0x40;
    let bytes = format!("{}\n", codec::encode_key(&key));
    match publish_file(path, bytes.as_bytes(), true, |tmp| fs::hard_link(tmp, path)) {
        Ok(()) => Ok(key),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_key(path),
        Err(e) => Err(e),
    }
}

fn read_key(path: &Path) -> io::Result<[u8; 32]> {
    let text = fs::read_to_string(path)?;
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        tracing::warn!(path = %path.display(), "secret was readable by others; fixing permissions");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    codec::decode_key(text.trim())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a valid key", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_initialization_returns_the_persisted_key() {
        let dir = std::env::temp_dir().join(format!("warren-key-race-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wg.key");
        let barrier = std::sync::Barrier::new(12);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..12)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        load_or_create_key(&path)
                    })
                })
                .collect();
            let keys: Vec<_> = workers.into_iter().map(|t| t.join().unwrap().unwrap()).collect();
            let saved = load_or_create_key(&path).unwrap();
            assert!(keys.iter().all(|k| k == &saved));
        });
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), &path).unwrap();
        assert_eq!(load_or_create_key(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn key_is_created_once_with_private_mode() {
        let dir = std::env::temp_dir().join(format!("warren-secrets-{}", std::process::id()));
        let path = dir.join("k.key");
        let a = load_or_create_key(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_or_create_key(&path).unwrap(), a);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }
}
