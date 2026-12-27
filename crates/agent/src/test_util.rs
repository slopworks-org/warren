//! Shared test helpers for the agent crate.

use crate::state::Paths;
use std::path::{Path, PathBuf};

/// RAII temporary directory cleaned up automatically on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let suffix = warren_proto::codec::hex_encode(&crate::state::random_bytes::<6>().unwrap());
        let dir = std::env::temp_dir().join(format!("warren-{prefix}-{suffix}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, p: impl AsRef<Path>) -> PathBuf {
        self.0.join(p)
    }

    pub fn str(&self) -> &str {
        self.0.to_str().unwrap()
    }

    pub fn paths(&self) -> Paths {
        Paths { config_dir: self.0.clone(), run_dir: self.0.clone() }
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
pub struct BindMount(pub PathBuf);

#[cfg(target_os = "linux")]
impl BindMount {
    pub fn mount(src: &Path, dst: PathBuf) -> Self {
        std::fs::create_dir_all(&dst).unwrap();
        assert!(std::process::Command::new("mount").arg("--bind").arg(src).arg(&dst).status().unwrap().success());
        Self(dst)
    }
}

#[cfg(target_os = "linux")]
impl Drop for BindMount {
    fn drop(&mut self) {
        assert!(std::process::Command::new("umount").arg(&self.0).status().unwrap().success());
    }
}
