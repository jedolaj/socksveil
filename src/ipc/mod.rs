pub mod client;
pub mod protocol;
pub mod server;

use std::path::PathBuf;
use std::sync::OnceLock;

const SOCKET_NAME: &str = "socksveil.sock";
const SYSTEM_RUNTIME_DIR: &str = "/run/socksveil";

static RUNTIME_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Pins the runtime directory for a custom config instance.
pub fn set_runtime_dir(dir: PathBuf) {
    let _ = RUNTIME_DIR.set(dir);
}

pub fn runtime_dir() -> PathBuf {
    if let Some(dir) = RUNTIME_DIR.get() {
        return dir.clone();
    }

    if let Some(runtime_dir) = std::env::var_os("SOCKSVEIL_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        return runtime_dir;
    }

    if let Some(runtime_dir) = dirs::runtime_dir() {
        return runtime_dir;
    }

    #[cfg(target_os = "macos")]
    if let Some(cache_dir) = dirs::cache_dir() {
        return cache_dir.join("socksveil").join("run");
    }

    PathBuf::from(SYSTEM_RUNTIME_DIR)
}

pub fn socket_path() -> PathBuf {
    runtime_dir().join(SOCKET_NAME)
}
