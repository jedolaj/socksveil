pub mod client;
pub mod protocol;
pub mod server;

use std::path::PathBuf;

const SOCKET_NAME: &str = "mullvad-proxy.sock";
const SYSTEM_RUNTIME_DIR: &str = "/run/mullvad-proxy";

pub fn runtime_dir() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("MULLVAD_PROXY_RUNTIME_DIR")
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
        return cache_dir.join("mullvad-proxy").join("run");
    }

    PathBuf::from(SYSTEM_RUNTIME_DIR)
}

pub fn socket_path() -> PathBuf {
    runtime_dir().join(SOCKET_NAME)
}
