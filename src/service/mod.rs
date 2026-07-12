#[cfg(target_os = "macos")]
pub mod launchd;
#[cfg(target_os = "linux")]
pub mod systemd;

use anyhow::Result;
use std::path::Path;

pub fn install(config_path: Option<&Path>) -> Result<()> {
    #[cfg(target_os = "linux")]
    systemd::install(config_path)?;
    #[cfg(target_os = "macos")]
    launchd::install(config_path)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("Service installation not supported on this platform");
    }
    Ok(())
}

pub fn uninstall() -> Result<()> {
    #[cfg(target_os = "linux")]
    systemd::uninstall()?;
    #[cfg(target_os = "macos")]
    launchd::uninstall()?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("Service uninstallation not supported on this platform");
    }
    Ok(())
}

fn write_text_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    Ok(())
}
