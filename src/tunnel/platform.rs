use anyhow::{Context, Result, bail};
use std::net::{Ipv4Addr, SocketAddr};

#[cfg(target_os = "linux")]
const ROUTE_TABLE_ID: &str = "51820";

pub(crate) async fn setup_interface_routes(
    iface_name: &str,
    tunnel_ip: Ipv4Addr,
    wg_endpoint: SocketAddr,
) -> Result<()> {
    let endpoint_ip = wg_endpoint.ip();

    #[cfg(target_os = "linux")]
    {
        crate::command_util::run_cmd_async(
            "ip",
            &[
                "route",
                "add",
                "default",
                "dev",
                iface_name,
                "table",
                ROUTE_TABLE_ID,
            ],
        )
        .await?;
        crate::command_util::run_cmd_async(
            "ip",
            &[
                "rule",
                "add",
                "from",
                &tunnel_ip.to_string(),
                "table",
                ROUTE_TABLE_ID,
            ],
        )
        .await?;
        let gw = get_default_gateway().await?;
        crate::command_util::run_cmd_async(
            "ip",
            &[
                "route",
                "add",
                &format!("{endpoint_ip}/32"),
                "via",
                &gw,
                "table",
                ROUTE_TABLE_ID,
            ],
        )
        .await?;
    }

    #[cfg(target_os = "macos")]
    {
        crate::command_util::run_cmd_async(
            "route",
            &["-n", "add", "-net", "0.0.0.0/1", "-interface", iface_name],
        )
        .await?;
        crate::command_util::run_cmd_async(
            "route",
            &["-n", "add", "-net", "128.0.0.0/1", "-interface", iface_name],
        )
        .await?;
        let gw = get_default_gateway().await?;
        crate::command_util::run_cmd_async(
            "route",
            &[
                "-n",
                "add",
                "-host",
                &endpoint_ip.to_string(),
                "-gateway",
                &gw,
            ],
        )
        .await?;
    }

    let _ = (iface_name, tunnel_ip, endpoint_ip);
    Ok(())
}

pub(crate) async fn teardown_interface_routes(
    iface_name: &str,
    tunnel_ip: Ipv4Addr,
    wg_endpoint: SocketAddr,
) -> Result<()> {
    let endpoint_ip = wg_endpoint.ip();

    #[cfg(target_os = "linux")]
    {
        crate::command_util::run_cmd_async_ignore_error(
            "ip",
            &[
                "rule",
                "del",
                "from",
                &tunnel_ip.to_string(),
                "table",
                ROUTE_TABLE_ID,
            ],
        )
        .await;
        crate::command_util::run_cmd_async_ignore_error(
            "ip",
            &["route", "flush", "table", ROUTE_TABLE_ID],
        )
        .await;
    }

    #[cfg(target_os = "macos")]
    {
        crate::command_util::run_cmd_async_ignore_error(
            "route",
            &[
                "-n",
                "delete",
                "-net",
                "0.0.0.0/1",
                "-interface",
                iface_name,
            ],
        )
        .await;
        crate::command_util::run_cmd_async_ignore_error(
            "route",
            &[
                "-n",
                "delete",
                "-net",
                "128.0.0.0/1",
                "-interface",
                iface_name,
            ],
        )
        .await;
        crate::command_util::run_cmd_async_ignore_error(
            "route",
            &["-n", "delete", "-host", &endpoint_ip.to_string()],
        )
        .await;
    }

    let _ = (iface_name, tunnel_ip, endpoint_ip);
    Ok(())
}

pub(crate) async fn get_default_gateway() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        let output = crate::command_util::run_cmd_async_output("ip", &["route", "show", "default"])
            .await
            .context("failed to get default gateway")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let gw = stdout
            .split_whitespace()
            .skip_while(|&w| w != "via")
            .nth(1)
            .context("could not parse default gateway")?
            .to_string();
        Ok(gw)
    }

    #[cfg(target_os = "macos")]
    {
        let output = crate::command_util::run_cmd_async_output("route", &["-n", "get", "default"])
            .await
            .context("failed to get default gateway")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(gw) = trimmed.strip_prefix("gateway:") {
                return Ok(gw.trim().to_string());
            }
        }
        bail!("could not parse default gateway from `route -n get default`");
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        bail!("get_default_gateway not implemented on this platform");
    }
}

pub(crate) fn base64_encode(data: impl AsRef<[u8]>) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, data)
}

pub(crate) fn write_secret_temp_file(prefix: &str, data: &[u8]) -> Result<std::path::PathBuf> {
    for _ in 0..32 {
        let name = format!("{prefix}_{}", rand::random::<u64>());
        let path = std::env::temp_dir().join(name);

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut file) => {
                    file.write_all(data)?;
                    return Ok(path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }

        #[cfg(not(unix))]
        {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    file.write_all(data)?;
                    return Ok(path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    bail!(
        "failed to create unique temporary secret file in {}",
        std::env::temp_dir().display()
    )
}

pub(crate) struct FileCleanup(pub(crate) std::path::PathBuf);

impl Drop for FileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
