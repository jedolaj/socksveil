use anyhow::{Context, Result, bail};
use std::net::{Ipv4Addr, SocketAddr};

use crate::tunnel::platform::{FileCleanup, base64_encode, write_secret_temp_file};

async fn configure_wg_peer(
    iface_name: &str,
    peer_pubkey_b64: &str,
    endpoint_str: &str,
    key_path_str: &str,
    psk_path_str: Option<&str>,
) -> Result<()> {
    let mut wg_args = vec![
        "set",
        iface_name,
        "private-key",
        key_path_str,
        "peer",
        peer_pubkey_b64,
        "endpoint",
        endpoint_str,
        "allowed-ips",
        "0.0.0.0/0,::/0",
    ];

    if let Some(psk_path) = psk_path_str {
        wg_args.push("preshared-key");
        wg_args.push(psk_path);
    }

    crate::command_util::run_cmd_async("wg", &wg_args).await
}

pub(super) async fn create_wg_interface(
    private_key_b64: &str,
    peer_pubkey_b64: &str,
    peer_endpoint: SocketAddr,
    tunnel_ipv4: Ipv4Addr,
    preshared_key: Option<&[u8; 32]>,
    requested_name: Option<&str>,
) -> Result<String> {
    let key_path = write_secret_temp_file("socksveil_wg_key", private_key_b64.as_bytes())
        .context("failed to write WG private key to temp file")?;

    let psk_path = if let Some(psk) = preshared_key {
        let psk_b64 = base64_encode(psk);
        Some(
            write_secret_temp_file("socksveil_wg_psk", psk_b64.as_bytes())
                .context("failed to write WG PSK to temp file")?,
        )
    } else {
        None
    };

    let _key_cleanup = FileCleanup(key_path.clone());
    let _psk_cleanup = psk_path.as_ref().map(|path| FileCleanup(path.clone()));

    let endpoint_str = peer_endpoint.to_string();
    let tunnel_ip_str = tunnel_ipv4.to_string();
    let key_path_str = key_path.to_string_lossy().to_string();
    let psk_path_str = psk_path
        .as_ref()
        .map(|path| path.to_string_lossy().to_string());
    let psk_path_arg = match (preshared_key.is_some(), psk_path_str.as_deref()) {
        (true, Some(p)) => Some(p),
        (true, None) => return Err(anyhow::anyhow!("missing PSK file path")),
        (false, _) => None,
    };

    #[cfg(target_os = "linux")]
    {
        const DEFAULT_INTERFACE: &str = "socksveil-wg0";
        let iface_name = requested_name.unwrap_or(DEFAULT_INTERFACE).to_string();

        if crate::command_util::run_cmd_async("which", &["wg"])
            .await
            .is_err()
        {
            bail!(
                "wg (wireguard-tools) is required for kernel WireGuard mode but was not found. \
                 Install it with: sudo apt install wireguard-tools"
            );
        }

        if crate::command_util::run_cmd_async("ip", &["link", "show", &iface_name])
            .await
            .is_ok()
        {
            // Only our own default name is safe to remove; a chosen name may be someone else's.
            if iface_name != DEFAULT_INTERFACE {
                bail!(
                    "interface {iface_name} already exists. Remove it yourself \
                     (ip link del {iface_name}) or choose another interface name"
                );
            }
            tracing::warn!("Removing stale kernel WireGuard interface {iface_name}");
            crate::command_util::run_cmd_async("ip", &["link", "del", &iface_name]).await?;
        }

        crate::command_util::run_cmd_async(
            "ip",
            &["link", "add", &iface_name, "type", "wireguard"],
        )
        .await?;

        configure_wg_peer(
            &iface_name,
            peer_pubkey_b64,
            &endpoint_str,
            &key_path_str,
            psk_path_arg,
        )
        .await?;

        let addr_cidr = format!("{tunnel_ip_str}/32");
        crate::command_util::run_cmd_async("ip", &["addr", "add", &addr_cidr, "dev", &iface_name])
            .await?;
        crate::command_util::run_cmd_async(
            "ip",
            &["link", "set", &iface_name, "up", "mtu", "1420"],
        )
        .await?;

        Ok(iface_name)
    }

    #[cfg(target_os = "macos")]
    {
        if crate::command_util::run_cmd_async("which", &["wireguard-go"])
            .await
            .is_err()
        {
            bail!(
                "wireguard-go is required for kernel WireGuard mode on macOS but was not found. \
                 Install it with: brew install wireguard-go"
            );
        }
        if crate::command_util::run_cmd_async("which", &["wg"])
            .await
            .is_err()
        {
            bail!(
                "wg (wireguard-tools) is required for kernel WireGuard mode but was not found. \
                 Install it with: brew install wireguard-tools"
            );
        }

        let output = tokio::process::Command::new("wireguard-go")
            .arg(requested_name.unwrap_or("utun"))
            .output()
            .await
            .context("failed to execute wireguard-go")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("wireguard-go utun failed: {stderr}");
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");

        let iface_name = combined
            .split_whitespace()
            .find(|word| word.starts_with("utun"))
            .map(|name| name.trim().to_string())
            .with_context(|| {
                format!(
                    "wireguard-go succeeded but did not print a utun name (stdout={stdout:?}, stderr={stderr:?})"
                )
            })?;

        tracing::info!("wireguard-go created interface: {iface_name}");

        configure_wg_peer(
            &iface_name,
            peer_pubkey_b64,
            &endpoint_str,
            &key_path_str,
            psk_path_arg,
        )
        .await?;
        crate::command_util::run_cmd_async(
            "ifconfig",
            &[&iface_name, "inet", &tunnel_ip_str, &tunnel_ip_str],
        )
        .await?;
        crate::command_util::run_cmd_async("ifconfig", &[&iface_name, "up", "mtu", "1420"]).await?;

        Ok(iface_name)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (
            private_key_b64,
            peer_pubkey_b64,
            peer_endpoint,
            tunnel_ipv4,
            preshared_key,
            requested_name,
            endpoint_str,
            tunnel_ip_str,
            key_path_str,
            psk_path_str,
            psk_path_arg,
        );
        bail!("Kernel WireGuard mode is not supported on this platform")
    }
}

pub(super) async fn destroy_wg_interface(iface_name: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::command_util::run_cmd_async("ip", &["link", "del", iface_name]).await?;
    }

    #[cfg(target_os = "macos")]
    {
        let sock_path = format!("/var/run/wireguard/{iface_name}.sock");
        if std::path::Path::new(&sock_path).exists() {
            let _ = std::fs::remove_file(&sock_path);
        }
        crate::command_util::run_cmd_async_ignore_error("ifconfig", &[iface_name, "down"]).await;
    }

    let _ = iface_name;
    Ok(())
}
