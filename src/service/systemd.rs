use anyhow::{Context, Result};

const SERVICE_NAME: &str = "mullvad-proxy";
const SERVICE_PATH: &str = "/etc/systemd/system/mullvad-proxy.service";

fn escape_systemd_path(path: &str) -> String {
    let escaped = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

pub fn install(config_path: Option<&std::path::Path>) -> Result<()> {
    let exe = std::env::current_exe()?.display().to_string();
    let exe_escaped = escape_systemd_path(&exe);
    let config_arg = config_path
        .map(|path| {
            format!(
                " --config {}",
                escape_systemd_path(&path.display().to_string())
            )
        })
        .unwrap_or_default();
    let unit = format!(
        r#"[Unit]
Description=Mullvad SOCKS5 Proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exe_escaped}{config_arg} daemon
Restart=on-failure
RestartSec=5
Environment=MULLVAD_PROXY_RUNTIME_DIR=/run/mullvad-proxy
Environment=XDG_RUNTIME_DIR=/run/mullvad-proxy
RuntimeDirectory=mullvad-proxy
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/root/.config/mullvad-proxy /root/.cache/mullvad-proxy /run/mullvad-proxy

[Install]
WantedBy=multi-user.target
        "#
    );
    super::write_text_file(std::path::Path::new(SERVICE_PATH), &unit)
        .with_context(|| format!("Failed to write {SERVICE_PATH}. Run with sudo?"))?;
    crate::command_util::run_cmd("systemctl", &["daemon-reload"])?;
    crate::command_util::run_cmd("systemctl", &["enable", SERVICE_NAME])?;
    crate::command_util::run_cmd("systemctl", &["start", SERVICE_NAME])?;
    println!("Service installed and started.");
    println!("  Status: systemctl status {SERVICE_NAME}");
    println!("  Logs:   journalctl -u {SERVICE_NAME} -f");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    crate::command_util::run_cmd_ignore_error("systemctl", &["stop", SERVICE_NAME]);
    crate::command_util::run_cmd_ignore_error("systemctl", &["disable", SERVICE_NAME]);
    if std::path::Path::new(SERVICE_PATH).exists() {
        std::fs::remove_file(SERVICE_PATH)?;
    }
    crate::command_util::run_cmd("systemctl", &["daemon-reload"])?;
    println!("Service uninstalled.");
    Ok(())
}
