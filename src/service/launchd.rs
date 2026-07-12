use anyhow::Result;

const LABEL: &str = "com.mullvad-proxy";
const LAUNCH_AGENTS_DIR: &str = "Library/LaunchAgents";
const LOGS_DIR: &str = "Library/Logs";
const LOG_OUT: &str = "mullvad-proxy.log";
const LOG_ERR: &str = "mullvad-proxy.err";

fn xml_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&apos;".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

fn plist_path() -> Result<std::path::PathBuf> {
    Ok(home_dir()?
        .join(LAUNCH_AGENTS_DIR)
        .join(format!("{LABEL}.plist")))
}

fn home_dir() -> Result<std::path::PathBuf> {
    dirs::home_dir().ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))
}

fn log_path(name: &str) -> Result<std::path::PathBuf> {
    Ok(home_dir()?.join(LOGS_DIR).join(name))
}

pub fn install(config_path: Option<&std::path::Path>) -> Result<()> {
    let exe = xml_escape(&std::env::current_exe()?.display().to_string());
    let log_out = xml_escape(&log_path(LOG_OUT)?.display().to_string());
    let log_err = xml_escape(&log_path(LOG_ERR)?.display().to_string());
    let runtime_dir = xml_escape(&crate::ipc::runtime_dir().display().to_string());
    let config_args = config_path
        .map(|path| {
            format!(
                "        <string>--config</string>\n        <string>{}</string>\n",
                xml_escape(&path.display().to_string())
            )
        })
        .unwrap_or_default();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
        <array>
            <string>{exe}</string>
{config_args}
            <string>daemon</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>MULLVAD_PROXY_RUNTIME_DIR</key>
        <string>{runtime_dir}</string>
    </dict>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_out}</string>
    <key>StandardErrorPath</key>
    <string>{log_err}</string>
</dict>
</plist>
    "#,
        log_out = log_out,
        log_err = log_err,
        config_args = config_args,
        runtime_dir = runtime_dir,
    );

    let path = plist_path()?;
    super::write_text_file(&path, &plist)?;
    let path_str = path.to_string_lossy().to_string();
    crate::command_util::run_cmd("launchctl", &["load", "-w", &path_str])?;
    println!("Service installed and started.");
    println!("  Logs: tail -f ~/Library/Logs/mullvad-proxy.log");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let path = plist_path()?;
    if path.exists() {
        let path_str = path.to_string_lossy().to_string();
        crate::command_util::run_cmd_ignore_error("launchctl", &["unload", &path_str]);
        std::fs::remove_file(&path)?;
        println!("Service uninstalled.");
    }
    Ok(())
}
