mod account;
mod cli;
mod command_util;
mod config;
mod daemon;
mod ipc;
mod obscura;
mod proxy;
mod relay;
mod service;
mod tunnel;

use anyhow::{Context, bail};
use clap::Parser;
use cli::{AccountCommand, Cli, Command, RelayCommand, SetCommand};
use config::{Config, Provider};
use ipc::protocol::{IpcRequest, IpcResponse, SettingUpdate, StatusInfo};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;

fn main() -> anyhow::Result<()> {
    // Dependencies enable both rustls providers, so rustls cannot pick one by itself.
    let _ = quinn::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
        )
        .max_blocking_threads(64)
        .thread_name("socksveil-worker")
        .enable_all()
        .build()?;
    rt.block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_path = cli.config;
    Config::migrate_legacy_dir();
    let instance_config = load_config(config_path.as_deref())?;
    if let Some(runtime_dir) = instance_config.instance_runtime_dir() {
        ipc::set_runtime_dir(runtime_dir);
    }
    match cli.command {
        Command::Daemon => run_daemon_command(config_path.as_deref()).await?,
        Command::Start => start_command(config_path.as_deref()).await?,
        Command::Stop => stop_command().await?,
        Command::Status => status_command().await?,
        Command::Set { setting } => set_command(setting, config_path.as_deref()).await?,
        Command::Relay { command } => relay_command(command, config_path.as_deref()).await?,
        Command::Account { command } => account_command(command, config_path.as_deref()).await?,
        Command::InstallService => install_service_command(config_path.as_deref())?,
        Command::UninstallService => uninstall_service_command()?,
    }

    Ok(())
}

async fn run_daemon_command(config_path: Option<&Path>) -> anyhow::Result<()> {
    init_tracing();
    let config = load_config(config_path)?;
    let (daemon, reconnect_rx) = daemon::Daemon::new(config);
    Arc::new(daemon).run(reconnect_rx).await
}

async fn start_command(config_path: Option<&Path>) -> anyhow::Result<()> {
    ensure_daemon_not_running().await?;
    let config = load_config(config_path)?;
    ensure_proxy_port_free(&config)?;
    ensure_start_prerequisites(&config)?;

    let cache_dir = config.instance_cache_dir();
    let log_path = cache_dir.join("daemon.log");
    std::fs::create_dir_all(&cache_dir)?;
    let mut log_options = std::fs::OpenOptions::new();
    log_options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_options.custom_flags(libc::O_NOFOLLOW);
    }
    let log_file = log_options
        .open(&log_path)
        .with_context(|| format!("opening {}", log_path.display()))?;

    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    if let Some(path) = config_path {
        command.arg("--config").arg(path);
    }
    let mut child = command
        .arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .spawn()?;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    if let Some(status) = child.try_wait()? {
        bail!("Daemon exited ({status}). See {}", log_path.display());
    }
    println!("Daemon started (PID: {})", child.id());
    if config.provider == Provider::Obscura
        && let Some(warning) = obscura::unused_settings_warning(&config)
    {
        println!("Warning: {warning}");
    }
    println!("Logs: {}", log_path.display());
    Ok(())
}

async fn stop_command() -> anyhow::Result<()> {
    if !ipc::socket_path().exists() {
        println!("Daemon is not running.");
        return Ok(());
    }
    print_response(
        ipc::client::send_request(&IpcRequest::Stop).await?,
        Some("Daemon stopped."),
    );
    Ok(())
}

async fn status_command() -> anyhow::Result<()> {
    match ipc::client::send_request(&IpcRequest::GetStatus).await? {
        IpcResponse::Status(status) => print_status(status),
        resp => print_response(resp, None),
    }
    Ok(())
}

async fn set_command(setting: SetCommand, config_path: Option<&Path>) -> anyhow::Result<()> {
    let update: SettingUpdate = setting.into();
    let req = IpcRequest::Set(update.clone());
    let success_message = update.success_message();
    let resp = match ipc::client::send_request(&req).await {
        Ok(resp) => resp,
        Err(e) => {
            let socket_path = ipc::socket_path();
            if socket_path.exists() {
                match probe_daemon_socket(&socket_path)? {
                    DaemonSocketProbe::Reachable => {
                        return Err(e).context(
                            "daemon socket is active but request failed; refusing local fallback",
                        );
                    }
                    DaemonSocketProbe::Stale => {
                        let _ = std::fs::remove_file(&socket_path);
                    }
                }
            }
            let mut cfg = load_config(config_path)?;
            update.apply(&mut cfg);
            if let Err(message) = tunnel::validate_tunnel_mode_privileges(&cfg.tunnel.tunnel_mode) {
                println!("Warning: {message}");
            }
            cfg.save()?;
            println!("Setting saved (daemon not running; it will take effect on next start).");
            if cfg.provider == Provider::Obscura
                && (update.is_mullvad_only() || matches!(update, SettingUpdate::Provider(_)))
                && let Some(warning) = obscura::unused_settings_warning(&cfg)
            {
                println!("Warning: {warning}");
            }
            return Ok(());
        }
    };
    print_response(resp, Some(success_message));
    Ok(())
}

async fn relay_command(command: RelayCommand, config_path: Option<&Path>) -> anyhow::Result<()> {
    let config = load_config(config_path)?;
    if config.provider == Provider::Obscura {
        return obscura::cli::relay(command, &config).await;
    }
    match command {
        RelayCommand::List { country } => {
            let cached = relay::RelayList::load_cached()?;
            match cached {
                Some(list) => {
                    for c in &list.countries {
                        if let Some(ref filter) = country
                            && c.code != *filter
                        {
                            continue;
                        }
                        println!("{} ({}):", c.name, c.code);
                        for city in &c.cities {
                            println!(
                                "  {} ({}) - {} relays",
                                city.name,
                                city.code,
                                city.relays.len()
                            );
                        }
                    }
                }
                None => {
                    println!("No cached relay list. Start the daemon or run 'relay update'.")
                }
            }
        }
        RelayCommand::Update => {
            println!("Fetching relay list...");
            let api_handle = account::create_api_handle().await?;
            match relay::updater::fetch_relay_list(&api_handle, None).await? {
                Some(list) => {
                    let total = list.relay_count();
                    list.save_cache()?;
                    println!(
                        "Updated: {} countries, {} relays",
                        list.countries.len(),
                        total
                    );
                }
                None => println!("Relay list is already up to date."),
            }
        }
    }
    Ok(())
}

async fn account_command(
    command: AccountCommand,
    config_path: Option<&Path>,
) -> anyhow::Result<()> {
    match command {
        AccountCommand::Login { number } => account_login_command(number, config_path).await?,
        AccountCommand::Status => account_status_command(config_path).await?,
        AccountCommand::Logout => account_logout_command(config_path).await?,
    }
    Ok(())
}

async fn account_login_command(number: String, config_path: Option<&Path>) -> anyhow::Result<()> {
    let mut config = load_config(config_path)?;
    if config.provider == Provider::Obscura {
        return obscura::cli::login(number, config).await;
    }
    config.account.account_number = Some(number.clone());
    config.save()?;

    match account::create_api_handle().await {
        Ok(api) => match account::check_account(&api, &number).await {
            Ok(data) => {
                if data.is_expired() {
                    println!("Warning: Account expired on {}", data.expiry);
                } else {
                    println!("Account valid, expires {}", data.expiry);
                }
            }
            Err(e) => {
                println!("Warning: Could not verify account: {e}");
            }
        },
        Err(e) => {
            println!("Warning: Could not connect to API: {e}");
        }
    }
    println!("Account number saved. Device registration will happen on daemon start.");
    Ok(())
}

async fn account_status_command(config_path: Option<&Path>) -> anyhow::Result<()> {
    let config = load_config(config_path)?;
    if config.provider == Provider::Obscura {
        return obscura::cli::account_status(&config).await;
    }
    println!("Provider: mullvad");
    let Some(num) = config
        .account
        .account_number
        .as_deref()
        .filter(|num| !num.is_empty())
    else {
        println!("Not logged in.");
        return Ok(());
    };

    println!("Account: {}", mask_account(num));

    if let Ok(api) = account::create_api_handle().await {
        match account::check_account(&api, num).await {
            Ok(data) if data.is_expired() => println!("Status: EXPIRED ({})", data.expiry),
            Ok(data) => println!("Expires: {}", data.expiry),
            Err(e) => println!("Could not fetch account info: {e}"),
        }
    }

    match account::DeviceData::load(&config)? {
        Some(device) => println!("Device: {} ({})", device.device_name, device.device_id),
        None => println!("Device: not registered (will register on daemon start)"),
    }
    Ok(())
}

async fn account_logout_command(config_path: Option<&Path>) -> anyhow::Result<()> {
    let mut config = load_config(config_path)?;
    if config.provider == Provider::Obscura {
        return obscura::cli::logout(config);
    }

    if let (Some(num), Ok(api), Ok(Some(device))) = (
        config.account.account_number.as_ref(),
        account::create_api_handle().await,
        account::DeviceData::load(&config),
    ) {
        match account::remove_device(&api, num, &device.device_id).await {
            Ok(()) => println!("Device removed from API."),
            Err(e) => println!("Warning: Could not remove device from API: {e}"),
        }
    }

    config.account.account_number = None;
    config.save()?;
    account::DeviceData::delete(&config)?;
    println!("Logged out. Keys removed.");
    Ok(())
}

fn install_service_command(config_path: Option<&Path>) -> anyhow::Result<()> {
    service::install(config_path)
}

fn uninstall_service_command() -> anyhow::Result<()> {
    service::uninstall()
}

fn load_config(path: Option<&Path>) -> anyhow::Result<Config> {
    match path {
        Some(path) => Config::load_from(path),
        None => Config::load(),
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        "socksveil=info,gotatun=info,tunnel_obfuscation=info,shadowsocks=info,warn".into()
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

enum DaemonSocketProbe {
    Reachable,
    Stale,
}

fn probe_daemon_socket(path: &Path) -> anyhow::Result<DaemonSocketProbe> {
    #[cfg(unix)]
    {
        use std::io::ErrorKind;
        use std::os::unix::net::UnixStream as StdUnixStream;

        match StdUnixStream::connect(path) {
            Ok(_) => Ok(DaemonSocketProbe::Reachable),
            Err(e)
                if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound =>
            {
                Ok(DaemonSocketProbe::Stale)
            }
            Err(e) => Err(anyhow::anyhow!(
                "failed to probe daemon socket at {}: {e}",
                path.display()
            )),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(DaemonSocketProbe::Stale)
    }
}

async fn ensure_daemon_not_running() -> anyhow::Result<()> {
    let socket_path = ipc::socket_path();
    if !socket_path.exists() {
        return Ok(());
    }
    if ipc::client::send_request(&IpcRequest::GetStatus)
        .await
        .is_ok()
    {
        bail!("Daemon is already running. Use 'stop' first.");
    }
    match probe_daemon_socket(&socket_path)? {
        DaemonSocketProbe::Reachable => {
            bail!(
                "Daemon socket at {} is active but status check failed. Stop the daemon first.",
                socket_path.display()
            );
        }
        DaemonSocketProbe::Stale => {
            let _ = std::fs::remove_file(socket_path);
        }
    }
    Ok(())
}

fn ensure_proxy_port_free(cfg: &Config) -> anyhow::Result<()> {
    let addr = SocketAddr::new(cfg.proxy.bind, cfg.proxy.port);
    if TcpListener::bind(addr).is_ok() {
        return Ok(());
    }
    bail!(
        "Port {} is already in use. Kill the old process: lsof -i :{} | grep LISTEN",
        cfg.proxy.port,
        cfg.proxy.port
    );
}

fn ensure_start_prerequisites(cfg: &Config) -> anyhow::Result<()> {
    match cfg.provider {
        Provider::Mullvad => {
            if cfg
                .account
                .account_number
                .as_deref()
                .is_none_or(str::is_empty)
            {
                bail!("No Mullvad account configured. Run: socksveil account login <number>");
            }
        }
        Provider::Obscura => {
            if cfg
                .account
                .obscura_account_id
                .as_deref()
                .is_none_or(str::is_empty)
            {
                bail!(
                    "No Obscura account configured. Run: socksveil set provider obscura && socksveil account login <account-number>"
                );
            }
            if !tunnel::have_root_privileges() {
                bail!("Obscura uses a TUN device and needs root. Run: sudo socksveil start");
            }
        }
    }
    if cfg.tunnel.country.is_empty() {
        bail!("No country configured. Run: socksveil set country <code>");
    }
    if cfg.provider == Provider::Mullvad
        && let Err(message) = tunnel::validate_tunnel_mode_privileges(&cfg.tunnel.tunnel_mode)
    {
        bail!("{message}");
    }
    Ok(())
}

fn print_response(response: IpcResponse, success_message: Option<&str>) {
    match response {
        IpcResponse::Ok => {
            if let Some(message) = success_message {
                println!("{message}");
            }
        }
        IpcResponse::Error(e) => println!("Error: {e}"),
        _ => println!("Unexpected response"),
    }
}

fn print_status(status: StatusInfo) {
    println!("State: {}", status.state);
    if let Some(conn) = &status.connected {
        let location = if conn.city.is_empty() {
            conn.country.clone()
        } else {
            format!("{}, {}", conn.city, conn.country)
        };
        println!("Server: {} ({})", conn.server_hostname, conn.server_ip);
        println!("Location: {}", location);
        println!("Uptime: {}s", conn.uptime_secs);
    }
    println!("Proxy: {}:{}", status.proxy_bind, status.proxy_port);
    println!("Provider: {}", status.provider);
    if status.provider == Provider::Obscura {
        println!("Tunnel: Obscura QUIC WireGuard (kernel TUN)");
        println!("DAITA, multihop, obfuscation, quantum resistance: not available");
        return;
    }
    let print_flag = |name: &str, val: bool| println!("{}: {}", name, on_off(val));
    print_flag("DAITA", status.daita_enabled);
    print_flag("Multihop", status.multihop_enabled);
    println!("Obfuscation: {}", status.obfuscation);
    print_flag("Quantum-resistant", status.quantum_resistant);
    println!("Tunnel mode: {}", status.tunnel_mode);
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn mask_account(number: &str) -> String {
    if number.len() < 16 {
        return number.to_string();
    }
    format!("{}...{}", &number[..4], &number[number.len() - 4..])
}
