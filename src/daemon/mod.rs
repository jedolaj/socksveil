pub mod state;

mod ipc;
mod obscura;
mod status;
mod tunnel;

use crate::config::{Config, Provider};
use crate::ipc::server;
use crate::tunnel::SharedTunnel;
use anyhow::{Context, Result};
use state::{DaemonState, TunnelState};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(30);
const RECONNECT_BACKOFF_INITIAL: Duration = Duration::from_secs(5);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);

/// When to probe the tunnel next, shared by both providers' loops.
struct HealthSchedule {
    next: tokio::time::Instant,
    backoff: Duration,
    failures: u8,
}

impl HealthSchedule {
    fn new() -> Self {
        Self {
            next: tokio::time::Instant::now() + HEALTH_CHECK_INTERVAL,
            backoff: RECONNECT_BACKOFF_INITIAL,
            failures: 0,
        }
    }

    /// The tunnel is healthy or was just rebuilt.
    fn succeeded(&mut self) {
        *self = Self::new();
    }

    fn reconnect_failed(&mut self) {
        tracing::warn!(
            "Reconnect failed; retrying in {} seconds",
            self.backoff.as_secs()
        );
        self.next = tokio::time::Instant::now() + self.backoff;
        self.backoff = (self.backoff * 2).min(RECONNECT_BACKOFF_MAX);
    }

    /// Records a failed probe. Returns true when it is time to reconnect.
    fn probe_failed(&mut self, tunnel_is_dead: bool) -> bool {
        self.failures = self.failures.saturating_add(1);
        if tunnel_is_dead || self.failures >= 3 {
            return true;
        }
        tracing::warn!(
            "Tunnel health probe failed ({}/3); retrying before reconnect",
            self.failures
        );
        self.next = tokio::time::Instant::now() + HEALTH_CHECK_INTERVAL;
        false
    }

    fn record(&mut self, reconnected: bool) {
        if reconnected {
            self.succeeded();
        } else {
            self.reconnect_failed();
        }
    }
}

/// SIGINT and SIGTERM, registered up front so none is lost while connecting.
struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
}

impl StopSignals {
    fn new() -> Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            interrupt: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
            #[cfg(unix)]
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => tracing::info!("Received SIGINT"),
            _ = self.terminate.recv() => tracing::info!("Received SIGTERM"),
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct ReconnectContext<'a> {
    api_handle: &'a mullvad_api::rest::MullvadRestHandle,
    account_number: &'a str,
    config: &'a Config,
    device: &'a mut Option<crate::account::DeviceData>,
}

struct ServiceTasks {
    proxy: tokio::task::JoinHandle<Result<()>>,
    ipc: tokio::task::JoinHandle<Result<()>>,
}

pub struct Daemon {
    /// Fixed at startup; changing the provider needs a restart.
    provider: Provider,
    pub config: Arc<RwLock<Config>>,
    pub state: DaemonState,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    reconnect_tx: tokio::sync::mpsc::Sender<()>,
}

impl Daemon {
    pub fn new(config: Config) -> (Self, tokio::sync::mpsc::Receiver<()>) {
        let state = DaemonState::new();
        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let (reconnect_tx, reconnect_rx) = tokio::sync::mpsc::channel(1);
        (
            Self {
                provider: config.provider.clone(),
                config: Arc::new(RwLock::new(config)),
                state,
                shutdown_tx,
                reconnect_tx,
            },
            reconnect_rx,
        )
    }

    pub async fn run(
        self: Arc<Self>,
        mut reconnect_rx: tokio::sync::mpsc::Receiver<()>,
    ) -> Result<()> {
        tracing::info!("Daemon started");
        self.log_startup_config().await;
        if self.provider == Provider::Obscura {
            return self.run_obscura(reconnect_rx).await;
        }

        let account_number = self.require_account_number().await?;
        let config = self.config.read().await.clone();
        let api_handle = Self::initialize_api_handle().await?;
        Self::verify_account(&api_handle, &account_number).await;
        let mut device = Self::ensure_device(&api_handle, &account_number, &config).await;
        let mut relay_rx = self.spawn_relay_updater(api_handle.clone()).await;

        let tunnel: SharedTunnel = Arc::new(RwLock::new(None));
        self.connect_initial_tunnel(&tunnel, device.as_ref(), &mut relay_rx)
            .await;

        let proxy = self.build_proxy(tunnel.clone()).await;
        let proxy_listener = proxy.bind().await?;
        let ipc_listener = server::bind_listener()?;
        let mut tasks = ServiceTasks {
            proxy: self.spawn_proxy(proxy, proxy_listener),
            ipc: self.spawn_ipc_server(ipc_listener),
        };
        let reconnect_context = ReconnectContext {
            api_handle: &api_handle,
            account_number: &account_number,
            config: &config,
            device: &mut device,
        };
        let main_result = self
            .run_main_loop(
                &mut reconnect_rx,
                &mut relay_rx,
                tunnel.clone(),
                reconnect_context,
                &mut tasks,
            )
            .await;

        let _ = self.shutdown_tx.send(());
        if !tasks.proxy.is_finished() {
            let _ = tasks.proxy.await;
        }
        if !tasks.ipc.is_finished() {
            let _ = tasks.ipc.await;
        }

        Self::disconnect_tunnel(&tunnel, "tunnel").await;

        self.state.set(TunnelState::Disconnected);
        tracing::info!("Daemon stopped");
        main_result
    }

    async fn log_startup_config(&self) {
        let config = self.config.read().await;
        tracing::info!(
            "Config: provider={} daita={} multihop={} quantum_resistant={} obfuscation={} country={} city={}",
            config.provider,
            config.tunnel.daita,
            config.tunnel.multihop,
            config.tunnel.quantum_resistant,
            config.tunnel.obfuscation,
            config.tunnel.country,
            config.tunnel.city
        );
    }

    async fn require_account_number(&self) -> Result<String> {
        let config = self.config.read().await;
        match &config.account.account_number {
            Some(num) if !num.is_empty() => Ok(num.clone()),
            _ => anyhow::bail!("No account configured. Run: socksveil account login <number>"),
        }
    }

    async fn initialize_api_handle() -> Result<mullvad_api::rest::MullvadRestHandle> {
        tracing::info!("Initializing Mullvad API client...");
        let handle = crate::account::create_api_handle()
            .await
            .context("Failed to initialize Mullvad API")?;
        tracing::info!("API client initialized");
        Ok(handle)
    }

    async fn verify_account(
        api_handle: &mullvad_api::rest::MullvadRestHandle,
        account_number: &str,
    ) {
        match crate::account::check_account(api_handle, account_number).await {
            Ok(data) if data.is_expired() => {
                tracing::warn!("Account expired on {}. Connections may fail.", data.expiry);
            }
            Ok(data) => {
                tracing::info!("Account valid, expires {}", data.expiry);
            }
            Err(e) => {
                tracing::warn!("Could not verify account: {e:#}. Continuing anyway...");
            }
        }
    }

    async fn ensure_device(
        api_handle: &mullvad_api::rest::MullvadRestHandle,
        account_number: &str,
        config: &Config,
    ) -> Option<crate::account::DeviceData> {
        match crate::account::ensure_device(api_handle, account_number, config).await {
            Ok(device) => {
                tracing::info!(
                    "Using device: {} ({}) IPv4={} IPv6={}",
                    device.device_name,
                    device.device_id,
                    device.ipv4_address,
                    device.ipv6_address,
                );
                Some(device)
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to ensure device registration: {e:#}. Running without tunnel."
                );
                None
            }
        }
    }

    async fn relay_update_timers(&self) -> (Duration, Duration) {
        let update_hours = self.config.read().await.relay.update_interval_hours;
        let max_age_secs = update_hours.saturating_mul(60 * 60).max(5 * 60);
        let max_age = Duration::from_secs(max_age_secs);
        let check_interval = Duration::from_secs((max_age_secs / 4).clamp(60, 15 * 60));
        (check_interval, max_age)
    }

    async fn spawn_relay_updater(
        &self,
        api_handle: mullvad_api::rest::MullvadRestHandle,
    ) -> tokio::sync::watch::Receiver<Option<crate::relay::RelayList>> {
        let cached = match crate::relay::RelayList::load_cached() {
            Ok(cached) => cached,
            Err(e) => {
                tracing::warn!("Failed to load cached relay list: {e}");
                None
            }
        };
        if let Some(list) = &cached {
            let total_relays = list.relay_count();
            tracing::info!(
                "Using cached relay list on startup: {} countries, {} relays",
                list.countries.len(),
                total_relays
            );
        }

        let (relay_tx, relay_rx) = tokio::sync::watch::channel(cached);
        let (check_interval, max_age) = self.relay_update_timers().await;
        let relay_shutdown = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            crate::relay::updater::update_loop(
                api_handle,
                relay_tx,
                relay_shutdown,
                check_interval,
                max_age,
            )
            .await;
        });
        relay_rx
    }

    async fn connect_initial_tunnel(
        &self,
        tunnel: &SharedTunnel,
        device: Option<&crate::account::DeviceData>,
        relay_rx: &mut tokio::sync::watch::Receiver<Option<crate::relay::RelayList>>,
    ) {
        let relay_list = Self::wait_for_initial_relay_list(relay_rx).await;
        match relay_list {
            Some(list) => {
                let total = list.relay_count();
                tracing::info!(
                    "Relay list loaded: {} countries, {} relays",
                    list.countries.len(),
                    total
                );
                self.store_connected_tunnel(tunnel, device, Some(&list))
                    .await;
            }
            None => {
                tracing::warn!("Timed out waiting for relay list. Running without tunnel.");
            }
        }
    }

    async fn build_proxy(&self, tunnel: SharedTunnel) -> crate::proxy::ProxyServer {
        let proxy_state = self.state.clone();
        let (proxy_bind, proxy_port) = {
            let config = self.config.read().await;
            (config.proxy.bind, config.proxy.port)
        };
        crate::proxy::ProxyServer::new(proxy_bind, proxy_port, proxy_state, tunnel)
    }

    fn spawn_proxy(
        &self,
        proxy: crate::proxy::ProxyServer,
        listener: tokio::net::TcpListener,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let proxy_shutdown = self.shutdown_tx.subscribe();
        tokio::spawn(async move { proxy.run(listener, proxy_shutdown).await })
    }

    fn spawn_ipc_server(
        self: &Arc<Self>,
        listener: tokio::net::UnixListener,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let daemon = Arc::clone(self);
        let ipc_shutdown = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let d = daemon;
            server::serve(
                listener,
                {
                    let d = Arc::clone(&d);
                    move |req| {
                        let d = Arc::clone(&d);
                        async move { d.handle_request(req).await }
                    }
                },
                ipc_shutdown,
            )
            .await
        })
    }

    async fn run_main_loop(
        &self,
        reconnect_rx: &mut tokio::sync::mpsc::Receiver<()>,
        relay_rx: &mut tokio::sync::watch::Receiver<Option<crate::relay::RelayList>>,
        tunnel: SharedTunnel,
        reconnect: ReconnectContext<'_>,
        tasks: &mut ServiceTasks,
    ) -> Result<()> {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut signals = StopSignals::new()?;
        let mut health = HealthSchedule::new();
        loop {
            tokio::select! {
                _ = signals.recv() => {
                    let _ = self.shutdown_tx.send(());
                    break;
                }
                _ = shutdown_rx.recv() => {
                    tracing::info!("Received shutdown signal");
                    break;
                }
                Some(()) = reconnect_rx.recv() => {
                    tracing::info!("Reconnect requested; switching tunnel");
                    let cached = match crate::relay::RelayList::load_cached() {
                        Ok(cached) => cached,
                        Err(e) => {
                            tracing::warn!("Ignoring corrupt relay cache on reconnect: {e}");
                            None
                        }
                    };
                    let list = cached.or_else(|| relay_rx.borrow().clone());
                    if reconnect.device.is_none() {
                        *reconnect.device = Self::ensure_device(
                            reconnect.api_handle,
                            reconnect.account_number,
                            reconnect.config,
                        ).await;
                    }
                    let reconnected = self
                        .reconnect_tunnel(&tunnel, reconnect.device.as_ref(), list.as_ref())
                        .await;
                    health.record(reconnected);
                }
                _ = tokio::time::sleep_until(health.next) => {
                    if Self::tunnel_is_healthy(&tunnel).await {
                        health.succeeded();
                        continue;
                    }
                    if !health.probe_failed(Self::tunnel_is_dead(&tunnel).await) {
                        continue;
                    }

                    tracing::warn!("Tunnel is unhealthy; reconnecting automatically");
                    let list = relay_rx.borrow().clone().or_else(|| {
                        crate::relay::RelayList::load_cached().ok().flatten()
                    });
                    if reconnect.device.is_none() {
                        *reconnect.device = Self::ensure_device(
                            reconnect.api_handle,
                            reconnect.account_number,
                            reconnect.config,
                        ).await;
                    }
                    let reconnected = self
                        .reconnect_tunnel(&tunnel, reconnect.device.as_ref(), list.as_ref())
                        .await;
                    health.record(reconnected);
                }
                result = &mut tasks.proxy => {
                    return Err(task_exit_error("proxy", result));
                }
                result = &mut tasks.ipc => {
                    return Err(task_exit_error("IPC server", result));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn task_exit_error(
    name: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> anyhow::Error {
    match result {
        Ok(Ok(())) => anyhow::anyhow!("{name} exited unexpectedly"),
        Ok(Err(error)) => error.context(format!("{name} failed")),
        Err(error) => anyhow::anyhow!("{name} task failed: {error}"),
    }
}
