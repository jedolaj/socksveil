use super::{Daemon, HealthSchedule, ServiceTasks, StopSignals};
use crate::ipc::server;
use crate::tunnel::SharedTunnel;
use anyhow::Result;
use std::sync::Arc;

use super::state::TunnelState;
use chrono::Utc;

impl Daemon {
    pub(super) async fn run_obscura(
        self: Arc<Self>,
        mut reconnect_rx: tokio::sync::mpsc::Receiver<()>,
    ) -> Result<()> {
        self.require_obscura_account().await?;
        self.warn_unused_settings().await;
        let tunnel: SharedTunnel = Arc::new(tokio::sync::RwLock::new(None));

        // Listen before connecting, so a second daemon fails here instead of
        // replacing the first one's tunnel, and `status` works while connecting.
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let mut signals = StopSignals::new()?;
        let proxy = self.build_proxy(tunnel.clone()).await;
        let proxy_listener = proxy.bind().await?;
        let ipc_listener = server::bind_listener()?;
        let mut tasks = ServiceTasks {
            proxy: self.spawn_proxy(proxy, proxy_listener),
            ipc: self.spawn_ipc_server(ipc_listener),
        };
        self.connect_obscura(&tunnel).await;

        let mut health = HealthSchedule::new();
        let main_result = loop {
            tokio::select! {
                _ = signals.recv() => {
                    let _ = self.shutdown_tx.send(());
                    break Ok(());
                }
                _ = shutdown_rx.recv() => {
                    tracing::info!("Received shutdown signal");
                    break Ok(());
                }
                Some(()) = reconnect_rx.recv() => {
                    let reconnected = self.reconnect_obscura(&tunnel).await;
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
                    tracing::warn!("Obscura tunnel is unhealthy; reconnecting");
                    let reconnected = self.reconnect_obscura(&tunnel).await;
                    health.record(reconnected);
                }
                result = &mut tasks.proxy => {
                    break Err(super::task_exit_error("proxy", result));
                }
                result = &mut tasks.ipc => {
                    break Err(super::task_exit_error("IPC server", result));
                }
            }
        };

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

    async fn require_obscura_account(&self) -> Result<String> {
        let config = self.config.read().await;
        crate::obscura::account_id(&config)
    }

    async fn warn_unused_settings(&self) {
        if let Some(warning) = crate::obscura::unused_settings_warning(&*self.config.read().await) {
            tracing::warn!("{warning}");
        }
    }

    async fn connect_obscura(&self, tunnel: &SharedTunnel) -> bool {
        let config = self.config.read().await.clone();
        self.state.set(TunnelState::Connecting);
        match crate::obscura::connect(&config).await {
            Ok(link) => {
                self.state.set(TunnelState::Connected {
                    hostname: link.exit_id,
                    ip: link.relay_ip,
                    country: link.country,
                    city: link.city,
                    since: Utc::now(),
                });
                *tunnel.write().await = Some(link.backend);
                tracing::info!("Obscura tunnel connected");
                true
            }
            Err(error) => {
                tracing::warn!("Obscura connection failed: {error:#}");
                self.state.set(TunnelState::Disconnected);
                false
            }
        }
    }

    async fn reconnect_obscura(&self, tunnel: &SharedTunnel) -> bool {
        tracing::info!("Obscura reconnect requested");
        self.state.set(TunnelState::Reconnecting);
        Self::disconnect_tunnel(tunnel, "old tunnel").await;
        self.connect_obscura(tunnel).await
    }
}
