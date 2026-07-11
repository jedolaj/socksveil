use super::Daemon;
use crate::config::Config;
use crate::ipc::protocol::{IpcRequest, IpcResponse, SettingUpdate};

impl Daemon {
    fn save_config(config: &Config) -> IpcResponse {
        match config.save() {
            Ok(()) => IpcResponse::Ok,
            Err(e) => IpcResponse::Error(format!("Failed to save config: {e}")),
        }
    }

    fn save_and_maybe_reconnect(&self, config: &Config, reconnect: bool) -> IpcResponse {
        let response = Self::save_config(config);
        if reconnect && matches!(response, IpcResponse::Ok) {
            let _ = self.reconnect_tx.try_send(());
        }
        response
    }

    async fn update_config(
        &self,
        reconnect: bool,
        update: impl FnOnce(&mut Config),
    ) -> IpcResponse {
        let mut config = self.config.write().await;
        update(&mut config);
        self.save_and_maybe_reconnect(&config, reconnect)
    }

    async fn handle_set_update(&self, update: SettingUpdate) -> IpcResponse {
        if let SettingUpdate::TunnelMode(mode) = &update
            && let Err(message) = crate::tunnel::validate_tunnel_mode_privileges(mode)
        {
            return IpcResponse::Error(format!(
                "{message}. Restart daemon with sudo, \
                 or use: mullvad-proxy set tunnel-mode userspace"
            ));
        }
        let reconnect = update.reconnect_required();
        self.update_config(reconnect, move |config| update.apply(config))
            .await
    }

    pub(super) async fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Stop => {
                let _ = self.shutdown_tx.send(());
                IpcResponse::Ok
            }
            IpcRequest::GetStatus => {
                let tunnel_state = self.state.get();
                let config = self.config.read().await;
                IpcResponse::Status(Self::status_info(&config, &tunnel_state))
            }
            IpcRequest::Set(update) => self.handle_set_update(update).await,
        }
    }
}
