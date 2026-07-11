use chrono::{DateTime, Utc};
use std::net::IpAddr;
use tokio::sync::watch;

#[derive(Debug, Clone, PartialEq)]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected {
        hostname: String,
        ip: IpAddr,
        country: String,
        city: String,
        since: DateTime<Utc>,
    },
    Reconnecting,
}

#[derive(Clone)]
pub struct DaemonState {
    state: watch::Sender<TunnelState>,
}

impl DaemonState {
    pub fn new() -> Self {
        let (state, _) = watch::channel(TunnelState::Disconnected);
        Self { state }
    }

    pub fn get(&self) -> TunnelState {
        self.state.borrow().clone()
    }

    pub fn set(&self, new_state: TunnelState) {
        self.state.send_replace(new_state);
    }
}
