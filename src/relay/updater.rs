use anyhow::{Context, Result};
use tokio::sync::watch;

use super::{RelayCity, RelayCountry, RelayInfo, RelayList, RelayQuicConfig};
use mullvad_api::RelayListProxy;
use std::net::IpAddr;

pub async fn fetch_relay_list(
    handle: &mullvad_api::rest::MullvadRestHandle,
    etag: Option<&str>,
) -> Result<Option<RelayList>> {
    let proxy = RelayListProxy::new(handle.clone());
    let prev_etag = etag.map(|e| mullvad_api::ETag(e.to_owned()));

    let cached = proxy
        .relay_list(prev_etag)
        .await
        .context("Failed to fetch relay list")?;

    match cached {
        None => Ok(None),
        Some(cached_relay_list) => {
            let new_etag = cached_relay_list.etag().map(|e| e.0.clone());
            let (mullvad_list, _bridge_list) = cached_relay_list.into_internal_repr();
            let list = convert_relay_list(mullvad_list, new_etag);
            Ok(Some(list))
        }
    }
}

fn convert_relay_list(
    mullvad_list: mullvad_types::relay_list::RelayList,
    etag: Option<String>,
) -> RelayList {
    let shadowsocks_port_ranges: Vec<(u16, u16)> = mullvad_list
        .wireguard
        .shadowsocks_port_ranges
        .iter()
        .map(|range| (*range.start(), *range.end()))
        .collect();

    let udp2tcp_ports = mullvad_list.wireguard.udp2tcp_ports.clone();

    let countries = mullvad_list
        .countries
        .into_iter()
        .map(|country| {
            let cities = country
                .cities
                .into_iter()
                .map(|city| {
                    let relays = city
                        .relays
                        .into_iter()
                        .filter(|r| r.inner.active)
                        .map(|relay| {
                            let shadowsocks_extra_addr_in: Vec<IpAddr> = relay
                                .endpoint_data
                                .shadowsocks_extra_addr_in
                                .iter()
                                .copied()
                                .collect();

                            let quic = relay.endpoint_data.quic.as_ref().map(|q| RelayQuicConfig {
                                addr_in: q.in_addr().collect(),
                                token: q.auth_token().to_string(),
                                domain: q.hostname().to_string(),
                            });

                            RelayInfo {
                                hostname: relay.inner.hostname,
                                ipv4: relay.inner.ipv4_addr_in,
                                ipv6: relay.inner.ipv6_addr_in,
                                public_key: relay.endpoint_data.public_key,
                                daita: relay.endpoint_data.daita,
                                owned: relay.owned,
                                provider: relay.provider,
                                weight: u32::try_from(relay.inner.weight).unwrap_or(u32::MAX),
                                shadowsocks_extra_addr_in,
                                quic,
                                lwo: relay.endpoint_data.lwo,
                            }
                        })
                        .collect();
                    RelayCity {
                        name: city.name,
                        code: city.code,
                        relays,
                    }
                })
                .collect();
            RelayCountry {
                name: country.name,
                code: country.code,
                cities,
            }
        })
        .collect();

    RelayList {
        countries,
        etag,
        last_updated: Some(chrono::Utc::now()),
        shadowsocks_port_ranges,
        udp2tcp_ports,
    }
}

pub async fn update_loop(
    handle: mullvad_api::rest::MullvadRestHandle,
    tx: watch::Sender<Option<RelayList>>,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    check_interval: std::time::Duration,
    max_age: std::time::Duration,
) {
    loop {
        let current = tx.borrow().clone();
        let needs_update = match &current {
            None => true,
            Some(list) => match list.last_updated {
                None => true,
                Some(ts) => {
                    let age = chrono::Utc::now()
                        .signed_duration_since(ts)
                        .to_std()
                        .unwrap_or(max_age);
                    age >= max_age
                }
            },
        };

        if needs_update {
            let etag = current.as_ref().and_then(|l| l.etag.as_deref());
            match fetch_relay_list(&handle, etag).await {
                Ok(Some(list)) => {
                    if let Err(e) = list.save_cache() {
                        tracing::warn!("Failed to save relay cache: {e}");
                    }
                    if tx.send(Some(list)).is_err() {
                        tracing::debug!("Failed to send relay list update: all receivers dropped");
                    }
                }
                Ok(None) => {
                    tracing::debug!("Relay list unchanged (304)");
                }
                Err(e) => {
                    tracing::warn!("Failed to fetch relay list: {e}");
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(check_interval) => {}
            _ = shutdown_rx.recv() => {
                tracing::info!("Relay updater shutting down");
                break;
            }
        }
    }
}
