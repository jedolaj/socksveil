use anyhow::{Context, Result};
use std::net::{Ipv4Addr, SocketAddr};

use crate::config::ObfuscationMode;
use crate::tunnel::TunnelConfig;
use crate::tunnel::{DEFAULT_OBFUSCATION_PORT, WIREGUARD_RELAY_PORT};
use gotatun::x25519;

pub(crate) fn supports_obfuscation_mode(config: &TunnelConfig, mode: &ObfuscationMode) -> bool {
    match mode {
        ObfuscationMode::Off | ObfuscationMode::Auto => true,
        ObfuscationMode::Shadowsocks => !config.shadowsocks_port_ranges.is_empty(),
        ObfuscationMode::Udp2Tcp => !config.udp2tcp_ports.is_empty(),
        ObfuscationMode::Quic => config.quic_config.is_some(),
        ObfuscationMode::Lwo => config.lwo,
    }
}

pub(crate) fn select_obfuscation_mode(config: &TunnelConfig) -> ObfuscationMode {
    if !matches!(config.obfuscation, ObfuscationMode::Auto) {
        return config.obfuscation.clone();
    }

    [
        (config.lwo, ObfuscationMode::Lwo),
        (
            !config.shadowsocks_port_ranges.is_empty(),
            ObfuscationMode::Shadowsocks,
        ),
        (!config.udp2tcp_ports.is_empty(), ObfuscationMode::Udp2Tcp),
        (config.quic_config.is_some(), ObfuscationMode::Quic),
    ]
    .into_iter()
    .find_map(|(enabled, mode)| enabled.then_some(mode))
    .unwrap_or(ObfuscationMode::Off)
}

pub(crate) fn transport_endpoint(config: &TunnelConfig) -> SocketAddr {
    if config.multihop {
        config
            .multihop_entry_endpoint
            .unwrap_or(config.peer_endpoint)
    } else {
        config.peer_endpoint
    }
}

pub(crate) fn build_peer(
    pubkey: x25519::PublicKey,
    endpoint: SocketAddr,
    psk: Option<[u8; 32]>,
    daita: bool,
) -> Result<gotatun::device::Peer> {
    let all_ipv4: ipnetwork::IpNetwork = "0.0.0.0/0"
        .parse()
        .context("failed to parse IPv4 default route 0.0.0.0/0")?;
    let all_ipv6: ipnetwork::IpNetwork = "::/0"
        .parse()
        .context("failed to parse IPv6 default route ::/0")?;

    let mut peer = gotatun::device::Peer::new(pubkey)
        .with_endpoint(endpoint)
        .with_allowed_ip(all_ipv4)
        .with_allowed_ip(all_ipv6);
    if let Some(psk) = psk {
        peer = peer.with_preshared_key(psk);
    }
    if daita {
        peer = peer.with_daita(gotatun::device::daita::DaitaSettings::default());
    }
    Ok(peer)
}

fn pick_shadowsocks_port(ranges: &[(u16, u16)]) -> Option<u16> {
    if ranges.is_empty() {
        return None;
    }

    let total_ports: u32 = ranges
        .iter()
        .filter(|(start, end)| start <= end)
        .map(|(start, end)| u32::from(*end - *start) + 1)
        .sum();
    if total_ports == 0 {
        return None;
    }

    let mut pick = rand::random::<u32>() % total_ports;
    for (start, end) in ranges.iter().copied() {
        if start > end {
            continue;
        }
        let span = u32::from(end - start) + 1;
        if pick < span {
            return Some(start + pick as u16);
        }
        pick -= span;
    }

    None
}

pub(crate) async fn start_obfuscation(
    config: &TunnelConfig,
    wg_endpoint: SocketAddr,
    mode: &ObfuscationMode,
    client_public_key: &[u8; 32],
    server_public_key: &[u8; 32],
) -> Result<Option<(Box<dyn tunnel_obfuscation::Obfuscator>, SocketAddr)>> {
    let settings = match mode {
        ObfuscationMode::Off => return Ok(None),
        ObfuscationMode::Shadowsocks => {
            let relay_ip = wg_endpoint.ip();
            let ss_ip = config
                .shadowsocks_extra_addr_in
                .first()
                .copied()
                .unwrap_or(relay_ip);
            let ss_port = pick_shadowsocks_port(&config.shadowsocks_port_ranges)
                .unwrap_or(DEFAULT_OBFUSCATION_PORT);
            let shadowsocks_endpoint = SocketAddr::new(ss_ip, ss_port);
            let wg_via_ss = if wg_endpoint.is_ipv4() {
                SocketAddr::new(
                    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                    WIREGUARD_RELAY_PORT,
                )
            } else {
                SocketAddr::new(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                    WIREGUARD_RELAY_PORT,
                )
            };
            tracing::info!(
                "Shadowsocks obfuscation: endpoint={shadowsocks_endpoint}, wg_target={wg_via_ss}"
            );
            tunnel_obfuscation::Settings::Shadowsocks(tunnel_obfuscation::shadowsocks::Settings {
                shadowsocks_endpoint,
                wireguard_endpoint: wg_via_ss,
                #[cfg(target_os = "linux")]
                fwmark: None,
            })
        }
        ObfuscationMode::Udp2Tcp => {
            let relay_ip = wg_endpoint.ip();
            let u2t_port = config
                .udp2tcp_ports
                .first()
                .copied()
                .unwrap_or(DEFAULT_OBFUSCATION_PORT);
            let peer = SocketAddr::new(relay_ip, u2t_port);
            tracing::info!("UDP2TCP obfuscation: peer={peer}");
            tunnel_obfuscation::Settings::Udp2Tcp(tunnel_obfuscation::udp2tcp::Settings {
                peer,
                #[cfg(target_os = "linux")]
                fwmark: None,
            })
        }
        ObfuscationMode::Quic => {
            let quic_cfg = config
                .quic_config
                .as_ref()
                .context("QUIC obfuscation requested but relay has no QUIC config")?;
            let quic_ip: std::net::IpAddr = *quic_cfg
                .addr_in
                .first()
                .context("QUIC config has no addresses")?;
            let quic_endpoint = SocketAddr::new(quic_ip, DEFAULT_OBFUSCATION_PORT);
            let token = tunnel_obfuscation::quic::AuthToken::new(quic_cfg.token.clone())
                .context("invalid QUIC auth token")?;
            let settings = tunnel_obfuscation::quic::Settings::new(
                quic_endpoint,
                quic_cfg.domain.clone(),
                token,
                wg_endpoint,
            );
            tracing::info!(
                "QUIC obfuscation: endpoint={quic_endpoint}, domain={}, wg_target={wg_endpoint}",
                quic_cfg.domain
            );
            tunnel_obfuscation::Settings::Quic(settings)
        }
        ObfuscationMode::Lwo => {
            let client_pk = talpid_types::net::wireguard::PublicKey::from(*client_public_key);
            let server_pk = talpid_types::net::wireguard::PublicKey::from(*server_public_key);
            tracing::info!("LWO obfuscation: server={wg_endpoint}");
            tunnel_obfuscation::Settings::Lwo(tunnel_obfuscation::lwo::Settings {
                server_addr: wg_endpoint,
                client_public_key: client_pk,
                server_public_key: server_pk,
                #[cfg(target_os = "linux")]
                fwmark: None,
            })
        }
        ObfuscationMode::Auto => return Ok(None),
    };

    let obfuscator = tunnel_obfuscation::create_obfuscator(&settings)
        .await
        .context("failed to create obfuscator")?;
    let local_endpoint = obfuscator.endpoint();
    tracing::info!("Obfuscator local endpoint: {local_endpoint}");
    Ok(Some((obfuscator, local_endpoint)))
}

pub(crate) async fn negotiate_pq_psk(
    relay_ipv4: Ipv4Addr,
    parent_pubkey_bytes: &[u8; 32],
    daita: bool,
) -> Result<(x25519::StaticSecret, [u8; 32])> {
    let ephemeral_private = x25519::StaticSecret::random();
    let ephemeral_public = x25519::PublicKey::from(&ephemeral_private);

    let parent_pubkey = talpid_types::net::wireguard::PublicKey::from(*parent_pubkey_bytes);
    let ephemeral_pubkey =
        talpid_types::net::wireguard::PublicKey::from(ephemeral_public.to_bytes());

    tracing::info!("Negotiating PQ-safe PSK with relay {relay_ipv4}...");

    let peer = talpid_tunnel_config_client::request_ephemeral_peer(
        relay_ipv4,
        parent_pubkey,
        ephemeral_pubkey,
        true,
        daita,
    )
    .await
    .context("PQ PSK negotiation failed")?;

    let psk = peer
        .psk
        .context("PQ PSK negotiation succeeded but no PSK in response")?;

    tracing::info!("PQ-safe PSK negotiated successfully");
    Ok((ephemeral_private, *psk.as_bytes()))
}
