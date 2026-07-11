use anyhow::{Context, Result, bail};
use gotatun::x25519;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

use crate::config::ObfuscationMode;
use crate::tunnel::TunnelConfig;

use super::control as wg_control;

pub(crate) struct KeyMaterial {
    pub(crate) wg_private_key: x25519::StaticSecret,
    pub(crate) peer_public_key: x25519::PublicKey,
    pub(crate) peer_key_arr: [u8; 32],
    pub(crate) preshared_key: Option<[u8; 32]>,
}

pub(crate) struct TransportBootstrap {
    pub(crate) effective_mode: ObfuscationMode,
    pub(crate) transport_endpoint: SocketAddr,
    pub(crate) wg_connect_endpoint: SocketAddr,
    pub(crate) obfuscator_task: Option<tokio::task::JoinHandle<()>>,
}

pub(crate) struct PeerPlan {
    pub(crate) primary_exit_peer: gotatun::device::Peer,
    pub(crate) multihop_entry_peer: Option<gotatun::device::Peer>,
    pub(crate) multihop_exit_peer: Option<gotatun::device::Peer>,
    pub(crate) multihop_entry_endpoint: Option<SocketAddr>,
}

pub(crate) struct GotatunBootstrap {
    pub(crate) wg_private_key: x25519::StaticSecret,
    pub(crate) transport: TransportBootstrap,
    pub(crate) peer_plan: PeerPlan,
    pub(crate) tunnel_ipv4: Ipv4Addr,
}

pub(crate) fn build_peer_plan(
    config: &TunnelConfig,
    peer_public_key: x25519::PublicKey,
    wg_connect_endpoint: SocketAddr,
    preshared_key: Option<[u8; 32]>,
) -> Result<PeerPlan> {
    let primary_exit_peer = wg_control::build_peer(
        peer_public_key,
        wg_connect_endpoint,
        preshared_key,
        config.daita,
    )?;

    if config.multihop
        && let (Some(entry_ep), Some(entry_pubkey)) = (
            config.multihop_entry_endpoint,
            &config.multihop_entry_public_key,
        )
    {
        let entry_public_key = x25519::PublicKey::from(*entry_pubkey.as_bytes());
        let entry_peer = wg_control::build_peer(
            entry_public_key,
            wg_connect_endpoint,
            preshared_key,
            config.daita,
        )?;
        let multihop_exit_peer =
            wg_control::build_peer(peer_public_key, config.peer_endpoint, None, false)?;
        return Ok(PeerPlan {
            primary_exit_peer,
            multihop_entry_peer: Some(entry_peer),
            multihop_exit_peer: Some(multihop_exit_peer),
            multihop_entry_endpoint: Some(entry_ep),
        });
    }

    Ok(PeerPlan {
        primary_exit_peer,
        multihop_entry_peer: None,
        multihop_exit_peer: None,
        multihop_entry_endpoint: None,
    })
}

pub(crate) fn apply_peer_plan<IpSend, IpRecv>(
    mut builder: gotatun::device::DeviceBuilder<
        gotatun::udp::socket::UdpSocketFactory,
        IpSend,
        IpRecv,
    >,
    peer_plan: PeerPlan,
    multihop_enabled: bool,
    wg_connect_endpoint: SocketAddr,
    peer_endpoint: SocketAddr,
) -> gotatun::device::DeviceBuilder<gotatun::udp::socket::UdpSocketFactory, IpSend, IpRecv>
where
    IpSend: gotatun::tun::IpSend,
    IpRecv: gotatun::tun::IpRecv,
{
    if let (Some(entry_peer), Some(exit_peer_multihop), Some(entry_ep)) = (
        peer_plan.multihop_entry_peer,
        peer_plan.multihop_exit_peer,
        peer_plan.multihop_entry_endpoint,
    ) {
        builder = builder.with_peer(entry_peer).with_peer(exit_peer_multihop);
        tracing::info!(
            "Multihop: transport={wg_connect_endpoint} -> entry={entry_ep} -> exit={peer_endpoint}"
        );
    } else {
        if multihop_enabled {
            tracing::warn!("Multihop enabled but no entry relay configured, using single hop");
        }
        builder = builder.with_peer(peer_plan.primary_exit_peer);
    }

    builder
}

pub(crate) async fn derive_key_material(config: &TunnelConfig) -> Result<KeyMaterial> {
    let device_key_arr = config.private_key.to_bytes();
    let device_private_key = x25519::StaticSecret::from(device_key_arr);
    let device_public_key = x25519::PublicKey::from(&device_private_key);

    let peer_key_arr: [u8; 32] = *config.peer_public_key.as_bytes();
    let peer_public_key = x25519::PublicKey::from(peer_key_arr);

    let (wg_private_key, preshared_key) = if config.quantum_resistant {
        let relay_ip: Ipv4Addr = config
            .peer_endpoint
            .ip()
            .to_string()
            .parse()
            .context("relay IP must be IPv4 for PQ PSK")?;

        match timeout(
            Duration::from_secs(2),
            wg_control::negotiate_pq_psk(relay_ip, &device_public_key.to_bytes(), config.daita),
        )
        .await
        {
            Ok(Ok((eph_priv, psk))) => {
                tracing::info!("Using ephemeral key with PQ-safe PSK");
                (eph_priv, Some(psk))
            }
            Ok(Err(e)) => {
                tracing::warn!("PQ PSK negotiation failed: {e}. Falling back to standard WG.");
                (device_private_key, None)
            }
            Err(_) => {
                tracing::warn!(
                    "PQ PSK negotiation timed out after 2s. Falling back to standard WG."
                );
                (device_private_key, None)
            }
        }
    } else {
        (device_private_key, None)
    };

    Ok(KeyMaterial {
        wg_private_key,
        peer_public_key,
        peer_key_arr,
        preshared_key,
    })
}

pub(crate) async fn setup_transport(
    config: &TunnelConfig,
    wg_private_key: &x25519::StaticSecret,
    peer_key_arr: &[u8; 32],
) -> Result<TransportBootstrap> {
    let effective_mode = wg_control::select_obfuscation_mode(config);
    let transport_endpoint = wg_control::transport_endpoint(config);

    if matches!(config.obfuscation, ObfuscationMode::Auto) {
        tracing::info!("Auto-selected obfuscation mode: {effective_mode}");
    } else if !wg_control::supports_obfuscation_mode(config, &config.obfuscation) {
        bail!(
            "Requested obfuscation {} is not supported by the selected transport relay",
            config.obfuscation
        );
    }

    let client_pub_bytes = x25519::PublicKey::from(wg_private_key).to_bytes();
    let obfuscation_result = wg_control::start_obfuscation(
        config,
        transport_endpoint,
        &effective_mode,
        &client_pub_bytes,
        peer_key_arr,
    )
    .await?;

    let (wg_connect_endpoint, obfuscator_task) = match obfuscation_result {
        Some((obfuscator, local_ep)) => {
            tracing::info!(
                "Obfuscation active: gotatun UDP -> {local_ep} (obfuscator) -> {} (relay)",
                transport_endpoint,
            );
            let task = tokio::spawn(async move {
                if let Err(e) = obfuscator.run().await {
                    tracing::error!("Obfuscator stopped with error: {e}");
                }
            });
            (local_ep, Some(task))
        }
        None => {
            tracing::info!(
                "No obfuscation: gotatun UDP -> {} (relay direct)",
                transport_endpoint,
            );
            (transport_endpoint, None)
        }
    };

    Ok(TransportBootstrap {
        effective_mode,
        transport_endpoint,
        wg_connect_endpoint,
        obfuscator_task,
    })
}

pub(crate) async fn prepare_gotatun_bootstrap(config: &TunnelConfig) -> Result<GotatunBootstrap> {
    let KeyMaterial {
        wg_private_key,
        peer_public_key,
        peer_key_arr,
        preshared_key,
    } = derive_key_material(config).await?;

    let transport = setup_transport(config, &wg_private_key, &peer_key_arr).await?;
    let peer_plan = build_peer_plan(
        config,
        peer_public_key,
        transport.wg_connect_endpoint,
        preshared_key,
    )?;

    Ok(GotatunBootstrap {
        wg_private_key,
        transport,
        peer_plan,
        tunnel_ipv4: config.tunnel_ipv4,
    })
}

pub(crate) async fn verify_default_handshake<E: std::fmt::Display>(
    timeout_hint: &str,
    probe: impl Future<Output = std::result::Result<std::net::IpAddr, E>>,
) {
    let dns_server = crate::tunnel::MULLVAD_DNS_SERVER;
    tracing::info!("Verifying WireGuard handshake (DNS probe to {dns_server})...");
    match timeout(Duration::from_secs(10), probe).await {
        Ok(Ok(ip)) => {
            tracing::info!("Handshake verified -- DNS probe resolved mullvad.net -> {ip}");
        }
        Ok(Err(e)) => {
            tracing::warn!(
                "Handshake probe failed: {e}. Traffic may not flow. \
                 Run with RUST_LOG=trace for full diagnostics."
            );
        }
        Err(_) => {
            tracing::warn!(
                "Handshake probe timed out after 10s -- WireGuard handshake likely \
                 did not complete. {timeout_hint} \
                 Run with RUST_LOG=trace for full diagnostics."
            );
        }
    }
}
