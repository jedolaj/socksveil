//! Obscura VPN provider.
//!
//! The QUIC WireGuard session is adapted from
//! <https://github.com/Sovereign-Engineering/obscuravpn-client>
//! (GPL-3.0-only WITH GPL-3.0-linking-source-exception).

#[macro_use]
mod rate_limited_log;
pub mod cli;
mod liveness;
mod net;
mod quicwg;
mod task;
mod tunnel;
mod wake_instant;
mod wg_control_message_header;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine as _;
use boringtun::x25519::{PublicKey, StaticSecret};
use obscuravpn_api::cmd::{
    ApiErrorKind, CreateTunnel, DeleteTunnel, ExitList, GetAccountInfo, ListExits2, ListRelays,
};
use obscuravpn_api::types::{AccountId, OneExit, OneRelay, TunnelConfig, WgPubkey};
use obscuravpn_api::{Client, ClientError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{self, Config};

pub use tunnel::ObscuraLink;

use quicwg::TransportKind;

const API_URL: &str = "https://v1.api.prod.obscura.net/api";
const API_BACKUP_HOST: &str = "crimsonlance.net";
const RELAY_SNI: &str = "example.com";

pub fn normalize_account_id(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

pub fn account_id(config: &Config) -> anyhow::Result<String> {
    match config
        .account
        .obscura_account_id
        .as_deref()
        .map(normalize_account_id)
        .filter(|id| !id.is_empty())
    {
        Some(id) => Ok(id),
        None => {
            bail!("No Obscura account configured. Run: socksveil account login <account-number>")
        }
    }
}

/// Names the enabled Mullvad protections that do nothing under Obscura.
pub fn unused_settings_warning(config: &Config) -> Option<String> {
    let tunnel = &config.tunnel;
    let enabled: Vec<&str> = [
        ("DAITA", tunnel.daita),
        ("multihop", tunnel.multihop),
        ("quantum resistance", tunnel.quantum_resistant),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect();
    (!enabled.is_empty()).then(|| {
        format!(
            "Obscura does not support {}. The setting is ignored.",
            enabled.join(", ")
        )
    })
}

pub fn open_client(account_id: &str) -> anyhow::Result<Client> {
    let user_agent = format!("socksveil/{}", env!("CARGO_PKG_VERSION"));
    Client::new(
        API_URL,
        vec![API_BACKUP_HOST.to_string()],
        AccountId::from_string_unchecked(normalize_account_id(account_id)),
        &user_agent,
        None,
        #[cfg(target_os = "linux")]
        None,
        None,
    )
    .context("failed to build Obscura API client")
}

pub async fn describe_account(account_id: &str) -> anyhow::Result<String> {
    let info = open_client(account_id)?.run(GetAccountInfo()).await?;
    let expiry = info
        .current_expiry
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|time| time.format("%Y-%m-%d").to_string());
    let state = if info.active { "active" } else { "inactive" };
    Ok(match expiry {
        Some(date) => format!("Account {state}, expiry {date}"),
        None => format!("Account {state}"),
    })
}

pub async fn update_exit_cache(config: &Config) -> anyhow::Result<ExitList> {
    let list = open_client(&account_id(config)?)?
        .run(ListExits2 {})
        .await?;
    let path = exit_cache_path(config);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    config::write_private_file(&path, &serde_json::to_vec_pretty(&list)?)?;
    Ok(list)
}

pub fn load_exit_cache(config: &Config) -> anyhow::Result<Option<ExitList>> {
    let path = exit_cache_path(config);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

pub fn print_exits(list: &ExitList, country: Option<&str>) {
    let mut countries: Vec<&OneExit> = list.exits.iter().collect();
    countries.sort_by(|a, b| {
        a.city_code
            .country_code
            .0
            .cmp(&b.city_code.country_code.0)
            .then_with(|| a.city_name.cmp(&b.city_name))
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut current = String::new();
    for exit in countries {
        let code = exit.city_code.country_code.0.as_str();
        if let Some(filter) = country
            && !code.eq_ignore_ascii_case(filter)
        {
            continue;
        }
        if current != code {
            current = code.to_string();
            println!("{code}:");
        }
        println!(
            "  {} ({}) - {}",
            exit.city_name, exit.city_code.city_code, exit.id
        );
    }
}

pub fn select_exit<'a>(
    exits: &'a [OneExit],
    country: &str,
    city: &str,
) -> anyhow::Result<&'a OneExit> {
    let country = country.trim();
    if country.is_empty() {
        bail!("No country configured. Run: socksveil set country <code>");
    }
    let mut matches: Vec<&OneExit> = exits
        .iter()
        .filter(|exit| exit.city_code.country_code.0.eq_ignore_ascii_case(country))
        .collect();
    let city = city.trim();
    if !city.is_empty() {
        let city_matches: Vec<&OneExit> = matches
            .iter()
            .copied()
            .filter(|exit| {
                exit.city_name.eq_ignore_ascii_case(city)
                    || exit.city_code.city_code.eq_ignore_ascii_case(city)
            })
            .collect();
        if city_matches.is_empty() {
            bail!("No Obscura exit in {country} matches city {city}");
        }
        matches = city_matches;
    }
    if matches.is_empty() {
        bail!("No Obscura exit in country {country}");
    }
    matches.sort_by(|a, b| b.tier.cmp(&a.tier).then_with(|| a.id.cmp(&b.id)));
    Ok(matches[0])
}

pub async fn connect(config: &Config) -> anyhow::Result<ObscuraLink> {
    // Checked before anything is created on the account.
    if !crate::tunnel::have_root_privileges() {
        bail!("Obscura uses a TUN device and needs root. Run: sudo socksveil start");
    }
    establish(config).await
}

/// Everything `connect` does after the privilege check.
async fn establish(config: &Config) -> anyhow::Result<ObscuraLink> {
    let account = account_id(config)?;
    let client = open_client(&account)?;
    let mut secret = load_or_create_key(&config.obscura_key_path())?;
    let exits = client.run(ListExits2 {}).await?.exits;
    let relays = client.run(ListRelays {}).await?;
    let exit = select_exit(&exits, &config.tunnel.country, &config.tunnel.city)?.clone();
    let (relay, relay_addr, handshaking, endpoint) = select_relay(&relays).await?;

    // The id is written down before the request, so a tunnel left by a crash, a
    // kill or a lost response is removed on the next connect.
    let pending = config.instance_cache_dir().join("obscura-tunnel.id");
    delete_leftover_tunnel(&client, &pending).await;
    let mut requested_id = Uuid::new_v4();
    record_tunnel(&pending, requested_id)?;
    let created = match create_tunnel(&client, &secret, &relay, &exit, requested_id).await {
        Ok(tunnel) => tunnel,
        Err(error) if is_key_rotation(&error) => {
            tracing::warn!("Obscura rejected the WireGuard key; generating a new one");
            secret = rotate_key(&config.obscura_key_path())?;
            requested_id = Uuid::new_v4();
            record_tunnel(&pending, requested_id)?;
            create_tunnel(&client, &secret, &relay, &exit, requested_id).await?
        }
        Err(error) => return Err(error),
    };
    let tunnel_id = created.id.clone();
    let link = finish_tunnel(
        config,
        account,
        secret,
        exit,
        relay,
        relay_addr,
        handshaking,
        endpoint,
        requested_id,
        created,
    )
    .await;
    if link.is_err() {
        delete_tunnel(&client, tunnel_id).await;
    }
    link
}

fn record_tunnel(path: &Path, id: Uuid) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    config::write_private_file(path, id.to_string().as_bytes())
}

async fn delete_leftover_tunnel(client: &Client, pending: &Path) {
    let Ok(id) = std::fs::read_to_string(pending) else {
        return;
    };
    if Uuid::parse_str(id.trim()).is_ok() {
        delete_tunnel(client, id.trim().to_string()).await;
    }
}

async fn delete_tunnel(client: &Client, id: String) {
    if let Err(error) = client.run(DeleteTunnel { id }).await {
        tracing::debug!("Could not delete Obscura tunnel: {error}");
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_tunnel(
    config: &Config,
    account: String,
    secret: StaticSecret,
    exit: OneExit,
    relay: OneRelay,
    relay_addr: SocketAddr,
    handshaking: quicwg::QuicWgConnHandshaking,
    endpoint: quinn::Endpoint,
    requested_id: Uuid,
    created: obscuravpn_api::types::OneTunnel,
) -> anyhow::Result<ObscuraLink> {
    let TunnelConfig::Obfuscated(tunnel_config) = created.config else {
        bail!("Obscura returned a tunnel type this proxy cannot use");
    };
    if created.relay.id != relay.id {
        bail!(
            "Obscura assigned relay {}, expected {}",
            created.relay.id,
            relay.id
        );
    }
    let client_ipv4 = tunnel_config
        .client_ips_v4
        .first()
        .context("Obscura tunnel has no IPv4 address")?
        .ip();
    let dns = tunnel_config
        .dns
        .iter()
        .find_map(|ip| match ip {
            IpAddr::V4(ip) => Some(*ip),
            IpAddr::V6(_) => None,
        })
        .unwrap_or(tunnel_config.gateway_ip_v4);
    let remote_key = PublicKey::from(tunnel_config.exit_pubkey.0);
    let token = Uuid::parse_str(&created.id).unwrap_or(requested_id);
    tracing::info!(
        exit = %exit.id,
        relay = %relay.id,
        tunnel = %created.id,
        client_ip = %client_ipv4,
        "finishing Obscura tunnel"
    );
    let conn = quicwg::QuicWgConn::connect(
        handshaking,
        secret,
        remote_key,
        client_ipv4,
        tunnel_config.gateway_ip_v4,
        token,
    )
    .await
    .context("Obscura WireGuard handshake failed")?;

    tunnel::start(
        tunnel::ObscuraSession {
            conn: std::sync::Arc::new(conn),
            endpoint,
            tunnel_id: created.id,
            client_ipv4,
            gateway: tunnel_config.gateway_ip_v4,
            dns,
            relay_addr,
            interface_name: config.tunnel.interface_name.clone(),
            routing_table: tunnel::routing_table(config.instance.routing_table),
        },
        account,
        exit.id,
        IpAddr::V4(relay.ip_v4),
        exit.city_code.country_code.0,
        exit.city_name,
    )
    .await
}

async fn create_tunnel(
    client: &Client,
    secret: &StaticSecret,
    relay: &OneRelay,
    exit: &OneExit,
    id: Uuid,
) -> anyhow::Result<obscuravpn_api::types::OneTunnel> {
    let public = WgPubkey(PublicKey::from(secret).to_bytes());
    client
        .run(CreateTunnel::Obfuscated {
            id: Some(id),
            label: Some("socksveil".to_string()),
            wg_pubkey: public,
            relay: Some(relay.id.clone()),
            exit: Some(exit.id.clone()),
        })
        .await
        .map_err(Into::into)
}

fn is_key_rotation(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ClientError>()
            .is_some_and(|error| match error {
                ClientError::ApiError(api) => {
                    matches!(api.body.error, ApiErrorKind::WgKeyRotationRequired {})
                }
                _ => false,
            })
    })
}

type SelectedRelay = (
    OneRelay,
    SocketAddr,
    quicwg::QuicWgConnHandshaking,
    quinn::Endpoint,
);

async fn select_relay(relays: &[OneRelay]) -> anyhow::Result<SelectedRelay> {
    if relays.is_empty() {
        bail!("Obscura returned no relays");
    }
    if let Some(selected) = race_relays(relays, TransportKind::Quic).await? {
        return Ok(selected);
    }
    tracing::warn!("No relay answered over QUIC; trying TCP");
    race_relays(relays, TransportKind::TcpTls)
        .await?
        .context("Could not reach any Obscura relay")
}

/// Connects to many relays at once and keeps the lowest-latency one.
async fn race_relays(
    relays: &[OneRelay],
    transport: TransportKind,
) -> anyhow::Result<Option<SelectedRelay>> {
    let endpoint = net::new_quic(net::new_udp()?)?;
    let mut tasks = tokio::task::JoinSet::new();
    for relay in relays.iter().take(100) {
        for &port in relay.ports.iter().take(5) {
            let endpoint = endpoint.clone();
            let relay = relay.clone();
            tasks.spawn(async move {
                let addr = SocketAddr::from((relay.ip_v4, port));
                let cert = tunnel::certificate(relay.tls_cert.clone());
                let id = relay.id.clone();
                let mut handshaking = match transport {
                    TransportKind::Quic => {
                        quicwg::QuicWgConnHandshaking::start_quic(
                            id, &endpoint, addr, cert, RELAY_SNI,
                        )
                        .await?
                    }
                    TransportKind::TcpTls => {
                        quicwg::QuicWgConnHandshaking::start_tcp_tls(id, addr, cert, RELAY_SNI)
                            .await?
                    }
                };
                let rtt = handshaking.measure_rtt().await?;
                Ok::<_, quicwg::QuicWgConnectError>((relay, port, rtt, handshaking))
            });
        }
    }
    let start = tokio::time::Instant::now();
    let mut deadline = start + Duration::from_secs(30);
    let mut best = None;
    let mut seen = BTreeSet::new();
    loop {
        let joined = match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(joined)) => joined,
            Ok(None) | Err(_) => break,
        };
        let Ok(Ok((relay, port, rtt, handshaking))) = joined else {
            continue;
        };
        seen.insert(relay.id.clone());
        let rejected = if best
            .as_ref()
            .is_some_and(|(_, _, best_rtt, _)| *best_rtt < rtt)
        {
            Some(handshaking)
        } else {
            deadline = start
                + start
                    .elapsed()
                    .saturating_mul(3)
                    .min(Duration::from_secs(5));
            best.replace((relay, port, rtt, handshaking))
                .map(|(_, _, _, previous)| previous)
        };
        if let Some(rejected) = rejected {
            tokio::spawn(rejected.abandon());
        }
        if seen.len() >= 5 {
            break;
        }
    }
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(Ok((_, _, _, handshaking))) = joined {
            tokio::spawn(handshaking.abandon());
        }
    }
    let Some((relay, port, rtt, handshaking)) = best else {
        return Ok(None);
    };
    let relay_addr = SocketAddr::from((relay.ip_v4, port));
    tracing::info!(
        relay = %relay.id,
        %relay_addr,
        ?transport,
        rtt_ms = rtt.as_millis(),
        "selected Obscura relay"
    );
    Ok(Some((relay, relay_addr, handshaking, endpoint)))
}

fn exit_cache_path(config: &Config) -> std::path::PathBuf {
    config.instance_cache_dir().join("obscura-exits.json")
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    private_key: String,
}

fn load_or_create_key(path: &Path) -> anyhow::Result<StaticSecret> {
    if path.exists() {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let file: KeyFile = serde_json::from_str(&text)?;
        return secret_from_b64(&file.private_key);
    }
    let secret = random_secret();
    save_key(path, &secret)?;
    Ok(secret)
}

fn rotate_key(path: &Path) -> anyhow::Result<StaticSecret> {
    let secret = random_secret();
    save_key(path, &secret)?;
    Ok(secret)
}

fn random_secret() -> StaticSecret {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let secret = StaticSecret::from(bytes);
    bytes.fill(0);
    secret
}

fn secret_from_b64(text: &str) -> anyhow::Result<StaticSecret> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("Obscura key file is not base64")?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|value: Vec<u8>| anyhow::anyhow!("expected 32-byte key, found {}", value.len()))?;
    Ok(StaticSecret::from(bytes))
}

fn save_key(path: &Path, secret: &StaticSecret) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let file = KeyFile {
        private_key: base64::engine::general_purpose::STANDARD.encode(secret.to_bytes()),
    };
    let bytes = serde_json::to_vec_pretty(&file)?;
    config::write_private_file(path, &bytes)?;
    Ok(())
}

pub fn delete_key(config: &Config) -> anyhow::Result<()> {
    let path = config.obscura_key_path();
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use obscuravpn_api::types::{CityCode, CountryCode};

    fn exit(id: &str, country: &str, city_code: &str, city_name: &str, tier: u8) -> OneExit {
        OneExit {
            id: id.to_string(),
            city_code: CityCode {
                country_code: CountryCode(country.to_string()),
                city_code: city_code.to_string(),
            },
            city_name: city_name.to_string(),
            provider_id: "provider".to_string(),
            provider_url: "https://example.test".to_string(),
            provider_name: "Example".to_string(),
            provider_homepage_url: "https://example.test".to_string(),
            datacenter_id: 1,
            tier,
        }
    }

    #[test]
    fn account_numbers_ignore_spacing() {
        assert_eq!(
            normalize_account_id("0123 - 4567 - 8901 - 2345 - 6789"),
            "01234567890123456789"
        );
    }

    #[test]
    fn exit_selection_prefers_the_highest_tier_in_the_country() {
        let exits = vec![
            exit("a", "SE", "sto", "Stockholm", 1),
            exit("b", "SE", "got", "Gothenburg", 3),
            exit("c", "DE", "ber", "Berlin", 9),
        ];
        let chosen = select_exit(&exits, "se", "").unwrap();
        assert_eq!(chosen.id, "b");
    }

    #[test]
    fn exit_selection_matches_city_name_or_code() {
        let exits = vec![
            exit("a", "US", "nyc", "New York", 1),
            exit("b", "US", "sea", "Seattle", 2),
        ];
        assert_eq!(select_exit(&exits, "us", "Seattle").unwrap().id, "b");
        assert_eq!(select_exit(&exits, "US", "nyc").unwrap().id, "a");
    }
}
