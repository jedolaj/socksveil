pub mod updater;

use crate::config::{Config, ObfuscationMode};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use talpid_types::net::wireguard::PublicKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayList {
    pub countries: Vec<RelayCountry>,
    pub etag: Option<String>,
    pub last_updated: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub shadowsocks_port_ranges: Vec<(u16, u16)>,
    #[serde(default)]
    pub udp2tcp_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayCountry {
    pub name: String,
    pub code: String,
    pub cities: Vec<RelayCity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayCity {
    pub name: String,
    pub code: String,
    pub relays: Vec<RelayInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayQuicConfig {
    pub addr_in: Vec<IpAddr>,
    pub token: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    pub hostname: String,
    pub ipv4: Ipv4Addr,
    #[serde(default)]
    pub ipv6: Option<Ipv6Addr>,
    pub public_key: PublicKey,
    pub daita: bool,
    pub owned: bool,
    pub provider: String,
    pub weight: u32,
    #[serde(default)]
    pub shadowsocks_extra_addr_in: Vec<IpAddr>,
    #[serde(default)]
    pub quic: Option<RelayQuicConfig>,
    #[serde(default)]
    pub lwo: bool,
}

impl RelayList {
    fn allows_daita(relay: &RelayInfo, daita: bool) -> bool {
        !daita || relay.daita
    }

    pub fn cache_path() -> std::path::PathBuf {
        Config::cache_dir().join("relays.json")
    }

    pub fn load_cached() -> Result<Option<Self>> {
        let path = Self::cache_path();
        if !path.exists() {
            return Ok(None);
        }
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("reading relay cache from {}", path.display()))?;
        let list: Self = serde_json::from_str(&contents)
            .with_context(|| format!("parsing relay cache from {}", path.display()))?;
        Ok(Some(list))
    }

    pub fn save_cache(&self) -> Result<()> {
        let path = Self::cache_path();
        let dir = path
            .parent()
            .context("relay cache path has no parent directory")?;
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating cache dir {}", dir.display()))?;
        let contents = serde_json::to_string_pretty(self).context("serializing relay list")?;
        std::fs::write(&path, contents)
            .with_context(|| format!("writing relay cache to {}", path.display()))?;
        Ok(())
    }

    pub fn relay_count(&self) -> usize {
        self.countries
            .iter()
            .flat_map(|country| country.cities.iter())
            .map(|city| city.relays.len())
            .sum()
    }

    fn matching_relays<'a>(
        &'a self,
        country: &str,
        city: &str,
        filter: impl Fn(&RelayInfo) -> bool + 'a,
    ) -> Vec<&'a RelayInfo> {
        self.countries
            .iter()
            .filter(|c| c.code == country)
            .flat_map(|c| &c.cities)
            .filter(|ci| city.is_empty() || ci.code == city)
            .flat_map(|ci| &ci.relays)
            .filter(|r| filter(r))
            .collect()
    }

    fn weighted_pick<'a>(relays: &[&'a RelayInfo]) -> Option<&'a RelayInfo> {
        if relays.is_empty() {
            return None;
        }
        use rand::Rng;
        let total_weight: u32 = relays.iter().map(|r| r.weight.max(1)).sum();
        let mut pick = rand::rng().random_range(0..total_weight);

        relays
            .iter()
            .find(|relay| {
                let w = relay.weight.max(1);
                if pick < w {
                    return true;
                }
                pick -= w;
                false
            })
            .copied()
    }

    fn pick_relay<'a>(
        &'a self,
        country: &str,
        city: &str,
        daita: bool,
        filter: impl Fn(&RelayInfo) -> bool + 'a,
    ) -> Option<&'a RelayInfo> {
        let candidates = self.matching_relays(country, city, move |relay| {
            Self::allows_daita(relay, daita) && filter(relay)
        });
        Self::weighted_pick(&candidates)
    }

    fn find_relay(&self, country: &str, city: &str) -> Option<&RelayInfo> {
        self.pick_relay(country, city, false, |_| true)
    }

    fn find_relay_with_daita(&self, country: &str, city: &str) -> Option<&RelayInfo> {
        self.pick_relay(country, city, true, |_| true)
    }

    fn find_relay_with_global_port_obfuscation(
        &self,
        country: &str,
        city: &str,
        daita: bool,
    ) -> Option<&RelayInfo> {
        self.pick_relay(country, city, daita, |_| true)
    }

    fn find_relay_with_quic(&self, country: &str, city: &str, daita: bool) -> Option<&RelayInfo> {
        self.pick_relay(country, city, daita, |relay| relay.quic.is_some())
    }

    fn find_relay_with_lwo(&self, country: &str, city: &str, daita: bool) -> Option<&RelayInfo> {
        self.pick_relay(country, city, daita, |relay| relay.lwo)
    }

    fn find_relay_for_mode_strict(
        &self,
        mode: &ObfuscationMode,
        country: &str,
        city: &str,
        daita: bool,
    ) -> Option<&RelayInfo> {
        match mode {
            ObfuscationMode::Auto => self.find_relay_with_auto_obfuscation(country, city, daita),
            ObfuscationMode::Shadowsocks | ObfuscationMode::Udp2Tcp => {
                self.find_relay_with_global_port_obfuscation(country, city, daita)
            }
            ObfuscationMode::Quic => self.find_relay_with_quic(country, city, daita),
            ObfuscationMode::Lwo => self.find_relay_with_lwo(country, city, daita),
            ObfuscationMode::Off if daita => self.find_relay_with_daita(country, city),
            ObfuscationMode::Off => self.find_relay(country, city),
        }
    }

    fn fallback_attempts<'a>(
        mode: &'a ObfuscationMode,
        city: &'a str,
        daita: bool,
    ) -> Vec<(&'a ObfuscationMode, &'a str, bool, &'static str)> {
        let mut attempts: Vec<_> = Self::constraint_variants(city, daita)
            .into_iter()
            .map(|(attempt_city, attempt_daita, label)| (mode, attempt_city, attempt_daita, label))
            .collect();

        if !matches!(mode, ObfuscationMode::Off | ObfuscationMode::Auto) {
            attempts.extend(Self::constraint_variants(city, daita).into_iter().map(
                |(attempt_city, attempt_daita, label)| {
                    (
                        &ObfuscationMode::Off,
                        attempt_city,
                        attempt_daita,
                        Self::off_mode_label(label),
                    )
                },
            ));
        }

        attempts
    }

    fn constraint_variants(city: &str, daita: bool) -> Vec<(&str, bool, &'static str)> {
        let mut variants = vec![(city, daita, "strict match")];
        if !city.is_empty() {
            variants.push(("", daita, "without city constraint"));
        }
        if daita {
            variants.push((city, false, "without DAITA"));
        }
        if daita && !city.is_empty() {
            variants.push(("", false, "without DAITA and without city constraint"));
        }
        variants
    }

    fn off_mode_label(label: &'static str) -> &'static str {
        match label {
            "strict match" => "without obfuscation",
            "without city constraint" => "without obfuscation and without city constraint",
            "without DAITA" => "plain relay without DAITA",
            "without DAITA and without city constraint" => {
                "plain relay without DAITA and without city constraint"
            }
            _ => "without obfuscation",
        }
    }

    pub fn find_relay_for_mode(
        &self,
        mode: &ObfuscationMode,
        country: &str,
        city: &str,
        daita: bool,
    ) -> Option<&RelayInfo> {
        let attempts = Self::fallback_attempts(mode, city, daita);

        for (idx, (attempt_mode, attempt_city, attempt_daita, label)) in attempts.iter().enumerate()
        {
            let relay = self.find_relay_for_mode_strict(
                attempt_mode,
                country,
                attempt_city,
                *attempt_daita,
            );
            if relay.is_some() {
                if idx > 0 {
                    tracing::info!(
                        "Found relay with fallback: {label} (country={country}, city={attempt_city}, daita={attempt_daita}, mode={attempt_mode})"
                    );
                }
                return relay;
            }
        }

        if attempts.len() > 1 {
            tracing::warn!(
                "No relay found for strict match (country={country}, city={city}, daita={daita}, mode={mode}). \
                 Exhausted fallback search."
            );
        }

        tracing::error!("No relay found even with automatic fallback for {country}/{city}");
        None
    }

    fn find_relay_with_auto_obfuscation(
        &self,
        country: &str,
        city: &str,
        daita: bool,
    ) -> Option<&RelayInfo> {
        self.find_relay_with_lwo(country, city, daita)
            .or_else(|| self.find_relay_with_global_port_obfuscation(country, city, daita))
            .or_else(|| self.find_relay_with_quic(country, city, daita))
            .or_else(|| self.pick_relay(country, city, daita, |_| true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(name: &str, daita: bool, quic: bool, lwo: bool) -> RelayInfo {
        RelayInfo {
            hostname: name.to_string(),
            ipv4: Ipv4Addr::new(1, 2, 3, 4),
            ipv6: Some(Ipv6Addr::LOCALHOST),
            public_key: PublicKey::from([0u8; 32]),
            daita,
            owned: true,
            provider: "test".to_string(),
            weight: 1,
            shadowsocks_extra_addr_in: Vec::new(),
            quic: quic.then(|| RelayQuicConfig {
                addr_in: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
                token: "token".to_string(),
                domain: "example.com".to_string(),
            }),
            lwo,
        }
    }

    fn relay_list(relays_by_city: &[(&str, Vec<RelayInfo>)]) -> RelayList {
        RelayList {
            countries: vec![RelayCountry {
                name: "Sweden".to_string(),
                code: "se".to_string(),
                cities: relays_by_city
                    .iter()
                    .map(|(code, relays)| RelayCity {
                        name: code.to_uppercase(),
                        code: (*code).to_string(),
                        relays: relays.clone(),
                    })
                    .collect(),
            }],
            etag: None,
            last_updated: None,
            shadowsocks_port_ranges: vec![(443, 443)],
            udp2tcp_ports: vec![443],
        }
    }

    #[test]
    fn falls_back_without_city_constraint() {
        let list = relay_list(&[("got", vec![relay("relay-se-got", false, false, false)])]);

        let picked = list
            .find_relay_for_mode(&ObfuscationMode::Off, "se", "sto", false)
            .expect("relay should be found");

        assert_eq!(picked.hostname, "relay-se-got");
    }

    #[test]
    fn falls_back_without_daita_then_without_obfuscation() {
        let list = relay_list(&[(
            "sto",
            vec![relay("relay-se-sto-plain", false, false, false)],
        )]);

        let picked = list
            .find_relay_for_mode(&ObfuscationMode::Quic, "se", "sto", true)
            .expect("relay should be found");

        assert_eq!(picked.hostname, "relay-se-sto-plain");
    }

    #[test]
    fn auto_mode_already_falls_back_to_plain_relay() {
        let list = relay_list(&[(
            "sto",
            vec![relay("relay-se-sto-plain", false, false, false)],
        )]);

        let picked = list
            .find_relay_for_mode(&ObfuscationMode::Auto, "se", "sto", false)
            .expect("relay should be found");

        assert_eq!(picked.hostname, "relay-se-sto-plain");
    }
}
