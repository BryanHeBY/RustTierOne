//! Parse local bonding profiles and validate policy names, link settings, and peer assignments.

use std::collections::BTreeMap;
use std::io;

use rusttier::{BondConfig, BondLink, BondLinkQuality, BondLinkSelection, BondPolicy, BondProfile};
use serde::Deserialize;

use super::{Settings, deserialize_number, deserialize_optional_number, invalid, node_id};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct BondProfileConfig {
    base_policy: String,
    #[serde(deserialize_with = "deserialize_optional_number")]
    failover_interval: Option<u32>,
    #[serde(deserialize_with = "deserialize_number")]
    up_delay: u16,
    #[serde(deserialize_with = "deserialize_number")]
    down_delay: u16,
    #[serde(deserialize_with = "deserialize_optional_number")]
    packets_per_link: Option<u16>,
    link_select_method: Option<String>,
    active_reselect: Option<String>,
    link_quality: Option<LinkQuality>,
    links: BTreeMap<String, LinkConfig>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct LinkConfig {
    failover_to: String,
    #[serde(deserialize_with = "deserialize_number")]
    capacity: u32,
    #[serde(deserialize_with = "deserialize_number")]
    mtu: u16,
    #[serde(deserialize_with = "deserialize_number")]
    ipv_pref: u8,
    #[serde(deserialize_with = "deserialize_optional_number")]
    enabled: Option<u64>,
    mode: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LinkQuality {
    #[serde(deserialize_with = "deserialize_optional_number")]
    lat_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    pdv_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    plr_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    per_max: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    lat_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    pdv_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    plr_weight: Option<f32>,
    #[serde(deserialize_with = "deserialize_optional_number")]
    per_weight: Option<f32>,
}

impl Settings {
    pub fn bonding(&self) -> io::Result<BondConfig> {
        let mut config = BondConfig {
            default_policy: self.default_bonding_policy.clone().unwrap_or_default(),
            ..BondConfig::default()
        };
        for (name, profile) in &self.policies {
            if name.is_empty() || name.parse::<BondPolicy>().is_ok() {
                return Err(invalid(format!(
                    "invalid custom bonding policy name {name:?}"
                )));
            }
            let profile = profile
                .to_profile()
                .map_err(|error| invalid(format!("invalid bonding policy {name:?}: {error}")))?;
            config.profiles.insert(name.clone(), profile);
        }
        let known =
            |name: &str| name.parse::<BondPolicy>().is_ok() || config.profiles.contains_key(name);
        if !config.default_policy.is_empty() && !known(&config.default_policy) {
            return Err(invalid(format!(
                "unknown default bonding policy {:?}",
                config.default_policy
            )));
        }
        for (id, policy) in &self.peer_specific_bonds {
            let peer =
                node_id(id).ok_or_else(|| invalid(format!("invalid bonding peer ID {id}")))?;
            if !known(policy) {
                return Err(invalid(format!(
                    "unknown bonding policy {policy:?} for peer {id}"
                )));
            }
            if config.peers.insert(peer, policy.clone()).is_some() {
                return Err(invalid(format!("duplicate bonding peer ID {id}")));
            }
        }
        config
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(config)
    }
}

impl BondProfileConfig {
    fn to_profile(&self) -> io::Result<BondProfile> {
        let base_policy = self
            .base_policy
            .parse::<BondPolicy>()
            .ok()
            .filter(|&policy| policy != BondPolicy::None)
            .ok_or_else(|| invalid(format!("unknown base policy {:?}", self.base_policy)))?;
        let link_select_method = match self
            .link_select_method
            .as_deref()
            .or(self.active_reselect.as_deref())
        {
            None | Some("always") => BondLinkSelection::Always,
            Some("better") => BondLinkSelection::Better,
            Some("failure") => BondLinkSelection::Failure,
            Some("optimize") => BondLinkSelection::Optimize,
            Some(value) => return Err(invalid(format!("unknown link selection method {value:?}"))),
        };
        let links = self
            .links
            .iter()
            .map(|(name, link)| Ok((name.clone(), link.to_link()?)))
            .collect::<io::Result<_>>()?;
        Ok(BondProfile {
            base_policy,
            failover_interval_ms: self.failover_interval,
            up_delay_ms: self.up_delay,
            down_delay_ms: self.down_delay,
            packets_per_link: self.packets_per_link,
            link_select_method,
            quality: self.link_quality.as_ref().map(LinkQuality::to_quality),
            links,
        })
    }
}

impl LinkConfig {
    fn to_link(&self) -> io::Result<BondLink> {
        let spare = match self.mode.as_deref() {
            None | Some("spare") => true,
            Some("primary") => false,
            Some(value) => return Err(invalid(format!("unknown link mode {value:?}"))),
        };
        Ok(BondLink {
            failover_to: self.failover_to.clone(),
            capacity: self.capacity,
            mtu: self.mtu,
            ip_preference: self.ipv_pref,
            enabled: self.enabled.unwrap_or(1) != 0,
            spare,
        })
    }
}

impl LinkQuality {
    fn to_quality(&self) -> BondLinkQuality {
        let defaults = BondLinkQuality::default();
        let limits = [self.lat_max, self.pdv_max, self.plr_max, self.per_max];
        let weights = [
            self.lat_weight,
            self.pdv_weight,
            self.plr_weight,
            self.per_weight,
        ];
        BondLinkQuality {
            limits: std::array::from_fn(|i| limits[i].unwrap_or(defaults.limits[i])),
            weights: if weights.iter().any(Option::is_some) {
                weights.map(Option::unwrap_or_default)
            } else {
                defaults.weights
            },
        }
    }
}
