use std::collections::BTreeMap;
use std::ffi::CString;
use std::ptr;
use std::str::FromStr;

use rusttier_sys as ffi;

use crate::Error;

/// The standard multipath policies implemented by the native engine.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum BondPolicy {
    #[default]
    None = 0,
    ActiveBackup = 1,
    Broadcast = 2,
    BalanceRr = 3,
    BalanceXor = 4,
    BalanceAware = 5,
}

const POLICIES: [(BondPolicy, &str); 6] = [
    (BondPolicy::None, "none"),
    (BondPolicy::ActiveBackup, "active-backup"),
    (BondPolicy::Broadcast, "broadcast"),
    (BondPolicy::BalanceRr, "balance-rr"),
    (BondPolicy::BalanceXor, "balance-xor"),
    (BondPolicy::BalanceAware, "balance-aware"),
];

impl BondPolicy {
    pub fn name(self) -> &'static str {
        POLICIES[self as usize].1
    }

    pub(crate) fn from_native(code: i32) -> Option<Self> {
        POLICIES
            .get(usize::try_from(code).ok()?)
            .map(|entry| entry.0)
    }
}

impl FromStr for BondPolicy {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        POLICIES
            .iter()
            .find_map(|(policy, name)| (value == *name).then_some(*policy))
            .ok_or("unknown ZeroTier bonding policy")
    }
}

/// The default policy, named profiles, and per-peer policy selections for one node.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BondConfig {
    /// A standard policy name or a key in `profiles`. Empty and `none` disable the default.
    pub default_policy: String,
    pub profiles: BTreeMap<String, BondProfile>,
    pub peers: BTreeMap<u64, String>,
}

impl BondConfig {
    pub fn is_enabled(&self) -> bool {
        !matches!(self.default_policy.as_str(), "" | "none")
            || !self.profiles.is_empty()
            || self.peers.values().any(|policy| policy != "none")
    }

    /// Check that the configuration can be applied by the native engine.
    pub fn validate(&self) -> Result<(), Error> {
        self.with_native(|_| Ok(()))
    }

    pub(crate) fn with_native(
        &self,
        configure: impl FnOnce(&ffi::ZT_RustTier_BondConfig) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let known =
            |name: &str| name.parse::<BondPolicy>().is_ok() || self.profiles.contains_key(name);
        if (!self.default_policy.is_empty() && !known(&self.default_policy))
            || self.profiles.iter().any(|(name, profile)| {
                name.is_empty()
                    || name.parse::<BondPolicy>().is_ok()
                    || profile.base_policy == BondPolicy::None
            })
            || self
                .peers
                .iter()
                .any(|(&id, policy)| id == 0 || id > 0xffffffffff || !known(policy))
        {
            return Err(invalid_config());
        }
        let mut strings = Vec::new();
        let mut encode = |text: &str| {
            let string = CString::new(text).map_err(|_| invalid_config())?;
            let address = string.as_ptr();
            strings.push(string);
            Ok::<_, Error>(address)
        };
        let default = encode(&self.default_policy)?;
        let qualities = self
            .profiles
            .values()
            .map(|profile| profile.quality.map(BondLinkQuality::encode).transpose())
            .collect::<Result<Vec<_>, _>>()?;
        let mut link_sets = Vec::new();
        let mut profiles = Vec::new();
        for ((name, profile), quality) in self.profiles.iter().zip(&qualities) {
            let links = profile
                .links
                .iter()
                .map(|(name, link)| {
                    if name.is_empty()
                        || name.len() >= ffi::ZT_MAX_PHYSIFNAME as usize
                        || !matches!(link.ip_preference, 0 | 4 | 6 | 46 | 64)
                        || (link.mtu != 0 && link.mtu < 68)
                        || (link.spare && !link.failover_to.is_empty())
                        || (!link.failover_to.is_empty()
                            && (link.failover_to == *name
                                || !profile.links.contains_key(&link.failover_to)))
                    {
                        return Err(invalid_config());
                    }
                    Ok(ffi::ZT_RustTier_BondLink {
                        name: encode(name)?,
                        failoverTo: encode(&link.failover_to)?,
                        capacity: link.capacity,
                        mtu: link.mtu,
                        ipvPreference: link.ip_preference,
                        enabled: link.enabled,
                        spare: link.spare,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            profiles.push(ffi::ZT_RustTier_BondProfile {
                name: encode(name)?,
                links: links.as_ptr(),
                linkCount: links.len().try_into().map_err(|_| invalid_config())?,
                quality: quality
                    .as_ref()
                    .map_or(ptr::null(), |values| values.as_ptr()),
                failoverInterval: profile.failover_interval_ms.unwrap_or_default(),
                upDelay: profile.up_delay_ms,
                downDelay: profile.down_delay_ms,
                packetsPerLink: profile.packets_per_link.map_or(-1, i32::from),
                basePolicy: profile.base_policy as u8,
                linkSelectMethod: profile.link_select_method as u8,
                hasFailoverInterval: profile.failover_interval_ms.is_some(),
            });
            link_sets.push(links);
        }
        // When every policy is disabled, the explicit peer opt-outs are
        // redundant. An empty native assignment list keeps the core's
        // multipath layer idle as well.
        let enabled = self.is_enabled();
        let assignments = self
            .peers
            .iter()
            .filter(|_| enabled)
            .map(|(&peer, policy)| {
                Ok(ffi::ZT_RustTier_BondAssignment {
                    peer,
                    policy: encode(policy)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        configure(&ffi::ZT_RustTier_BondConfig {
            defaultPolicy: default,
            profiles: profiles.as_ptr(),
            assignments: assignments.as_ptr(),
            profileCount: profiles.len().try_into().map_err(|_| invalid_config())?,
            assignmentCount: assignments.len().try_into().map_err(|_| invalid_config())?,
        })
    }
}

fn invalid_config() -> Error {
    Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER)
}

/// Overrides for a standard bonding policy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BondProfile {
    pub base_policy: BondPolicy,
    pub failover_interval_ms: Option<u32>,
    pub up_delay_ms: u16,
    pub down_delay_ms: u16,
    pub packets_per_link: Option<u16>,
    pub link_select_method: BondLinkSelection,
    pub quality: Option<BondLinkQuality>,
    pub links: BTreeMap<String, BondLink>,
}

/// What an active-backup bond does when another eligible link becomes available.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum BondLinkSelection {
    #[default]
    Always = 0,
    Better = 1,
    Failure = 2,
    Optimize = 3,
}

/// Policy settings for one physical interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BondLink {
    pub failover_to: String,
    pub capacity: u32,
    pub mtu: u16,
    /// 0 uses either family, 4 or 6 restricts the family, and 46 or 64 prefers the first.
    pub ip_preference: u8,
    pub enabled: bool,
    pub spare: bool,
}

impl Default for BondLink {
    fn default() -> Self {
        Self {
            failover_to: String::new(),
            capacity: 0,
            mtu: 0,
            ip_preference: 0,
            enabled: true,
            spare: true,
        }
    }
}

/// Limits and weights for latency, delay variance, packet loss, and packet errors, in that order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BondLinkQuality {
    pub limits: [f32; 4],
    pub weights: [f32; 4],
}

impl Default for BondLinkQuality {
    fn default() -> Self {
        Self {
            limits: [500.0, 100.0, 0.001, 0.0001],
            weights: [0.25; 4],
        }
    }
}

impl BondLinkQuality {
    fn encode(self) -> Result<[f32; 8], Error> {
        let [lat, pdv, plr, per] = self.limits;
        let [lat_weight, pdv_weight, plr_weight, per_weight] = self.weights;
        if self
            .limits
            .iter()
            .any(|&limit| !limit.is_finite() || limit <= 0.0)
            || self
                .weights
                .iter()
                .any(|weight| !(0.0..=1.0).contains(weight))
            || (self.weights.iter().sum::<f32>() - 1.0).abs() > 0.001
        {
            return Err(invalid_config());
        }
        Ok([
            lat, pdv, plr, per, lat_weight, pdv_weight, plr_weight, per_weight,
        ])
    }
}

/// Timing and path selection settings for a peer's current bond.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BondDetails {
    pub failover_interval_ms: u32,
    pub up_delay_ms: u16,
    pub down_delay_ms: u16,
    pub packets_per_link: i32,
    pub link_select_method: u8,
}

/// Link metrics reported by the native bonding engine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BondPathMetrics {
    pub latency_mean: f32,
    pub latency_variance: f32,
    pub packet_loss_ratio: f32,
    pub packet_error_ratio: f32,
    pub assigned_flow_count: u16,
    pub link_speed: u32,
    pub relative_quality: f32,
}

/// Information about a local wire socket used by native multipath bonding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocketInfo {
    pub interface: String,
    pub local_port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_peer_assignments_keep_bonding_disabled() {
        let peer = 0x123456789a;
        let mut config = BondConfig {
            peers: BTreeMap::from([(peer, "none".to_owned())]),
            ..BondConfig::default()
        };
        assert!(!config.is_enabled());
        config
            .with_native(|native| {
                assert_eq!(native.assignmentCount, 0);
                Ok(())
            })
            .unwrap();

        config.default_policy = "active-backup".into();
        assert!(config.is_enabled());
        config
            .with_native(|native| {
                assert_eq!(native.assignmentCount, 1);
                Ok(())
            })
            .unwrap();

        config.default_policy = "none".into();
        config.peers.insert(peer, "active-backup".into());
        assert!(config.is_enabled());
        config
            .with_native(|native| {
                assert_eq!(native.assignmentCount, 1);
                Ok(())
            })
            .unwrap();
    }
}
