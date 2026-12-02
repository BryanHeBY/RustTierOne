use std::str::FromStr;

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
