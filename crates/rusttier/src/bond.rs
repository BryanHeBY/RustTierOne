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

/// Information about a local wire socket used by native multipath bonding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SocketInfo {
    pub interface: String,
    pub local_port: u16,
}
