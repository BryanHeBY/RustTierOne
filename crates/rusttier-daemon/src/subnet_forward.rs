//! Scoped, NAT-exempt bidirectional IP forwarding between RustTier TAPs and local subnets.
//!
//! Controller routes whose next hop is this host (for example `10.10.4.0/24 via 10.244.4.0`)
//! are kept out of the overlay routing table to avoid recursion. Instead, this module resolves
//! the matching non-default local interface and installs tightly scoped policy rules,
//! per-interface forwarding sysctls, and firewall exemptions for both `iptables`/`ip6tables`
//! (ahead of Android `tetherctrl_FORWARD` DROP) and `nftables` (preserving real source IPs
//! ahead of `lxc-net` masquerade rules).

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::ffi::CStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::routes::ManagedTable;

pub const IPTABLES_FILTER_CHAIN: &str = "rt_subnet_fwd";
pub const IPTABLES_NAT_CHAIN: &str = "rt_subnet_nat";
pub const NFT_TABLE_NAME: &str = "rusttier_subnet_fwd";

/// Authorized bidirectional forwarding pair between a RustTier TAP and a local interface.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ForwardingGrant {
    pub tap_iface: String,
    pub local_iface: String,
    pub subnet: IpNet,
    pub local_table: u32,
}

/// Local non-TAP interface and route table serving a forwarded subnet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedLocalTarget {
    pub oif_index: u32,
    pub oif_name: String,
    pub table: u32,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum FirewallFamily {
    V4,
    V6,
}

impl FirewallFamily {
    fn from_net(net: IpNet) -> Self {
        match net {
            IpNet::V4(_) => Self::V4,
            IpNet::V6(_) => Self::V6,
        }
    }

    fn sysctl_family_dir(self) -> &'static str {
        match self {
            Self::V4 => "ipv4/conf",
            Self::V6 => "ipv6/conf",
        }
    }
}

/// Validate a Linux network interface name for safe use in firewall scripts and argv.
pub(crate) fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Resolve the best non-default, non-TAP local route covering `subnet`.
pub(crate) fn resolve_local_subnet_target(
    subnet: IpNet,
    routes: &[RouteMessage],
    tap_indices: &BTreeSet<u32>,
    rt_table: ManagedTable,
    link_names: &HashMap<u32, String>,
) -> Option<ResolvedLocalTarget> {
    let subnet = subnet.trunc();
    // The standard Linux client manages addresses and routes in main. Subnet
    // forwarding needs a separately configured policy-routing table.
    if rt_table.is_main() || subnet.prefix_len() == 0 {
        return None;
    }
    let expected_family = match subnet {
        IpNet::V4(_) => AddressFamily::Inet,
        IpNet::V6(_) => AddressFamily::Inet6,
    };
    type RouteRank = (u8, bool, bool, u32, u32);
    let mut best: Option<(RouteRank, ResolvedLocalTarget)> = None;
    for route in routes {
        if route.header.address_family != expected_family
            || route.header.kind != RouteType::Unicast
            || route.header.destination_prefix_length == 0
        {
            continue;
        }
        let table = route
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::Table(table) => Some(*table),
                _ => None,
            })
            .unwrap_or(u32::from(route.header.table));
        if table == u32::from(rt_table.raw()) || table == u32::from(libc::RT_TABLE_LOCAL) {
            continue;
        }
        let Some(oif_index) = route.attributes.iter().find_map(|attr| match attr {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        }) else {
            continue;
        };
        if tap_indices.contains(&oif_index) {
            continue;
        }
        let Some(oif_name) = link_names.get(&oif_index) else {
            continue;
        };
        if oif_name == "lo" || !valid_iface_name(oif_name) {
            continue;
        }
        let Some(dst) = route.attributes.iter().find_map(|attr| match attr {
            RouteAttribute::Destination(RouteAddress::Inet(ip)) => Some(IpAddr::V4(*ip)),
            RouteAttribute::Destination(RouteAddress::Inet6(ip)) => Some(IpAddr::V6(*ip)),
            _ => None,
        }) else {
            continue;
        };
        let Ok(route_net) =
            IpNet::new(dst, route.header.destination_prefix_length).map(|net| net.trunc())
        else {
            continue;
        };
        if route_net.prefix_len() > subnet.prefix_len() || !route_net.contains(&subnet.network()) {
            continue;
        }
        let is_direct = !route
            .attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::Gateway(_)));
        let is_main = table == u32::from(libc::RT_TABLE_MAIN);
        let metric = route
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::Priority(priority) => Some(*priority),
                _ => None,
            })
            .unwrap_or(0);
        let rank = (
            route_net.prefix_len(),
            is_direct,
            is_main,
            u32::MAX - metric,
            u32::MAX - oif_index,
        );
        if best.as_ref().is_none_or(|(current, _)| rank > *current) {
            best = Some((
                rank,
                ResolvedLocalTarget {
                    oif_index,
                    oif_name: oif_name.clone(),
                    table,
                },
            ));
        }
    }
    best.map(|(_, target)| target)
}

use std::net::IpAddr;

/// Build idempotent `iptables` or `ip6tables` arguments for scoped forwarding and NAT exemption.
pub(crate) fn iptables_apply_commands(
    grants: &BTreeSet<ForwardingGrant>,
    family: FirewallFamily,
) -> Vec<Vec<String>> {
    let matching: Vec<&ForwardingGrant> = grants
        .iter()
        .filter(|grant| FirewallFamily::from_net(grant.subnet) == family)
        .collect();
    if matching.is_empty() {
        return iptables_cleanup_commands(family);
    }
    let mut cmds = vec![
        vec![
            "-w".into(),
            "5".into(),
            "-N".into(),
            IPTABLES_FILTER_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-F".into(),
            IPTABLES_FILTER_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-N".into(),
            IPTABLES_NAT_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-F".into(),
            IPTABLES_NAT_CHAIN.into(),
        ],
    ];
    for grant in matching {
        let subnet = grant.subnet.trunc().to_string();
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            IPTABLES_FILTER_CHAIN.into(),
            "-i".into(),
            grant.tap_iface.clone(),
            "-o".into(),
            grant.local_iface.clone(),
            "-d".into(),
            subnet.clone(),
            "-j".into(),
            "ACCEPT".into(),
        ]);
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-A".into(),
            IPTABLES_FILTER_CHAIN.into(),
            "-i".into(),
            grant.local_iface.clone(),
            "-o".into(),
            grant.tap_iface.clone(),
            "-s".into(),
            subnet.clone(),
            "-j".into(),
            "ACCEPT".into(),
        ]);
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-A".into(),
            IPTABLES_NAT_CHAIN.into(),
            "-o".into(),
            grant.tap_iface.clone(),
            "-s".into(),
            subnet.clone(),
            "-j".into(),
            "ACCEPT".into(),
        ]);
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-A".into(),
            IPTABLES_NAT_CHAIN.into(),
            "-o".into(),
            grant.local_iface.clone(),
            "-d".into(),
            subnet,
            "-j".into(),
            "ACCEPT".into(),
        ]);
    }
    cmds
}

/// Build best-effort `iptables` / `ip6tables` TCPMSS clamp rules inserted ahead of `ACCEPT`.
pub(crate) fn iptables_tcpmss_commands(
    grants: &BTreeSet<ForwardingGrant>,
    family: FirewallFamily,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for grant in grants
        .iter()
        .filter(|grant| FirewallFamily::from_net(grant.subnet) == family)
    {
        let subnet = grant.subnet.trunc().to_string();
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-I".into(),
            IPTABLES_FILTER_CHAIN.into(),
            "1".into(),
            "-i".into(),
            grant.tap_iface.clone(),
            "-o".into(),
            grant.local_iface.clone(),
            "-d".into(),
            subnet.clone(),
            "-p".into(),
            "tcp".into(),
            "--tcp-flags".into(),
            "SYN,RST".into(),
            "SYN".into(),
            "-j".into(),
            "TCPMSS".into(),
            "--clamp-mss-to-pmtu".into(),
        ]);
        cmds.push(vec![
            "-w".into(),
            "5".into(),
            "-I".into(),
            IPTABLES_FILTER_CHAIN.into(),
            "1".into(),
            "-i".into(),
            grant.local_iface.clone(),
            "-o".into(),
            grant.tap_iface.clone(),
            "-s".into(),
            subnet,
            "-p".into(),
            "tcp".into(),
            "--tcp-flags".into(),
            "SYN,RST".into(),
            "SYN".into(),
            "-j".into(),
            "TCPMSS".into(),
            "--clamp-mss-to-pmtu".into(),
        ]);
    }
    cmds
}

/// Build teardown arguments removing jump references, flushing, and deleting owned chains.
pub(crate) fn iptables_cleanup_commands(family: FirewallFamily) -> Vec<Vec<String>> {
    let _ = family;
    vec![
        vec![
            "-w".into(),
            "5".into(),
            "-D".into(),
            "FORWARD".into(),
            "-j".into(),
            IPTABLES_FILTER_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-F".into(),
            IPTABLES_FILTER_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-X".into(),
            IPTABLES_FILTER_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-D".into(),
            "POSTROUTING".into(),
            "-j".into(),
            IPTABLES_NAT_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-F".into(),
            IPTABLES_NAT_CHAIN.into(),
        ],
        vec![
            "-w".into(),
            "5".into(),
            "-t".into(),
            "nat".into(),
            "-X".into(),
            IPTABLES_NAT_CHAIN.into(),
        ],
    ]
}

/// Render an atomic `nft -f -` script for scoped forwarding and identity SNAT exemption.
///
/// `snat ip to ip saddr` (and `snat ip6 to ip6 saddr` when IPv6 grants exist) at
/// `priority srcnat - 10` preserves the exact source address and marks the conntrack entry
/// so later `masquerade` rules (such as `lxc-net`) skip RT subnet traffic while keeping
/// unrelated NAT traffic untouched.
#[cfg(test)]
pub(crate) fn nft_apply_script(grants: &BTreeSet<ForwardingGrant>) -> Option<String> {
    nft_apply_script_with_mss(grants, true)
}

/// Render an atomic `nft -f -` script with optional TCP MSS clamping ahead of `accept`.
pub(crate) fn nft_apply_script_with_mss(
    grants: &BTreeSet<ForwardingGrant>,
    include_mss: bool,
) -> Option<String> {
    if grants.is_empty() {
        return None;
    }
    let mut forward_rules = String::new();
    let mut nat_rules = String::new();
    for grant in grants {
        let subnet = grant.subnet.trunc();
        match subnet {
            IpNet::V4(_) => {
                if include_mss {
                    forward_rules.push_str(&format!(
                        "        iifname \"{}\" oifname \"{}\" ip daddr {} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
                        grant.tap_iface, grant.local_iface, subnet
                    ));
                    forward_rules.push_str(&format!(
                        "        iifname \"{}\" oifname \"{}\" ip saddr {} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
                        grant.local_iface, grant.tap_iface, subnet
                    ));
                }
                forward_rules.push_str(&format!(
                    "        iifname \"{}\" oifname \"{}\" ip daddr {} accept\n",
                    grant.tap_iface, grant.local_iface, subnet
                ));
                forward_rules.push_str(&format!(
                    "        iifname \"{}\" oifname \"{}\" ip saddr {} accept\n",
                    grant.local_iface, grant.tap_iface, subnet
                ));
                nat_rules.push_str(&format!(
                    "        oifname \"{}\" ip saddr {} snat ip to ip saddr\n",
                    grant.tap_iface, subnet
                ));
                nat_rules.push_str(&format!(
                    "        oifname \"{}\" ip daddr {} snat ip to ip saddr\n",
                    grant.local_iface, subnet
                ));
            }
            IpNet::V6(_) => {
                if include_mss {
                    forward_rules.push_str(&format!(
                        "        iifname \"{}\" oifname \"{}\" ip6 daddr {} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
                        grant.tap_iface, grant.local_iface, subnet
                    ));
                    forward_rules.push_str(&format!(
                        "        iifname \"{}\" oifname \"{}\" ip6 saddr {} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
                        grant.local_iface, grant.tap_iface, subnet
                    ));
                }
                forward_rules.push_str(&format!(
                    "        iifname \"{}\" oifname \"{}\" ip6 daddr {} accept\n",
                    grant.tap_iface, grant.local_iface, subnet
                ));
                forward_rules.push_str(&format!(
                    "        iifname \"{}\" oifname \"{}\" ip6 saddr {} accept\n",
                    grant.local_iface, grant.tap_iface, subnet
                ));
                nat_rules.push_str(&format!(
                    "        oifname \"{}\" ip6 saddr {} snat ip6 to ip6 saddr\n",
                    grant.tap_iface, subnet
                ));
                nat_rules.push_str(&format!(
                    "        oifname \"{}\" ip6 daddr {} snat ip6 to ip6 saddr\n",
                    grant.local_iface, subnet
                ));
            }
        }
    }
    Some(format!(
        "table inet {NFT_TABLE_NAME}\n\
flush table inet {NFT_TABLE_NAME}\n\
table inet {NFT_TABLE_NAME} {{\n\
    chain forward {{\n\
        type filter hook forward priority filter; policy accept;\n\
{forward_rules}    }}\n\
    chain postrouting {{\n\
        type nat hook postrouting priority srcnat - 10; policy accept;\n\
{nat_rules}    }}\n\
}}\n"
    ))
}

#[derive(Default)]
struct SysctlForwarding {
    root: Option<PathBuf>,
    saved: BTreeSet<(FirewallFamily, String)>,
    rp_filter_relaxed: BTreeSet<String>,
}

impl SysctlForwarding {
    #[cfg(test)]
    fn with_root(root: PathBuf) -> Self {
        Self {
            root: Some(root),
            saved: BTreeSet::new(),
            rp_filter_relaxed: BTreeSet::new(),
        }
    }

    fn base_dir(&self) -> &Path {
        self.root
            .as_deref()
            .unwrap_or_else(|| Path::new("/proc/sys/net"))
    }

    fn reconcile(&mut self, grants: &BTreeSet<ForwardingGrant>) -> io::Result<()> {
        let mut first_error = None;
        let mut needed = BTreeSet::new();
        let mut needed_v4 = BTreeSet::new();
        for grant in grants {
            let family = FirewallFamily::from_net(grant.subnet);
            needed.insert((family, grant.tap_iface.clone()));
            needed.insert((family, grant.local_iface.clone()));
            if family == FirewallFamily::V4 {
                needed_v4.insert(grant.tap_iface.clone());
                needed_v4.insert(grant.local_iface.clone());
            }
        }
        let base = self.base_dir().to_path_buf();
        let to_restore: Vec<_> = self.saved.difference(&needed).cloned().collect();
        for key in to_restore {
            let path = sysctl_path(&base, key.0, &key.1, "forwarding");
            match update_sysctl(&path, "1", "0\n", true) {
                Ok(_) => {
                    self.saved.remove(&key);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        for key in needed {
            if self.saved.contains(&key) {
                continue;
            }
            let path = sysctl_path(&base, key.0, &key.1, "forwarding");
            match update_sysctl(&path, "0", "1\n", false) {
                Ok(true) => {
                    self.saved.insert(key);
                }
                Ok(false) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        let rp_to_restore: Vec<_> = self
            .rp_filter_relaxed
            .difference(&needed_v4)
            .cloned()
            .collect();
        for iface in rp_to_restore {
            let path = sysctl_path(&base, FirewallFamily::V4, &iface, "rp_filter");
            match update_sysctl(&path, "2", "1\n", true) {
                Ok(_) => {
                    self.rp_filter_relaxed.remove(&iface);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        for iface in needed_v4 {
            if self.rp_filter_relaxed.contains(&iface) {
                continue;
            }
            let path = sysctl_path(&base, FirewallFamily::V4, &iface, "rp_filter");
            match update_sysctl(&path, "1", "2\n", true) {
                Ok(true) => {
                    self.rp_filter_relaxed.insert(iface);
                }
                Ok(false) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// Only undo values we still own. A removed interface no longer needs cleanup.
fn update_sysctl(path: &Path, expected: &str, value: &str, missing_ok: bool) -> io::Result<bool> {
    match fs::read_to_string(path) {
        Ok(current) if current.trim() == expected => {
            fs::write(path, value)?;
            Ok(true)
        }
        Ok(_) => Ok(false),
        Err(error) if missing_ok && error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn sysctl_path(root: &Path, family: FirewallFamily, iface: &str, key: &str) -> PathBuf {
    root.join(family.sysctl_family_dir()).join(iface).join(key)
}

#[derive(Clone, Debug, Default)]
struct FirewallBackends {
    iptables: Option<PathBuf>,
    ip6tables: Option<PathBuf>,
    nft: Option<PathBuf>,
}

impl FirewallBackends {
    fn discover() -> Self {
        Self {
            iptables: find_binary(
                "RUSTTIER_IPTABLES",
                &[
                    "iptables-legacy",
                    "iptables",
                    "/system/bin/iptables",
                    "/system/bin/iptables-legacy",
                ],
            ),
            ip6tables: find_binary(
                "RUSTTIER_IP6TABLES",
                &[
                    "ip6tables-legacy",
                    "ip6tables",
                    "/system/bin/ip6tables",
                    "/system/bin/ip6tables-legacy",
                ],
            ),
            nft: find_binary(
                "RUSTTIER_NFT",
                &[
                    "nft",
                    "/system/bin/nft",
                    "/vendor/bin/nft",
                    "/data/adb/ksu/bin/nft",
                    "/usr/sbin/nft",
                    "/sbin/nft",
                ],
            ),
        }
    }
}

fn find_binary(env_key: &str, candidates: &[&str]) -> Option<PathBuf> {
    if let Some(configured) = env::var_os(env_key).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(configured);
        if path.is_absolute() {
            return path.is_file().then_some(path);
        }
        return find_in_path(&path.to_string_lossy());
    }
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.is_absolute() {
            if path.is_file() {
                return Some(path.to_path_buf());
            }
        } else if let Some(found) = find_in_path(candidate) {
            return Some(found);
        }
    }
    None
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

trait FirewallExecutor: Send {
    fn has_iptables(&self, family: FirewallFamily) -> bool;
    fn has_nft(&self) -> bool;
    fn apply_iptables(
        &mut self,
        family: FirewallFamily,
        grants: &BTreeSet<ForwardingGrant>,
    ) -> io::Result<()>;
    fn cleanup_iptables(&mut self, family: FirewallFamily) -> io::Result<()>;
    fn apply_nft(&mut self, script: &str) -> io::Result<()>;
    fn cleanup_nft(&mut self) -> io::Result<()>;
}

struct SystemFirewallExecutor {
    backends: FirewallBackends,
}

impl SystemFirewallExecutor {
    fn iptables_bin(&self, family: FirewallFamily) -> Option<&Path> {
        match family {
            FirewallFamily::V4 => self.backends.iptables.as_deref(),
            FirewallFamily::V6 => self.backends.ip6tables.as_deref(),
        }
    }

    fn run_iptables(bin: &Path, args: &[String]) -> io::Result<()> {
        let output = Command::new(bin).args(args).output()?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!(
            "{} {} failed: {}",
            bin.display(),
            args.join(" "),
            stderr.trim()
        )))
    }

    fn ensure_jump(bin: &Path, table: Option<&str>, parent: &str, chain: &str) -> io::Result<()> {
        let mut check: Vec<String> = vec!["-w".into(), "5".into()];
        let mut insert: Vec<String> = vec!["-w".into(), "5".into()];
        if let Some(table) = table {
            check.extend(["-t".into(), table.into()]);
            insert.extend(["-t".into(), table.into()]);
        }
        check.extend(["-C".into(), parent.into(), "-j".into(), chain.into()]);
        if Command::new(bin)
            .args(&check)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
        {
            return Ok(());
        }
        insert.extend([
            "-I".into(),
            parent.into(),
            "1".into(),
            "-j".into(),
            chain.into(),
        ]);
        Self::run_iptables(bin, &insert)
    }

    fn is_absent_firewall_object(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("no chain/target/match")
            || lower.contains("does not exist")
            || lower.contains("no such file or directory")
    }

    fn run_iptables_cleanup(bin: &Path, args: &[String]) -> io::Result<()> {
        let output = Command::new(bin).args(args).output()?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if Self::is_absent_firewall_object(&stderr) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} {} failed: {}",
            bin.display(),
            args.join(" "),
            stderr.trim()
        )))
    }

    fn remove_jumps(bin: &Path, table: Option<&str>, parent: &str, chain: &str) -> io::Result<()> {
        for _ in 0..8 {
            let mut args: Vec<String> = vec!["-w".into(), "5".into()];
            if let Some(table) = table {
                args.extend(["-t".into(), table.into()]);
            }
            args.extend(["-D".into(), parent.into(), "-j".into(), chain.into()]);
            let output = Command::new(bin).args(&args).output()?;
            if output.status.success() {
                continue;
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if Self::is_absent_firewall_object(&stderr)
                || stderr.to_ascii_lowercase().contains("bad rule")
            {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "{} {} failed: {}",
                bin.display(),
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(())
    }
}

impl FirewallExecutor for SystemFirewallExecutor {
    fn has_iptables(&self, family: FirewallFamily) -> bool {
        self.iptables_bin(family).is_some()
    }

    fn has_nft(&self) -> bool {
        self.backends.nft.is_some()
    }

    fn apply_iptables(
        &mut self,
        family: FirewallFamily,
        grants: &BTreeSet<ForwardingGrant>,
    ) -> io::Result<()> {
        let Some(bin) = self.iptables_bin(family) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "iptables binary unavailable",
            ));
        };
        let cmds = iptables_apply_commands(grants, family);
        for cmd in &cmds {
            let is_create = cmd.iter().any(|arg| arg == "-N");
            if is_create {
                let _ = Self::run_iptables(bin, cmd);
            } else {
                Self::run_iptables(bin, cmd)?;
            }
        }
        // Best-effort TCPMSS clamping ahead of ACCEPT; skip silently if xt_TCPMSS is absent.
        for cmd in iptables_tcpmss_commands(grants, family) {
            let _ = Self::run_iptables(bin, &cmd);
        }
        Self::ensure_jump(bin, None, "FORWARD", IPTABLES_FILTER_CHAIN)?;
        Self::ensure_jump(bin, Some("nat"), "POSTROUTING", IPTABLES_NAT_CHAIN)?;
        Ok(())
    }

    fn cleanup_iptables(&mut self, family: FirewallFamily) -> io::Result<()> {
        let Some(bin) = self.iptables_bin(family) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "iptables binary unavailable for cleanup",
            ));
        };
        let mut first_error = Self::remove_jumps(bin, None, "FORWARD", IPTABLES_FILTER_CHAIN).err();
        if let Err(error) = Self::remove_jumps(bin, Some("nat"), "POSTROUTING", IPTABLES_NAT_CHAIN)
        {
            first_error.get_or_insert(error);
        }
        for cmd in iptables_cleanup_commands(family) {
            if cmd.iter().any(|arg| arg == "-D") {
                continue;
            }
            if let Err(error) = Self::run_iptables_cleanup(bin, &cmd) {
                first_error.get_or_insert(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn apply_nft(&mut self, script: &str) -> io::Result<()> {
        let Some(bin) = self.backends.nft.as_deref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "nft binary unavailable",
            ));
        };
        let mut child = Command::new(bin)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        if output.status.success() {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} -f - failed: {}",
            bin.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    fn cleanup_nft(&mut self) -> io::Result<()> {
        let Some(bin) = self.backends.nft.as_deref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "nft binary unavailable for cleanup",
            ));
        };
        let output = Command::new(bin)
            .args(["delete", "table", "inet", NFT_TABLE_NAME])
            .output()?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if Self::is_absent_firewall_object(&stderr) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{} delete table inet {NFT_TABLE_NAME} failed: {}",
            bin.display(),
            stderr.trim()
        )))
    }
}

#[derive(Default)]
struct SubnetForwardState {
    applied_grants: BTreeSet<ForwardingGrant>,
    iptables_v4_applied: bool,
    iptables_v6_applied: bool,
    nft_applied: bool,
    sysctls: SysctlForwarding,
    dirty: bool,
}

fn apply_firewall_grants(
    state: &mut SubnetForwardState,
    executor: &mut dyn FirewallExecutor,
    grants: &BTreeSet<ForwardingGrant>,
) -> io::Result<()> {
    let has_v4 = grants
        .iter()
        .any(|grant| FirewallFamily::from_net(grant.subnet) == FirewallFamily::V4);
    let has_v6 = grants
        .iter()
        .any(|grant| FirewallFamily::from_net(grant.subnet) == FirewallFamily::V6);

    if grants.is_empty() {
        let mut first_error: Option<io::Error> = None;
        if state.iptables_v4_applied {
            match executor.cleanup_iptables(FirewallFamily::V4) {
                Ok(()) => state.iptables_v4_applied = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if state.iptables_v6_applied {
            match executor.cleanup_iptables(FirewallFamily::V6) {
                Ok(()) => state.iptables_v6_applied = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if state.nft_applied {
            match executor.cleanup_nft() {
                Ok(()) => state.nft_applied = false,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            state.dirty = true;
            return Err(error);
        }
        state.applied_grants.clear();
        state.dirty = false;
        return Ok(());
    }

    let was_ipt_v4 = state.iptables_v4_applied;
    let was_ipt_v6 = state.iptables_v6_applied;
    let was_nft = state.nft_applied;
    let mut applied_any_v4 = !has_v4;
    let mut applied_any_v6 = !has_v6;
    let mut first_error: Option<io::Error> = None;
    let mut mandatory_error: Option<io::Error> = None;

    if has_v4 {
        if executor.has_iptables(FirewallFamily::V4) {
            match executor.apply_iptables(FirewallFamily::V4, grants) {
                Ok(()) => {
                    state.iptables_v4_applied = true;
                    applied_any_v4 = true;
                }
                Err(error) => {
                    // iptables installs several commands. A first attempt can
                    // partially succeed too, so retain failed cleanup for retry.
                    state.iptables_v4_applied =
                        executor.cleanup_iptables(FirewallFamily::V4).is_err();
                    if was_ipt_v4 || state.iptables_v4_applied {
                        mandatory_error.get_or_insert(error);
                    } else {
                        first_error.get_or_insert(error);
                    }
                }
            }
        } else if was_ipt_v4 {
            mandatory_error.get_or_insert_with(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "iptables binary disappeared before updating existing rules",
                )
            });
        }
    } else if state.iptables_v4_applied {
        match executor.cleanup_iptables(FirewallFamily::V4) {
            Ok(()) => state.iptables_v4_applied = false,
            Err(error) => {
                mandatory_error.get_or_insert(error);
            }
        }
    }

    if has_v6 {
        if executor.has_iptables(FirewallFamily::V6) {
            match executor.apply_iptables(FirewallFamily::V6, grants) {
                Ok(()) => {
                    state.iptables_v6_applied = true;
                    applied_any_v6 = true;
                }
                Err(error) => {
                    // iptables installs several commands. A first attempt can
                    // partially succeed too, so retain failed cleanup for retry.
                    state.iptables_v6_applied =
                        executor.cleanup_iptables(FirewallFamily::V6).is_err();
                    if was_ipt_v6 || state.iptables_v6_applied {
                        mandatory_error.get_or_insert(error);
                    } else {
                        first_error.get_or_insert(error);
                    }
                }
            }
        } else if was_ipt_v6 {
            mandatory_error.get_or_insert_with(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "ip6tables binary disappeared before updating existing rules",
                )
            });
        }
    } else if state.iptables_v6_applied {
        match executor.cleanup_iptables(FirewallFamily::V6) {
            Ok(()) => state.iptables_v6_applied = false,
            Err(error) => {
                mandatory_error.get_or_insert(error);
            }
        }
    }

    if executor.has_nft()
        && let Some(script) = nft_apply_script_with_mss(grants, true)
    {
        let nft_result = match executor.apply_nft(&script) {
            Ok(()) => Ok(()),
            Err(mss_error) => match nft_apply_script_with_mss(grants, false) {
                Some(fallback) => executor.apply_nft(&fallback).map_err(|_| mss_error),
                None => Err(mss_error),
            },
        };
        match nft_result {
            Ok(()) => {
                state.nft_applied = true;
                if has_v4 {
                    applied_any_v4 = true;
                }
                if has_v6 {
                    applied_any_v6 = true;
                }
            }
            Err(error) => {
                if was_nft {
                    if executor.cleanup_nft().is_ok() {
                        state.nft_applied = false;
                    }
                    mandatory_error.get_or_insert(error);
                } else {
                    first_error.get_or_insert(error);
                }
            }
        }
    } else if was_nft {
        mandatory_error.get_or_insert_with(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "nft binary disappeared before updating existing rules",
            )
        });
    }

    if applied_any_v4 && applied_any_v6 && mandatory_error.is_none() {
        state.applied_grants = grants.clone();
        state.dirty = false;
        Ok(())
    } else {
        state.dirty = true;
        Err(mandatory_error.or(first_error).unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no iptables or nftables backend available for subnet forwarding",
            )
        }))
    }
}

/// Coordinates policy rules, per-interface forwarding sysctls, and firewall exemptions
/// for controller-advertised local-gateway subnets.
#[derive(Clone)]
pub(crate) struct SubnetForwardController {
    policy_rules: Option<crate::per_app::PolicyRuleController>,
    op_lock: Arc<Mutex<()>>,
    state: Arc<std::sync::Mutex<SubnetForwardState>>,
}

impl SubnetForwardController {
    pub(crate) fn new(policy_rules: Option<crate::per_app::PolicyRuleController>) -> Self {
        Self {
            policy_rules,
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(std::sync::Mutex::new(SubnetForwardState::default())),
        }
    }

    async fn apply_grants_with<F, E>(
        &self,
        grants: BTreeSet<ForwardingGrant>,
        make_executor: F,
    ) -> io::Result<BTreeSet<ForwardingGrant>>
    where
        F: FnOnce() -> E + Send + 'static,
        E: FirewallExecutor + Send + 'static,
    {
        let op_gate = self.op_lock.clone().lock_owned().await;
        let retained = {
            let state = self.state.lock().unwrap();
            if !state.dirty && state.applied_grants == grants {
                return Ok(grants);
            }
            // Never roll back to a grant that the current update revoked.
            state
                .applied_grants
                .intersection(&grants)
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        let shared = self.state.clone();
        let policy = self.policy_rules.clone();
        // The transaction outlives a cancelled sync task. Shutdown waits for its
        // gate before issuing cleanup, including if cancellation lands during I/O.
        tokio::spawn(async move {
            let _gate = op_gate;
            let mut snapshot = std::mem::take(&mut *shared.lock().unwrap());
            let (mut snapshot, mut executor, grants, mut result) =
                tokio::task::spawn_blocking(move || {
                    let mut executor = make_executor();
                    // Prepare the firewall before expanding policy routing or enabling
                    // forwarding on any interface. Missing binaries are not success.
                    let result = apply_firewall_grants(&mut snapshot, &mut executor, &grants);
                    (snapshot, executor, grants, result)
                })
                .await
                .map_err(io::Error::other)?;
            if let Some(controller) = &policy {
                let target = if result.is_ok() { &grants } else { &retained };
                result = result.and(controller.set_forwarding_grants(target.clone()).await);
            }
            let (grants, retained, result) = tokio::task::spawn_blocking(move || {
                let result = result.and_then(|()| snapshot.sysctls.reconcile(&grants));
                if result.is_err() {
                    // Restore only the intersection for mixed expansion/revocation.
                    // A failed cleanup remains owned and must run on the next tick.
                    if retained != grants
                        && let Err(error) =
                            apply_firewall_grants(&mut snapshot, &mut executor, &retained)
                    {
                        eprintln!("rusttier-one could not roll back subnet firewall: {error}");
                    }
                    if let Err(error) = snapshot.sysctls.reconcile(&retained) {
                        eprintln!("rusttier-one could not restore forwarding parameters: {error}");
                    }
                    snapshot.applied_grants = retained.clone();
                    snapshot.dirty = true;
                }
                *shared.lock().unwrap() = snapshot;
                (grants, retained, result)
            })
            .await
            .map_err(io::Error::other)?;
            if result.is_err()
                && let Some(controller) = &policy
                && let Err(error) = controller.set_forwarding_grants(retained).await
            {
                eprintln!("rusttier-one could not roll back subnet policy rules: {error}");
            }
            result.map(|()| grants)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub(crate) async fn resolve_and_reconcile(
        &self,
        tap_entries: &[(u32, String, BTreeSet<IpNet>)],
        rt_table: ManagedTable,
        tap_indices: &BTreeSet<u32>,
    ) -> io::Result<BTreeSet<ForwardingGrant>> {
        let has_requested = !rt_table.is_main()
            && tap_entries
                .iter()
                .any(|(_, _, subnets)| !subnets.is_empty());
        {
            let state = self.state.lock().unwrap();
            if !has_requested
                && state.applied_grants.is_empty()
                && !state.iptables_v4_applied
                && !state.iptables_v6_applied
                && !state.nft_applied
                && !state.dirty
            {
                return Ok(BTreeSet::new());
            }
        }
        let grants = if has_requested {
            let routes = rusttier_linux::netlink::dump_routes().await?;
            let link_names = collect_link_names(&routes);
            let mut grants = BTreeSet::new();
            for (_, tap_name, subnets) in tap_entries {
                if !valid_iface_name(tap_name) {
                    continue;
                }
                for &subnet in subnets {
                    if let Some(target) = resolve_local_subnet_target(
                        subnet,
                        &routes,
                        tap_indices,
                        rt_table,
                        &link_names,
                    ) {
                        grants.insert(ForwardingGrant {
                            tap_iface: tap_name.clone(),
                            local_iface: target.oif_name,
                            subnet: subnet.trunc(),
                            local_table: target.table,
                        });
                    }
                }
            }
            grants
        } else {
            BTreeSet::new()
        };

        self.apply_grants_with(grants, || SystemFirewallExecutor {
            backends: FirewallBackends::discover(),
        })
        .await
    }

    pub(crate) fn spawn_sync(
        &self,
        taps: crate::tap::TapStates,
        mut rx: watch::Receiver<u64>,
    ) -> JoinHandle<()> {
        let controller = self.clone();
        tokio::spawn(async move {
            let mut poll = tokio::time::interval(Duration::from_secs(5));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_error: Option<String> = None;
            loop {
                let _ = rx.borrow_and_update();
                let entries = taps.local_gateway_entries();
                let has_entries = entries.iter().any(|(_, _, subnets)| !subnets.is_empty());
                let indices = taps.interface_indices();
                match controller
                    .resolve_and_reconcile(&entries, taps.route_table(), &indices)
                    .await
                {
                    Ok(_) => last_error = None,
                    Err(error) => {
                        let message = error.to_string();
                        if last_error.as_deref() != Some(message.as_str()) {
                            eprintln!(
                                "rusttier-one could not sync subnet forwarding rules: {message}"
                            );
                            last_error = Some(message);
                        }
                    }
                }
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    _ = poll.tick(), if has_entries || last_error.is_some() => {}
                }
            }
        })
    }

    async fn remove_with<F, E>(&self, make_executor: F) -> io::Result<()>
    where
        F: FnOnce() -> E + Send + 'static,
        E: FirewallExecutor + Send + 'static,
    {
        self.apply_grants_with(BTreeSet::new(), make_executor)
            .await
            .map(|_| ())
    }

    pub(crate) async fn remove_checked(&self) -> io::Result<()> {
        self.remove_checked_with(|| SystemFirewallExecutor {
            backends: FirewallBackends::discover(),
        })
        .await
    }

    async fn remove_checked_with<F, E>(&self, mut executor: F) -> io::Result<()>
    where
        F: FnMut() -> E,
        E: FirewallExecutor + Send + 'static,
    {
        let mut last_error = None;
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let attempt_executor = executor();
            match self.remove_with(move || attempt_executor).await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    eprintln!("rusttier-one could not remove subnet forwarding: {error}");
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.expect("at least one cleanup attempt"))
    }
}

fn collect_link_names(routes: &[RouteMessage]) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for route in routes {
        let Some(index) = route.attributes.iter().find_map(|attr| match attr {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        }) else {
            continue;
        };
        if names.contains_key(&index) {
            continue;
        }
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: `buf` is a writable IFNAMSIZ buffer; `if_indextoname` NUL-terminates on non-null.
        let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
        if !ptr.is_null() {
            // SAFETY: Non-null return guarantees a valid NUL-terminated interface name in `buf`.
            if let Ok(name) = unsafe { CStr::from_ptr(ptr) }.to_str() {
                names.insert(index, name.to_owned());
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::route::RouteScope;

    /// Controller unit tests must never use the host's network sysctls, even as root.
    fn mock_controller(base: &Path) -> SubnetForwardController {
        for name in ["zt0", "lan0", "lxcbr0"] {
            let dir = base.join("ipv4/conf").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("forwarding"), "0\n").unwrap();
            fs::write(dir.join("rp_filter"), "1\n").unwrap();
        }
        let controller = SubnetForwardController::new(None);
        controller.state.lock().unwrap().sysctls = SysctlForwarding::with_root(base.to_path_buf());
        controller
    }

    fn assert_parameters(base: &Path, name: &str, enabled: bool) {
        let dir = base.join("ipv4/conf").join(name);
        for (key, expected) in [
            ("forwarding", if enabled { "1" } else { "0" }),
            ("rp_filter", if enabled { "2" } else { "1" }),
        ] {
            assert_eq!(
                fs::read_to_string(dir.join(key)).unwrap().trim(),
                expected,
                "{name}/{key}"
            );
        }
    }

    fn make_route(
        dst: &str,
        prefix: u8,
        oif: u32,
        table: u32,
        gateway: Option<&str>,
        metric: u32,
    ) -> RouteMessage {
        let dst_ip: IpAddr = dst.parse().unwrap();
        let mut msg = RouteMessage::default();
        msg.header.address_family = match dst_ip {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        msg.header.kind = RouteType::Unicast;
        msg.header.scope = RouteScope::Link;
        msg.header.destination_prefix_length = prefix;
        if table <= 255 {
            msg.header.table = table as u8;
        } else {
            msg.attributes.push(RouteAttribute::Table(table));
        }
        msg.attributes
            .push(RouteAttribute::Destination(dst_ip.into()));
        msg.attributes.push(RouteAttribute::Oif(oif));
        if let Some(gw) = gateway {
            msg.attributes.push(RouteAttribute::Gateway(
                gw.parse::<IpAddr>().unwrap().into(),
            ));
        }
        if metric > 0 {
            msg.attributes.push(RouteAttribute::Priority(metric));
        }
        msg
    }

    struct FakeFirewall {
        iptables_v4: bool,
        iptables_v6: bool,
        nft: bool,
        events: Vec<String>,
        active_nft: Option<String>,
    }

    impl FirewallExecutor for FakeFirewall {
        fn has_iptables(&self, family: FirewallFamily) -> bool {
            match family {
                FirewallFamily::V4 => self.iptables_v4,
                FirewallFamily::V6 => self.iptables_v6,
            }
        }

        fn has_nft(&self) -> bool {
            self.nft
        }

        fn apply_iptables(
            &mut self,
            family: FirewallFamily,
            grants: &BTreeSet<ForwardingGrant>,
        ) -> io::Result<()> {
            self.events
                .push(format!("apply-ipt-{family:?}:{}", grants.len()));
            Ok(())
        }

        fn cleanup_iptables(&mut self, family: FirewallFamily) -> io::Result<()> {
            self.events.push(format!("cleanup-ipt-{family:?}"));
            Ok(())
        }

        fn apply_nft(&mut self, script: &str) -> io::Result<()> {
            self.events.push("apply-nft".into());
            self.active_nft = Some(script.to_owned());
            Ok(())
        }

        fn cleanup_nft(&mut self) -> io::Result<()> {
            self.events.push("cleanup-nft".into());
            self.active_nft = None;
            Ok(())
        }
    }

    #[test]
    fn main_table_does_not_implicitly_enable_subnet_forwarding() {
        let found = resolve_local_subnet_target(
            "10.10.4.0/24".parse().unwrap(),
            &[
                make_route("10.10.4.0", 24, 7, 254, None, 0),
                make_route("10.10.4.0", 24, 5, 254, None, 0),
                make_route("10.10.4.0", 24, 8, 1008, None, 0),
            ],
            &BTreeSet::from([5]),
            ManagedTable::default(),
            &HashMap::from([(5, "zt0".into()), (7, "lan0".into()), (8, "lan1".into())]),
        );
        assert!(found.is_none());
    }

    #[test]
    fn resolves_specific_local_route_and_ignores_default_tap_and_rt_table() {
        let rt_table = ManagedTable::custom(250).unwrap();
        let tap_indices = BTreeSet::from([5]);
        let links = HashMap::from([
            (1, "lo".into()),
            (2, "wlan0".into()),
            (5, "zt0".into()),
            (7, "lxcbr0".into()),
            (8, "lxcbr1".into()),
        ]);
        let routes = vec![
            make_route("0.0.0.0", 0, 2, 254, Some("192.168.1.1"), 100),
            make_route("10.10.4.0", 24, 5, 250, None, 0),
            make_route("10.10.4.0", 24, 1, 254, None, 0),
            make_route("10.10.0.0", 16, 8, 254, None, 10),
            make_route("10.10.4.0", 24, 7, 1008, None, 50),
        ];

        let target = resolve_local_subnet_target(
            "10.10.4.0/24".parse().unwrap(),
            &routes,
            &tap_indices,
            rt_table,
            &links,
        )
        .unwrap();
        assert_eq!(target.oif_name, "lxcbr0");
        assert_eq!(target.table, 1008);

        // Unmatched subnet never falls back to the Wi-Fi default route.
        assert!(
            resolve_local_subnet_target(
                "10.99.0.0/24".parse().unwrap(),
                &routes,
                &tap_indices,
                rt_table,
                &links,
            )
            .is_none()
        );
    }

    #[test]
    fn generates_scoped_iptables_and_nft_rules_without_nat_or_global_accept() {
        let grant_v4 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let grants = BTreeSet::from([grant_v4.clone()]);
        let ipt = iptables_apply_commands(&grants, FirewallFamily::V4);
        assert!(ipt.iter().any(|cmd| {
            cmd == &vec![
                "-w",
                "5",
                "-A",
                IPTABLES_FILTER_CHAIN,
                "-i",
                "zt0",
                "-o",
                "lxcbr0",
                "-d",
                "10.10.4.0/24",
                "-j",
                "ACCEPT",
            ]
        }));
        assert!(ipt.iter().any(|cmd| {
            cmd == &vec![
                "-w",
                "5",
                "-A",
                IPTABLES_FILTER_CHAIN,
                "-i",
                "lxcbr0",
                "-o",
                "zt0",
                "-s",
                "10.10.4.0/24",
                "-j",
                "ACCEPT",
            ]
        }));
        assert!(ipt.iter().any(|cmd| {
            cmd == &vec![
                "-w",
                "5",
                "-t",
                "nat",
                "-A",
                IPTABLES_NAT_CHAIN,
                "-o",
                "zt0",
                "-s",
                "10.10.4.0/24",
                "-j",
                "ACCEPT",
            ]
        }));
        assert!(
            !ipt.iter()
                .any(|cmd| cmd.iter().any(|arg| arg == "MASQUERADE"))
        );

        let nft_v4 = nft_apply_script(&grants).unwrap();
        assert!(nft_v4.contains("iifname \"zt0\" oifname \"lxcbr0\" ip daddr 10.10.4.0/24 accept"));
        assert!(nft_v4.contains("oifname \"zt0\" ip saddr 10.10.4.0/24 snat ip to ip saddr"));
        assert!(!nft_v4.contains("ip6"));
        assert!(!nft_v4.contains("masquerade"));

        let grant_v6 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "fd10:4::/64".parse().unwrap(),
            local_table: 1008,
        };
        let nft_dual = nft_apply_script(&BTreeSet::from([grant_v4, grant_v6])).unwrap();
        assert!(nft_dual.contains("ip6 daddr fd10:4::/64 accept"));
        assert!(nft_dual.contains("snat ip6 to ip6 saddr"));
    }

    #[test]
    fn firewall_controller_reapplies_switches_interfaces_and_cleans_up() {
        let mut state = SubnetForwardState::default();
        let mut fw = FakeFirewall {
            iptables_v4: true,
            iptables_v6: false,
            nft: true,
            events: Vec::new(),
            active_nft: None,
        };
        let g1 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let g2 = ForwardingGrant {
            local_iface: "lxcbr1".into(),
            ..g1.clone()
        };

        apply_firewall_grants(&mut state, &mut fw, &BTreeSet::from([g1])).unwrap();
        assert!(state.iptables_v4_applied && state.nft_applied);
        assert!(fw.active_nft.as_deref().unwrap().contains("lxcbr0"));

        apply_firewall_grants(&mut state, &mut fw, &BTreeSet::from([g2])).unwrap();
        let script = fw.active_nft.as_deref().unwrap();
        assert!(script.contains("lxcbr1"));
        assert!(!script.contains("lxcbr0"));

        apply_firewall_grants(&mut state, &mut fw, &BTreeSet::new()).unwrap();
        assert!(!state.iptables_v4_applied && !state.nft_applied);
        assert!(fw.active_nft.is_none());
        assert!(fw.events.contains(&"cleanup-ipt-V4".into()));
        assert!(fw.events.contains(&"cleanup-nft".into()));
    }

    #[test]
    fn tcpmss_commands_and_nft_fallback_without_mss() {
        let grant_v4 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let grants = BTreeSet::from([grant_v4]);
        let mss_cmds = iptables_tcpmss_commands(&grants, FirewallFamily::V4);
        assert_eq!(mss_cmds.len(), 2);
        assert!(mss_cmds.iter().all(
            |cmd| cmd.contains(&"TCPMSS".into()) && cmd.contains(&"--clamp-mss-to-pmtu".into())
        ));
        let with_mss = nft_apply_script_with_mss(&grants, true).unwrap();
        assert!(with_mss.contains("tcp option maxseg size set rt mtu"));
        let without_mss = nft_apply_script_with_mss(&grants, false).unwrap();
        assert!(!without_mss.contains("maxseg"));
        assert!(without_mss.contains("ip daddr 10.10.4.0/24 accept"));

        struct RejectMssNft {
            attempts: Vec<String>,
        }
        impl FirewallExecutor for RejectMssNft {
            fn has_iptables(&self, _: FirewallFamily) -> bool {
                false
            }
            fn has_nft(&self) -> bool {
                true
            }
            fn apply_iptables(
                &mut self,
                _: FirewallFamily,
                _: &BTreeSet<ForwardingGrant>,
            ) -> io::Result<()> {
                unreachable!()
            }
            fn cleanup_iptables(&mut self, _: FirewallFamily) -> io::Result<()> {
                Ok(())
            }
            fn apply_nft(&mut self, script: &str) -> io::Result<()> {
                self.attempts.push(script.to_owned());
                if script.contains("maxseg") {
                    Err(io::Error::other("unsupported maxseg"))
                } else {
                    Ok(())
                }
            }
            fn cleanup_nft(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut state = SubnetForwardState::default();
        let mut fw = RejectMssNft {
            attempts: Vec::new(),
        };
        apply_firewall_grants(&mut state, &mut fw, &grants).unwrap();
        assert!(state.nft_applied);
        assert_eq!(fw.attempts.len(), 2);
        assert!(fw.attempts[0].contains("maxseg"));
        assert!(!fw.attempts[1].contains("maxseg"));
    }

    #[test]
    fn sysctl_forwarding_relaxes_and_restores_rp_filter_only_when_owned() {
        let dir = tempfile::tempdir().unwrap();
        for (iface, forwarding, rp) in [
            ("zt0", "0\n", "1\n"),
            ("lxcbr0", "1\n", "2\n"),
            ("lxcbr1", "0\n", "1\n"),
        ] {
            let iface_dir = dir.path().join("ipv4/conf").join(iface);
            fs::create_dir_all(&iface_dir).unwrap();
            fs::write(iface_dir.join("forwarding"), forwarding).unwrap();
            fs::write(iface_dir.join("rp_filter"), rp).unwrap();
        }
        let mut sysctls = SysctlForwarding::with_root(dir.path().to_path_buf());
        let g1 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let g2 = ForwardingGrant {
            local_iface: "lxcbr1".into(),
            ..g1.clone()
        };
        sysctls.reconcile(&BTreeSet::from([g1])).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/zt0/forwarding"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/zt0/rp_filter"))
                .unwrap()
                .trim(),
            "2"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr0/rp_filter"))
                .unwrap()
                .trim(),
            "2"
        );

        // Switch grant from lxcbr0 -> lxcbr1: lxcbr0 wasn't owned so stays untouched.
        sysctls.reconcile(&BTreeSet::from([g2])).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr0/forwarding"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr0/rp_filter"))
                .unwrap()
                .trim(),
            "2"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr1/forwarding"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr1/rp_filter"))
                .unwrap()
                .trim(),
            "2"
        );

        // Restore all reverts only the values we changed.
        sysctls.reconcile(&BTreeSet::new()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/zt0/forwarding"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/zt0/rp_filter"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr1/forwarding"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr1/rp_filter"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("ipv4/conf/lxcbr0/rp_filter"))
                .unwrap()
                .trim(),
            "2"
        );
    }

    #[derive(Default)]
    struct FaultyFirewall {
        ipt_v4: bool,
        ipt_v6: bool,
        nft: bool,
        fail_apply_ipt_v4: bool,
        fail_cleanup_ipt_v4: bool,
        fail_apply_nft: bool,
        fail_cleanup_nft: bool,
        events: Vec<String>,
    }

    impl FirewallExecutor for FaultyFirewall {
        fn has_iptables(&self, family: FirewallFamily) -> bool {
            match family {
                FirewallFamily::V4 => self.ipt_v4,
                FirewallFamily::V6 => self.ipt_v6,
            }
        }
        fn has_nft(&self) -> bool {
            self.nft
        }
        fn apply_iptables(
            &mut self,
            family: FirewallFamily,
            _: &BTreeSet<ForwardingGrant>,
        ) -> io::Result<()> {
            self.events.push(format!("apply-ipt-{family:?}"));
            if family == FirewallFamily::V4 && self.fail_apply_ipt_v4 {
                return Err(io::Error::other("iptables apply failed"));
            }
            Ok(())
        }
        fn cleanup_iptables(&mut self, family: FirewallFamily) -> io::Result<()> {
            self.events.push(format!("cleanup-ipt-{family:?}"));
            if family == FirewallFamily::V4 && self.fail_cleanup_ipt_v4 {
                return Err(io::Error::other("iptables cleanup failed"));
            }
            Ok(())
        }
        fn apply_nft(&mut self, _: &str) -> io::Result<()> {
            self.events.push("apply-nft".into());
            if self.fail_apply_nft {
                return Err(io::Error::other("nft apply failed"));
            }
            Ok(())
        }
        fn cleanup_nft(&mut self) -> io::Result<()> {
            self.events.push("cleanup-nft".into());
            if self.fail_cleanup_nft {
                return Err(io::Error::other("nft cleanup failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn narrowing_subnet_fails_closed_when_one_backend_fails() {
        let wide = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.0.0/16".parse().unwrap(),
            local_table: 1008,
        };
        let narrow = ForwardingGrant {
            subnet: "10.10.4.0/24".parse().unwrap(),
            ..wide.clone()
        };
        let wide_set = BTreeSet::from([wide]);
        let narrow_set = BTreeSet::from([narrow]);

        // Case 1: nft fails while narrowing /16 -> /24; iptables succeeds.
        let mut state = SubnetForwardState::default();
        let mut fw = FaultyFirewall {
            ipt_v4: true,
            nft: true,
            ..Default::default()
        };
        apply_firewall_grants(&mut state, &mut fw, &wide_set).unwrap();
        fw.events.clear();
        fw.fail_apply_nft = true;
        assert!(apply_firewall_grants(&mut state, &mut fw, &narrow_set).is_err());
        assert!(state.dirty);
        assert_eq!(state.applied_grants, wide_set);
        assert!(fw.events.contains(&"cleanup-nft".into()));
        assert!(!state.nft_applied);
        fw.fail_apply_nft = false;
        apply_firewall_grants(&mut state, &mut fw, &narrow_set).unwrap();
        assert!(!state.dirty);
        assert!(state.nft_applied);
        assert_eq!(state.applied_grants, narrow_set);

        // Case 2: iptables_v4 fails while narrowing /16 -> /24; nft succeeds.
        let mut state = SubnetForwardState::default();
        let mut fw = FaultyFirewall {
            ipt_v4: true,
            nft: true,
            ..Default::default()
        };
        apply_firewall_grants(&mut state, &mut fw, &wide_set).unwrap();
        fw.events.clear();
        fw.fail_apply_ipt_v4 = true;
        assert!(apply_firewall_grants(&mut state, &mut fw, &narrow_set).is_err());
        assert!(state.dirty);
        assert_eq!(state.applied_grants, wide_set);
        assert!(fw.events.contains(&"cleanup-ipt-V4".into()));
        assert!(!state.iptables_v4_applied);
        fw.fail_apply_ipt_v4 = false;
        apply_firewall_grants(&mut state, &mut fw, &narrow_set).unwrap();
        assert!(!state.dirty);
        assert!(state.iptables_v4_applied);
        assert_eq!(state.applied_grants, narrow_set);
    }

    #[test]
    fn family_removal_and_empty_cleanup_surface_errors_and_continue_other_backends() {
        let g4 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let g6 = ForwardingGrant {
            subnet: "fd10:4::/64".parse().unwrap(),
            ..g4.clone()
        };
        let mut state = SubnetForwardState::default();
        let mut fw = FaultyFirewall {
            ipt_v4: true,
            ipt_v6: true,
            nft: true,
            ..Default::default()
        };
        apply_firewall_grants(&mut state, &mut fw, &BTreeSet::from([g4, g6.clone()])).unwrap();

        // Removing V4 while cleanup_iptables(V4) fails must return Err and keep flag true.
        fw.fail_cleanup_ipt_v4 = true;
        assert!(apply_firewall_grants(&mut state, &mut fw, &BTreeSet::from([g6])).is_err());
        assert!(state.iptables_v4_applied);
        assert!(state.dirty);

        // Empty cleanup must still attempt nft cleanup even if iptables(V4) cleanup fails.
        fw.events.clear();
        assert!(apply_firewall_grants(&mut state, &mut fw, &BTreeSet::new()).is_err());
        assert!(fw.events.contains(&"cleanup-ipt-V4".into()));
        assert!(fw.events.contains(&"cleanup-nft".into()));
        assert!(state.iptables_v4_applied);
        assert!(!state.iptables_v6_applied);
        assert!(!state.nft_applied);
        assert!(state.dirty);
    }

    #[tokio::test]
    async fn failed_firewall_update_cannot_enable_interfaces_or_revive_revoked_grants() {
        let dir = tempfile::tempdir().unwrap();
        let controller = mock_controller(dir.path());
        let g1 = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lan0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let g2 = ForwardingGrant {
            local_iface: "lxcbr0".into(),
            ..g1.clone()
        };
        let good = || FaultyFirewall {
            ipt_v4: true,
            nft: true,
            ..Default::default()
        };
        let failed = move || FaultyFirewall {
            fail_apply_ipt_v4: true,
            fail_apply_nft: true,
            ..good()
        };
        let initial = BTreeSet::from([g1]);
        assert!(
            controller
                .apply_grants_with(initial.clone(), failed)
                .await
                .is_err()
        );
        for name in ["zt0", "lan0"] {
            assert_parameters(dir.path(), name, false);
        }
        controller.apply_grants_with(initial, good).await.unwrap();
        for name in ["zt0", "lan0"] {
            assert_parameters(dir.path(), name, true);
        }

        // iptables accepts the new subnet, but an existing nft policy failed.
        let next = BTreeSet::from([g2]);
        assert!(
            controller
                .apply_grants_with(next.clone(), || FaultyFirewall {
                    ipt_v4: true,
                    nft: true,
                    fail_apply_nft: true,
                    ..Default::default()
                })
                .await
                .is_err()
        );
        for name in ["zt0", "lan0", "lxcbr0"] {
            assert_parameters(dir.path(), name, false);
        }
        assert!(controller.state.lock().unwrap().dirty);
        controller.apply_grants_with(next, good).await.unwrap();
        assert_parameters(dir.path(), "lxcbr0", true);
        assert_parameters(dir.path(), "lan0", false);
        let mut attempts = 0;
        assert!(
            controller
                .remove_checked_with(|| {
                    attempts += 1;
                    FaultyFirewall {
                        fail_cleanup_ipt_v4: true,
                        ..Default::default()
                    }
                })
                .await
                .is_err()
        );
        assert_eq!(
            attempts, 3,
            "shutdown must report failure after bounded retries"
        );
        assert!(controller.state.lock().unwrap().iptables_v4_applied);
        for name in ["zt0", "lxcbr0"] {
            assert_parameters(dir.path(), name, false);
        }
        controller.remove_with(good).await.unwrap();
        assert!(!controller.state.lock().unwrap().iptables_v4_applied);
    }

    #[tokio::test]
    async fn failed_parameter_restoration_is_retried_until_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let controller = mock_controller(dir.path());
        let grant = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lan0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let good = || FaultyFirewall {
            ipt_v4: true,
            ..Default::default()
        };
        controller
            .apply_grants_with(BTreeSet::from([grant]), good)
            .await
            .unwrap();
        let path = dir.path().join("ipv4/conf/lan0/forwarding");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(controller.remove_with(good).await.is_err());
        assert!(controller.state.lock().unwrap().dirty);
        fs::remove_dir(&path).unwrap();
        fs::write(&path, "1\n").unwrap();
        controller.remove_with(good).await.unwrap();
        assert_parameters(dir.path(), "lan0", false);
    }

    #[tokio::test]
    async fn blocking_firewall_work_does_not_starve_tokio_and_serializes_abort_with_remove() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let controller = mock_controller(dir.path());
        let grant = ForwardingGrant {
            tap_iface: "zt0".into(),
            local_iface: "lxcbr0".into(),
            subnet: "10.10.4.0/24".parse().unwrap(),
            local_table: 1008,
        };
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let timeline = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let timeline_apply = timeline.clone();
        struct SlowFirewall {
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            timeline: Arc<std::sync::Mutex<Vec<&'static str>>>,
            apply_only: bool,
        }
        impl FirewallExecutor for SlowFirewall {
            fn has_iptables(&self, family: FirewallFamily) -> bool {
                family == FirewallFamily::V4
            }
            fn has_nft(&self) -> bool {
                false
            }
            fn apply_iptables(
                &mut self,
                _: FirewallFamily,
                _: &BTreeSet<ForwardingGrant>,
            ) -> io::Result<()> {
                if let Some(tx) = self.entered.take() {
                    let _ = tx.send(());
                }
                std::thread::sleep(Duration::from_millis(120));
                self.timeline.lock().unwrap().push("apply-done");
                Ok(())
            }
            fn cleanup_iptables(&mut self, _: FirewallFamily) -> io::Result<()> {
                assert!(!self.apply_only);
                self.timeline.lock().unwrap().push("cleanup-done");
                Ok(())
            }
            fn apply_nft(&mut self, _: &str) -> io::Result<()> {
                unreachable!()
            }
            fn cleanup_nft(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let c_apply = controller.clone();
        let apply_task = tokio::spawn(async move {
            c_apply
                .apply_grants_with(BTreeSet::from([grant]), move || SlowFirewall {
                    entered: Some(entered_tx),
                    timeline: timeline_apply,
                    apply_only: true,
                })
                .await
        });
        entered_rx.await.unwrap();

        // A sibling async task finishes while the blocking executor is sleeping.
        let woke = Arc::new(AtomicBool::new(false));
        let woke_flag = woke.clone();
        tokio::time::timeout(Duration::from_millis(60), async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            woke_flag.store(true, Ordering::SeqCst);
        })
        .await
        .unwrap();
        assert!(woke.load(Ordering::SeqCst));

        // Abort mid-apply and immediately invoke remove(): cleanup must wait for apply to commit.
        apply_task.abort();
        let _ = apply_task.await;
        let timeline_rm = timeline.clone();
        controller
            .remove_with(move || SlowFirewall {
                entered: None,
                timeline: timeline_rm,
                apply_only: false,
            })
            .await
            .unwrap();
        assert_eq!(
            *timeline.lock().unwrap(),
            vec!["apply-done", "cleanup-done"]
        );
    }
}
