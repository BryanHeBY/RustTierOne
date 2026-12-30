//! Reconcile controller routes with Linux routing state and local network policy.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RuleUidRange};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rusttier::NetworkConfig;
use rusttier_linux::netlink;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::policy::NetworkPolicy;

const GATEWAY_METRIC: u32 = 5000;
const IPV6_DEFAULT_METRIC: u32 = 1024;
/// Protocol number reserved by this daemon for identifying managed routes.
#[derive(Clone, Copy)]
pub struct ManagedProtocol(RouteProtocol);

impl Default for ManagedProtocol {
    fn default() -> Self {
        Self(RouteProtocol::Other(252))
    }
}

impl ManagedProtocol {
    pub fn local(number: u8) -> Option<Self> {
        (200..=252)
            .contains(&number)
            .then_some(Self(RouteProtocol::Other(number)))
    }
}

/// Routing table managed by this daemon for ZeroTier interface routes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedTable(u8);

impl Default for ManagedTable {
    fn default() -> Self {
        Self(libc::RT_TABLE_MAIN)
    }
}

impl ManagedTable {
    pub fn custom(number: u8) -> Option<Self> {
        (1..=252).contains(&number).then_some(Self(number))
    }

    pub fn is_main(self) -> bool {
        self.0 == libc::RT_TABLE_MAIN
    }

    pub fn raw(self) -> u8 {
        self.0
    }
}

/// Priority of Linux `ip rule` entries directing lookups to a custom route table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedRulePriority(u32);

impl ManagedRulePriority {
    pub fn new(number: u32) -> Option<Self> {
        (1..=32_765).contains(&number).then_some(Self(number))
    }

    pub fn raw(self) -> u32 {
        self.0
    }

    /// Companion priority for local-host source-based return rules, kept distinct from
    /// per-app `from all` rules so Linux `fib_rules` never cross-matches them.
    pub fn return_priority(self) -> u32 {
        if self.0 > 1 { self.0 - 1 } else { 2 }
    }

    /// Companion priority for scoped TAP subnet forwarding rules, evaluated before
    /// both return rules and per-app rules.
    pub fn forward_priority(self) -> u32 {
        if self.0 > 2 { self.0 - 2 } else { self.0 + 2 }
    }
}

/// Target UID scope for daemon-owned policy rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PolicyRuleTarget {
    All,
    UidRanges(Vec<(u32, u32)>),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RuleFamily {
    V4,
    V6,
}

impl RuleFamily {
    fn as_address_family(self) -> AddressFamily {
        match self {
            Self::V4 => AddressFamily::Inet,
            Self::V6 => AddressFamily::Inet6,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RuleSelector {
    All,
    UidRange(u32, u32),
    Source(IpAddr),
    ForwardToLocal {
        iif_tap: String,
        dst_subnet: IpNet,
        target_table: u32,
    },
    ForwardFromLocal {
        iif_local: String,
        src_subnet: IpNet,
    },
    ForwardLocalOrigin {
        src_subnet: IpNet,
    },
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct InstalledRule {
    family: RuleFamily,
    selector: RuleSelector,
}

/// Owns the policy rules newly installed by this daemon session.
pub(crate) struct PolicyRules {
    table: ManagedTable,
    priority: ManagedRulePriority,
    installed: BTreeSet<InstalledRule>,
    ipv6_supported: bool,
}

impl PolicyRules {
    pub async fn install_with_target(
        table: ManagedTable,
        priority: ManagedRulePriority,
        target: PolicyRuleTarget,
        sources: &BTreeSet<IpAddr>,
    ) -> std::io::Result<(Self, usize)> {
        if table.is_main() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "policy rules require a custom route table (1-252)",
            ));
        }
        let mut rules = Self {
            table,
            priority,
            installed: BTreeSet::new(),
            ipv6_supported: true,
        };
        match rules
            .reconcile_all(&target, sources, &BTreeSet::new())
            .await
        {
            Ok(count) => Ok((rules, count)),
            Err(error) => {
                // A failed installation has no future reconciliation tick.
                let _ = rules.remove_checked().await;
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub async fn install(
        table: ManagedTable,
        priority: ManagedRulePriority,
    ) -> std::io::Result<Self> {
        Self::install_with_target(table, priority, PolicyRuleTarget::All, &BTreeSet::new())
            .await
            .map(|(rules, _)| rules)
    }

    pub fn table(&self) -> ManagedTable {
        self.table
    }

    pub fn priority(&self) -> ManagedRulePriority {
        self.priority
    }

    pub fn installed_count(&self) -> usize {
        self.installed.len()
    }

    #[cfg(test)]
    pub async fn reconcile(&mut self, target: PolicyRuleTarget) -> std::io::Result<usize> {
        self.reconcile_with_sources(&target, &BTreeSet::new()).await
    }

    #[cfg(test)]
    pub async fn reconcile_with_sources(
        &mut self,
        target: &PolicyRuleTarget,
        sources: &BTreeSet<IpAddr>,
    ) -> std::io::Result<usize> {
        self.reconcile_all(target, sources, &BTreeSet::new()).await
    }

    pub async fn reconcile_all(
        &mut self,
        target: &PolicyRuleTarget,
        sources: &BTreeSet<IpAddr>,
        forwards: &BTreeSet<crate::subnet_forward::ForwardingGrant>,
    ) -> std::io::Result<usize> {
        self.reconcile_all_with(target, sources, forwards, |message, create| {
            netlink::change(message, create)
        })
        .await
    }

    async fn reconcile_all_with<F, Fut>(
        &mut self,
        target: &PolicyRuleTarget,
        sources: &BTreeSet<IpAddr>,
        forwards: &BTreeSet<crate::subnet_forward::ForwardingGrant>,
        mut change: F,
    ) -> std::io::Result<usize>
    where
        F: FnMut(RouteNetlinkMessage, bool) -> Fut,
        Fut: std::future::Future<Output = std::io::Result<()>>,
    {
        let desired = desired_rules(target, sources, forwards, self.ipv6_supported);
        // Linux fib_nl_delrule() treats `from all` as a wildcard matching uidrange rules
        // at the same priority, so remove obsolete `All` rules before adding replacements.
        let obsolete_all: Vec<InstalledRule> = self
            .installed
            .difference(&desired)
            .filter(|rule| matches!(rule.selector, RuleSelector::All))
            .cloned()
            .collect();
        for rule in obsolete_all.into_iter().rev() {
            let message = rule_message(
                rule.family.as_address_family(),
                self.table,
                self.priority,
                &rule.selector,
            );
            // Do not add narrower rules underneath a still-active `from all` rule.
            self.record_deletion(
                &rule,
                change(RouteNetlinkMessage::DelRule(message), false).await,
            )?;
        }
        let to_add: Vec<InstalledRule> = desired.difference(&self.installed).cloned().collect();
        let mut newly_added = Vec::new();
        for rule in to_add {
            if rule.family == RuleFamily::V6 && !self.ipv6_supported {
                continue;
            }
            let message = rule_message(
                rule.family.as_address_family(),
                self.table,
                self.priority,
                &rule.selector,
            );
            match change(RouteNetlinkMessage::NewRule(message), true).await {
                Ok(()) => {
                    self.installed.insert(rule.clone());
                    newly_added.push(rule);
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {}
                Err(error)
                    if rule.family == RuleFamily::V6
                        && matches!(
                            error.raw_os_error(),
                            Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                        ) =>
                {
                    self.ipv6_supported = false;
                }
                Err(error) => {
                    for added in newly_added.into_iter().rev() {
                        let rollback = rule_message(
                            added.family.as_address_family(),
                            self.table,
                            self.priority,
                            &added.selector,
                        );
                        let result = change(RouteNetlinkMessage::DelRule(rollback), false).await;
                        // Return the original failure but retain any failed cleanup for retry.
                        let _ = self.record_deletion(&added, result);
                    }
                    return Err(error);
                }
            }
        }
        let final_desired = desired_rules(target, sources, forwards, self.ipv6_supported);
        let to_remove: Vec<InstalledRule> =
            self.installed.difference(&final_desired).cloned().collect();
        let mut first_delete_error: Option<std::io::Error> = None;
        for rule in to_remove.into_iter().rev() {
            let message = rule_message(
                rule.family.as_address_family(),
                self.table,
                self.priority,
                &rule.selector,
            );
            let result = change(RouteNetlinkMessage::DelRule(message), false).await;
            if let Err(error) = self.record_deletion(&rule, result) {
                first_delete_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_delete_error {
            return Err(error);
        }
        Ok(final_desired.len())
    }

    /// Keep ownership until the kernel confirms removal or absence, including rollback.
    fn record_deletion(
        &mut self,
        rule: &InstalledRule,
        result: std::io::Result<()>,
    ) -> std::io::Result<()> {
        if let Err(error) = result
            && !matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
        {
            eprintln!(
                "rusttier-one could not remove policy rule for table {} (priority {}): {error}",
                self.table.raw(),
                self.priority.raw()
            );
            return Err(error);
        }
        self.installed.remove(rule);
        Ok(())
    }

    pub async fn remove_checked(self) -> std::io::Result<()> {
        self.remove_checked_with(netlink::change).await
    }

    async fn remove_checked_with<F, Fut>(mut self, mut change: F) -> std::io::Result<()>
    where
        F: FnMut(RouteNetlinkMessage, bool) -> Fut,
        Fut: std::future::Future<Output = std::io::Result<()>>,
    {
        // No worker remains to reconcile after shutdown. Retry transient deletes
        // briefly while still attempting every owned rule in each pass.
        for pass in 0..3 {
            if self.installed.is_empty() {
                return Ok(());
            }
            if pass > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let owned: Vec<_> = self.installed.iter().rev().cloned().collect();
            for rule in owned {
                let message = rule_message(
                    rule.family.as_address_family(),
                    self.table,
                    self.priority,
                    &rule.selector,
                );
                let result = change(RouteNetlinkMessage::DelRule(message), false).await;
                let _ = self.record_deletion(&rule, result);
            }
        }
        if self.installed.is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "{} owned policy rules remain after teardown (table {}, priority {})",
                self.installed.len(),
                self.table.raw(),
                self.priority.raw()
            )))
        }
    }

    #[cfg(test)]
    pub async fn remove(self) {
        self.remove_checked().await.expect("owned rules removed");
    }
}

fn desired_rules(
    target: &PolicyRuleTarget,
    sources: &BTreeSet<IpAddr>,
    forwards: &BTreeSet<crate::subnet_forward::ForwardingGrant>,
    ipv6_supported: bool,
) -> BTreeSet<InstalledRule> {
    let mut rules = BTreeSet::new();
    let families: &[RuleFamily] = if ipv6_supported {
        &[RuleFamily::V4, RuleFamily::V6]
    } else {
        &[RuleFamily::V4]
    };
    for &family in families {
        match target {
            PolicyRuleTarget::All => {
                rules.insert(InstalledRule {
                    family,
                    selector: RuleSelector::All,
                });
            }
            PolicyRuleTarget::UidRanges(ranges) => {
                for &(start, end) in ranges {
                    rules.insert(InstalledRule {
                        family,
                        selector: RuleSelector::UidRange(start, end),
                    });
                }
            }
        }
    }
    for &addr in sources {
        match addr {
            IpAddr::V4(_) => {
                rules.insert(InstalledRule {
                    family: RuleFamily::V4,
                    selector: RuleSelector::Source(addr),
                });
            }
            IpAddr::V6(_) if ipv6_supported => {
                rules.insert(InstalledRule {
                    family: RuleFamily::V6,
                    selector: RuleSelector::Source(addr),
                });
            }
            IpAddr::V6(_) => {}
        }
    }
    for grant in forwards {
        let family = match grant.subnet {
            IpNet::V4(_) => RuleFamily::V4,
            IpNet::V6(_) if ipv6_supported => RuleFamily::V6,
            IpNet::V6(_) => continue,
        };
        rules.insert(InstalledRule {
            family,
            selector: RuleSelector::ForwardToLocal {
                iif_tap: grant.tap_iface.clone(),
                dst_subnet: grant.subnet.trunc(),
                target_table: grant.local_table,
            },
        });
        rules.insert(InstalledRule {
            family,
            selector: RuleSelector::ForwardFromLocal {
                iif_local: grant.local_iface.clone(),
                src_subnet: grant.subnet.trunc(),
            },
        });
        rules.insert(InstalledRule {
            family,
            selector: RuleSelector::ForwardLocalOrigin {
                src_subnet: grant.subnet.trunc(),
            },
        });
    }
    rules
}

fn rule_message(
    family: AddressFamily,
    table: ManagedTable,
    priority: ManagedRulePriority,
    selector: &RuleSelector,
) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family;
    message.header.table = table.raw();
    message.header.action = RuleAction::ToTable;
    let effective_priority = match selector {
        RuleSelector::All | RuleSelector::UidRange(_, _) => priority.raw(),
        RuleSelector::Source(_) => priority.return_priority(),
        RuleSelector::ForwardToLocal { .. }
        | RuleSelector::ForwardFromLocal { .. }
        | RuleSelector::ForwardLocalOrigin { .. } => priority.forward_priority(),
    };
    message
        .attributes
        .push(RuleAttribute::Priority(effective_priority));
    match selector {
        RuleSelector::All => {}
        RuleSelector::UidRange(start, end) => {
            message
                .attributes
                .push(RuleAttribute::UidRange(RuleUidRange {
                    start: *start,
                    end: *end,
                }));
        }
        RuleSelector::Source(addr) => {
            message.header.src_len = if addr.is_ipv4() { 32 } else { 128 };
            message.attributes.push(RuleAttribute::Source(*addr));
        }
        RuleSelector::ForwardToLocal {
            iif_tap,
            dst_subnet,
            target_table,
        } => {
            let truncated = dst_subnet.trunc();
            message.header.dst_len = truncated.prefix_len();
            if *target_table <= 255 {
                message.header.table = *target_table as u8;
            } else {
                message.header.table = 0;
                message.attributes.push(RuleAttribute::Table(*target_table));
            }
            message
                .attributes
                .push(RuleAttribute::Destination(truncated.network()));
            message
                .attributes
                .push(RuleAttribute::Iifname(iif_tap.clone()));
        }
        RuleSelector::ForwardFromLocal {
            iif_local,
            src_subnet,
        } => {
            let truncated = src_subnet.trunc();
            message.header.src_len = truncated.prefix_len();
            message
                .attributes
                .push(RuleAttribute::Source(truncated.network()));
            message
                .attributes
                .push(RuleAttribute::Iifname(iif_local.clone()));
        }
        RuleSelector::ForwardLocalOrigin { src_subnet } => {
            let truncated = src_subnet.trunc();
            message.header.src_len = truncated.prefix_len();
            message
                .attributes
                .push(RuleAttribute::Source(truncated.network()));
            message.attributes.push(RuleAttribute::Iifname("lo".into()));
        }
    }
    message
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ManagedRoute {
    destination: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
    if_index: u32,
    table: u8,
    pref_source: Option<IpAddr>,
    metric: Option<u32>,
    advmss: Option<u32>,
}

impl ManagedRoute {
    fn new(destination: IpAddr, prefix: u8) -> Self {
        Self {
            destination,
            prefix,
            gateway: None,
            if_index: 0,
            table: libc::RT_TABLE_MAIN,
            pref_source: None,
            metric: None,
            advmss: None,
        }
    }

    fn with_if_index(mut self, if_index: u32) -> Self {
        self.if_index = if_index;
        self
    }

    fn with_table(mut self, table: u8) -> Self {
        self.table = table;
        self
    }

    fn with_gateway(mut self, gateway: IpAddr) -> Self {
        self.gateway = Some(gateway);
        self
    }

    fn with_pref_source(mut self, source: IpAddr) -> Self {
        self.pref_source = Some(source);
        self
    }

    fn with_metric(mut self, metric: u32) -> Self {
        self.metric = Some(metric);
        self
    }

    fn with_advmss(mut self, advmss: u32) -> Self {
        self.advmss = Some(advmss);
        self
    }

    fn destination(&self) -> IpAddr {
        self.destination
    }

    fn prefix(&self) -> u8 {
        self.prefix
    }

    fn gateway(&self) -> Option<IpAddr> {
        self.gateway
    }

    fn table(&self) -> u8 {
        self.table
    }

    fn pref_source(&self) -> Option<IpAddr> {
        self.pref_source
    }

    fn metric(&self) -> Option<u32> {
        self.metric
    }

    fn advmss(&self) -> Option<u32> {
        self.advmss
    }
}

pub struct ManagedRoutes {
    index: u32,
    protocol: ManagedProtocol,
    snapshots: RouteSnapshots,
    installed: Vec<ManagedRoute>,
    unconfirmed: Vec<ManagedRoute>,
    last_error: Option<String>,
}

#[derive(Clone, Default)]
pub(super) struct RouteSnapshots {
    cache: Arc<Mutex<Option<RouteSnapshot>>>,
    invalidation: Arc<AtomicU64>,
}

type InterfaceRoutes = HashMap<u32, Vec<RouteMessage>>;

struct RouteSnapshot {
    read_at: Instant,
    generation: u64,
    reconciled: HashSet<u32>,
    routes: Arc<InterfaceRoutes>,
}

impl RouteSnapshots {
    pub fn invalidate(&self) {
        self.invalidation.fetch_add(1, Ordering::Relaxed);
    }

    async fn read(&self, index: u32) -> std::io::Result<Arc<InterfaceRoutes>> {
        let mut cache = self.cache.lock().await;
        let generation = self.invalidation.load(Ordering::Relaxed);
        if cache.as_ref().is_none_or(|snapshot| {
            snapshot.read_at.elapsed() >= Duration::from_secs(1)
                || snapshot.reconciled.contains(&index)
                || snapshot.generation != generation
        }) {
            let mut routes: InterfaceRoutes = HashMap::new();
            for route in netlink::dump_routes().await? {
                if let Some(index) = route.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                }) {
                    routes.entry(index).or_default().push(route);
                }
            }
            *cache = Some(RouteSnapshot {
                read_at: Instant::now(),
                generation,
                reconciled: HashSet::new(),
                routes: Arc::new(routes),
            });
        }
        let snapshot = cache.as_mut().unwrap();
        snapshot.reconciled.insert(index);
        Ok(snapshot.routes.clone())
    }
}

#[derive(PartialEq)]
pub(super) struct RoutePlan {
    network: u64,
    wanted: Vec<(ManagedRoute, bool)>,
}

impl RoutePlan {
    pub fn new(
        config: &NetworkConfig,
        policy: &NetworkPolicy,
        managed: &BTreeSet<IpNet>,
        addresses: &[IpAddr],
        index: u32,
        online: bool,
        table: ManagedTable,
    ) -> Self {
        Self {
            network: config.id,
            wanted: desired_routes(config, policy, managed, addresses, index, online, table),
        }
    }
}

pub(super) struct RouteWorker {
    plans: watch::Sender<(u64, Option<Arc<RoutePlan>>)>,
    task: JoinHandle<()>,
}

impl RouteWorker {
    pub fn start(mut routes: ManagedRoutes) -> Self {
        let (plans, mut updates) = watch::channel((0u64, None::<Arc<RoutePlan>>));
        let task = tokio::spawn(async move {
            while updates.changed().await.is_ok() {
                let (generation, next) = updates.borrow_and_update().clone();
                if let Some(plan) = next {
                    routes
                        .apply_if_current(&plan, || updates.borrow().0 == generation)
                        .await;
                }
            }
        });
        Self { plans, task }
    }

    pub fn submit(&self, next: RoutePlan) {
        self.plans.send_modify(|(generation, current)| {
            if current.as_deref() != Some(&next) {
                *generation = generation.wrapping_add(1);
                *current = Some(Arc::new(next));
            }
        });
    }

    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for RouteWorker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ManagedRoutes {
    pub fn new(index: u32, protocol: ManagedProtocol, snapshots: RouteSnapshots) -> Self {
        Self {
            index,
            protocol,
            snapshots,
            installed: Vec::new(),
            unconfirmed: Vec::new(),
            last_error: None,
        }
    }

    #[cfg(test)]
    pub async fn apply(&mut self, plan: &RoutePlan) {
        self.apply_if_current(plan, || true).await;
    }

    async fn apply_if_current(&mut self, plan: &RoutePlan, current: impl Fn() -> bool) {
        let error = self.reconcile(&plan.wanted, current).await;
        if error != self.last_error {
            if let Some(error) = &error {
                eprintln!("rusttier-one routes for {:016x}: {error}", plan.network);
            }
            self.last_error = error;
        }
    }

    async fn reconcile(
        &mut self,
        wanted: &[(ManagedRoute, bool)],
        current: impl Fn() -> bool,
    ) -> Option<String> {
        // An incomplete dump cannot prove a route is gone.
        if wanted.is_empty() && self.installed.is_empty() && self.unconfirmed.is_empty() {
            return None;
        }
        let snapshot = self.snapshots.read(self.index).await;
        let mut failure = snapshot
            .as_ref()
            .err()
            .map(|error| format!("could not list routes: {error}"));
        let actual = snapshot
            .as_ref()
            .ok()
            .map(|routes| routes.get(&self.index).map_or(&[][..], Vec::as_slice));
        if let Some(actual) = actual {
            let owned = |route: &ManagedRoute| {
                let expected = route_message(self.index, route, self.protocol);
                actual.iter().any(|entry| {
                    entry.header.protocol == self.protocol.0 && same_route(entry, &expected)
                })
            };
            self.installed.retain(owned);
            self.installed
                .extend(self.unconfirmed.drain(..).filter(owned));
        }
        let mut index = 0;
        while index < self.installed.len() {
            let route = &self.installed[index];
            if !wanted.iter().any(|(wanted, _)| wanted == route) {
                if !current() {
                    return failure;
                }
                let message = route_message(self.index, route, self.protocol);
                match netlink::change(RouteNetlinkMessage::DelRoute(message), false).await {
                    Err(error) if error.raw_os_error() != Some(libc::ESRCH) => {
                        failure = Some(format!("could not delete {}: {error}", prefix(route)));
                    }
                    _ => {
                        self.installed.swap_remove(index);
                        continue;
                    }
                }
            }
            index += 1;
        }

        let Some(actual) = actual else { return failure };
        for (route, may_install) in wanted {
            let message = route_message(self.index, route, self.protocol);
            if !may_install
                || self.installed.contains(route)
                || actual.iter().any(|entry| same_route(entry, &message))
            {
                continue;
            }
            if !current() {
                return failure;
            }
            match netlink::change_tracked(RouteNetlinkMessage::NewRoute(message), true).await {
                Ok(()) => self.installed.push(route.clone()),
                Err(error) => {
                    if error.unconfirmed {
                        self.unconfirmed.push(route.clone());
                        self.snapshots.invalidate();
                    }
                    failure = Some(format!("could not add {}: {}", prefix(route), error.error));
                }
            }
        }
        failure
    }
}

fn route_message(index: u32, route: &ManagedRoute, protocol: ManagedProtocol) -> RouteMessage {
    let destination = route.destination();
    let mut message = RouteMessage::default();
    message.header.address_family = match destination {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    message.header.table = route.table();
    message.header.kind = RouteType::Unicast;
    message.header.protocol = protocol.0;
    // Linux needs link scope to validate a gateway reached through a direct IPv4 route.
    message.header.scope = if destination.is_ipv4() && route.gateway().is_none() {
        RouteScope::Link
    } else {
        RouteScope::Universe
    };
    message.header.destination_prefix_length = route.prefix();
    message.attributes.extend([
        RouteAttribute::Destination(destination.into()),
        RouteAttribute::Oif(index),
    ]);
    if let Some(gateway) = route.gateway() {
        message
            .attributes
            .push(RouteAttribute::Gateway(gateway.into()));
    }
    if let Some(source) = route.pref_source() {
        message
            .attributes
            .push(RouteAttribute::PrefSource(source.into()));
    }
    if let Some(metric) = route.metric() {
        message.attributes.push(RouteAttribute::Priority(metric));
    }
    if let Some(mss) = route.advmss() {
        message
            .attributes
            .push(RouteAttribute::Metrics(vec![RouteMetric::Advmss(mss)]));
    }
    message
}

fn prefix(route: &ManagedRoute) -> String {
    format!("{}/{}", route.destination(), route.prefix())
}

fn same_route(actual: &RouteMessage, expected: &RouteMessage) -> bool {
    let table = |route: &RouteMessage| {
        route
            .attributes
            .iter()
            .find_map(|attr| match attr {
                RouteAttribute::Table(table) => Some(*table),
                _ => None,
            })
            .unwrap_or(u32::from(route.header.table))
    };
    let comparable = |attr: &RouteAttribute| {
        matches!(
            attr,
            RouteAttribute::Destination(_)
                | RouteAttribute::Oif(_)
                | RouteAttribute::Gateway(_)
                | RouteAttribute::Priority(_)
                | RouteAttribute::PrefSource(_)
                | RouteAttribute::Source(_)
                | RouteAttribute::Metrics(_)
        )
    };
    actual.header.address_family == expected.header.address_family
        && actual.header.tos == expected.header.tos
        && actual.header.destination_prefix_length == expected.header.destination_prefix_length
        && actual.header.source_prefix_length == expected.header.source_prefix_length
        && actual.header.kind == expected.header.kind
        && table(actual) == table(expected)
        && actual
            .attributes
            .iter()
            .filter(|attr| comparable(attr))
            .count()
            == expected.attributes.len()
        && expected
            .attributes
            .iter()
            .all(|attr| actual.attributes.contains(attr))
}

fn desired_routes(
    config: &NetworkConfig,
    policy: &NetworkPolicy,
    managed: &BTreeSet<IpNet>,
    addresses: &[IpAddr],
    index: u32,
    online: bool,
    table: ManagedTable,
) -> Vec<(ManagedRoute, bool)> {
    let connected: HashSet<_> = managed.iter().map(IpNet::trunc).collect();
    let mut targets = HashSet::new();
    let mut routes = Vec::new();
    let mut defaults = Vec::new();
    if !table.is_main() {
        // Android netd rules bypass RT_TABLE_MAIN, so custom tables need the
        // direct on-link routes for assigned addresses in addition to managed routes.
        for &net in managed {
            let target = net.trunc();
            if !policy.allows(target) || !targets.insert(target) {
                continue;
            }
            let mut result = ManagedRoute::new(target.addr(), target.prefix_len())
                .with_if_index(index)
                .with_table(table.raw())
                .with_pref_source(net.addr())
                .with_advmss(custom_table_advmss(net.addr().is_ipv4(), config.mtu));
            if net.addr().is_ipv6() {
                result = result.with_metric(IPV6_DEFAULT_METRIC);
            }
            routes.push((result, true));
        }
    }
    for route in &config.routes {
        let Ok(target) =
            IpNet::new(route.target.address, route.target.prefix_len).map(|net| net.trunc())
        else {
            continue;
        };
        if !policy.allows(target) || connected.contains(&target) {
            continue;
        }
        let via = route.via.filter(|ip| !ip.is_unspecified());
        if via.is_some_and(|via| {
            via.is_ipv4() != target.addr().is_ipv4()
                || addresses.contains(&via)
                || config.assigned_addresses.iter().any(|p| p.address == via)
        }) {
            continue;
        }
        let Some(source) = addresses
            .iter()
            .copied()
            .filter(|address| address.is_ipv4() == target.addr().is_ipv4())
            .max_by_key(|&address| matching_bits(address, target.addr()))
        else {
            continue;
        };
        if !targets.insert(target) {
            continue;
        }
        let build = |target: IpNet| {
            let mut result = ManagedRoute::new(target.addr(), target.prefix_len())
                .with_if_index(index)
                .with_table(table.raw());
            if !table.is_main() {
                // Custom policy tables bypass main and use Nodad on IPv6 TAP addresses,
                // so set explicit PrefSource and conservative ADVMSS for both families.
                result = result
                    .with_pref_source(source)
                    .with_advmss(custom_table_advmss(source.is_ipv4(), config.mtu));
            } else if source.is_ipv4() {
                // On the main table, IPv6 addresses may still be tentative while DAD runs.
                result = result.with_pref_source(source);
            }
            if let Some(via) = via {
                // Follow the original Linux client's priority for routes
                // through a peer so a matching physical LAN route wins.
                result = result.with_gateway(via).with_metric(GATEWAY_METRIC);
            } else if target.addr().is_ipv6() {
                // Linux reports this priority when an IPv6 route omits it.
                result = result.with_metric(IPV6_DEFAULT_METRIC);
            }
            result
        };
        if target.prefix_len() == 0 {
            // A pair of more-specific routes leaves the physical default in
            // place for device-bound UDP and preserves existing LAN routes.
            let upper = if target.addr().is_ipv4() {
                Ipv4Addr::new(128, 0, 0, 0).into()
            } else {
                Ipv6Addr::from(1u128 << 127).into()
            };
            for addr in [target.addr(), upper] {
                let half = IpNet::new(addr, 1).unwrap();
                defaults.push((half, build(half)));
            }
        } else {
            routes.push((build(target), true));
        }
    }
    // Keep an installed exit during a loss of root connectivity. Only add
    // missing default routes when the node is online.
    routes.extend(
        defaults
            .into_iter()
            .filter_map(|(half, route)| targets.insert(half).then_some((route, online))),
    );
    // Install on-link routes before routes that need a gateway.
    routes.sort_by_key(|(route, _)| route.gateway().is_some());
    routes
}

/// Extract controller-advertised non-default subnets whose next hop is this host.
///
/// [`desired_routes`] intentionally skips these routes to prevent recursive routing
/// loops inside the overlay table; [`crate::subnet_forward`] uses them to authorize
/// scoped bidirectional forwarding between the TAP and the matching local interface.
pub(crate) fn local_gateway_subnets(
    config: &NetworkConfig,
    policy: &NetworkPolicy,
    managed: &BTreeSet<IpNet>,
    addresses: &[IpAddr],
) -> BTreeSet<IpNet> {
    let connected: HashSet<_> = managed.iter().map(IpNet::trunc).collect();
    let mut subnets = BTreeSet::new();
    for route in &config.routes {
        let Ok(target) =
            IpNet::new(route.target.address, route.target.prefix_len).map(|net| net.trunc())
        else {
            continue;
        };
        if target.prefix_len() == 0 || !policy.allows(target) || connected.contains(&target) {
            continue;
        }
        let Some(via) = route.via.filter(|ip| !ip.is_unspecified()) else {
            continue;
        };
        if via.is_ipv4() != target.addr().is_ipv4() {
            continue;
        }
        // A controller assignment is only a request. Do not grant host forwarding
        // while the TAP address is missing or installation has failed.
        if addresses.contains(&via) {
            subnets.insert(target);
        }
    }
    subnets
}

fn custom_table_advmss(is_ipv4: bool, mtu: u32) -> u32 {
    if is_ipv4 {
        1340.min(mtu.saturating_sub(40)).max(536)
    } else {
        mtu.saturating_sub(60).clamp(536, 1220)
    }
}

fn matching_bits(a: IpAddr, b: IpAddr) -> u32 {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn route(ip: &str) -> ManagedRoute {
        ManagedRoute::new(ip.parse().unwrap(), 32)
            .with_if_index(1)
            .with_table(libc::RT_TABLE_MAIN)
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated loopback namespace"]
    async fn recovers_unconfirmed_route_ownership_without_removing_admin_routes() {
        let owned = route("198.51.100.4");
        let admin = route("198.51.100.5");
        let mut administrator = route_message(1, &admin, ManagedProtocol::default());
        // Open/R owns protocol 99, even if the route otherwise matches ours.
        administrator.header.protocol = RouteProtocol::Other(99);
        netlink::change(RouteNetlinkMessage::NewRoute(administrator.clone()), true)
            .await
            .unwrap();
        netlink::change(
            RouteNetlinkMessage::NewRoute(route_message(1, &owned, ManagedProtocol::default())),
            true,
        )
        .await
        .unwrap();
        let mut routes =
            ManagedRoutes::new(1, ManagedProtocol::default(), RouteSnapshots::default());
        // The kernel accepted the add, but the owner lost its acknowledgement.
        routes.unconfirmed.extend([owned.clone(), admin]);
        assert_eq!(routes.reconcile(&[], || true).await, None);
        let actual = netlink::dump_routes().await.unwrap();
        assert!(
            !actual.iter().any(|route| same_route(
                route,
                &route_message(1, &owned, ManagedProtocol::default())
            ))
        );
        assert!(actual.iter().any(|route| same_route(route, &administrator)));
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated loopback namespace"]
    async fn superseded_plan_stops_after_accounting_for_the_first_route() {
        let first = route("198.51.100.7");
        let remaining = route("198.51.100.8");
        let mut routes =
            ManagedRoutes::new(1, ManagedProtocol::default(), RouteSnapshots::default());
        let valid = Cell::new(true);
        let old = [(first.clone(), true), (remaining.clone(), true)];
        assert_eq!(routes.reconcile(&old, || valid.replace(false)).await, None);
        assert_eq!(routes.installed, std::slice::from_ref(&first));
        assert_eq!(routes.reconcile(&[], || true).await, None);
        let actual = netlink::dump_routes().await.unwrap();
        for expected in [first, remaining] {
            assert!(!actual.iter().any(|route| same_route(
                route,
                &route_message(1, &expected, ManagedProtocol::default())
            )));
        }
    }

    fn network_config_fixture() -> NetworkConfig {
        use rusttier::{AddressPrefix, ManagedDns, ManagedRoute, NetworkStatus};
        NetworkConfig {
            id: 1,
            mac: [2, 0, 1, 2, 3, 4],
            name: "table test".into(),
            status: NetworkStatus::Ok,
            public: false,
            mtu: 1500,
            dhcp: false,
            bridge: false,
            broadcast_enabled: true,
            port_error: 0,
            revision: 1,
            assigned_addresses: vec![
                AddressPrefix {
                    address: "10.20.0.2".parse().unwrap(),
                    prefix_len: 24,
                },
                AddressPrefix {
                    address: "fd10::2".parse().unwrap(),
                    prefix_len: 64,
                },
            ],
            routes: vec![
                ManagedRoute {
                    target: AddressPrefix {
                        address: "10.20.0.0".parse().unwrap(),
                        prefix_len: 24,
                    },
                    via: None,
                    metric: 0,
                    flags: 0,
                },
                ManagedRoute {
                    target: AddressPrefix {
                        address: "10.30.0.0".parse().unwrap(),
                        prefix_len: 16,
                    },
                    via: Some("10.20.0.1".parse().unwrap()),
                    metric: 0,
                    flags: 0,
                },
            ],
            multicast_subscriptions: Vec::new(),
            dns: ManagedDns {
                domain: String::new(),
                servers: Vec::new(),
            },
            authentication_url: String::new(),
            sso: None,
        }
    }

    #[test]
    fn custom_route_table_includes_connected_prefixes_while_main_skips_them() {
        let config = network_config_fixture();
        let policy = NetworkPolicy::default();
        let managed: BTreeSet<IpNet> = [
            "10.20.0.2/24".parse().unwrap(),
            "fd10::2/64".parse().unwrap(),
        ]
        .into_iter()
        .collect();
        let addresses = ["10.20.0.2".parse().unwrap(), "fd10::2".parse().unwrap()];

        let main = desired_routes(
            &config,
            &policy,
            &managed,
            &addresses,
            7,
            true,
            ManagedTable::default(),
        );
        assert_eq!(main.len(), 1);
        assert_eq!(main[0].0.table(), libc::RT_TABLE_MAIN);
        assert_eq!(
            main[0].0.destination(),
            "10.30.0.0".parse::<IpAddr>().unwrap()
        );

        let custom = ManagedTable::custom(250).unwrap();
        let android = desired_routes(&config, &policy, &managed, &addresses, 7, true, custom);
        assert_eq!(android.len(), 3);
        assert!(
            android
                .iter()
                .all(|(route, install)| route.table() == 250 && *install)
        );
        assert!(android.iter().any(|(route, _)| {
            route.destination() == "10.20.0.0".parse::<IpAddr>().unwrap()
                && route.prefix() == 24
                && route.gateway().is_none()
                && route.pref_source() == Some("10.20.0.2".parse().unwrap())
                && route.advmss() == Some(1340)
        }));
        assert!(android.iter().any(|(route, _)| {
            route.destination() == "fd10::".parse::<IpAddr>().unwrap()
                && route.prefix() == 64
                && route.gateway().is_none()
                && route.pref_source() == Some("fd10::2".parse().unwrap())
                && route.advmss() == Some(1220)
                && route.metric() == Some(IPV6_DEFAULT_METRIC)
        }));
        assert!(android.iter().any(|(route, _)| {
            route.destination() == "10.30.0.0".parse::<IpAddr>().unwrap()
                && route.gateway() == Some("10.20.0.1".parse().unwrap())
                && route.advmss() == Some(1340)
        }));
        assert_eq!(main[0].0.advmss(), None);
        let with_mss = route_message(
            7,
            &android
                .iter()
                .find(|(r, _)| r.advmss() == Some(1340))
                .unwrap()
                .0,
            ManagedProtocol::default(),
        );
        let without_mss = route_message(
            7,
            &android
                .iter()
                .find(|(r, _)| r.advmss() == Some(1340))
                .unwrap()
                .0
                .clone()
                .with_advmss(1280),
            ManagedProtocol::default(),
        );
        assert!(same_route(&with_mss, &with_mss));
        assert!(!same_route(&with_mss, &without_mss));
    }

    #[test]
    fn validates_custom_tables_and_builds_policy_rule_message() {
        assert!(ManagedTable::custom(0).is_none());
        assert!(ManagedTable::custom(253).is_none());
        assert!(ManagedTable::custom(254).is_none());
        assert!(ManagedRulePriority::new(0).is_none());
        assert!(ManagedRulePriority::new(32_766).is_none());
        let table = ManagedTable::custom(250).unwrap();
        let priority = ManagedRulePriority::new(9500).unwrap();
        let msg = rule_message(AddressFamily::Inet, table, priority, &RuleSelector::All);
        assert_eq!(msg.header.family, AddressFamily::Inet);
        assert_eq!(msg.header.table, 250);
        assert_eq!(msg.header.src_len, 0);
        assert_eq!(msg.header.action, RuleAction::ToTable);
        assert_eq!(msg.attributes, vec![RuleAttribute::Priority(9500)]);

        let scoped = rule_message(
            AddressFamily::Inet6,
            table,
            priority,
            &RuleSelector::UidRange(10200, 10202),
        );
        assert_eq!(scoped.header.src_len, 0);
        assert_eq!(
            scoped.attributes,
            vec![
                RuleAttribute::Priority(9500),
                RuleAttribute::UidRange(RuleUidRange {
                    start: 10200,
                    end: 10202,
                }),
            ]
        );

        let v4_src: IpAddr = "10.244.4.55".parse().unwrap();
        let v4_rule = rule_message(
            AddressFamily::Inet,
            table,
            priority,
            &RuleSelector::Source(v4_src),
        );
        assert_eq!(v4_rule.header.src_len, 32);
        assert_eq!(
            v4_rule.attributes,
            vec![RuleAttribute::Priority(9499), RuleAttribute::Source(v4_src),]
        );

        let v6_src: IpAddr = "fd18:1234::55".parse().unwrap();
        let v6_rule = rule_message(
            AddressFamily::Inet6,
            table,
            priority,
            &RuleSelector::Source(v6_src),
        );
        assert_eq!(v6_rule.header.src_len, 128);
        assert_eq!(
            v6_rule.attributes,
            vec![RuleAttribute::Priority(9499), RuleAttribute::Source(v6_src),]
        );

        let fwd_subnet: IpNet = "10.10.4.0/24".parse().unwrap();
        let fwd_to = rule_message(
            AddressFamily::Inet,
            table,
            priority,
            &RuleSelector::ForwardToLocal {
                iif_tap: "zt0".into(),
                dst_subnet: fwd_subnet,
                target_table: 1008,
            },
        );
        assert_eq!(fwd_to.header.table, 0);
        assert_eq!(fwd_to.header.dst_len, 24);
        assert_eq!(
            fwd_to.attributes,
            vec![
                RuleAttribute::Priority(9498),
                RuleAttribute::Table(1008),
                RuleAttribute::Destination("10.10.4.0".parse().unwrap()),
                RuleAttribute::Iifname("zt0".into()),
            ]
        );

        let fwd_from = rule_message(
            AddressFamily::Inet,
            table,
            priority,
            &RuleSelector::ForwardFromLocal {
                iif_local: "lxcbr0".into(),
                src_subnet: fwd_subnet,
            },
        );
        assert_eq!(fwd_from.header.table, 250);
        assert_eq!(fwd_from.header.src_len, 24);
        assert_eq!(
            fwd_from.attributes,
            vec![
                RuleAttribute::Priority(9498),
                RuleAttribute::Source("10.10.4.0".parse().unwrap()),
                RuleAttribute::Iifname("lxcbr0".into()),
            ]
        );

        let fwd_local = rule_message(
            AddressFamily::Inet,
            table,
            priority,
            &RuleSelector::ForwardLocalOrigin {
                src_subnet: fwd_subnet,
            },
        );
        assert_eq!(fwd_local.header.table, 250);
        assert_eq!(fwd_local.header.src_len, 24);
        assert_eq!(
            fwd_local.attributes,
            vec![
                RuleAttribute::Priority(9498),
                RuleAttribute::Source("10.10.4.0".parse().unwrap()),
                RuleAttribute::Iifname("lo".into()),
            ]
        );
    }

    #[test]
    fn separates_local_gateway_subnets_without_creating_recursive_routes() {
        use rusttier::{AddressPrefix, ManagedRoute as ControllerRoute};

        let mut config = network_config_fixture();
        config.assigned_addresses = vec![AddressPrefix {
            address: "10.244.4.0".parse().unwrap(),
            prefix_len: 16,
        }];
        config.routes = vec![
            ControllerRoute {
                target: AddressPrefix {
                    address: "10.10.4.0".parse().unwrap(),
                    prefix_len: 24,
                },
                via: Some("10.244.4.0".parse().unwrap()),
                metric: 0,
                flags: 0,
            },
            ControllerRoute {
                target: AddressPrefix {
                    address: "192.168.50.0".parse().unwrap(),
                    prefix_len: 24,
                },
                via: Some("10.244.4.1".parse().unwrap()),
                metric: 0,
                flags: 0,
            },
            ControllerRoute {
                target: AddressPrefix {
                    address: "0.0.0.0".parse().unwrap(),
                    prefix_len: 0,
                },
                via: Some("10.244.4.0".parse().unwrap()),
                metric: 0,
                flags: 0,
            },
            ControllerRoute {
                target: AddressPrefix {
                    address: "10.244.0.0".parse().unwrap(),
                    prefix_len: 16,
                },
                via: Some("10.244.4.0".parse().unwrap()),
                metric: 0,
                flags: 0,
            },
        ];
        let managed: BTreeSet<IpNet> = ["10.244.4.0/16".parse().unwrap()].into_iter().collect();
        let addresses = ["10.244.4.0".parse().unwrap()];
        let policy = NetworkPolicy::default();
        let table = ManagedTable::custom(250).unwrap();

        assert!(local_gateway_subnets(&config, &policy, &managed, &[]).is_empty());
        let local_subnets = local_gateway_subnets(&config, &policy, &managed, &addresses);
        assert_eq!(
            local_subnets,
            ["10.10.4.0/24".parse().unwrap()].into_iter().collect()
        );

        let installed = desired_routes(&config, &policy, &managed, &addresses, 7, true, table);
        assert!(
            installed
                .iter()
                .any(|(r, _)| r.destination() == "192.168.50.0".parse::<IpAddr>().unwrap())
        );
        assert!(
            !installed
                .iter()
                .any(|(r, _)| r.destination() == "10.10.4.0".parse::<IpAddr>().unwrap())
        );
        assert!(
            !installed
                .iter()
                .any(|(r, _)| r.destination() == "0.0.0.0".parse::<IpAddr>().unwrap())
        );
    }

    fn full_uid_space_mapped() -> bool {
        let Ok(contents) = std::fs::read_to_string("/proc/self/uid_map") else {
            return false;
        };
        contents.lines().any(|line| {
            let mut fields = line.split_whitespace();
            let (Some(ns_start), Some(_host_start), Some(len), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return false;
            };
            ns_start.parse::<u64>().ok() == Some(0)
                && len
                    .parse::<u64>()
                    .is_ok_and(|count| count >= u64::from(u32::MAX))
        })
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_policy_rules_reconcile_uid_ranges() {
        let table = ManagedTable::custom(249).unwrap();
        let priority = ManagedRulePriority::new(9501).unwrap();
        let read_ranges = || async {
            let mut ranges: Vec<(u8, Option<(u32, u32)>)> = netlink::dump_rules()
                .await
                .unwrap()
                .into_iter()
                .filter(|rule| {
                    rule.header.table == 249
                        && rule.attributes.contains(&RuleAttribute::Priority(9501))
                })
                .map(|rule| {
                    let uid = rule.attributes.iter().find_map(|attr| match attr {
                        RuleAttribute::UidRange(range) => Some((range.start, range.end)),
                        _ => None,
                    });
                    (u8::from(rule.header.family), uid)
                })
                .collect();
            ranges.sort();
            ranges
        };

        let mut rules = PolicyRules::install(table, priority).await.unwrap();
        assert_eq!(
            read_ranges().await,
            vec![
                (u8::from(AddressFamily::Inet), None),
                (u8::from(AddressFamily::Inet6), None),
            ]
        );

        let count = rules
            .reconcile(PolicyRuleTarget::UidRanges(vec![(0, 0)]))
            .await
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            read_ranges().await,
            vec![
                (u8::from(AddressFamily::Inet), Some((0, 0))),
                (u8::from(AddressFamily::Inet6), Some((0, 0))),
            ]
        );

        if full_uid_space_mapped() {
            let count = rules
                .reconcile(PolicyRuleTarget::UidRanges(vec![
                    (10200, 10202),
                    (10315, 10315),
                ]))
                .await
                .unwrap();
            assert_eq!(count, 4);
            assert_eq!(
                read_ranges().await,
                vec![
                    (u8::from(AddressFamily::Inet), Some((10200, 10202))),
                    (u8::from(AddressFamily::Inet), Some((10315, 10315))),
                    (u8::from(AddressFamily::Inet6), Some((10200, 10202))),
                    (u8::from(AddressFamily::Inet6), Some((10315, 10315))),
                ]
            );

            let count = rules
                .reconcile(PolicyRuleTarget::UidRanges(vec![
                    (0, 10199),
                    (10201, u32::MAX - 1),
                ]))
                .await
                .unwrap();
            assert_eq!(count, 4);
            assert_eq!(
                read_ranges().await,
                vec![
                    (u8::from(AddressFamily::Inet), Some((0, 10199))),
                    (u8::from(AddressFamily::Inet), Some((10201, u32::MAX - 1))),
                    (u8::from(AddressFamily::Inet6), Some((0, 10199))),
                    (u8::from(AddressFamily::Inet6), Some((10201, u32::MAX - 1))),
                ]
            );
        }

        assert_eq!(
            rules
                .reconcile(PolicyRuleTarget::UidRanges(Vec::new()))
                .await
                .unwrap(),
            0
        );
        assert!(read_ranges().await.is_empty());

        assert_eq!(rules.reconcile(PolicyRuleTarget::All).await.unwrap(), 2);
        assert_eq!(
            read_ranges().await,
            vec![
                (u8::from(AddressFamily::Inet), None),
                (u8::from(AddressFamily::Inet6), None),
            ]
        );

        rules.remove().await;
        assert!(read_ranges().await.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_policy_rules_reconcile_source_return_routes() {
        let table = ManagedTable::custom(249).unwrap();
        let priority = ManagedRulePriority::new(9501).unwrap();
        type ObservedRule = (u32, u8, u8, Option<IpAddr>, Option<(u32, u32)>);
        let read_rules = || async {
            let mut entries: Vec<ObservedRule> = netlink::dump_rules()
                .await
                .unwrap()
                .into_iter()
                .filter(|rule| {
                    rule.header.table == 249
                        && (rule.attributes.contains(&RuleAttribute::Priority(9501))
                            || rule.attributes.contains(&RuleAttribute::Priority(9500)))
                })
                .map(|rule| {
                    let prio = rule
                        .attributes
                        .iter()
                        .find_map(|attr| match attr {
                            RuleAttribute::Priority(p) => Some(*p),
                            _ => None,
                        })
                        .unwrap();
                    let src = rule.attributes.iter().find_map(|attr| match attr {
                        RuleAttribute::Source(ip) => Some(*ip),
                        _ => None,
                    });
                    let uid = rule.attributes.iter().find_map(|attr| match attr {
                        RuleAttribute::UidRange(range) => Some((range.start, range.end)),
                        _ => None,
                    });
                    (
                        prio,
                        u8::from(rule.header.family),
                        rule.header.src_len,
                        src,
                        uid,
                    )
                })
                .collect();
            entries.sort();
            entries
        };

        let v4_a: IpAddr = "10.244.4.55".parse().unwrap();
        let v6_a: IpAddr = "fd18:1234::55".parse().unwrap();
        let v4_b: IpAddr = "172.28.0.55".parse().unwrap();
        let v4_c: IpAddr = "172.28.0.88".parse().unwrap();

        let initial_sources = BTreeSet::from([v4_a, v6_a]);
        let (mut rules, count) = PolicyRules::install_with_target(
            table,
            priority,
            PolicyRuleTarget::UidRanges(Vec::new()),
            &initial_sources,
        )
        .await
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            read_rules().await,
            vec![
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_a), None),
                (9500, u8::from(AddressFamily::Inet6), 128, Some(v6_a), None),
            ]
        );

        let two_net = BTreeSet::from([v4_a, v6_a, v4_b]);
        assert_eq!(
            rules
                .reconcile_with_sources(&PolicyRuleTarget::UidRanges(Vec::new()), &two_net)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            read_rules().await,
            vec![
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_a), None),
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_b), None),
                (9500, u8::from(AddressFamily::Inet6), 128, Some(v6_a), None),
            ]
        );

        let replaced = BTreeSet::from([v4_a, v6_a, v4_c]);
        assert_eq!(
            rules
                .reconcile_with_sources(&PolicyRuleTarget::UidRanges(vec![(0, 0)]), &replaced)
                .await
                .unwrap(),
            5
        );
        assert_eq!(
            read_rules().await,
            vec![
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_a), None),
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_c), None),
                (9500, u8::from(AddressFamily::Inet6), 128, Some(v6_a), None),
                (9501, u8::from(AddressFamily::Inet), 0, None, Some((0, 0))),
                (9501, u8::from(AddressFamily::Inet6), 0, None, Some((0, 0))),
            ]
        );

        assert_eq!(
            rules
                .reconcile_with_sources(&PolicyRuleTarget::All, &initial_sources)
                .await
                .unwrap(),
            4
        );
        assert_eq!(
            read_rules().await,
            vec![
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_a), None),
                (9500, u8::from(AddressFamily::Inet6), 128, Some(v6_a), None),
                (9501, u8::from(AddressFamily::Inet), 0, None, None),
                (9501, u8::from(AddressFamily::Inet6), 0, None, None),
            ]
        );

        // Switching All -> UidRanges must not cross-delete the companion Source rules.
        assert_eq!(
            rules
                .reconcile_with_sources(
                    &PolicyRuleTarget::UidRanges(vec![(0, 0)]),
                    &initial_sources,
                )
                .await
                .unwrap(),
            4
        );
        assert_eq!(
            read_rules().await,
            vec![
                (9500, u8::from(AddressFamily::Inet), 32, Some(v4_a), None),
                (9500, u8::from(AddressFamily::Inet6), 128, Some(v6_a), None),
                (9501, u8::from(AddressFamily::Inet), 0, None, Some((0, 0))),
                (9501, u8::from(AddressFamily::Inet6), 0, None, Some((0, 0))),
            ]
        );

        rules.remove().await;
        assert!(read_rules().await.is_empty());
    }

    #[tokio::test]
    async fn shutdown_reports_owned_policy_rule_cleanup_failure() {
        let mut rules = PolicyRules {
            table: ManagedTable::custom(249).unwrap(),
            priority: ManagedRulePriority::new(9501).unwrap(),
            installed: BTreeSet::new(),
            ipv6_supported: false,
        };
        rules
            .reconcile_all_with(
                &PolicyRuleTarget::UidRanges(vec![(1000, 1000), (1002, 1002)]),
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_, _| async { Ok(()) },
            )
            .await
            .unwrap();
        let mut attempts = 0;
        let error = rules
            .remove_checked_with(|message, create| {
                assert!(!create && matches!(message, RouteNetlinkMessage::DelRule(_)));
                attempts += 1;
                let attempt = attempts;
                async move {
                    if attempt == 1 {
                        Ok(())
                    } else {
                        Err(std::io::Error::from_raw_os_error(libc::EPERM))
                    }
                }
            })
            .await
            .unwrap_err();
        assert_eq!(attempts, 4, "both attempted, only failed retried twice");
        assert!(error.to_string().contains("1 owned policy rules remain"));
    }

    #[tokio::test]
    async fn reconcile_all_fails_when_deleting_obsolete_rules_fails() {
        let table = ManagedTable::custom(249).unwrap();
        let priority = ManagedRulePriority::new(9501).unwrap();
        let mut rules = PolicyRules {
            table,
            priority,
            installed: BTreeSet::new(),
            ipv6_supported: false,
        };
        rules
            .reconcile_all_with(
                &PolicyRuleTarget::All,
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_, _| async { Ok(()) },
            )
            .await
            .unwrap();
        assert_eq!(rules.installed_count(), 1);

        // Switching All -> UidRanges when DelRule(All) fails with EPERM must abort before adding UidRange.
        let mut saw_new_rule = false;
        let err = rules
            .reconcile_all_with(
                &PolicyRuleTarget::UidRanges(vec![(1000, 1000)]),
                &BTreeSet::new(),
                &BTreeSet::new(),
                |msg, _| {
                    let is_new = matches!(msg, RouteNetlinkMessage::NewRule(_));
                    if is_new {
                        saw_new_rule = true;
                    }
                    async move {
                        if is_new {
                            Ok(())
                        } else {
                            Err(std::io::Error::from_raw_os_error(libc::EPERM))
                        }
                    }
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert!(!saw_new_rule);
        assert_eq!(rules.installed_count(), 1);

        // Retry after EPERM clears succeeds cleanly.
        assert_eq!(
            rules
                .reconcile_all_with(
                    &PolicyRuleTarget::UidRanges(vec![(1000, 1000), (1001, 1001)]),
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    |_, _| async { Ok(()) },
                )
                .await
                .unwrap(),
            2
        );
        assert_eq!(rules.installed_count(), 2);

        // Removing two UidRanges when one DelRule fails still attempts the other, returns Err,
        // and retains the failed rule in `installed`.
        let mut delete_attempts = 0usize;
        let err = rules
            .reconcile_all_with(
                &PolicyRuleTarget::UidRanges(Vec::new()),
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_, _| {
                    delete_attempts += 1;
                    let attempt = delete_attempts;
                    async move {
                        if attempt == 1 {
                            Err(std::io::Error::from_raw_os_error(libc::EIO))
                        } else {
                            Ok(())
                        }
                    }
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
        assert_eq!(delete_attempts, 2);
        assert_eq!(rules.installed_count(), 1);

        // ENOENT on DelRule is treated as already deleted and clears `installed`.
        assert_eq!(
            rules
                .reconcile_all_with(
                    &PolicyRuleTarget::UidRanges(Vec::new()),
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    |_, _| async { Err(std::io::Error::from_raw_os_error(libc::ENOENT)) },
                )
                .await
                .unwrap(),
            0
        );
        assert_eq!(rules.installed_count(), 0);
    }
    #[tokio::test]
    async fn failed_policy_rollback_is_retried() {
        let mut rules = PolicyRules {
            table: ManagedTable::custom(249).unwrap(),
            priority: ManagedRulePriority::new(9501).unwrap(),
            installed: BTreeSet::new(),
            ipv6_supported: false,
        };
        let mut attempts = Vec::new();
        let error = rules
            .reconcile_all_with(
                &PolicyRuleTarget::UidRanges(vec![(1000, 1000), (1002, 1002)]),
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_, add| {
                    attempts.push(add);
                    let n = attempts.len();
                    async move {
                        match n {
                            1 => Ok(()),
                            2 => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
                            _ => Err(std::io::Error::from_raw_os_error(libc::EIO)),
                        }
                    }
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(attempts, [true, true, false]);
        let mut retry = Vec::new();
        rules
            .reconcile_all_with(
                &PolicyRuleTarget::UidRanges(Vec::new()),
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_, add| {
                    retry.push(add);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert_eq!(
            retry,
            [false],
            "retry must remove the first rule whose rollback failed"
        );
    }
}
