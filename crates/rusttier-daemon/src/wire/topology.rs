//! Analyze Linux and Android policy routing tables to identify active default underlays.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{RouteAttribute, RouteMessage, RouteType};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};

const RT_TABLE_DEFAULT: u32 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum AddressFamilyKey {
    Ipv4,
    Ipv6,
}

impl AddressFamilyKey {
    pub(crate) fn from_is_ipv4(ipv4: bool) -> Self {
        if ipv4 { Self::Ipv4 } else { Self::Ipv6 }
    }

    fn from_netlink(family: AddressFamily) -> Option<Self> {
        match family {
            AddressFamily::Inet => Some(Self::Ipv4),
            AddressFamily::Inet6 => Some(Self::Ipv6),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RoutingTopology {
    preferred_ifaces: BTreeMap<AddressFamilyKey, BTreeSet<u32>>,
    routed_ifaces: BTreeMap<AddressFamilyKey, BTreeSet<u32>>,
    has_policy_default_table: bool,
}

impl RoutingTopology {
    pub(crate) fn has_policy_default_table(&self) -> bool {
        self.has_policy_default_table
    }

    pub(crate) fn has_default_route(&self, family: AddressFamilyKey, index: u32) -> bool {
        self.routed_ifaces
            .get(&family)
            .is_some_and(|ifaces| ifaces.contains(&index))
    }

    pub(crate) fn preferred_ifaces(&self, family: AddressFamilyKey) -> Option<&BTreeSet<u32>> {
        self.preferred_ifaces
            .get(&family)
            .filter(|ifaces| !ifaces.is_empty())
    }

    pub(crate) fn is_preferred(&self, family: AddressFamilyKey, index: u32) -> bool {
        self.preferred_ifaces(family)
            .is_some_and(|ifaces| ifaces.contains(&index))
    }
}

pub(crate) fn is_cellular_interface(name: &str) -> bool {
    ["rmnet", "v4-rmnet", "ccmni", "v4-ccmni", "wwan"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

pub(crate) async fn read_routing_topology(
    ignored_tables: &BTreeSet<u32>,
    ignored_ifaces: &BTreeSet<u32>,
) -> io::Result<RoutingTopology> {
    let (routes, rules) = tokio::try_join!(
        rusttier_linux::netlink::dump_routes(),
        rusttier_linux::netlink::dump_rules(),
    )?;
    Ok(analyze_routing(
        &routes,
        &rules,
        ignored_tables,
        ignored_ifaces,
    ))
}

pub(crate) fn analyze_routing(
    routes: &[RouteMessage],
    rules: &[RuleMessage],
    ignored_tables: &BTreeSet<u32>,
    ignored_ifaces: &BTreeSet<u32>,
) -> RoutingTopology {
    let mut by_table: BTreeMap<(AddressFamilyKey, u32), BTreeSet<u32>> = BTreeMap::new();
    let mut routed_ifaces: BTreeMap<AddressFamilyKey, BTreeSet<u32>> = BTreeMap::new();

    for route in routes {
        if route.header.kind != RouteType::Unicast || route.header.destination_prefix_length != 0 {
            continue;
        }
        let Some(family) = AddressFamilyKey::from_netlink(route.header.address_family) else {
            continue;
        };
        let table = route_table(route);
        if table == 0 || table == RT_TABLE_LOCAL || ignored_tables.contains(&table) {
            continue;
        }
        let Some(index) = route.attributes.iter().find_map(|attr| match attr {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        }) else {
            continue;
        };
        if index == 0 || ignored_ifaces.contains(&index) {
            continue;
        }
        by_table.entry((family, table)).or_default().insert(index);
        routed_ifaces.entry(family).or_default().insert(index);
    }

    let mut default_rules: BTreeMap<AddressFamilyKey, Vec<(u32, u32)>> = BTreeMap::new();
    for rule in rules {
        if rule.header.action != RuleAction::ToTable {
            continue;
        }
        let Some(family) = AddressFamilyKey::from_netlink(rule.header.family) else {
            continue;
        };
        if !is_unmarked_default_rule(rule) {
            continue;
        }
        let table = rule_table(rule);
        if table == 0
            || table == RT_TABLE_LOCAL
            || table == RT_TABLE_DEFAULT
            || ignored_tables.contains(&table)
        {
            continue;
        }
        let priority = rule.attributes.iter().find_map(|attr| match attr {
            RuleAttribute::Priority(priority) => Some(*priority),
            _ => None,
        });
        default_rules
            .entry(family)
            .or_default()
            .push((priority.unwrap_or(0), table));
    }

    let mut preferred_ifaces: BTreeMap<AddressFamilyKey, BTreeSet<u32>> = BTreeMap::new();
    let mut has_policy_default_table = false;
    for family in [AddressFamilyKey::Ipv4, AddressFamilyKey::Ipv6] {
        let mut selected = None;
        if let Some(entries) = default_rules.get_mut(&family) {
            entries.sort_by_key(|&(priority, table)| (priority, table));
            for (_, table) in entries {
                if let Some(ifaces) = by_table.get(&(family, *table))
                    && !ifaces.is_empty()
                {
                    selected = Some((*table, ifaces.clone()));
                    break;
                }
            }
        }
        match selected {
            Some((table, ifaces)) => {
                if table != RT_TABLE_MAIN {
                    has_policy_default_table = true;
                }
                preferred_ifaces.insert(family, ifaces);
            }
            None => {
                if let Some(ifaces) = by_table.get(&(family, RT_TABLE_MAIN))
                    && !ifaces.is_empty()
                {
                    preferred_ifaces.insert(family, ifaces.clone());
                }
            }
        }
    }

    RoutingTopology {
        preferred_ifaces,
        routed_ifaces,
        has_policy_default_table,
    }
}

fn route_table(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(route.header.table))
}

fn rule_table(rule: &RuleMessage) -> u32 {
    rule.attributes
        .iter()
        .find_map(|attr| match attr {
            RuleAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(rule.header.table))
}

fn is_unmarked_default_rule(rule: &RuleMessage) -> bool {
    if rule.header.src_len != 0
        || rule.header.dst_len != 0
        || rule.header.flags.contains(RuleFlags::Invert)
    {
        return false;
    }
    let mut fwmark = 0u32;
    for attr in &rule.attributes {
        match attr {
            RuleAttribute::Destination(_)
            | RuleAttribute::Source(_)
            | RuleAttribute::Oifname(_)
            | RuleAttribute::UidRange(_)
            | RuleAttribute::IpProtocol(_)
            | RuleAttribute::SourcePortRange(_)
            | RuleAttribute::DestinationPortRange(_) => return false,
            RuleAttribute::SuppressPrefixLen(prefix) if *prefix != u32::MAX => return false,
            RuleAttribute::Iifname(name) if name != "lo" => return false,
            RuleAttribute::FwMark(mark) => fwmark = *mark,
            _ => {}
        }
    }
    fwmark == 0
}

#[cfg(test)]
mod tests {
    use netlink_packet_route::rule::RuleUidRange;

    use super::*;

    fn default_route(family: AddressFamily, table: u32, oif: u32) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header.address_family = family;
        msg.header.kind = RouteType::Unicast;
        msg.header.destination_prefix_length = 0;
        msg.header.table = u8::try_from(table).unwrap_or(0);
        msg.attributes.push(RouteAttribute::Table(table));
        msg.attributes.push(RouteAttribute::Oif(oif));
        msg
    }

    fn policy_rule(
        family: AddressFamily,
        priority: u32,
        table: u32,
        attrs: Vec<RuleAttribute>,
    ) -> RuleMessage {
        let mut msg = RuleMessage::default();
        msg.header.family = family;
        msg.header.action = RuleAction::ToTable;
        msg.header.table = u8::try_from(table).unwrap_or(0);
        msg.attributes.push(RuleAttribute::Priority(priority));
        msg.attributes.push(RuleAttribute::Table(table));
        msg.attributes.extend(attrs);
        msg
    }

    #[test]
    fn android_netd_rules_distinguish_default_wifi_cellular_and_ims() {
        const WIFI_TABLE: u32 = 1020;
        const CELL_TABLE: u32 = 1008;
        const IMS_TABLE: u32 = 1012;
        const WIFI_OIF: u32 = 10;
        const CELL_OIF: u32 = 11;
        const CLAT_OIF: u32 = 12;
        const IMS_OIF: u32 = 13;
        const RT_TAP_TABLE: u32 = 250;
        const RT_TAP_OIF: u32 = 99;

        let routes = vec![
            default_route(AddressFamily::Inet, WIFI_TABLE, WIFI_OIF),
            default_route(AddressFamily::Inet6, WIFI_TABLE, WIFI_OIF),
            default_route(AddressFamily::Inet, CELL_TABLE, CLAT_OIF),
            default_route(AddressFamily::Inet6, CELL_TABLE, CELL_OIF),
            default_route(AddressFamily::Inet6, IMS_TABLE, IMS_OIF),
            default_route(AddressFamily::Inet, RT_TAP_TABLE, RT_TAP_OIF),
        ];
        let rules = vec![
            // Daemon's own custom table must be ignored.
            policy_rule(AddressFamily::Inet, 9500, RT_TAP_TABLE, vec![]),
            // IMS explicit fwmark rule must not become system default.
            policy_rule(
                AddressFamily::Inet6,
                13000,
                IMS_TABLE,
                vec![RuleAttribute::FwMark(0x10064)],
            ),
            // Output-interface and UID-scoped rules must not become system default.
            policy_rule(
                AddressFamily::Inet,
                15000,
                CELL_TABLE,
                vec![RuleAttribute::Oifname("v4-rmnet_data0".into())],
            ),
            policy_rule(
                AddressFamily::Inet,
                16000,
                CELL_TABLE,
                vec![RuleAttribute::UidRange(RuleUidRange {
                    start: 10000,
                    end: 10010,
                })],
            ),
            // Android netd unmarked default rule points to Wi-Fi table.
            policy_rule(AddressFamily::Inet, 22000, WIFI_TABLE, vec![]),
            policy_rule(AddressFamily::Inet6, 22000, WIFI_TABLE, vec![]),
        ];
        let ignored_tables = BTreeSet::from([RT_TAP_TABLE]);
        let ignored_ifaces = BTreeSet::from([RT_TAP_OIF]);
        let wifi = analyze_routing(&routes, &rules, &ignored_tables, &ignored_ifaces);
        assert!(wifi.has_policy_default_table());
        assert!(wifi.is_preferred(AddressFamilyKey::Ipv4, WIFI_OIF));
        assert!(wifi.is_preferred(AddressFamilyKey::Ipv6, WIFI_OIF));
        assert!(!wifi.is_preferred(AddressFamilyKey::Ipv4, CLAT_OIF));
        assert!(!wifi.is_preferred(AddressFamilyKey::Ipv6, CELL_OIF));
        assert!(!wifi.is_preferred(AddressFamilyKey::Ipv6, IMS_OIF));
        assert!(wifi.has_default_route(AddressFamilyKey::Ipv4, CLAT_OIF));
        assert!(wifi.has_default_route(AddressFamilyKey::Ipv6, CELL_OIF));
        assert!(!wifi.has_default_route(AddressFamilyKey::Ipv4, RT_TAP_OIF));

        // Switch default policy rule to cellular + CLAT while Wi-Fi remains UP.
        let mut cell_rules = rules;
        cell_rules[4] = policy_rule(AddressFamily::Inet, 22000, CELL_TABLE, vec![]);
        cell_rules[5] = policy_rule(AddressFamily::Inet6, 22000, CELL_TABLE, vec![]);
        let cell = analyze_routing(&routes, &cell_rules, &ignored_tables, &ignored_ifaces);
        assert!(cell.has_policy_default_table());
        assert!(cell.is_preferred(AddressFamilyKey::Ipv4, CLAT_OIF));
        assert!(cell.is_preferred(AddressFamilyKey::Ipv6, CELL_OIF));
        assert!(!cell.is_preferred(AddressFamilyKey::Ipv4, WIFI_OIF));
        assert!(!cell.is_preferred(AddressFamilyKey::Ipv6, WIFI_OIF));
    }

    #[test]
    fn falls_back_to_main_table_and_handles_airplane_mode() {
        let routes = vec![default_route(AddressFamily::Inet, RT_TABLE_MAIN, 3)];
        let plain = analyze_routing(&routes, &[], &BTreeSet::new(), &BTreeSet::new());
        assert!(!plain.has_policy_default_table());
        assert!(plain.is_preferred(AddressFamilyKey::Ipv4, 3));
        assert_eq!(plain.preferred_ifaces(AddressFamilyKey::Ipv6), None);

        let empty = analyze_routing(&[], &[], &BTreeSet::new(), &BTreeSet::new());
        assert!(!empty.has_policy_default_table());
        assert_eq!(empty.preferred_ifaces(AddressFamilyKey::Ipv4), None);
        assert_eq!(empty.preferred_ifaces(AddressFamilyKey::Ipv6), None);
    }

    #[test]
    fn classifies_cellular_interface_names() {
        for name in [
            "rmnet_data0",
            "rmnet_ipa0",
            "v4-rmnet_data0",
            "ccmni0",
            "v4-ccmni1",
            "wwan0",
        ] {
            assert!(is_cellular_interface(name), "{name}");
        }
        for name in ["wlan0", "eth0", "lo", "dummy0", "p2p0"] {
            assert!(!is_cellular_interface(name), "{name}");
        }
    }

    #[test]
    fn ignores_inverted_and_suppressed_default_rules() {
        let mut inverted = policy_rule(AddressFamily::Inet, 1000, 200, vec![]);
        inverted.header.flags = RuleFlags::Invert;
        assert!(!is_unmarked_default_rule(&inverted));

        let suppressed = policy_rule(
            AddressFamily::Inet,
            1000,
            200,
            vec![RuleAttribute::SuppressPrefixLen(0)],
        );
        assert!(!is_unmarked_default_rule(&suppressed));

        let unsuppressed = policy_rule(
            AddressFamily::Inet,
            1000,
            200,
            vec![RuleAttribute::SuppressPrefixLen(u32::MAX)],
        );
        assert!(is_unmarked_default_rule(&unsuppressed));
    }
}
