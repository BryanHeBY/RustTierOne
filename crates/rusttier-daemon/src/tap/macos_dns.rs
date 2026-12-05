//! Publish and retire one session-owned split DNS service key per authorized utun.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::propertylist::{CFPropertyList, CFPropertyListSubClass};
use core_foundation::string::CFString;
use ipnet::IpNet;
use rusttier::{ManagedDns, NodeId};
use rusttier_macos::InterfaceState;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

const RETRY: Duration = Duration::from_secs(5);
const ENTITIES: [&str; 3] = ["IPv4", "IPv6", "DNS"];

#[derive(Clone, PartialEq, Eq)]
struct Spec {
    interface: String,
    addresses: Vec<IpNet>,
    dns: ManagedDns,
}

type Desired = Arc<Mutex<BTreeMap<u64, Spec>>>;

#[derive(Clone)]
pub(super) struct Resolver {
    desired: Desired,
    changed: mpsc::SyncSender<()>,
}

impl Resolver {
    pub(super) fn start(node: NodeId) -> io::Result<Self> {
        let desired = Desired::default();
        let (changed, updates) = mpsc::sync_channel(1);
        let configurations = desired.clone();
        let namespace = format!(
            "State:/Network/Service/RustTier-{node}-{}",
            std::process::id()
        );
        std::thread::Builder::new()
            .name("rusttier-macos-dns".into())
            .spawn(move || {
                reconcile(&namespace, configurations, updates);
            })?;
        Ok(Self { desired, changed })
    }

    pub(super) fn rule(&self, network: u64) -> Rule {
        Rule {
            network,
            resolver: self.clone(),
        }
    }
}

pub(super) struct Rule {
    network: u64,
    resolver: Resolver,
}

impl Rule {
    pub(super) fn sync(&self, desired: Option<(&InterfaceState, &ManagedDns)>) {
        let spec = desired.and_then(|(interface, dns)| {
            let mut dns = dns.normalized_split_dns()?;
            dns.servers.retain(|server| {
                interface
                    .addresses
                    .iter()
                    .any(|prefix| prefix.contains(server))
                    || interface
                        .routes
                        .iter()
                        .any(|route| route.target.contains(server))
            });
            (!dns.servers.is_empty()).then(|| Spec {
                interface: interface.name.clone(),
                addresses: interface.addresses.clone(),
                dns,
            })
        });
        let mut current = self.resolver.desired.lock().unwrap();
        if current.get(&self.network) == spec.as_ref() {
            return;
        }
        if let Some(spec) = spec {
            current.insert(self.network, spec);
        } else {
            current.remove(&self.network);
        }
        let _ = self.resolver.changed.try_send(());
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        self.sync(None);
    }
}

struct InstalledDns {
    store: SCDynamicStore,
    spec: Spec,
    records: [Option<CFPropertyList>; 3],
}

impl InstalledDns {
    fn sync(&self, service: &str) -> bool {
        for (entity, expected) in ENTITIES.into_iter().zip(&self.records) {
            let key = format!("{service}/{entity}");
            if self.store.get(key.as_str()).as_ref() == expected.as_ref() {
                continue;
            }
            let complete = match expected {
                Some(expected) => self.store.set_raw(key.as_str(), expected),
                None => self.store.remove(key.as_str()),
            };
            if !complete {
                return false;
            }
        }
        true
    }
}

fn reconcile(namespace: &str, desired: Desired, updates: mpsc::Receiver<()>) {
    let mut installed = BTreeMap::<u64, InstalledDns>::new();
    let mut warned = false;
    loop {
        match updates.recv_timeout(RETRY) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        let snapshot = desired.lock().unwrap().clone();
        installed.retain(|network, _| snapshot.contains_key(network));
        let mut success = true;
        for (network, spec) in snapshot {
            let service = base(namespace, network);
            if let Some(session) = sync_network(installed.remove(&network), &service, spec) {
                installed.insert(network, session);
            } else {
                success = false;
            }
        }
        if !success && !warned {
            eprintln!("rusttier-one could not update macOS split DNS");
        }
        warned = !success;
    }
}

fn sync_network(previous: Option<InstalledDns>, service: &str, spec: Spec) -> Option<InstalledDns> {
    let session = match previous {
        Some(previous) if previous.spec == spec => previous,
        previous => InstalledDns {
            store: match previous {
                Some(previous) => previous.store,
                None => SCDynamicStoreBuilder::new("RustTierOne")
                    .session_keys(true)
                    .build()?,
            },
            records: records(&spec),
            spec,
        },
    };
    // A failed write retires only this service's keys and the next pass retries.
    session.sync(service).then_some(session)
}

fn base(namespace: &str, network: u64) -> String {
    format!("{namespace}-{network:016x}")
}

fn records(spec: &Spec) -> [Option<CFPropertyList>; 3] {
    let link = |ipv4| {
        let addresses: Vec<_> = spec
            .addresses
            .iter()
            .filter(|address| address.addr().is_ipv4() == ipv4)
            .collect();
        if addresses.is_empty() {
            return None;
        }
        let mut pairs = vec![
            (
                CFString::new("InterfaceName"),
                CFString::new(&spec.interface).into_CFType(),
            ),
            (
                CFString::new("Addresses"),
                strings(addresses.iter().map(|address| address.addr().to_string())),
            ),
        ];
        pairs.push(if ipv4 {
            (
                CFString::new("SubnetMasks"),
                strings(
                    addresses
                        .iter()
                        .map(|address| address.netmask().to_string()),
                ),
            )
        } else {
            let lengths: Vec<_> = addresses
                .iter()
                .map(|address| CFNumber::from(i32::from(address.prefix_len())))
                .collect();
            (
                CFString::new("PrefixLength"),
                CFArray::from_CFTypes(&lengths).into_CFType(),
            )
        });
        Some(
            CFDictionary::from_CFType_pairs(&pairs)
                .into_untyped()
                .into_CFPropertyList(),
        )
    };
    let dns = CFDictionary::from_CFType_pairs(&[
        (
            CFString::new("ServerAddresses"),
            strings(spec.dns.servers.iter().map(ToString::to_string)),
        ),
        (
            CFString::new("SupplementalMatchDomains"),
            strings([spec.dns.domain.clone()]),
        ),
        (
            CFString::new("SupplementalMatchDomainsNoSearch"),
            CFNumber::from(1i32).into_CFType(),
        ),
    ])
    .into_untyped()
    .into_CFPropertyList();
    [link(true), link(false), Some(dns)]
}

fn strings(values: impl IntoIterator<Item = String>) -> CFType {
    let strings: Vec<_> = values
        .into_iter()
        .map(|value| CFString::new(&value))
        .collect();
    CFArray::from_CFTypes(&strings).into_CFType()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    #[ignore = "requires administrator access to the macOS dynamic store"]
    fn session_owned_split_dns_updates_and_withdraws() {
        let id = rusttier::Identity::generate(None).unwrap().address();
        let resolver = Resolver::start(id).unwrap();
        let rule = resolver.rule(42);
        let name = format!(
            "State:/Network/Service/RustTier-{id}-{}-{:016x}/DNS",
            std::process::id(),
            42
        );
        let observed = SCDynamicStoreBuilder::new("RustTierOne DNS test")
            .build()
            .unwrap();
        let interface = InterfaceState {
            name: "lo0".into(),
            index: getifaddrs::if_nametoindex("lo0").unwrap(),
            addresses: vec!["192.0.2.1/24".parse().unwrap()],
            routes: Vec::new(),
        };
        let dns = ManagedDns {
            domain: "rusttier-fixture.test".into(),
            servers: vec!["192.0.2.53".parse().unwrap()],
        };
        let wait = |present: bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while observed.get(name.as_str()).is_some() != present {
                assert!(
                    Instant::now() < deadline,
                    "unexpected dynamic DNS key state: {name}"
                );
                std::thread::sleep(Duration::from_millis(30));
            }
        };
        rule.sync(Some((&interface, &dns)));
        wait(true);
        let published = observed
            .get(name.as_str())
            .unwrap()
            .downcast_into::<CFDictionary>()
            .unwrap();
        let key = CFString::new("SupplementalMatchDomainsNoSearch");
        let value = published.get(key.as_CFTypeRef());
        // SAFETY: The dynamic store dictionary is retained and holds a CF property-list value.
        let value = unsafe { CFType::wrap_under_get_rule(*value) };
        assert_eq!(value.downcast::<CFNumber>().unwrap().to_i32(), Some(1));
        rule.sync(None);
        wait(false);
        rule.sync(Some((&interface, &dns)));
        wait(true);
        drop(rule);
        drop(resolver);
        wait(false);
    }
}
