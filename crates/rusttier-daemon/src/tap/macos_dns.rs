//! Publish and retire one session-owned split DNS service key per authorized utun.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use ipnet::IpNet;
use rusttier::{ManagedDns, NodeId};
use rusttier_macos::InterfaceState;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

const RETRY: Duration = Duration::from_secs(5);
const ENTITIES: [&str; 3] = ["DNS", "IPv4", "IPv6"];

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

fn reconcile(namespace: &str, desired: Desired, updates: mpsc::Receiver<()>) {
    let mut store = None;
    let mut applied = BTreeMap::<u64, Spec>::new();
    let mut warned = false;
    loop {
        match updates.recv_timeout(RETRY) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        let snapshot = desired.lock().unwrap().clone();
        if snapshot.is_empty() && applied.is_empty() {
            continue;
        }
        if store.is_none() {
            store = SCDynamicStoreBuilder::new("RustTierOne")
                .session_keys(true)
                .build();
        }
        let Some(session) = &store else { continue };
        applied.retain(|network, _| {
            snapshot.contains_key(network) || !retire(session, &base(namespace, *network))
        });
        let mut success = applied.keys().all(|network| snapshot.contains_key(network));
        for (network, spec) in snapshot {
            let service = base(namespace, network);
            if applied.get(&network) == Some(&spec)
                && session.get(format!("{service}/DNS").as_str()).is_some()
            {
                continue;
            }
            let updated = publish(session, &service, &spec);
            success &= updated;
            if updated {
                applied.insert(network, spec);
            } else {
                // A partial write must not leave the previous resolver in place.
                retire(session, &service);
                applied.remove(&network);
            }
        }
        if !success && !warned {
            eprintln!("rusttier-one could not update macOS split DNS");
        }
        warned = !success;
        if !success {
            store = None;
            applied.clear();
        }
    }
}

fn base(namespace: &str, network: u64) -> String {
    format!("{namespace}-{network:016x}")
}

fn retire(store: &SCDynamicStore, service: &str) -> bool {
    let mut success = true;
    for entity in ENTITIES {
        let key = format!("{service}/{entity}");
        success &= store.get(key.as_str()).is_none() || store.remove(key.as_str());
    }
    success
}

fn publish(store: &SCDynamicStore, service: &str, spec: &Spec) -> bool {
    for (ipv4, entity) in [(true, "IPv4"), (false, "IPv6")] {
        let key = format!("{service}/{entity}");
        let addresses: Vec<_> = spec
            .addresses
            .iter()
            .filter(|address| address.addr().is_ipv4() == ipv4)
            .collect();
        if addresses.is_empty() {
            if store.get(key.as_str()).is_some() && !store.remove(key.as_str()) {
                return false;
            }
            continue;
        }
        let ip_addresses = strings(addresses.iter().map(|address| address.addr().to_string()));
        let mut pairs = vec![
            (
                CFString::new("InterfaceName"),
                CFString::new(&spec.interface).into_CFType(),
            ),
            (CFString::new("Addresses"), ip_addresses),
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
        if !store.set(
            key.as_str(),
            CFDictionary::from_CFType_pairs(&pairs).into_untyped(),
        ) {
            return false;
        }
    }
    let data = CFDictionary::from_CFType_pairs(&[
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
            CFBoolean::true_value().into_CFType(),
        ),
    ])
    .into_untyped();
    store.set(format!("{service}/DNS").as_str(), data)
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
        rule.sync(None);
        wait(false);
        rule.sync(Some((&interface, &dns)));
        wait(true);
        drop(rule);
        drop(resolver);
        wait(false);
    }
}
