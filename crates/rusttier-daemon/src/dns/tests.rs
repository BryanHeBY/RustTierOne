//! Exercise split-DNS selection and resolver reconciliation over a private bus.

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use zbus::connection::Builder;

use super::*;

const MOCK_LINK: &str = "/org/freedesktop/resolve1/link/_17";

#[test]
fn selects_a_bounded_split_domain_and_usable_servers() {
    let mut dns = ManagedDns {
        domain: "Dev.Example.".to_owned(),
        servers: [
            "0.0.0.0",
            "::1",
            "10.6.1.53",
            "10.6.1.53",
            "fd10::53",
            "224.0.0.1",
        ]
        .into_iter()
        .map(|ip| ip.parse().unwrap())
        .collect(),
    };
    assert!(SplitDns::from_network(&dns, false).is_none());
    let split = SplitDns::from_network(&dns, true).unwrap();
    assert_eq!(split.domain, "dev.example");
    assert_eq!(
        split.servers,
        [
            "10.6.1.53".parse::<IpAddr>().unwrap(),
            "fd10::53".parse().unwrap()
        ]
    );
    dns.domain = ".".into();
    assert!(SplitDns::from_network(&dns, true).is_none());
    dns.domain = "~dev.example".into();
    assert!(SplitDns::from_network(&dns, true).is_none());
}

struct PrivateBus {
    process: Child,
    _directory: tempfile::TempDir,
    address: String,
}

impl PrivateBus {
    async fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("bus");
        let address = format!("unix:path={}", socket.display());
        let process = Command::new("dbus-daemon")
            .args([
                "--session",
                "--nofork",
                "--nopidfile",
                "--address",
                &address,
            ])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let bus = Self {
            process,
            _directory: directory,
            address,
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while !socket.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        bus
    }

    async fn resolver(&self, manager: MockResolver) -> Connection {
        Builder::address(self.address.as_str())
            .name(SERVICE)
            .serve_at(MOCK_LINK, MockLink(manager.clone()))
            .serve_at(PATH, manager)
            .build()
            .await
            .unwrap()
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[derive(Debug, PartialEq)]
enum Call {
    DefaultRoute(i32, bool),
    Domains(i32, Vec<(String, bool)>),
    Servers(i32, Vec<(i32, Vec<u8>)>),
}

#[derive(Clone, Default)]
struct MockResolver {
    calls: Arc<Mutex<Vec<Call>>>,
    fail_dns: Arc<AtomicBool>,
}

#[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
impl MockResolver {
    fn get_link(&self, index: i32) -> OwnedObjectPath {
        assert_eq!(index, 17);
        OwnedObjectPath::try_from(MOCK_LINK).unwrap()
    }

    fn set_link_default_route(&self, index: i32, default: bool) {
        self.calls
            .lock()
            .unwrap()
            .push(Call::DefaultRoute(index, default));
    }

    fn set_link_domains(&self, index: i32, domains: Vec<(String, bool)>) {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Domains(index, domains));
    }

    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, index: i32, servers: Vec<(i32, Vec<u8>)>) -> fdo::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Servers(index, servers));
        if self.fail_dns.swap(false, Ordering::Relaxed) {
            return Err(fdo::Error::Failed("injected DNS update failure".into()));
        }
        Ok(())
    }
}

struct MockLink(MockResolver);

impl MockLink {
    fn last_value<T>(&self, pick: impl FnMut(&Call) -> Option<T>) -> Option<T> {
        self.0.calls.lock().unwrap().iter().rev().find_map(pick)
    }
}

#[zbus::interface(name = "org.freedesktop.resolve1.Link")]
impl MockLink {
    #[zbus(property, name = "DNS")]
    fn dns(&self) -> DnsAddresses {
        self.last_value(|call| match call {
            Call::Servers(_, servers) => Some(servers.clone()),
            _ => None,
        })
        .unwrap_or_default()
    }

    #[zbus(property)]
    fn domains(&self) -> Vec<(String, bool)> {
        self.last_value(|call| match call {
            Call::Domains(_, domains) => Some(domains.clone()),
            _ => None,
        })
        .unwrap_or_default()
    }

    #[zbus(property)]
    fn default_route(&self) -> bool {
        self.last_value(|call| match call {
            Call::DefaultRoute(_, default) => Some(*default),
            _ => None,
        })
        .unwrap_or(true)
    }
}

#[tokio::test]
#[ignore = "requires dbus-daemon and permission to bind a private Unix socket"]
async fn resolver_configuration_is_reverted_and_restored_across_service_changes() {
    let bus = PrivateBus::start().await;
    let first = MockResolver::default();
    let service = bus.resolver(first.clone()).await;
    let mut link = ResolvedLink::new(17);
    let client = Builder::address(bus.address.as_str())
        .build()
        .await
        .unwrap();
    ensure_local_bus(&client).await.unwrap();
    link.bus = Some(client);
    link.reconcile(None).await.unwrap();
    assert!(first.calls.lock().unwrap().is_empty());

    let dns = SplitDns {
        domain: "dev.example".into(),
        servers: vec!["10.8.0.53".parse().unwrap()],
    };
    first.fail_dns.store(true, Ordering::Relaxed);
    assert!(link.reconcile(Some(dns.clone())).await.is_err());
    assert!(
        first
            .calls
            .lock()
            .unwrap()
            .ends_with(&[Call::Servers(17, vec![]), Call::Domains(17, vec![]),])
    );
    first.calls.lock().unwrap().clear();
    link.reconcile(Some(dns.clone())).await.unwrap();
    link.reconcile(Some(dns.clone())).await.unwrap();
    assert_eq!(
        *first.calls.lock().unwrap(),
        [
            Call::Domains(17, vec![("dev.example".into(), true)]),
            Call::Servers(17, vec![(libc::AF_INET, vec![10, 8, 0, 53])]),
            Call::DefaultRoute(17, false),
        ]
    );

    service.release_name(SERVICE).await.unwrap();
    let second = MockResolver::default();
    let _replacement = bus.resolver(second.clone()).await;
    let original_servers = vec![(libc::AF_INET, vec![192, 0, 2, 53])];
    let original_domains = vec![("admin.example".into(), false)];
    second.set_link_domains(17, original_domains.clone());
    second.set_link_dns(17, original_servers.clone()).unwrap();
    second
        .calls
        .lock()
        .unwrap()
        .push(Call::DefaultRoute(17, true));
    link.reconcile(Some(dns.clone())).await.unwrap();
    link.reconcile(Some(SplitDns {
        domain: "updates.example".into(),
        ..dns
    }))
    .await
    .unwrap();
    link.reconcile(None).await.unwrap();
    assert_eq!(
        &second.calls.lock().unwrap()[3..],
        [
            Call::Domains(17, vec![("dev.example".into(), true)]),
            Call::Servers(17, vec![(libc::AF_INET, vec![10, 8, 0, 53])]),
            Call::DefaultRoute(17, false),
            Call::Domains(17, vec![("updates.example".into(), true)]),
            Call::Servers(17, original_servers),
            Call::Domains(17, original_domains),
            Call::DefaultRoute(17, true),
        ]
    );
}

#[tokio::test]
#[ignore = "requires dbus-daemon and permission to bind a private Unix socket"]
async fn resolver_restart_with_saved_link_state_keeps_original_settings() {
    let bus = PrivateBus::start().await;
    let resolver = MockResolver::default();
    let original = vec![("admin.example".into(), false)];
    resolver.set_link_domains(17, original.clone());
    let service = bus.resolver(resolver.clone()).await;
    let mut link = ResolvedLink::new(17);
    link.bus = Some(
        Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap(),
    );
    let dns = SplitDns {
        domain: "managed.example".into(),
        servers: vec!["10.8.0.53".parse().unwrap()],
    };
    link.reconcile(Some(dns)).await.unwrap();

    service.release_name(SERVICE).await.unwrap();
    link.reconcile(None).await.unwrap();
    // The new owner reloads the same DNS values from the previous instance's runtime state.
    let _replacement = bus.resolver(resolver.clone()).await;
    link.reconcile(None).await.unwrap();
    assert_eq!(MockLink(resolver).domains(), original);
    assert!(link.applied.is_none());
}

#[tokio::test]
#[ignore = "requires dbus-daemon and a private Unix socket"]
async fn resolver_restart_retains_an_independent_default_route_override() {
    let bus = PrivateBus::start().await;
    let resolver = MockResolver::default();
    let dns = SplitDns {
        domain: "managed.example".into(),
        servers: vec!["10.8.0.53".parse().unwrap()],
    };
    resolver.set_link_domains(17, vec![(dns.domain.clone(), true)]);
    resolver.set_link_dns(17, dns.addresses()).unwrap();
    let service = bus.resolver(resolver.clone()).await;
    let mut link = ResolvedLink::new(17);
    link.bus = Some(
        Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap(),
    );
    link.reconcile(Some(dns)).await.unwrap();
    assert!(!MockLink(resolver.clone()).default_route());
    service.release_name(SERVICE).await.unwrap();
    let _replacement = bus.resolver(resolver.clone()).await;
    link.reconcile(None).await.unwrap();
    assert!(MockLink(resolver).default_route());
}

#[tokio::test]
#[ignore = "requires dbus-daemon and a private Unix socket"]
async fn resolver_restart_with_only_domains_written_recovers_their_baseline() {
    let bus = PrivateBus::start().await;
    let first = MockResolver::default();
    let service = bus.resolver(first.clone()).await;
    let original = vec![("admin.example".into(), false)];
    first.set_link_domains(17, original.clone());
    let mut link = ResolvedLink::new(17);
    link.bus = Some(
        Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap(),
    );
    let dns = SplitDns {
        domain: "managed.example".into(),
        servers: vec!["10.8.0.53".parse().unwrap()],
    };
    link.reconcile(Some(dns.clone())).await.unwrap();
    service.release_name(SERVICE).await.unwrap();

    // A replacement recovered the domains but started with different addresses.
    let next = MockResolver::default();
    next.set_link_domains(17, vec![(dns.domain, true)]);
    let existing = vec![(libc::AF_INET, vec![192, 0, 2, 53])];
    next.set_link_dns(17, existing.clone()).unwrap();
    let _replacement = bus.resolver(next.clone()).await;
    link.reconcile(None).await.unwrap();
    let state = MockLink(next);
    assert_eq!(state.domains(), original);
    assert_eq!(state.dns(), existing);
    assert!(state.default_route());
}

#[tokio::test]
#[ignore = "run through tests/linux-dns.sh with an isolated systemd-resolved instance"]
async fn system_resolver_applies_and_removes_tap_configuration() {
    use tun_rs::{DeviceBuilder, Layer};
    use zbus::OwnedObjectPath;
    use zbus::proxy::{Builder as ProxyBuilder, CacheProperties};

    assert!(std::env::var_os("RUSTTIER_TEST_SYSTEM_RESOLVED").is_some());
    let bus = Connection::system().await.unwrap();
    ensure_local_bus(&bus).await.unwrap();
    let manager: Proxy<'_> = ProxyBuilder::new(&bus)
        .destination(SERVICE)
        .path(PATH)
        .interface(INTERFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let device = DeviceBuilder::new().layer(Layer::L2).build_async().unwrap();
    device.add_address_v4("10.50.3.53", 24).unwrap();
    let index = device.if_index().unwrap();
    let link = LinkDns::start(index, 17);
    let dns = ManagedDns {
        domain: "private.example".into(),
        servers: ["10.50.3.53", "fd50:3::53"]
            .into_iter()
            .map(|ip| ip.parse().unwrap())
            .collect(),
    };

    async fn wait_for_policy(manager: &Proxy<'_>, index: i32, enabled: bool) {
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let servers: Vec<(i32, i32, Vec<u8>)> = manager.get_property("DNS").await.unwrap();
                let domains: Vec<(i32, String, bool)> =
                    manager.get_property("Domains").await.unwrap();
                let servers: Vec<_> = servers
                    .into_iter()
                    .filter_map(|(link, family, addr)| (link == index).then_some((family, addr)))
                    .collect();
                let domains: Vec<_> = domains
                    .into_iter()
                    .filter_map(|(link, domain, route_only)| {
                        (link == index).then_some((domain, route_only))
                    })
                    .collect();
                let ready = if enabled {
                    let ipv6 = "fd50:3::53".parse::<std::net::Ipv6Addr>().unwrap().octets();
                    servers.contains(&(libc::AF_INET, vec![10, 50, 3, 53]))
                        && servers.contains(&(libc::AF_INET6, ipv6.to_vec()))
                        && domains == [("private.example".into(), true)]
                } else {
                    servers.is_empty() && domains.is_empty()
                };
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
    }

    link.configure(&dns, true);
    wait_for_policy(&manager, index as i32, true).await;
    let path: OwnedObjectPath = manager.call("GetLink", &(index as i32,)).await.unwrap();
    let dbus_link: Proxy<'_> = ProxyBuilder::new(&bus)
        .destination(SERVICE)
        .path(path)
        .interface(LINK_INTERFACE)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert!(
        !dbus_link
            .get_property::<bool>("DefaultRoute")
            .await
            .unwrap()
    );

    link.configure(&dns, false);
    wait_for_policy(&manager, index as i32, false).await;
    // A link without a DNS scope has no effective default route. Give the
    // link an administrative DNS server before checking automatic routing.
    manager
        .call::<_, _, ()>(
            "SetLinkDNS",
            &(index as i32, vec![(libc::AF_INET, vec![10u8, 50, 3, 53])]),
        )
        .await
        .unwrap();
    assert!(
        dbus_link
            .get_property::<bool>("DefaultRoute")
            .await
            .unwrap()
    );
    manager
        .call::<_, _, ()>(
            "SetLinkDomains",
            &(index as i32, vec![("admin.example", true)]),
        )
        .await
        .unwrap();
    assert!(
        !dbus_link
            .get_property::<bool>("DefaultRoute")
            .await
            .unwrap()
    );
    manager
        .call::<_, _, ()>(
            "SetLinkDomains",
            &(index as i32, Vec::<(String, bool)>::new()),
        )
        .await
        .unwrap();
    manager
        .call::<_, _, ()>("SetLinkDNS", &(index as i32, DnsAddresses::new()))
        .await
        .unwrap();
    link.configure(&dns, true);
    wait_for_policy(&manager, index as i32, true).await;

    let server = tokio::net::UdpSocket::bind("10.50.3.53:53").await.unwrap();
    let reply = async {
        let mut query = [0; 1232];
        loop {
            let (size, client) = server.recv_from(&mut query).await.unwrap();
            let mut end = 12;
            while query[end] != 0 {
                end += 1 + usize::from(query[end]);
            }
            end += 5; // name terminator, type and class
            assert!(end <= size);
            assert_eq!(&query[end - 4..end], &[0, 1, 0, 1]);
            let mut answer = vec![
                query[0], query[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, query[10], query[11],
            ];
            answer.extend_from_slice(&query[12..end]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 10]);
            answer.extend_from_slice(&query[end..size]); // EDNS record, if present
            server.send_to(&answer, client).await.unwrap();
        }
    };
    type HostnameAnswer = (Vec<(i32, i32, Vec<u8>)>, String, u64);
    let query = manager.call::<_, _, HostnameAnswer>(
        "ResolveHostname",
        &(0i32, "build.private.example", libc::AF_INET, 1u64),
    );
    let answer = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            answer = query => answer,
            () = reply => unreachable!(),
        }
    })
    .await
    .unwrap();
    assert_eq!(
        answer.unwrap().0,
        [(index as i32, libc::AF_INET, vec![192, 0, 2, 10])]
    );

    manager
        .call::<_, _, ()>("SetLinkLLMNR", &(index as i32, "no"))
        .await
        .unwrap();
    manager
        .call::<_, _, ()>("SetLinkDefaultRoute", &(index as i32, true))
        .await
        .unwrap();
    assert!(
        dbus_link
            .get_property::<bool>("DefaultRoute")
            .await
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(8), async {
        while dbus_link
            .get_property::<bool>("DefaultRoute")
            .await
            .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        dbus_link.get_property::<String>("LLMNR").await.unwrap(),
        "no"
    );

    manager
        .call::<_, _, ()>("RevertLink", &(index as i32,))
        .await
        .unwrap();
    // The same resolver process can lose a link's settings without its
    // D-Bus owner changing. The active worker must restore them.
    wait_for_policy(&manager, index as i32, true).await;

    manager
        .call::<_, _, ()>("SetLinkLLMNR", &(index as i32, "no"))
        .await
        .unwrap();
    manager
        .call::<_, _, ()>("SetLinkDNSOverTLS", &(index as i32, "opportunistic"))
        .await
        .unwrap();
    link.configure(&dns, false);
    wait_for_policy(&manager, index as i32, false).await;
    assert_eq!(
        dbus_link.get_property::<String>("LLMNR").await.unwrap(),
        "no"
    );
    assert_eq!(
        dbus_link
            .get_property::<String>("DNSOverTLS")
            .await
            .unwrap(),
        "opportunistic"
    );
    let servers: ExtendedDnsAddresses = vec![
        (
            libc::AF_INET,
            vec![10, 50, 3, 53],
            0,
            "resolver.example".into(),
        ),
        (
            libc::AF_INET6,
            "fd50:3::53"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec(),
            0,
            String::new(),
        ),
    ];
    // The DNS servers can already match when the policy is first enabled.
    let initial: DnsAddresses = servers
        .iter()
        .map(|(family, address, _, _)| (*family, address.clone()))
        .collect();
    manager
        .call::<_, _, ()>("SetLinkDNS", &(index as i32, &initial))
        .await
        .unwrap();
    link.configure(&dns, true);
    wait_for_policy(&manager, index as i32, true).await;
    manager
        .call::<_, _, ()>("SetLinkDNSEx", &(index as i32, &servers))
        .await
        .unwrap();
    let administrator_domains = vec![("corp.example".to_string(), true)];
    manager
        .call::<_, _, ()>("SetLinkDomains", &(index as i32, &administrator_domains))
        .await
        .unwrap();
    wait_for_policy(&manager, index as i32, true).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while dbus_link
            .get_property::<ExtendedDnsAddresses>("DNSEx")
            .await
            .unwrap()
            == servers
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    link.configure(&dns, false);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !dbus_link
            .get_property::<Domains>("Domains")
            .await
            .unwrap()
            .eq(&administrator_domains)
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        dbus_link
            .get_property::<ExtendedDnsAddresses>("DNSEx")
            .await
            .unwrap(),
        servers
    );
    drop(device);
    drop(link);
    wait_for_policy(&manager, index as i32, false).await;
    assert!(
        manager
            .call::<_, _, OwnedObjectPath>("GetLink", &(index as i32,))
            .await
            .is_err()
    );
}
