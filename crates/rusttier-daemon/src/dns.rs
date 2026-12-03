use std::fs;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use rusttier::ManagedDns;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zbus::fdo::{self, DBusProxy, PropertiesProxy};
use zbus::names::{BusName, InterfaceName, OwnedUniqueName};
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

const SERVICE: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const INTERFACE: &str = "org.freedesktop.resolve1.Manager";
const LINK_INTERFACE: &str = "org.freedesktop.resolve1.Link";

type DnsAddresses = Vec<(i32, Vec<u8>)>;

#[derive(Clone, Debug, Eq, PartialEq)]
struct SplitDns {
    domain: String,
    servers: Vec<IpAddr>,
}

impl SplitDns {
    fn from_network(config: &ManagedDns, allowed: bool) -> Option<Self> {
        let domain = config.domain.strip_suffix('.').unwrap_or(&config.domain);
        if !allowed
            || domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return None;
        }
        let mut servers = Vec::new();
        for &ip in &config.servers {
            if !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
                && !servers.contains(&ip)
            {
                servers.push(ip);
            }
        }
        (!servers.is_empty()).then(|| Self {
            domain: domain.to_ascii_lowercase(),
            servers,
        })
    }

    fn addresses(&self) -> DnsAddresses {
        self.servers
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(ip) => (libc::AF_INET, ip.octets().to_vec()),
                IpAddr::V6(ip) => (libc::AF_INET6, ip.octets().to_vec()),
            })
            .collect()
    }
}

pub struct LinkDns {
    desired: watch::Sender<Option<SplitDns>>,
    worker: JoinHandle<()>,
}

impl LinkDns {
    pub fn start(index: u32, network: u64) -> Self {
        let (desired, configurations) = watch::channel(None);
        let worker = tokio::spawn(run(
            ResolvedLink::new(index as i32),
            configurations,
            network,
        ));
        Self { desired, worker }
    }

    pub fn configure(&self, config: &ManagedDns, allowed: bool) {
        let desired = SplitDns::from_network(config, allowed);
        self.desired.send_if_modified(|current| {
            if *current == desired {
                return false;
            }
            *current = desired;
            true
        });
    }
}

impl Drop for LinkDns {
    fn drop(&mut self) {
        // resolved tracks link removal through netlink. No D-Bus cleanup is
        // needed once the TAP has been destroyed by its owning task.
        self.worker.abort();
    }
}

async fn run(mut link: ResolvedLink, mut updates: watch::Receiver<Option<SplitDns>>, network: u64) {
    let mut retry = tokio::time::interval(Duration::from_secs(5));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_error = None;
    loop {
        tokio::select! {
            change = updates.changed() => if change.is_err() { return },
            _ = retry.tick() => {},
        }
        let config = updates.borrow_and_update().clone();
        let error = match tokio::time::timeout(Duration::from_secs(3), link.reconcile(config)).await
        {
            Ok(Ok(())) => None,
            Ok(Err(error)) => {
                if matches!(&error, zbus::Error::InputOutput(_)) {
                    link.disconnect();
                }
                Some(error.to_string())
            }
            Err(_) => {
                link.disconnect();
                Some("timed out contacting systemd-resolved".into())
            }
        };
        if error != last_error {
            if let Some(error) = &error {
                eprintln!("rusttier-one DNS for {network:016x}: {error}");
            }
            last_error = error;
        }
    }
}

struct Applied {
    owner: OwnedUniqueName,
    settings: Option<SplitDns>,
}

struct ResolvedLink {
    index: i32,
    bus: Option<Connection>,
    applied: Option<Applied>,
}

impl ResolvedLink {
    fn new(index: i32) -> Self {
        Self {
            index,
            bus: None,
            applied: None,
        }
    }

    fn disconnect(&mut self) {
        self.bus = None;
        if let Some(applied) = &mut self.applied {
            // A request may have reached the service before its reply was lost.
            applied.settings = None;
        }
    }

    async fn reconcile(&mut self, desired: Option<SplitDns>) -> zbus::Result<()> {
        if desired.is_none() && self.applied.is_none() {
            return Ok(());
        }
        if self.bus.is_none() {
            let bus = Connection::system().await?;
            ensure_local_bus(&bus).await?;
            self.bus = Some(bus);
        }
        let bus = self.bus.as_ref().unwrap();
        let dbus = DBusProxy::new(bus).await?;
        let owner = match dbus.get_name_owner(BusName::try_from(SERVICE)?).await {
            Ok(owner) => owner,
            Err(fdo::Error::NameHasNoOwner(_)) if desired.is_none() => {
                self.applied = None;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if self
            .applied
            .as_ref()
            .is_some_and(|applied| applied.owner != owner)
        {
            self.applied = None;
        }
        let resolver = Proxy::new(bus, owner.as_ref().clone(), PATH, INTERFACE).await?;
        let previous = self
            .applied
            .as_ref()
            .and_then(|state| state.settings.as_ref());
        let already_written = desired.as_ref().filter(|next| Some(*next) == previous);
        if let Some(expected) = already_written
            && resolver_matches(&resolver, self.index, expected).await?
        {
            return Ok(());
        }

        let pid = dbus
            .get_connection_unix_process_id(BusName::Unique(owner.as_ref().clone()))
            .await?;
        // Link indexes are scoped to a network namespace. A host bus may also
        // be mounted inside a container with a different network namespace.
        ensure_local_namespace(pid)?;
        if self.applied.is_some() && already_written.is_none() {
            resolver
                .call::<_, _, ()>("RevertLink", &(self.index,))
                .await?;
            self.applied = None;
        }
        let Some(desired) = desired else {
            return Ok(());
        };

        // Record partial updates before the first mutation so a timeout is
        // handled the same way as an error reported by resolved.
        self.applied = Some(Applied {
            owner: owner.clone(),
            settings: None,
        });
        if let Err(error) = configure_resolver(&resolver, self.index, &desired).await {
            if resolver
                .call::<_, _, ()>("RevertLink", &(self.index,))
                .await
                .is_ok()
            {
                self.applied = None;
            }
            return Err(error);
        }
        self.applied.as_mut().unwrap().settings = Some(desired);
        Ok(())
    }
}

async fn resolver_matches(
    resolver: &Proxy<'_>,
    index: i32,
    desired: &SplitDns,
) -> zbus::Result<bool> {
    let path: OwnedObjectPath = resolver.call("GetLink", &(index,)).await?;
    let properties = PropertiesProxy::builder(resolver.connection())
        .destination(resolver.destination().to_owned())?
        .path(path)?
        .build()
        .await?;
    let mut actual = properties
        .get_all(InterfaceName::try_from(LINK_INTERFACE)?)
        .await?;
    let (Some(servers), Some(domains), Some(default)) = (
        actual.remove("DNS"),
        actual.remove("Domains"),
        actual.remove("DefaultRoute"),
    ) else {
        return Ok(false);
    };
    Ok(DnsAddresses::try_from(servers)? == desired.addresses()
        && Vec::<(String, bool)>::try_from(domains)? == [(desired.domain.clone(), true)]
        && !bool::try_from(default)?)
}

fn ensure_local_namespace(pid: u32) -> io::Result<()> {
    let local = fs::read_link("/proc/self/ns/net")?;
    let service = fs::read_link(format!("/proc/{pid}/ns/net"))?;
    if local != service {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "systemd-resolved is in a different network namespace",
        ));
    }
    Ok(())
}

async fn ensure_local_bus(bus: &Connection) -> io::Result<()> {
    let credentials = bus.peer_creds().await?;
    let peer = credentials
        .process_id()
        .filter(|&pid| pid != 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system bus peer process is unavailable",
            )
        })?;
    if fs::read_link(format!("/proc/{peer}/ns/pid"))? != fs::read_link("/proc/self/ns/pid")? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system bus is in a different PID namespace",
        ));
    }
    Ok(())
}

async fn configure_resolver(resolver: &Proxy<'_>, index: i32, dns: &SplitDns) -> zbus::Result<()> {
    resolver
        .call::<_, _, ()>("SetLinkDefaultRoute", &(index, false))
        .await?;
    resolver
        .call::<_, _, ()>(
            "SetLinkDomains",
            &(index, vec![(dns.domain.as_str(), true)]),
        )
        .await?;
    resolver
        .call::<_, _, ()>("SetLinkDNS", &(index, dns.addresses()))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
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
                .unwrap()
                .name(SERVICE)
                .unwrap()
                .serve_at(MOCK_LINK, MockLink(manager.clone()))
                .unwrap()
                .serve_at(PATH, manager)
                .unwrap()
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
        Revert(i32),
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

        fn revert_link(&self, index: i32) {
            self.calls.lock().unwrap().push(Call::Revert(index));
        }
    }

    struct MockLink(MockResolver);

    impl MockLink {
        fn last_value<T>(&self, pick: impl FnMut(&Call) -> Option<T>) -> Option<T> {
            self.0
                .calls
                .lock()
                .unwrap()
                .iter()
                .rev()
                .take_while(|call| !matches!(call, Call::Revert(_)))
                .find_map(pick)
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
            .unwrap()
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
        assert_eq!(first.calls.lock().unwrap().pop(), Some(Call::Revert(17)));
        first.calls.lock().unwrap().clear();
        link.reconcile(Some(dns.clone())).await.unwrap();
        link.reconcile(Some(dns.clone())).await.unwrap();
        assert_eq!(
            *first.calls.lock().unwrap(),
            [
                Call::DefaultRoute(17, false),
                Call::Domains(17, vec![("dev.example".into(), true)]),
                Call::Servers(17, vec![(libc::AF_INET, vec![10, 8, 0, 53])]),
            ]
        );

        service.release_name(SERVICE).await.unwrap();
        let second = MockResolver::default();
        let _replacement = bus.resolver(second.clone()).await;
        link.reconcile(Some(dns)).await.unwrap();
        link.reconcile(None).await.unwrap();
        assert_eq!(
            second.calls.lock().unwrap().as_slice(),
            [
                Call::DefaultRoute(17, false),
                Call::Domains(17, vec![("dev.example".into(), true)]),
                Call::Servers(17, vec![(libc::AF_INET, vec![10, 8, 0, 53])]),
                Call::Revert(17),
            ]
        );
    }

    #[tokio::test]
    #[ignore = "run through tests/linux-dns.sh with an isolated systemd-resolved instance"]
    async fn system_resolver_applies_and_removes_tap_configuration() {
        use tun_rs::{DeviceBuilder, Layer};
        use zbus::proxy::{Builder as ProxyBuilder, CacheProperties};
        use zbus::zvariant::OwnedObjectPath;

        assert!(std::env::var_os("RUSTTIER_TEST_SYSTEM_RESOLVED").is_some());
        let bus = Connection::system().await.unwrap();
        ensure_local_bus(&bus).await.unwrap();
        let manager: Proxy<'_> = ProxyBuilder::new(&bus)
            .destination(SERVICE)
            .unwrap()
            .path(PATH)
            .unwrap()
            .interface(INTERFACE)
            .unwrap()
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
                    let servers: Vec<(i32, i32, Vec<u8>)> =
                        manager.get_property("DNS").await.unwrap();
                    let domains: Vec<(i32, String, bool)> =
                        manager.get_property("Domains").await.unwrap();
                    let servers: Vec<_> = servers
                        .into_iter()
                        .filter_map(|(link, family, addr)| {
                            (link == index).then_some((family, addr))
                        })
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
            .unwrap()
            .path(path)
            .unwrap()
            .interface(LINK_INTERFACE)
            .unwrap()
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
                answer
                    .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 10]);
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

        link.configure(&dns, false);
        wait_for_policy(&manager, index as i32, false).await;
        link.configure(&dns, true);
        wait_for_policy(&manager, index as i32, true).await;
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
}
