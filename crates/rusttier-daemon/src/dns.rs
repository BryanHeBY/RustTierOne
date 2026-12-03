//! Apply and reconcile per-link split DNS in the local systemd-resolved instance.
//!
//! This RustTier Linux extension applies the controller's DNS settings after
//! the user enables the network's `allowDNS` policy.

use std::fs;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use rusttier::ManagedDns;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zbus::fdo::{self, DBusProxy, PropertiesProxy};
use zbus::names::{BusName, InterfaceName, OwnedUniqueName};
use zbus::{Connection, OwnedObjectPath, Proxy};

const SERVICE: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const INTERFACE: &str = "org.freedesktop.resolve1.Manager";
const LINK_INTERFACE: &str = "org.freedesktop.resolve1.Link";

type DnsAddresses = Vec<(i32, Vec<u8>)>;
type ExtendedDnsAddresses = Vec<(i32, Vec<u8>, u16, String)>;

struct LinkSettings {
    servers: DnsAddresses,
    extended_servers: Option<ExtendedDnsAddresses>,
    domains: Vec<(String, bool)>,
    default_route: bool,
}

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
    original: LinkSettings,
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
                // A replacement resolver can reload the per-link state from /run.
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let resolver = Proxy::new(bus, owner.as_ref().clone(), PATH, INTERFACE).await?;
        let pid = dbus
            .get_connection_unix_process_id(BusName::Unique(owner.as_ref().clone()))
            .await?;
        // Link indexes are scoped to a network namespace.
        ensure_local_namespace(pid)?;
        if let Some(applied) = &mut self.applied
            && applied.owner != owner
        {
            let current = LinkSettings::read(&resolver, self.index).await?;
            if applied
                .settings
                .as_ref()
                .is_some_and(|written| current.matches(written))
            {
                applied.owner = owner.clone();
            } else {
                self.applied = None;
            }
        }
        let previous = self
            .applied
            .as_ref()
            .and_then(|state| state.settings.as_ref());
        if let Some(expected) = desired.as_ref().filter(|next| Some(*next) == previous)
            && LinkSettings::read(&resolver, self.index)
                .await?
                .matches(expected)
        {
            return Ok(());
        }

        let Some(desired) = desired else {
            if let Some(applied) = &self.applied {
                applied.original.restore(&resolver, self.index).await?;
                self.applied = None;
            }
            return Ok(());
        };

        // Keep the pre-RustTier values across updates and interrupted requests.
        if self.applied.is_none() {
            self.applied = Some(Applied {
                owner: owner.clone(),
                settings: None,
                original: LinkSettings::read(&resolver, self.index).await?,
            });
        }
        let applied = self.applied.as_mut().unwrap();
        // The request can take effect before the reply is lost. Read back the
        // link before deciding whether a future reconciliation needs a write.
        applied.settings = Some(desired.clone());
        if let Err(error) = configure_resolver(&resolver, self.index, &desired).await {
            if applied
                .original
                .restore(&resolver, self.index)
                .await
                .is_ok()
            {
                self.applied = None;
            }
            return Err(error);
        }
        Ok(())
    }
}

impl LinkSettings {
    async fn read(resolver: &Proxy<'_>, index: i32) -> zbus::Result<Self> {
        let path: OwnedObjectPath = resolver.call("GetLink", &(index,)).await?;
        let properties = PropertiesProxy::builder(resolver.connection())
            .destination(resolver.destination().to_owned())
            .path(path)
            .build()
            .await?;
        let mut actual = properties
            .get_all(InterfaceName::try_from(LINK_INTERFACE)?)
            .await?;
        let mut take = |property| {
            actual.remove(property).ok_or_else(|| {
                zbus::Error::Failure(format!("systemd-resolved omitted link property {property}"))
            })
        };
        let servers = take("DNS")?.try_into()?;
        let domains = take("Domains")?.try_into()?;
        let default_route = take("DefaultRoute")?.try_into()?;
        Ok(Self {
            servers,
            extended_servers: actual.remove("DNSEx").map(TryInto::try_into).transpose()?,
            domains,
            default_route,
        })
    }

    fn matches(&self, desired: &SplitDns) -> bool {
        self.servers == desired.addresses()
            && self.domains == [(desired.domain.clone(), true)]
            && !self.default_route
    }

    async fn restore(&self, resolver: &Proxy<'_>, index: i32) -> zbus::Result<()> {
        // RevertLink would also reset unrelated settings such as LLMNR and DNSSEC.
        if let Some(servers) = &self.extended_servers {
            resolver
                .call::<_, _, ()>("SetLinkDNSEx", &(index, servers))
                .await?;
        } else {
            resolver
                .call::<_, _, ()>("SetLinkDNS", &(index, &self.servers))
                .await?;
        }
        resolver
            .call::<_, _, ()>("SetLinkDomains", &(index, &self.domains))
            .await?;
        resolver
            .call::<_, _, ()>("SetLinkDefaultRoute", &(index, self.default_route))
            .await?;
        Ok(())
    }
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
mod tests;
