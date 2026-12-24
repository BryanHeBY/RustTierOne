//! Discover and renew active mappings, and release them while their ownership is valid.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddrV4};
use std::time::Duration;

use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{
    AddAnyPortError, AddPortError, GatewayIpVersion, PortMappingProtocol, SearchOptions,
};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use super::journal::{Journal, PermanentMapping};
use super::lookup::find_ports;
use super::permanent::{
    Removal, add_permanent, recovery_requests, remove_owned, retire_permanent, scan_permanent,
};
use super::pmp::{nat_pmp_lease, nat_pmp_map, nat_pmp_socket};
use super::{RELEASE_TIMEOUT, REQUESTED_LEASE, Target};

enum ProtocolLease {
    NatPmp(UdpSocket),
    Upnp {
        gateway: Box<Gateway<Tokio>>,
        lifetime: u32,
    },
}

pub(super) enum Renewal {
    Refreshed,
    Retry,
    Lost,
}

pub(super) struct Lease {
    protocol: ProtocolLease,
    pub(super) address: SocketAddrV4,
    pub(super) expiry: Instant,
    pub(super) permanent: Option<PermanentMapping>,
    verification_cursor: u32,
}

pub(super) async fn discover_upnp(target: &Target) -> Option<Gateway<Tokio>> {
    let mut options = SearchOptions::default();
    options.bind_addr = (*target.local.ip(), 0).into();
    options.timeout = Some(Duration::from_secs(4));
    options.gateway_ip_version = GatewayIpVersion::V4;
    search_gateway(options).await.ok()
}

async fn discover_pmp(target: &Target) -> Option<Lease> {
    let socket = nat_pmp_socket(target).await.ok()?;
    let (address, lifetime) = nat_pmp_map(&socket, target.local.port(), target.local.port())
        .await
        .ok()?;
    Some(Lease::new(ProtocolLease::NatPmp(socket), address, lifetime))
}

impl Lease {
    pub(super) fn upnp_gateway(&self) -> Option<&Gateway<Tokio>> {
        match &self.protocol {
            ProtocolLease::Upnp { gateway, .. } => Some(gateway),
            ProtocolLease::NatPmp(_) => None,
        }
    }

    pub(super) fn uses_mapping(
        &self,
        gateway: &Gateway<Tokio>,
        target: &Target,
        mapping: &PermanentMapping,
    ) -> bool {
        mapping.external == self.address.port()
            && match &self.protocol {
                ProtocolLease::Upnp {
                    gateway: current, ..
                } => current.as_ref() == gateway,
                // Some gateways share one table between the two protocols.
                ProtocolLease::NatPmp(_) => {
                    gateway.addr.ip() == IpAddr::V4(target.gateway) && mapping.local == target.local
                }
            }
    }

    pub(super) async fn discover(
        target: &Target,
        description: &str,
        journal: &mut Journal,
        pending_permanent: &mut Option<(Gateway<Tokio>, PermanentMapping)>,
        recovery_cursor: &mut u32,
    ) -> Option<Self> {
        if let Some(pmp) = discover_pmp(target).await {
            return Some(pmp);
        }
        // Publishing NAT-PMP never waits for IGD discovery or history. Before
        // acquiring UPnP, reconcile one slice to make room in a full journal.
        let gateway = discover_upnp(target).await?;
        if journal.has_requests() {
            let saved = recovery_requests(&gateway, journal, None, recovery_cursor).await;
            let retired = scan_permanent(&gateway, &saved, recovery_cursor).await;
            retire_permanent(journal, retired, recovery_cursor).await;
        }
        let IpAddr::V4(ip) = gateway.get_external_ip().await.ok()? else {
            return None;
        };
        if ip.is_unspecified() {
            return None;
        }
        let protocol = PortMappingProtocol::UDP;
        let local_port = target.local.port();
        let local = target.local.into();
        let finite_port = match gateway
            .add_port(protocol, local_port, local, REQUESTED_LEASE, description)
            .await
        {
            Ok(()) => Some(local_port),
            Err(AddPortError::OnlyPermanentLeasesSupported) => None,
            Err(AddPortError::PortInUse) => match gateway
                .add_any_port(protocol, local, REQUESTED_LEASE, description)
                .await
            {
                Ok(port) => Some(port),
                Err(AddAnyPortError::OnlyPermanentLeasesSupported) => None,
                Err(_) => return None,
            },
            Err(_) => return None,
        };
        let permanent = match finite_port {
            Some(_) => None,
            None => Some(
                add_permanent(&gateway, target, description, journal, pending_permanent).await?,
            ),
        };
        let port = finite_port.or_else(|| permanent.as_ref().map(|mapping| mapping.external))?;
        let lease_seconds = if permanent.is_some() {
            0
        } else {
            REQUESTED_LEASE
        };
        let mut lease = Self::new(
            ProtocolLease::Upnp {
                gateway: Box::new(gateway),
                lifetime: lease_seconds,
            },
            SocketAddrV4::new(ip, port),
            REQUESTED_LEASE,
        );
        lease.permanent = permanent;
        Some(lease)
    }

    fn new(protocol: ProtocolLease, address: SocketAddrV4, lifetime: u32) -> Self {
        Self {
            protocol,
            address,
            expiry: Instant::now() + Duration::from_secs(lifetime.into()),
            permanent: None,
            verification_cursor: 0,
        }
    }

    pub(super) async fn renew(&mut self, target: &Target, description: &str) -> Renewal {
        let (address, valid_for) = match &self.protocol {
            ProtocolLease::NatPmp(socket) => {
                let Ok(mapping) =
                    nat_pmp_map(socket, target.local.port(), self.address.port()).await
                else {
                    return Renewal::Retry;
                };
                mapping
            }
            ProtocolLease::Upnp { gateway, lifetime } => {
                let Ok(IpAddr::V4(ip)) = gateway.get_external_ip().await else {
                    return Renewal::Retry;
                };
                if ip.is_unspecified() {
                    return Renewal::Retry;
                }
                if let Some(mapping) = &self.permanent {
                    let mut found = HashMap::new();
                    let complete = find_ports(
                        gateway,
                        &HashSet::from([mapping.external]),
                        &mut found,
                        &mut self.verification_cursor,
                    )
                    .await;
                    match found.get(&mapping.external) {
                        Some(Some(entry)) if !mapping.owns(entry, true) => return Renewal::Lost,
                        Some(Some(entry)) if entry.enabled => {}
                        Some(None) => return Renewal::Lost,
                        None if complete => return Renewal::Lost,
                        _ => return Renewal::Retry,
                    }
                } else if gateway
                    .add_port(
                        PortMappingProtocol::UDP,
                        self.address.port(),
                        target.local.into(),
                        *lifetime,
                        description,
                    )
                    .await
                    .is_err()
                {
                    return Renewal::Retry;
                }
                (SocketAddrV4::new(ip, self.address.port()), REQUESTED_LEASE)
            }
        };
        if self.expiry <= Instant::now() {
            return Renewal::Retry;
        }
        self.address = address;
        self.expiry = Instant::now() + Duration::from_secs(valid_for.into());
        Renewal::Refreshed
    }

    async fn release(self, target: &Target, description: &str) -> bool {
        // An expired finite lease can already belong to a new client.
        if self.expiry <= Instant::now()
            && !matches!(self.protocol, ProtocolLease::Upnp { lifetime: 0, .. })
        {
            return false;
        }
        match self.protocol {
            ProtocolLease::NatPmp(socket) => nat_pmp_lease(&socket, target.local.port(), 0, 0)
                .await
                .is_ok(),
            ProtocolLease::Upnp { gateway, lifetime } => {
                let mapping = self.permanent.unwrap_or_else(|| {
                    PermanentMapping::new(&gateway, target.local, self.address.port(), description)
                });
                let mut found = HashMap::new();
                let complete = find_ports(
                    &gateway,
                    &HashSet::from([mapping.external]),
                    &mut found,
                    &mut 0,
                )
                .await;
                remove_owned(
                    &gateway,
                    found.get(&mapping.external).and_then(Option::as_ref),
                    complete,
                    &mapping,
                    lifetime == 0,
                )
                .await
                    != Removal::Unavailable
            }
        }
    }
}

pub(super) async fn release(
    lease: Lease,
    target: &Target,
    journal: &mut Journal,
    description: &str,
) {
    let mapping = lease.permanent.clone();
    if matches!(
        timeout(RELEASE_TIMEOUT, lease.release(target, description)).await,
        Ok(true)
    ) && let Some(mapping) = mapping
    {
        journal.clear(&mapping).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test(start_paused = true)]
    #[ignore = "requires a loopback TCP listener"]
    async fn permanent_renewal_checks_the_existing_mapping_without_adding_again() {
        const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicUsize::new(0));
        let adds = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new().fallback({
            let mode = Arc::clone(&mode);
            let adds = Arc::clone(&adds);
            move |headers: axum::http::HeaderMap| {
                let state = mode.load(Ordering::Relaxed);
                if headers["soapaction"].to_str().unwrap().contains("AddPortMapping") {
                    adds.fetch_add(1, Ordering::Relaxed);
                }
                async move {
                    let action = headers["soapaction"].to_str().unwrap();
                    let (status, body) = if action.contains("GetExternalIPAddress") {
                        (axum::http::StatusCode::OK, "<GetExternalIPAddressResponse><NewExternalIPAddress>192.0.2.1</NewExternalIPAddress></GetExternalIPAddressResponse>".to_owned())
                    } else if action.contains("GetSpecificPortMappingEntry") && state != 1 {
                        let description = if state == 0 { "RustTier" } else { "another owner" };
                        (axum::http::StatusCode::OK, format!("<GetSpecificPortMappingEntryResponse><NewInternalPort>9993</NewInternalPort><NewInternalClient>10.0.0.2</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></GetSpecificPortMappingEntryResponse>"))
                    } else {
                        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "<Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></Fault>".to_owned())
                    };
                    (status, format!("<Envelope><Body>{body}</Body></Envelope>"))
                }
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway {
            addr,
            root_url: String::new(),
            control_url: "/control".into(),
            control_schema_url: String::new(),
            control_schema: [
                "GetExternalIPAddress",
                "GetSpecificPortMappingEntry",
                "AddPortMapping",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), Vec::new()))
            .collect(),
            service_type: SERVICE.into(),
            provider: Tokio,
        };
        let target = Target {
            gateway: Ipv4Addr::LOCALHOST,
            local: "10.0.0.2:9993".parse().unwrap(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            device: "lo".into(),
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            index: 0,
            socket_id: 1,
        };
        let mapping = PermanentMapping::new(&gateway, target.local, 9993, "RustTier");
        let mut lease = Lease::new(
            ProtocolLease::Upnp {
                gateway: Box::new(gateway),
                lifetime: 0,
            },
            "192.0.2.1:9993".parse().unwrap(),
            REQUESTED_LEASE,
        );
        lease.permanent = Some(mapping);
        for _ in 0..3 {
            let old_expiry = lease.expiry;
            tokio::time::advance(Duration::from_secs(300)).await;
            tokio::time::resume();
            assert!(matches!(
                lease.renew(&target, "RustTier").await,
                Renewal::Refreshed
            ));
            tokio::time::pause();
            assert!(lease.expiry > old_expiry);
        }
        tokio::time::resume();
        for state in [1, 2] {
            mode.store(state, Ordering::Relaxed);
            assert!(matches!(
                lease.renew(&target, "RustTier").await,
                Renewal::Lost
            ));
        }
        assert_eq!(adds.load(Ordering::Relaxed), 0);
        server.abort();
    }
}
