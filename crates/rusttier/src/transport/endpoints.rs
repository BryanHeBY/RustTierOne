//! Publish usable underlay addresses independently of the UDP bind address.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use getifaddrs::{Interface, InterfaceFlags};

use crate::{AddressScope, NodeHandle, RuntimeError, address_scope};

/// Discover underlay candidates for a wildcard foreground UDP socket.
///
/// Explicit binds retain their address. A wildcard result includes the bound
/// socket itself so the runtime can track its family even without a usable
/// candidate. Pass the actual bound port from the socket's local address.
pub fn udp_endpoint_candidates(bound: SocketAddr) -> io::Result<Vec<SocketAddr>> {
    if !bound.ip().is_unspecified() {
        return Ok(vec![bound]);
    }
    Ok(collect_candidates(bound, getifaddrs::getifaddrs()?))
}

/// Refresh a foreground node's UDP endpoint candidates as interfaces change.
///
/// The socket stays bound at the same port. Temporary enumeration errors retain
/// the previous candidates. This future can be canceled with the transport.
pub async fn watch_udp_endpoints(node: &NodeHandle, bound: SocketAddr) -> Result<(), RuntimeError> {
    let mut timer = tokio::time::interval(Duration::from_secs(3));
    let mut published = Vec::new();
    loop {
        timer.tick().await;
        let endpoints = match udp_endpoint_candidates(bound) {
            Ok(endpoints) => endpoints,
            Err(_) if published.is_empty() => vec![bound],
            Err(_) => continue,
        };
        if endpoints != published {
            node.update_wire_endpoints(endpoints.clone(), Vec::new())
                .await?;
            published = endpoints;
        }
    }
}

fn collect_candidates(
    bound: SocketAddr,
    interfaces: impl IntoIterator<Item = Interface>,
) -> Vec<SocketAddr> {
    let mut endpoints = vec![bound];
    for interface in interfaces {
        let Some(address) = interface.address.ip_addr() else {
            continue;
        };
        if address.is_ipv4() == bound.is_ipv4()
            && is_underlay(&interface)
            && matches!(
                address_scope(address),
                AddressScope::Private
                    | AddressScope::PseudoPrivate
                    | AddressScope::Shared
                    | AddressScope::Global
            )
        {
            endpoints.push(SocketAddr::new(address, bound.port()));
        }
    }
    endpoints.sort_unstable();
    endpoints.dedup();
    endpoints
}

fn is_underlay(interface: &Interface) -> bool {
    let flags = interface.flags;
    if !flags.contains(InterfaceFlags::UP | InterfaceFlags::RUNNING)
        || flags.intersects(InterfaceFlags::LOOPBACK | InterfaceFlags::POINTTOPOINT)
    {
        return false;
    }
    #[cfg(windows)]
    {
        // getifaddrs records the Windows Ethernet/Wi-Fi media types as
        // BROADCAST and puts the interface's friendly name in description.
        flags.contains(InterfaceFlags::BROADCAST) && !is_overlay_interface(&interface.description)
    }
    #[cfg(not(windows))]
    {
        !is_overlay_interface(&interface.name)
    }
}

/// Recognize conventional virtual adapter names before collecting underlay endpoints.
pub fn is_overlay_interface(name: &str) -> bool {
    [
        "utun", "tun", "tap", "wintun", "rusttier", "zerotier", "zt", "feth",
    ]
    .into_iter()
    .any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(prefix))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use getifaddrs::{Address, NetworkAddress};
    use std::net::Ipv4Addr;

    fn interface(name: &str, address: Ipv4Addr, flags: InterfaceFlags) -> Interface {
        Interface {
            name: name.into(),
            #[cfg(windows)]
            description: name.into(),
            address: Address::V4(NetworkAddress {
                address,
                netmask: None,
                associated_address: None,
            }),
            flags,
            index: None,
        }
    }

    #[test]
    fn wildcard_uses_running_underlay_addresses_and_keeps_the_bound_port() {
        let wildcard = "0.0.0.0:9993".parse().unwrap();
        let ethernet = InterfaceFlags::UP | InterfaceFlags::RUNNING | InterfaceFlags::BROADCAST;
        let first = interface("en0", "192.168.1.9".parse().unwrap(), ethernet);
        let replacement = interface("en1", "10.27.1.2".parse().unwrap(), ethernet);
        let overlay = interface("tun7", "172.27.6.2".parse().unwrap(), ethernet);
        let other_overlay = interface("ztabcdef", "10.55.1.2".parse().unwrap(), ethernet);
        let macos_overlay = interface("feth8", "10.55.1.3".parse().unwrap(), ethernet);
        let down = interface("en2", "172.27.8.9".parse().unwrap(), InterfaceFlags::UP);
        let link_local = interface("en3", "169.254.1.2".parse().unwrap(), ethernet);
        assert_eq!(
            collect_candidates(
                wildcard,
                [
                    first.clone(),
                    first,
                    overlay.clone(),
                    other_overlay.clone(),
                    macos_overlay.clone(),
                    down,
                    link_local
                ]
            ),
            [wildcard, "192.168.1.9:9993".parse().unwrap()],
        );
        assert_eq!(
            collect_candidates(
                wildcard,
                [replacement, overlay, other_overlay, macos_overlay]
            ),
            [wildcard, "10.27.1.2:9993".parse().unwrap()],
        );
        assert_eq!(collect_candidates(wildcard, []), [wildcard]);
        let explicit = "172.27.6.2:3456".parse().unwrap();
        assert_eq!(udp_endpoint_candidates(explicit).unwrap(), [explicit]);
    }
}
