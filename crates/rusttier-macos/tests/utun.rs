//! Verify real Darwin addresses and routes with an unmodified ZeroTier peer.

#![cfg(target_os = "macos")]

#[path = "../../../tests/overlay-peer.rs"]
mod overlay_peer;

use std::net::IpAddr;
use std::time::Duration;

use overlay_peer::{OverlayPeer, assigned_sockets, probe_dual_stack};
use route_manager::RouteManager;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

#[tokio::test]
#[ignore = "requires root for utun and the pristine 1.16.2 peer fixture"]
async fn exchanges_dual_stack_udp_and_withdraws_routes_on_leave() {
    let fixture = OverlayPeer::start().await;
    let handle = fixture.runtime.handle();
    let port = handle.ip_port(fixture.network).await.unwrap();
    let mut tunnel = tokio::spawn(rusttier_macos::serve_tun(port, true));
    let (ipv4, ipv6) = tokio::select! {
        result = &mut tunnel => panic!("utun task exited before creating the interface: {result:?}"),
        endpoints = timeout(Duration::from_secs(40), assigned_sockets()) => {
            endpoints.expect("utun did not receive both controller addresses")
        }
    };

    probe_dual_stack(&ipv4, &ipv6).await;
    let prefixes = [
        ("198.51.100.0".parse().unwrap(), 24),
        ("2001:db8:717::".parse().unwrap(), 64),
    ];
    let mut routes = RouteManager::new().unwrap();
    let [ipv4_route, ipv6_route] = route_interfaces(&mut routes, prefixes);
    let index = ipv4_route.expect("IPv4 managed utun route");
    assert_eq!(ipv6_route, Some(index), "IPv6 managed utun route");
    assert!(interface_exists(index));

    drop((ipv4, ipv6));
    handle.leave(fixture.network).await.unwrap();
    timeout(Duration::from_secs(15), tunnel)
        .await
        .expect("leave did not stop the utun task")
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(15), async {
        loop {
            let route_removed = route_interfaces(&mut routes, prefixes)
                .into_iter()
                .all(|interface| interface != Some(index));
            if route_removed
                && !interface_exists(index)
                && UdpSocket::bind("172.27.6.2:0").await.is_err()
                && UdpSocket::bind("[fd27:6::2]:0").await.is_err()
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("leave did not withdraw utun, addresses and both managed routes");
    println!("confirmed removal of utun {index}, both addresses and both routes");
    fixture.runtime.shutdown().await.unwrap();
}

fn route_interfaces(manager: &mut RouteManager, prefixes: [(IpAddr, u8); 2]) -> [Option<u32>; 2] {
    let routes = manager.list().unwrap();
    prefixes.map(|(address, prefix)| {
        routes
            .iter()
            .find(|route| route.destination() == address && route.prefix() == prefix)
            .and_then(|route| route.if_index())
    })
}

fn interface_exists(index: u32) -> bool {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: The array has the size required by if_indextoname.
    !unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null()
}
