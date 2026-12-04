//! Verify real Darwin addresses and routes with an unmodified ZeroTier peer.

#![cfg(target_os = "macos")]

#[path = "../../../tests/overlay-peer.rs"]
mod overlay_peer;

use std::net::IpAddr;
use std::time::Duration;

use overlay_peer::{OverlayPeer, assigned_sockets, echo, probe_dual_stack};
use route_manager::{Route, RouteManager};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

#[tokio::test]
#[ignore = "requires root for utun and the pristine 1.16.2 peer fixture"]
async fn exchanges_dual_stack_udp_and_withdraws_routes_on_leave() {
    let prefixes = [
        ("198.51.100.8".parse().unwrap(), 32),
        ("2001:db8:717::8".parse().unwrap(), 128),
    ];
    let mut routes = RouteManager::new().unwrap();
    // SAFETY: lo0 is a NUL-terminated interface name understood by Darwin.
    let loopback = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert_ne!(loopback, 0);
    let blocked_link = Route::new("172.27.6.0".parse().unwrap(), 24)
        .with_if_index(loopback)
        .with_gateway("127.0.0.1".parse().unwrap());
    routes.add(&blocked_link).unwrap();
    let blocker = RouteCleanup(blocked_link);

    let fixture = OverlayPeer::start().await;
    let handle = fixture.runtime.handle();
    let port = handle
        .ip_port_with_local_addresses(fixture.network, Vec::new())
        .await
        .unwrap();
    let mut tunnel = tokio::spawn(rusttier_macos::serve_tun(port, true));
    let (ipv4, ipv6) = tokio::select! {
        result = &mut tunnel => panic!("utun task exited before creating the interface: {result:?}"),
        endpoints = timeout(Duration::from_secs(40), assigned_sockets()) => {
            endpoints.expect("utun did not receive both controller addresses")
        }
    };

    echo(&ipv6, "[2001:db8:717::8]:34001".parse().unwrap()).await;
    assert!(
        route_to(&mut routes, prefixes[0]).is_none(),
        "IPv4 gateway route escaped to the conflicting interface"
    );
    let index = route_to(&mut routes, prefixes[1])
        .unwrap()
        .if_index()
        .unwrap();
    drop(blocker);
    wait_for_routes(&mut routes, prefixes, [(index, None), (index, None)]).await;
    probe_dual_stack(&ipv4, &ipv6).await;

    fixture.revise_routes(2).await;
    wait_for_mtu(index, 1280).await;
    wait_for_routes(&mut routes, prefixes, [(index, None), (index, None)]).await;
    probe_dual_stack(&ipv4, &ipv6).await;
    assert!(
        interface_exists(index),
        "gateway and MTU updates must retain the utun"
    );

    drop(ipv6);
    let output = std::process::Command::new("/sbin/ifconfig")
        .args([
            device_name(index).unwrap().as_str(),
            "inet6",
            "fd27:6::2",
            "delete",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "could not remove utun address: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(UdpSocket::bind("[fd27:6::2]:0").await.is_err());
    echo(&ipv4, "172.27.6.1:34001".parse().unwrap()).await;
    let ipv6 = timeout(Duration::from_secs(25), async {
        loop {
            if let Ok(socket) = UdpSocket::bind("[fd27:6::2]:0").await {
                break socket;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("utun did not restore its IPv6 address without a controller update");
    probe_dual_stack(&ipv4, &ipv6).await;

    // Simulate another service taking ownership before the next update and leave.
    let previous = route_to(&mut routes, prefixes[0]).unwrap();
    routes.delete(&previous).unwrap();
    let foreign = Route::new(prefixes[0].0, prefixes[0].1)
        .with_if_index(loopback)
        .with_gateway("127.0.0.1".parse().unwrap());
    routes.add(&foreign).unwrap();
    let _cleanup = RouteCleanup(foreign);

    fixture.revise_routes(3).await;
    wait_for_routes(
        &mut routes,
        prefixes,
        [(loopback, Some("127.0.0.1")), (index, None)],
    )
    .await;
    echo(&ipv4, "172.27.6.1:34001".parse().unwrap()).await;
    echo(&ipv6, "[2001:db8:717::8]:34001".parse().unwrap()).await;

    drop((ipv4, ipv6));
    fixture.revise_routes(5).await;
    timeout(Duration::from_secs(15), async {
        while route_to(&mut routes, prefixes[1]).is_some() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("owned IPv6 route survived the withdrawal");
    let (ipv4, ipv6) = timeout(Duration::from_secs(15), assigned_sockets())
        .await
        .unwrap();
    echo(&ipv4, "172.27.6.1:34001".parse().unwrap()).await;
    echo(&ipv6, "[fd27:6::1]:34001".parse().unwrap()).await;
    assert_eq!(
        route_to(&mut routes, prefixes[0]).unwrap().if_index(),
        Some(loopback)
    );
    let direct = ("172.27.6.0".parse().unwrap(), 24);
    let index = route_to(&mut routes, direct).unwrap().if_index().unwrap();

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
    assert_eq!(
        route_to(&mut routes, prefixes[0]).unwrap().if_index(),
        Some(loopback)
    );
    assert!(route_to(&mut routes, prefixes[1]).is_none());
    println!("confirmed removal of utun {index} and preservation of the replacement route");
    fixture.shutdown().await;
}

struct RouteCleanup(Route);

impl Drop for RouteCleanup {
    fn drop(&mut self) {
        let _ = RouteManager::new().and_then(|mut manager| manager.delete(&self.0));
    }
}

fn route_to(manager: &mut RouteManager, (address, prefix): (IpAddr, u8)) -> Option<Route> {
    manager.list().unwrap().into_iter().find(|route| {
        route.destination() == address && route.prefix() == prefix && !route.if_scope()
    })
}

async fn wait_for_routes(
    manager: &mut RouteManager,
    prefixes: [(IpAddr, u8); 2],
    expected: [(u32, Option<&str>); 2],
) {
    timeout(Duration::from_secs(10), async {
        loop {
            if prefixes
                .into_iter()
                .zip(expected)
                .all(|(prefix, (index, gateway))| {
                    route_to(manager, prefix).is_some_and(|route| {
                        route.if_index() == Some(index)
                            && route.gateway() == gateway.map(|ip| ip.parse().unwrap())
                    })
                })
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {expected:?}, found {:?}",
            prefixes.map(|prefix| route_to(manager, prefix))
        )
    });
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

async fn wait_for_mtu(index: u32, mtu: u16) {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(name) = device_name(index) {
                let output = std::process::Command::new("/sbin/ifconfig")
                    .arg(name)
                    .output()
                    .unwrap();
                let expected = format!("mtu {mtu}");
                if output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains(&expected)
                {
                    break;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("utun did not adopt the new MTU");
}

fn device_name(index: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: The array has the size required by if_indextoname.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    if found.is_null() {
        return None;
    }
    // SAFETY: if_indextoname wrote a terminated name into the array.
    Some(
        unsafe { std::ffi::CStr::from_ptr(found) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn interface_exists(index: u32) -> bool {
    device_name(index).is_some()
}
