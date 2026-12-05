//! Exercise Windows Wintun and Ethernet TAP against an upstream core and signed controller.

#![cfg(windows)]

#[path = "../../../tests/overlay-peer.rs"]
mod overlay_peer;

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use overlay_peer::{OverlayPeer, assigned_sockets, echo, probe_dual_stack, required_path};
use rusttier_windows::{TunPolicy, serve_ethernet_tap, serve_managed_tun};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    DeleteUnicastIpAddressEntry, GetBestInterfaceEx, GetBestRoute2, GetIfEntry2,
    GetIpInterfaceEntry, GetUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

#[tokio::test]
#[ignore = "requires Administrator, the official Wintun DLL, and the pristine 1.16.2 fixture"]
async fn exchanges_dual_stack_udp_and_withdraws_routes_on_leave() {
    exercise_adapter(Some(required_path("RUSTTIER_TEST_WINTUN_DLL"))).await;
}

#[tokio::test]
#[ignore = "requires Administrator, signed TAP-Windows6, and the pristine 1.16.2 fixture"]
async fn exchanges_dual_stack_ethernet_and_withdraws_routes_on_leave() {
    exercise_adapter(None).await;
}

async fn exercise_adapter(wintun: Option<PathBuf>) {
    let fixture = OverlayPeer::start().await;
    let network = fixture.network;
    let handle = fixture.runtime.handle();
    let enabled = TunPolicy {
        allow_managed: true,
        allow_global: true,
        allow_default: false,
        allowed_prefixes: Vec::new(),
    };
    let (policy, updates) = watch::channel(enabled.clone());
    let (publish, mut status) = watch::channel(None);
    let node = handle.clone();
    let mut tunnel = tokio::spawn(async move {
        if let Some(dll) = wintun {
            let port = node
                .ip_port_with_local_addresses(network, Vec::new())
                .await
                .unwrap();
            serve_managed_tun(port, &dll, updates, publish).await
        } else {
            let port = node.frame_port(network).await.unwrap();
            serve_ethernet_tap(port, updates, publish).await
        }
    });

    let (ipv4, ipv6) = tokio::select! {
        result = &mut tunnel => panic!("Wintun task exited before creating the interface: {result:?}"),
        endpoints = timeout(Duration::from_secs(40), assigned_sockets()) => {
            endpoints.unwrap_or_else(|_| panic!("Wintun did not receive both assigned addresses for {network:016x}"))
        }
    };

    probe_dual_stack(&ipv4, &ipv6).await;

    let routed_v4 = "198.51.100.8".parse().unwrap();
    let routed_v6 = "2001:db8:717::8".parse().unwrap();
    let index = best_interface(routed_v4).expect("IPv4 managed route");
    assert_eq!(best_interface(routed_v6).unwrap(), index);
    {
        let ready = status.borrow();
        let ready = ready.as_ref().expect("reported Wintun interface");
        assert_eq!(ready.index, index);
        assert!(!ready.name.is_empty());
        assert_eq!(ready.addresses.len(), 2);
    }
    drop((ipv4, ipv6));
    policy.send_replace(TunPolicy {
        allow_managed: false,
        ..enabled.clone()
    });
    timeout(Duration::from_secs(10), async {
        loop {
            let addresses_removed = status.borrow().as_ref().is_some_and(|interface| {
                interface.index == index && interface.addresses.is_empty()
            });
            if addresses_removed
                && best_interface(routed_v4).ok() != Some(index)
                && best_interface(routed_v6).ok() != Some(index)
                && address_prefix(index, "172.27.6.2".parse().unwrap()).is_none()
                && address_prefix(index, "fd27:6::2".parse().unwrap()).is_none()
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("disabling managed IP withdrew the address and route configuration");
    policy.send_replace(enabled);
    let (ipv4, ipv6) = timeout(Duration::from_secs(10), assigned_sockets())
        .await
        .unwrap();
    assert_eq!(best_interface(routed_v4).unwrap(), index);
    probe_dual_stack(&ipv4, &ipv6).await;
    for (revision, gateway4, gateway6, mtu) in [
        (2, "172.27.6.11", "fd27:6::11", 1280),
        (3, "172.27.6.1", "fd27:6::1", 1500),
    ] {
        fixture.revise_routes(revision).await;
        timeout(Duration::from_secs(10), async {
            loop {
                if best_route(routed_v4).ok() == Some((index, gateway4.parse().unwrap()))
                    && best_route(routed_v6).ok() == Some((index, gateway6.parse().unwrap()))
                    && [AF_INET, AF_INET6]
                        .into_iter()
                        .all(|family| link_mtu(index, family) == Some(mtu))
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "revision {revision} did not update the original Wintun: {:?}, {:?}, {:?}",
                best_route(routed_v4),
                best_route(routed_v6),
                [link_mtu(index, AF_INET), link_mtu(index, AF_INET6)]
            )
        });
        probe_dual_stack(&ipv4, &ipv6).await;
    }
    drop((ipv4, ipv6));
    fixture.revise_routes(4).await;
    let assigned_v6 = "fd27:6::2".parse().unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if address_prefix(index, assigned_v6) == Some(64)
                && best_route("172.27.6.1".parse().unwrap()).ok()
                    == Some((index, "0.0.0.0".parse().unwrap()))
                && best_route("fd27:6::1".parse().unwrap()).ok()
                    == Some((index, "::".parse().unwrap()))
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the assigned prefixes did not keep their connected routes");
    let (ipv4, ipv6) = timeout(Duration::from_secs(10), assigned_sockets())
        .await
        .unwrap();
    probe_dual_stack(&ipv4, &ipv6).await;
    drop(ipv6);

    let row = address_key(index, assigned_v6);
    // SAFETY: The initialized key refers to our test adapter's IPv6 address.
    assert_eq!(
        unsafe { DeleteUnicastIpAddressEntry(&raw const row) },
        ERROR_SUCCESS
    );
    assert_eq!(address_prefix(index, assigned_v6), None);
    echo(&ipv4, "172.27.6.1:34001".parse().unwrap()).await;
    timeout(Duration::from_secs(25), async {
        while address_prefix(index, assigned_v6) != Some(64) {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Wintun did not restore the missing address without a controller update");
    let ipv6 = UdpSocket::bind("[fd27:6::2]:0").await.unwrap();
    probe_dual_stack(&ipv4, &ipv6).await;

    drop((ipv4, ipv6));
    handle.leave(network).await.unwrap();
    timeout(Duration::from_secs(15), tunnel)
        .await
        .expect("leave did not stop the Wintun task")
        .unwrap()
        .unwrap();
    assert!(status.borrow_and_update().is_none());
    timeout(Duration::from_secs(15), async {
        loop {
            let route_removed = [routed_v4, routed_v6]
                .into_iter()
                .all(|remote| best_interface(remote).ok() != Some(index));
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
    .expect("leave did not withdraw Wintun addresses and routes");
    fixture.shutdown().await;
}

fn best_interface(target: IpAddr) -> io::Result<u32> {
    let remote = sockaddr(target);
    let mut index = 0;
    // SAFETY: The sockaddr starts at the union address and the output is writable.
    let status = unsafe { GetBestInterfaceEx((&raw const remote).cast(), &raw mut index) };
    if status == ERROR_SUCCESS {
        Ok(index)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn sockaddr(target: IpAddr) -> SOCKADDR_INET {
    let mut remote = SOCKADDR_INET::default();
    match target {
        IpAddr::V4(ip) => {
            remote.Ipv4.sin_family = AF_INET;
            remote.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            remote.Ipv6.sin6_family = AF_INET6;
            remote.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    remote
}

fn best_route(target: IpAddr) -> io::Result<(u32, IpAddr)> {
    let index = best_interface(target)?;
    let remote = sockaddr(target);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: The destination and two writable IP Helper output rows are initialized.
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            index,
            std::ptr::null(),
            &raw const remote,
            0,
            &raw mut row,
            &raw mut source,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: A successful lookup returns a next hop in the destination family.
    let next_hop = unsafe {
        if target.is_ipv4() {
            IpAddr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
        } else {
            IpAddr::from(row.NextHop.Ipv6.sin6_addr.u.Byte)
        }
    };
    Ok((row.InterfaceIndex, next_hop))
}

fn address_key(index: u32, address: IpAddr) -> MIB_UNICASTIPADDRESS_ROW {
    MIB_UNICASTIPADDRESS_ROW {
        InterfaceIndex: index,
        Address: sockaddr(address),
        ..Default::default()
    }
}

fn address_prefix(index: u32, address: IpAddr) -> Option<u8> {
    let mut row = address_key(index, address);
    // SAFETY: The row has a valid key and is writable.
    (unsafe { GetUnicastIpAddressEntry(&raw mut row) } == ERROR_SUCCESS)
        .then_some(row.OnLinkPrefixLength)
}

fn link_mtu(index: u32, family: u16) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW {
        InterfaceIndex: index,
        Family: family,
        ..Default::default()
    };
    // SAFETY: IP Helper writes the row for the selected interface and family.
    (unsafe { GetIpInterfaceEntry(&raw mut row) } == ERROR_SUCCESS).then_some(row.NlMtu)
}

fn interface_exists(index: u32) -> bool {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: IP Helper writes the row for the supplied interface index.
    unsafe { GetIfEntry2(&raw mut row) == ERROR_SUCCESS }
}
