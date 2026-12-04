//! Exercise a Windows Wintun client against a pristine ZeroTier core and signed controller.

#![cfg(windows)]

#[path = "../../../tests/overlay-peer.rs"]
mod overlay_peer;

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use overlay_peer::{OverlayPeer, assigned_sockets, probe_dual_stack, required_path};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

#[tokio::test]
#[ignore = "requires Administrator, the official Wintun DLL, and the pristine 1.16.2 fixture"]
async fn exchanges_dual_stack_udp_and_withdraws_routes_on_leave() {
    let dll = required_path("RUSTTIER_TEST_WINTUN_DLL");
    let fixture = OverlayPeer::start().await;
    let network = fixture.network;
    let handle = fixture.runtime.handle();
    let port = handle.ip_port(network).await.unwrap();
    let mut tunnel =
        tokio::spawn(async move { rusttier_windows::serve_tun(port, &dll, true).await });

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
    drop((ipv4, ipv6));
    handle.leave(network).await.unwrap();
    timeout(Duration::from_secs(15), tunnel)
        .await
        .expect("leave did not stop the Wintun task")
        .unwrap()
        .unwrap();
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
    fixture.runtime.shutdown().await.unwrap();
}

fn best_interface(target: IpAddr) -> io::Result<u32> {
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
    let mut index = 0;
    // SAFETY: The sockaddr starts at the union address and the output is writable.
    let status = unsafe { GetBestInterfaceEx((&raw const remote).cast(), &raw mut index) };
    if status == ERROR_SUCCESS {
        Ok(index)
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn interface_exists(index: u32) -> bool {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: IP Helper writes the row for the supplied interface index.
    unsafe { GetIfEntry2(&raw mut row) == ERROR_SUCCESS }
}
