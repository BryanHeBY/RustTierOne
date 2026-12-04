//! Exercise a Windows Wintun client against a pristine ZeroTier core and signed controller.

#![cfg(windows)]

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusttier::{
    DirectoryStateStore, Identity, MoonRoot, NodeOptions, NodeRuntime, UdpTransport,
    WorldSigningKey, WorldType, sign_world,
};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

struct StockPeer(Child);

impl Drop for StockPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires Administrator, the official Wintun DLL, and the pristine 1.16.2 fixture"]
async fn exchanges_dual_stack_udp_and_withdraws_routes_on_leave() {
    let dll = required_path("RUSTTIER_TEST_WINTUN_DLL");
    let executable = required_path("RUSTTIER_TEST_ZT_PEER");
    let work = tempfile::tempdir().unwrap();
    let stock = work.path().join("stock");
    let local = work.path().join("local");
    let underlay = physical_test_address().await;
    let (id, network) = prepare_worlds(&stock, &local, underlay);
    let mut peer = StockPeer(
        Command::new(executable)
            .arg(&stock)
            .arg(underlay.to_string())
            .arg(format!("{id:010x}"))
            .arg("--echo")
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    timeout(Duration::from_secs(20), async {
        while !stock.join("echo-ready").is_file() {
            if let Some(status) = peer.0.try_wait().unwrap() {
                panic!("stock peer exited before joining: {status}");
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("stock peer did not join its signed fixture network");

    let store = DirectoryStateStore::open(&local).unwrap();
    let underlay_socket = UdpSocket::bind((underlay, 0)).await.unwrap();
    let endpoint = underlay_socket.local_addr().unwrap();
    let runtime = NodeRuntime::start(store, UdpTransport(underlay_socket), NodeOptions::default())
        .await
        .unwrap();
    let handle = runtime.handle();
    handle.set_local_endpoints(vec![endpoint]).await.unwrap();
    handle.join(network).await.unwrap();
    let port = handle.ip_port(network).await.unwrap();
    let mut tunnel =
        tokio::spawn(async move { rusttier_windows::serve_tun(port, &dll, true).await });

    let (ipv4, ipv6) = tokio::select! {
        result = &mut tunnel => panic!("Wintun task exited before creating the interface: {result:?}"),
        endpoints = timeout(Duration::from_secs(40), assigned_sockets()) => {
            endpoints.unwrap_or_else(|_| panic!("Wintun did not receive both assigned addresses for {network:016x}"))
        }
    };

    // Reach the peer's overlay addresses and then networks routed through it.
    for (source, direct, routed) in [
        (&ipv4, "172.27.6.1:34001", "198.51.100.8:34001"),
        (&ipv6, "[fd27:6::1]:34001", "[2001:db8:717::8]:34001"),
    ] {
        echo(source, direct.parse().unwrap()).await;
        echo(source, routed.parse().unwrap()).await;
        println!(
            "confirmed direct and routed echo from {}",
            source.local_addr().unwrap()
        );
    }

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
    runtime.shutdown().await.unwrap();
}

fn required_path(name: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(name).unwrap_or_else(|| panic!("set {name} for the Wintun test")),
    )
}

async fn physical_test_address() -> IpAddr {
    // Connecting UDP selects a source interface without sending a datagram.
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket
        .connect((Ipv4Addr::new(192, 0, 2, 1), 9))
        .await
        .unwrap();
    let ip = socket.local_addr().unwrap().ip();
    assert!(!ip.is_loopback() && !ip.is_unspecified());
    ip
}

fn prepare_worlds(stock: &Path, local: &Path, underlay: IpAddr) -> (u64, u64) {
    let identity = Identity::generate(None).unwrap();
    let id = identity.address().as_u64();
    let roots = [MoonRoot {
        public_identity: identity.public_string().unwrap(),
        stable_endpoints: vec![SocketAddr::new(underlay, 9993)],
    }];
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let key = WorldSigningKey::generate().unwrap();
    let moon = sign_world(
        WorldType::Moon,
        id,
        timestamp,
        &key,
        key.public_key(),
        &roots,
    )
    .unwrap();
    let planet = sign_world(
        WorldType::Planet,
        id,
        timestamp,
        &key,
        key.public_key(),
        &roots,
    )
    .unwrap();
    for root in [stock, local] {
        fs::create_dir_all(root.join("moons.d")).unwrap();
        fs::write(root.join("moons.d").join(format!("{id:016x}.moon")), &moon).unwrap();
        fs::write(root.join("planet"), &planet).unwrap();
    }
    fs::write(
        stock.join("identity.secret"),
        identity.secret_string().unwrap(),
    )
    .unwrap();
    (id, (id << 24) | 6)
}

async fn assigned_sockets() -> (UdpSocket, UdpSocket) {
    loop {
        if let (Ok(ipv4), Ok(ipv6)) = (
            UdpSocket::bind("172.27.6.2:0").await,
            UdpSocket::bind("[fd27:6::2]:0").await,
        ) {
            return (ipv4, ipv6);
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn echo(socket: &UdpSocket, target: SocketAddr) {
    let payload = b"RustTier Wintun echo";
    let mut buffer = [0; 256];
    timeout(Duration::from_secs(20), async {
        loop {
            socket.send_to(payload, target).await.unwrap();
            if let Ok(result) =
                timeout(Duration::from_millis(600), socket.recv_from(&mut buffer)).await
            {
                let (length, source) = result.unwrap();
                if source == target {
                    assert_eq!(&buffer[..length], payload);
                    break;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no response from stock peer at {target}"));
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
