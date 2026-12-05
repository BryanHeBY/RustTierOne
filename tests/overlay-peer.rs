//! Run the pristine ZeroTier echo peer shared by desktop TUN tests.

use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusttier::{
    DirectoryStateStore, Identity, MoonRoot, NodeOptions, NodeRuntime, UdpTransport,
    WorldSigningKey, WorldType, sign_world, udp_endpoint_candidates, watch_udp_endpoints,
};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

struct StockPeer(Child);

impl Drop for StockPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct OverlayPeer {
    pub runtime: NodeRuntime,
    pub network: u64,
    endpoint_updates: tokio::task::JoinHandle<()>,
    _peer: StockPeer,
    _work: tempfile::TempDir,
}

impl OverlayPeer {
    pub async fn start() -> Self {
        let executable = required_path("RUSTTIER_TEST_ZT_PEER");
        let work = tempfile::tempdir().unwrap();
        let stock = work.path().join("stock");
        let local = work.path().join("local");
        let underlay = physical_test_address().await;
        let (id, network) = prepare_worlds(&stock, &local, underlay);
        fs::write(stock.join("desktop-routes"), "").unwrap();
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
        let underlay_socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let endpoint = underlay_socket.local_addr().unwrap();
        let runtime =
            NodeRuntime::start(store, UdpTransport(underlay_socket), NodeOptions::default())
                .await
                .unwrap();
        let handle = runtime.handle();
        assert!(
            udp_endpoint_candidates(endpoint)
                .unwrap()
                .contains(&SocketAddr::new(underlay, endpoint.port()))
        );
        let endpoint_updates = tokio::spawn(async move {
            watch_udp_endpoints(&handle, endpoint).await.unwrap();
        });
        runtime.handle().join(network).await.unwrap();
        Self {
            runtime,
            network,
            endpoint_updates,
            _peer: peer,
            _work: work,
        }
    }
    pub async fn revise_routes(&self, revision: u64) {
        let directory = self._work.path().join("stock");
        fs::write(directory.join("next-revision"), revision.to_string()).unwrap();
        fs::rename(
            directory.join("next-revision"),
            directory.join("route-revision"),
        )
        .unwrap();
        let handle = self.runtime.handle();
        timeout(Duration::from_secs(15), async {
            loop {
                if handle
                    .network(self.network)
                    .await
                    .unwrap()
                    .is_some_and(|config| config.revision == revision)
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("controller did not deliver route revision {revision}"));
    }

    pub async fn shutdown(self) {
        self.endpoint_updates.abort();
        self.runtime.shutdown().await.unwrap();
    }
}

pub async fn probe_dual_stack(ipv4: &UdpSocket, ipv6: &UdpSocket) {
    // Reach the peer's overlay addresses and then networks routed through it.
    for (source, direct, routed) in [
        (ipv4, "172.27.6.1:34001", "198.51.100.8:34001"),
        (ipv6, "[fd27:6::1]:34001", "[2001:db8:717::8]:34001"),
    ] {
        echo(source, direct.parse().unwrap()).await;
        echo(source, routed.parse().unwrap()).await;
        println!(
            "confirmed direct and routed echo from {}",
            source.local_addr().unwrap()
        );
    }
}

pub fn required_path(name: &str) -> PathBuf {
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

pub async fn assigned_sockets() -> (UdpSocket, UdpSocket) {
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

pub async fn echo(socket: &UdpSocket, target: SocketAddr) {
    let payload = b"RustTier overlay echo";
    let mut buffer = [0; 256];
    timeout(Duration::from_secs(20), async {
        loop {
            match socket.send_to(payload, target).await {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable
                    ) =>
                {
                    // The kernel can update its route after the address can be bound.
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
                Err(error) => panic!("could not send an overlay echo to {target}: {error}"),
            }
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
