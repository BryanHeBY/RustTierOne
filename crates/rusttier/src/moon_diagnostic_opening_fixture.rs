//! Private signed Moon + controller fixture. It never enables a retry.
use std::{
    collections::BTreeSet,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::AsyncRead,
    net::{TcpSocket, UdpSocket},
    time::sleep,
};

use super::*;
use crate::{
    DirectoryStateStore, MoonRoot, NetworkStatus, NodeOptions, NodeRuntime, PeerMeasurementMode,
    PeerMeasurementObserver, PeerSpeedTestError, PeerSpeedTestOptions, StateKey, StateStore,
    UdpTransport, WorldSigningKey, WorldType, sign_world,
};

const ROOT_IP: &str = "198.18.40.1";
const CLIENT_IP: &str = "198.18.40.2";
const CONTROLLER_IP: &str = "198.18.40.3";
const DEADLINE: Duration = Duration::from_secs(12);

fn fixture_path(name: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .expect("private fixture launch input missing")
}

fn require_namespace() {
    for (kind, variable) in [("net", "RTO_OUTER_NETNS"), ("user", "RTO_OUTER_USERNS")] {
        let outside = fixture_path(variable);
        assert_ne!(
            fs::read_link(format!("/proc/thread-self/ns/{kind}")).unwrap(),
            outside
        );
    }
    let interfaces = getifaddrs::getifaddrs().unwrap().collect::<Vec<_>>();
    assert!(!interfaces.is_empty() && interfaces.iter().all(|link| link.name == "lo"));
    let default = |path: &str, width: usize| {
        fs::read_to_string(path).unwrap().lines().any(|line| {
            let destination = line
                .split_ascii_whitespace()
                .nth(if width == 8 { 1 } else { 0 });
            // Linux may show a non-forwarding ::/0 reject entry even in an
            // empty namespace; the launcher additionally checks ip route.
            destination.is_some_and(|address| {
                address.len() == width && address.bytes().all(|byte| byte == b'0')
            }) && (width == 8 || !line.ends_with(" lo"))
        })
    };
    assert!(!default("/proc/net/route", 8) && !default("/proc/net/ipv6_route", 32));
}

fn identity(idtool: &Path, directory: &Path) -> (u64, String) {
    fs::create_dir(directory).unwrap();
    let public = directory.join("identity.public");
    let secret = directory.join("identity.secret");
    assert!(
        Command::new(idtool)
            .arg("generate")
            .arg(&secret)
            .arg(&public)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let value = fs::read_to_string(public).unwrap().trim().to_owned();
    (
        u64::from_str_radix(value.split(':').next().unwrap(), 16).unwrap(),
        value,
    )
}

struct PrivateChild(Child);

impl Drop for PrivateChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct PrivateWire {
    udp: UdpTransport,
    permitted: BTreeSet<IpAddr>,
}

impl WireTransport for PrivateWire {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        loop {
            let packet = self.udp.receive(buffer).await?;
            if self.permitted.contains(&packet.remote.ip()) {
                return Ok(packet);
            }
        }
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if !self.permitted.contains(&packet.remote.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.udp.send(packet).await
    }

    fn allow_path(&self, _: Option<crate::NodeId>, _: i64, remote: SocketAddr) -> bool {
        self.permitted.contains(&remote.ip())
    }
}

async fn udp(ip: &str) -> PrivateWire {
    PrivateWire {
        udp: UdpTransport(UdpSocket::bind(format!("{ip}:9993")).await.unwrap()),
        permitted: [ROOT_IP, CLIENT_IP, CONTROLLER_IP]
            .into_iter()
            .map(|address| address.parse().unwrap())
            .collect(),
    }
}

async fn connect_from_client(remote: SocketAddr) -> io::Result<TcpStream> {
    let source: SocketAddr = format!("{CLIENT_IP}:0").parse().unwrap();
    let socket = TcpSocket::new_v4()?;
    socket.bind(source)?;
    let stream = socket.connect(remote).await?;
    if stream.local_addr()?.ip() != source.ip() || stream.peer_addr()? != remote {
        return Err(io::Error::other(
            "TCP connection left its exact private fixture addresses",
        ));
    }
    Ok(stream)
}

async fn wait_for_members(node: &NodeHandle, network: u64) {
    timeout(DEADLINE, async {
        loop {
            if node.networks().await.unwrap().iter().any(|entry| {
                entry.id == network && entry.status == NetworkStatus::Ok && !entry.public
            }) {
                return;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("private controller did not authorize the fixture node");
}

#[derive(Default)]
struct ProxyCounters {
    sent_to_root: AtomicUsize,
    held_from_root: AtomicUsize,
}

async fn encrypted_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = usize::from(reader.read_u16().await?);
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

async fn proxy(
    listen: TcpListener,
    root: SocketAddr,
    counts: Arc<ProxyCounters>,
    stop: oneshot::Receiver<()>,
) -> io::Result<()> {
    let (mut client, _) = listen.accept().await?;
    let mut server = connect_from_client(root).await?;
    let mut preface = [0; 4];
    client.read_exact(&mut preface).await?;
    server.write_all(&preface).await?;
    server.read_exact(&mut preface).await?;
    client.write_all(&preface).await?;
    let (mut client_read, _client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let to_root = async {
        loop {
            let encrypted = encrypted_frame(&mut client_read).await?;
            server_write.write_u16(encrypted.len() as u16).await?;
            server_write.write_all(&encrypted).await?;
            counts.sent_to_root.fetch_add(1, Ordering::Relaxed);
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    let held = async {
        loop {
            let _ = encrypted_frame(&mut server_read).await?;
            // Never forward a post-preface reply; do not infer its type from
            // ciphertext or hold a payload capture on disk.
            counts.held_from_root.fetch_add(1, Ordering::Relaxed);
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        result = to_root => result,
        result = held => result,
        _ = stop => Ok(()),
    }
}

fn rows(trace: &Path) -> Vec<[String; 9]> {
    fs::read_to_string(trace)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            line.split('\t')
                .map(str::to_owned)
                .collect::<Vec<_>>()
                .try_into()
                .ok()
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires the private signed-Moon Opening fixture launcher"]
async fn temporary_measurement_real_signed_moon_opening_cut() {
    require_namespace();
    let work = fixture_path("RTO_FIXTURE_ROOT");
    let trace = fixture_path("RUSTTIER_SPEED_SEQUENCE_FILE");
    assert_eq!(trace.parent(), Some(work.as_path()));
    let temp = tempfile::tempdir_in(work).unwrap();
    let controller_dir = temp.path().join("controller");
    let root_dir = temp.path().join("root");
    let client_dir = temp.path().join("client");
    let idtool = fixture_path("RTO_FIXTURE_IDTOOL");
    let (controller_id, controller_public) = identity(&idtool, &controller_dir);
    let (root_id, root_public) = identity(&idtool, &root_dir);
    let (client_id, _) = identity(&idtool, &client_dir);
    let world = root_id ^ (1 << 45);
    let network = (controller_id << 24) | 5;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let signer = WorldSigningKey::generate().unwrap();
    let roots = [
        MoonRoot {
            public_identity: root_public,
            stable_endpoints: vec![format!("{ROOT_IP}:9993").parse().unwrap()],
        },
        MoonRoot {
            public_identity: controller_public,
            stable_endpoints: vec![format!("{CONTROLLER_IP}:9993").parse().unwrap()],
        },
    ];
    let moon = sign_world(
        WorldType::Moon,
        world,
        ts,
        &signer,
        signer.public_key(),
        &roots,
    )
    .unwrap();
    let planet = sign_world(
        WorldType::Planet,
        controller_id ^ (1 << 46),
        ts,
        &signer,
        signer.public_key(),
        &roots,
    )
    .unwrap();
    for dir in [&controller_dir, &root_dir, &client_dir] {
        DirectoryStateStore::open(dir)
            .unwrap()
            .save(StateKey::Planet, Some(&planet))
            .unwrap();
    }

    let mut controller = PrivateChild(
        Command::new(fixture_path("RTO_FIXTURE_CONTROLLER"))
            .arg(&controller_dir)
            .arg(CONTROLLER_IP)
            .arg(format!("{controller_id:010x}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let (root_wire, root_streams) = MoonTcpTransport::new(udp(ROOT_IP).await);
    let (client_wire, client_streams) = MoonTcpTransport::new(udp(CLIENT_IP).await);
    let root = NodeRuntime::start(
        DirectoryStateStore::open(&root_dir).unwrap(),
        root_wire,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let client = NodeRuntime::start(
        DirectoryStateStore::open(&client_dir).unwrap(),
        client_wire,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let (root_node, client_node) = (root.handle(), client.handle());
    assert_eq!(root_node.id().as_u64(), root_id);
    assert_eq!(client_node.id().as_u64(), client_id);
    for node in [&root_node, &client_node] {
        node.install_moon(world, moon.clone()).await.unwrap();
        node.orbit(world, None).await.unwrap();
        node.join(network).await.unwrap();
    }
    tokio::join!(
        wait_for_members(&root_node, network),
        wait_for_members(&client_node, network)
    );
    assert!(controller.0.try_wait().unwrap().is_none());
    println!("Signed private Moon and private controller: both members authorized");

    let root_tcp = TcpListener::bind(format!("{ROOT_IP}:0")).await.unwrap();
    let root_address = root_tcp.local_addr().unwrap();
    let listen = tokio::spawn(async move { root_streams.listen(root_tcp).await });
    let permanent = client_streams
        .connect(
            connect_from_client(root_address).await.unwrap(),
            world,
            root_id,
        )
        .await
        .unwrap();
    client_node
        .replace_moon_endpoints(vec![permanent])
        .await
        .unwrap();
    timeout(DEADLINE, client_node.probe_moon_path(permanent))
        .await
        .unwrap()
        .expect("persistent TCP must have a native authenticated reply");
    timeout(
        DEADLINE,
        client_node.peer_speed_test_support(root_id, network),
    )
    .await
    .unwrap()
    .expect("root must support authenticated measurement");
    let credentials = client_node
        .peer_speed_test_networks(vec![root_id])
        .await
        .unwrap();
    assert!(credentials.get(&root_id).unwrap().contains(&network));
    println!("Permanent TCP: native authenticated reply and speed credentials");

    let listen_proxy = TcpListener::bind(format!("{ROOT_IP}:0")).await.unwrap();
    let target = listen_proxy.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let counters = Arc::new(ProxyCounters::default());
    let relay = tokio::spawn(proxy(listen_proxy, root_address, counters.clone(), stopped));
    let mut closed = client_streams.closed_streams();
    let temporary = client_streams
        .attach_diagnostic_path(
            world,
            root_id,
            target,
            Some(connect_from_client(target).await.unwrap()),
        )
        .await
        .unwrap();
    let DiagnosticPath::Tcp(temp_tcp) = &temporary else {
        panic!("expected a private TCP guard")
    };
    let temp_id = temp_tcp.socket;
    assert_ne!(Some(temp_id), permanent.stream_socket());
    let (confirmed, confirmation) = tokio::sync::watch::channel(None);
    let (attempt_terminal, terminal) = oneshot::channel();
    let attempt = crate::peer_speed_test::OpeningAttempt::new(
        temp_id,
        client_streams.closed_streams(),
        attempt_terminal,
    );
    let measured = temporary.run(|path| {
        client_node.moon_measurement_inner(
            path,
            network,
            PeerSpeedTestOptions::unpaced(500),
            PeerMeasurementMode::Upload,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
            Some(attempt),
        )
    });
    tokio::pin!(measured);
    let id = tokio::select! {
        result = &mut measured => panic!("measurement did not remain Opening: {result:?}"),
        id = timeout(Duration::from_secs(4), async {
            loop {
                if let Some(row) = rows(&trace).into_iter().find(|row| row[3] == "rx" && row[5] == "23" && row[8] == "authorized-open") {
                    if counters.held_from_root.load(Ordering::Relaxed) != 0 {
                        break row[2].clone();
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
        }) => id.expect("no native authorized Open or withheld root frame on the private TCP"),
    };
    stop.send(()).unwrap();
    relay.await.unwrap().unwrap();
    assert_eq!(
        timeout(WAIT, closed.recv()).await.unwrap().unwrap(),
        temp_id
    );
    assert!(!client_streams.is_connected(temp_id));
    assert!(matches!(
        timeout(DEADLINE, &mut measured).await.unwrap(),
        Some(Err(PeerSpeedTestError::MeasurementUnconfirmed))
    ));
    assert!(confirmation.borrow().is_none());
    let crate::peer_speed_test::OpeningTerminal::FirstOpeningDetach(witness) =
        timeout(WAIT, terminal).await.unwrap().unwrap()
    else {
        panic!("the owning Engine did not attest to a detached first Opening");
    };
    assert_eq!(witness.socket, temp_id);
    assert_ne!(witness.first_nonce, 0);

    let trace_rows = timeout(WAIT, async {
        loop {
            let read = rows(&trace);
            if read.iter().any(|row| {
                row[2] == id && row[3] == "end" && row[4] == "opening" && row[8] == "unconfirmed"
            }) {
                break read;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Opening terminal metadata was not flushed");
    let transaction = trace_rows
        .iter()
        .filter(|row| row[2] == id)
        .collect::<Vec<_>>();
    assert!(
        transaction
            .iter()
            .any(|row| row[3] == "tx" && row[5] == "23" && row[8] == "admitted")
    );
    assert!(
        transaction
            .iter()
            .any(|row| row[3] == "tx" && row[5] == "24" && row[8] == "admitted")
    );
    assert!(
        transaction
            .iter()
            .any(|row| row[3] == "end" && row[4] == "opening" && row[8] == "unconfirmed")
    );
    assert!(
        transaction
            .iter()
            .all(|row| !matches!(row[5].as_str(), "3" | "5" | "9"))
    );
    assert!(
        fs::read_to_string(&trace)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("# terminal"))
            .next_back()
            .is_some_and(|line| line.ends_with("dropped=0"))
    );
    assert!(counters.sent_to_root.load(Ordering::Relaxed) > 0);
    assert!(counters.held_from_root.load(Ordering::Relaxed) > 0);
    assert!(client_streams.is_connected(permanent.stream_socket().unwrap()));
    timeout(WAIT, client_node.probe_moon_path(permanent))
        .await
        .unwrap()
        .expect("same permanent TCP still authenticates after the measurement detach");
    println!(
        "OPENING_CUT: authorized-open=yes exact-detach=yes engine-opening-witness=yes result=unconfirmed confirmed=none confirm_or_bulk_admission=0 trace_drops=0 root_frames_withheld={} client_frames_forwarded={} permanent_same_socket_auth=yes",
        counters.held_from_root.load(Ordering::Relaxed),
        counters.sent_to_root.load(Ordering::Relaxed)
    );

    listen.abort();
    root.shutdown().await.unwrap();
    client.shutdown().await.unwrap();
}
