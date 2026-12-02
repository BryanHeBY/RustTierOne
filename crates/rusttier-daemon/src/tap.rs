use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use rusttier::{FramePort, NetworkConfig, NetworkStatus, NodeHandle, OwnedFrame};
use tokio::task::{AbortHandle, JoinSet};
use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

use crate::policy::{NetworkPolicies, NetworkPolicy};
use crate::routes::ManagedRoutes;

const HEADER_LEN: usize = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TapState {
    Ready(String),
    Failed(i32),
}

#[derive(Clone, Default)]
pub struct TapStates(Arc<RwLock<HashMap<u64, TapState>>>);

impl TapStates {
    pub fn get(&self, network: u64) -> Option<TapState> {
        self.0.read().unwrap().get(&network).cloned()
    }

    fn set(&self, network: u64, state: TapState) {
        self.0.write().unwrap().insert(network, state);
    }

    fn remove(&self, network: u64) {
        self.0.write().unwrap().remove(&network);
    }
}

pub async fn run(node: NodeHandle, states: TapStates, policies: NetworkPolicies) {
    let mut membership = node.memberships();
    let mut tasks = JoinSet::new();
    let mut handles: HashMap<u64, AbortHandle> = HashMap::new();
    loop {
        let networks = membership.borrow_and_update().clone();
        handles.retain(|network, task| {
            if networks.contains(network) && !task.is_finished() {
                return true;
            }
            task.abort();
            states.remove(*network);
            false
        });
        for network in networks {
            handles.entry(network).or_insert_with(|| {
                tasks.spawn(serve_network(
                    node.clone(),
                    network,
                    states.clone(),
                    policies.clone(),
                ))
            });
        }
        tokio::select! {
            update = membership.changed() => {
                if update.is_err() {
                    return;
                }
            }
            task = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = task && !error.is_cancelled() {
                    eprintln!("rusttierd TAP worker failed: {error}");
                }
            }
        }
    }
}

async fn serve_network(
    node: NodeHandle,
    network: u64,
    states: TapStates,
    policies: NetworkPolicies,
) {
    loop {
        let result = match node.frame_port(network).await {
            Ok(mut port) => run_port(&mut port, network, &states, &policies).await,
            Err(error) => Err(io::Error::other(error)),
        };
        if let Err(error) = result {
            let state = TapState::Failed(error.raw_os_error().unwrap_or(libc::EIO));
            if states.get(network).as_ref() != Some(&state) {
                eprintln!("rusttierd TAP for {network:016x}: {error}");
            }
            states.set(network, state);
        } else {
            states.remove(network);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

type MulticastGroup = ([u8; 6], u32);

async fn run_port(
    port: &mut FramePort,
    network: u64,
    states: &TapStates,
    policies: &NetworkPolicies,
) -> io::Result<()> {
    let mut subscriptions = BTreeSet::new();
    let result = bridge(port, network, states, policies, &mut subscriptions).await;
    for (mac, adi) in subscriptions {
        let _ = port.multicast(mac, adi, false).await;
    }
    result
}

async fn bridge(
    port: &mut FramePort,
    network: u64,
    states: &TapStates,
    policies: &NetworkPolicies,
    subscriptions: &mut BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let mut configuration = port.configuration();
    let mut policy_updates = policies.subscribe();
    let mut tap = None;
    let mut buffer = vec![0; 65_536];
    let mut scan = tokio::time::interval(Duration::from_secs(1));
    let mut route_retry = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    route_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let config = configuration.borrow_and_update().clone();
        let Some(config) = config else { return Ok(()) };
        let policy = policy_updates
            .borrow_and_update()
            .get(&network)
            .cloned()
            .unwrap_or_default();
        if config.status != NetworkStatus::Ok {
            tap = None;
            states.remove(network);
            sync_groups(port, subscriptions, BTreeSet::new()).await?;
            if configuration.changed().await.is_err() {
                return Ok(());
            }
            continue;
        }
        if tap.is_none() {
            tap = Some(Tap::open(&config)?);
        }
        let tap = tap.as_mut().unwrap();
        tap.apply(&config, &policy)?;
        tap.apply_routes(&config, &policy).await?;
        sync_groups(port, subscriptions, tap.groups()?).await?;
        states.set(network, TapState::Ready(tap.name.clone()));

        loop {
            tokio::select! {
                update = configuration.changed() => {
                    if update.is_err() {
                        return Ok(());
                    }
                    break;
                }
                _ = policy_updates.changed() => break,
                size = tap.device.recv(&mut buffer) => {
                    let size = size?;
                    if size == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    if size <= HEADER_LEN + usize::from(tap.mtu)
                        && let Some(frame) = decode_frame(&buffer[..size])
                    {
                        port.send(frame).await.map_err(io::Error::other)?;
                    }
                }
                frame = port.receive() => {
                    let Some(frame) = frame else { return Ok(()) };
                    if frame.payload.len() <= usize::from(tap.mtu) {
                        tap.write(frame).await?;
                    }
                }
                _ = scan.tick() => sync_groups(port, subscriptions, tap.groups()?).await?,
                _ = route_retry.tick() => tap.apply_routes(&config, &policy).await?,
            }
        }
    }
}

struct Tap {
    device: AsyncDevice,
    name: String,
    mac: [u8; 6],
    mtu: u16,
    addresses: BTreeSet<(IpAddr, u8)>,
    routes: ManagedRoutes,
}

impl Tap {
    fn open(config: &NetworkConfig) -> io::Result<Self> {
        let mtu = validate_mtu(config.mtu)?;
        let device = DeviceBuilder::new()
            .layer(Layer::L2)
            .name("rt%d")
            .packet_information(false)
            .mac_addr(config.mac)
            .mtu(mtu)
            .build_async()?;
        let name = device.name()?;
        let routes = ManagedRoutes::new(device.if_index()?)?;
        Ok(Self {
            device,
            name,
            mac: config.mac,
            mtu,
            addresses: BTreeSet::new(),
            routes,
        })
    }

    fn apply(&mut self, config: &NetworkConfig, policy: &NetworkPolicy) -> io::Result<()> {
        let mtu = validate_mtu(config.mtu)?;
        if mtu != self.mtu {
            self.device.set_mtu(mtu)?;
            self.mtu = mtu;
        }
        if self.mac != config.mac {
            self.device.enabled(false)?;
            self.device.set_mac_address(config.mac)?;
            self.device.enabled(true)?;
            self.mac = config.mac;
        }
        let addresses = config
            .assigned_addresses
            .iter()
            .filter(|prefix| {
                prefix.prefix_len != 0
                    && IpNet::new(prefix.address, prefix.prefix_len)
                        .is_ok_and(|network| policy.allows(network))
            })
            .map(|prefix| (prefix.address, prefix.prefix_len))
            .collect::<BTreeSet<_>>();
        let removed_ips: BTreeSet<_> = self
            .addresses
            .difference(&addresses)
            .map(|&(ip, _)| ip)
            .collect();
        for &ip in &removed_ips {
            self.device.remove_address(ip)?;
        }
        for &(ip, prefix) in &addresses {
            if self.addresses.contains(&(ip, prefix)) && !removed_ips.contains(&ip) {
                continue;
            }
            match ip {
                IpAddr::V4(ip) => self.device.add_address_v4(ip, prefix)?,
                IpAddr::V6(ip) => self.device.add_address_v6(ip, prefix)?,
            }
        }
        self.addresses = addresses;
        Ok(())
    }

    async fn apply_routes(
        &mut self,
        config: &NetworkConfig,
        policy: &NetworkPolicy,
    ) -> io::Result<()> {
        let addresses = if config.routes.is_empty() {
            Vec::new()
        } else {
            self.device.addresses()?
        };
        self.routes
            .apply(config, policy, &self.addresses, &addresses)
            .await;
        Ok(())
    }

    async fn write(&self, frame: OwnedFrame) -> io::Result<()> {
        let header = ethernet_header(&frame);
        let buffers = [IoSlice::new(&header), IoSlice::new(&frame.payload)];
        let size = self.device.send_vectored(&buffers).await?;
        if size != header.len() + frame.payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    fn groups(&self) -> io::Result<BTreeSet<MulticastGroup>> {
        let mut groups: BTreeSet<_> = self
            .device
            .addresses()?
            .into_iter()
            .map(resolution_group)
            .collect();
        if let Ok(entries) = fs::read_to_string("/proc/net/dev_mcast") {
            groups.extend(device_groups(&entries, &self.name));
        }
        Ok(groups)
    }
}

fn validate_mtu(mtu: u32) -> io::Result<u16> {
    if !(1280..=10_000).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ZeroTier MTU",
        ));
    }
    Ok(mtu as u16)
}

fn resolution_group(address: IpAddr) -> MulticastGroup {
    match address {
        IpAddr::V4(ip) => ([0xff; 6], u32::from(ip)),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            ([0x33, 0x33, 0xff, octets[13], octets[14], octets[15]], 0)
        }
    }
}

fn device_groups(entries: &str, name: &str) -> impl Iterator<Item = MulticastGroup> {
    entries.lines().filter_map(move |line| {
        let mut fields = line.split_whitespace();
        if fields.nth(1)? != name {
            return None;
        }
        let mac = fields.nth(2)?;
        if mac.len() != 12 || !mac.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let raw = u64::from_str_radix(mac, 16).ok()?.to_be_bytes();
        Some((raw[2..].try_into().unwrap(), 0))
    })
}

async fn sync_groups(
    port: &FramePort,
    subscribed: &mut BTreeSet<MulticastGroup>,
    current: BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let removed: Vec<_> = subscribed.difference(&current).copied().collect();
    for (mac, adi) in removed {
        port.multicast(mac, adi, false)
            .await
            .map_err(io::Error::other)?;
        subscribed.remove(&(mac, adi));
    }
    for (mac, adi) in current {
        if !subscribed.contains(&(mac, adi)) {
            port.multicast(mac, adi, true)
                .await
                .map_err(io::Error::other)?;
            subscribed.insert((mac, adi));
        }
    }
    Ok(())
}

fn decode_frame(bytes: &[u8]) -> Option<OwnedFrame> {
    let (header, payload) = bytes.split_first_chunk::<HEADER_LEN>()?;
    Some(OwnedFrame {
        destination: header[..6].try_into().unwrap(),
        source: header[6..12].try_into().unwrap(),
        ether_type: u16::from_be_bytes([header[12], header[13]]),
        vlan_id: 0,
        payload: payload.to_vec(),
    })
}

fn ethernet_header(frame: &OwnedFrame) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..6].copy_from_slice(&frame.destination);
    header[6..12].copy_from_slice(&frame.source);
    header[12..].copy_from_slice(&frame.ether_type.to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::future::pending;

    use rusttier::{
        AddressPrefix, DirectoryStateStore, IncomingPacket, ManagedDns, ManagedRoute, NodeOptions,
        NodeRuntime, OutgoingPacket, WireTransport,
    };

    use super::*;

    #[test]
    fn ethernet_framing_preserves_tagged_wire_bytes() {
        let packet = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0, 0, 9, 0x86, 0xdd, 0x60,
        ];
        let frame = decode_frame(&packet).unwrap();
        assert_eq!(frame.destination, [0, 1, 2, 3, 4, 5]);
        assert_eq!(frame.source, [6, 7, 8, 9, 10, 11]);
        assert_eq!(frame.ether_type, 0x8100);
        assert_eq!(frame.vlan_id, 0);
        assert_eq!(ethernet_header(&frame), packet[..HEADER_LEN]);
        assert_eq!(frame.payload, packet[HEADER_LEN..]);
        assert!(decode_frame(&packet[..HEADER_LEN - 1]).is_none());
    }

    #[test]
    fn multicast_inputs_match_linux_port_semantics() {
        assert_eq!(
            resolution_group("10.12.34.56".parse().unwrap()),
            ([0xff; 6], 0x0a0c2238)
        );
        assert_eq!(
            resolution_group("fd12::12:3456".parse().unwrap()),
            ([0x33, 0x33, 0xff, 0x12, 0x34, 0x56], 0)
        );
        let devices = "2 rt0 1 0 333300000001\n3 rt1 2 0 01005e000001\n2 rt0 1 0 +33300000001";
        assert_eq!(
            device_groups(devices, "rt0").collect::<Vec<_>>(),
            [([0x33, 0x33, 0, 0, 0, 1], 0)]
        );
    }

    #[tokio::test]
    #[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_managed_routes_are_reconciled() {
        use route_manager::AsyncRouteManager;

        let prefix = |ip: &str, prefix_len| AddressPrefix {
            address: ip.parse().unwrap(),
            prefix_len,
        };
        let mut config = NetworkConfig {
            id: 1,
            mac: [2, 0, 1, 2, 3, 4],
            name: "route test".into(),
            status: NetworkStatus::Ok,
            public: false,
            mtu: 1500,
            dhcp: false,
            bridge: false,
            broadcast_enabled: true,
            port_error: 0,
            revision: 1,
            assigned_addresses: vec![prefix("10.219.2.1", 24), prefix("fd18:1234::12", 64)],
            routes: vec![
                ManagedRoute {
                    target: prefix("192.168.229.38", 24),
                    via: Some("10.219.2.254".parse().unwrap()),
                    metric: 71,
                    flags: 0,
                },
                ManagedRoute {
                    target: prefix("fd18:4321::", 64),
                    via: None,
                    metric: 72,
                    flags: 0,
                },
                ManagedRoute {
                    target: prefix("8.8.8.0", 24),
                    via: None,
                    metric: 73,
                    flags: 0,
                },
            ],
            dns: ManagedDns {
                domain: String::new(),
                servers: Vec::new(),
            },
            authentication_url: String::new(),
        };
        let policy = NetworkPolicy::default();
        let mut tap = Tap::open(&config).unwrap();
        let index = tap.device.if_index().unwrap();
        let mut manager = AsyncRouteManager::new().unwrap();
        tap.apply(&config, &policy).unwrap();
        tap.apply_routes(&config, &policy).await.unwrap();
        let routes = manager.list().await.unwrap();
        let installed = |metric, routes: &[route_manager::Route]| {
            routes
                .iter()
                .any(|route| route.if_index() == Some(index) && route.metric() == Some(metric))
        };
        assert!(routes.iter().any(|route| route.if_index() == Some(index)
            && route.destination() == "192.168.229.0".parse::<IpAddr>().unwrap()
            && route.gateway() == Some("10.219.2.254".parse().unwrap())
            && route.metric() == Some(71)));
        assert!(installed(72, &routes));
        assert!(!installed(73, &routes));

        let external = route_manager::Route::new("192.168.230.0".parse().unwrap(), 24)
            .with_table(libc::RT_TABLE_MAIN)
            .with_if_index(index)
            .with_metric(174);
        manager.add(&external).await.unwrap();
        config.routes[0].via = Some("10.219.2.253".parse().unwrap());
        config.routes.remove(1);
        tap.apply_routes(&config, &policy).await.unwrap();
        let routes = manager.list().await.unwrap();
        assert!(routes.iter().any(|route| route.if_index() == Some(index)
            && route.gateway() == Some("10.219.2.253".parse().unwrap())
            && route.metric() == Some(71)));
        assert!(!installed(72, &routes));
        assert!(installed(174, &routes));

        config.routes.clear();
        tap.apply_routes(&config, &policy).await.unwrap();
        let routes = manager.list().await.unwrap();
        assert!(!installed(71, &routes));
        assert!(installed(174, &routes));
    }

    struct Detached;

    impl WireTransport for Detached {
        async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
            pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    #[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
    async fn kernel_tap_follows_authorized_membership() {
        let directory = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(directory.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        let states = TapStates::default();
        let policies = NetworkPolicies::open(directory.path()).unwrap();
        let task = tokio::spawn(run(node.clone(), states.clone(), policies));
        let network = 0xff0a000000000001;

        // The native core gives this ad-hoc network an IPv4 /8 and a 6plane address locally.
        node.join(network).await.unwrap();
        let name = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match states.get(network) {
                    Some(TapState::Ready(name)) => break name,
                    Some(TapState::Failed(error)) => panic!("Linux TAP creation failed: {error}"),
                    None => tokio::time::sleep(Duration::from_millis(25)).await,
                }
            }
        })
        .await
        .unwrap();
        let interface = CString::new(name.as_str()).unwrap();
        let interface_exists = || {
            // SAFETY: The name is a valid NUL-terminated string for the duration of the call.
            unsafe { libc::if_nametoindex(interface.as_ptr()) != 0 }
        };
        assert!(interface_exists());
        let config = node.network(network).await.unwrap().unwrap();
        let ipv4 = config
            .assigned_addresses
            .iter()
            .find(|address| address.address.is_ipv4())
            .unwrap();
        let routes = fs::read_to_string("/proc/net/route").unwrap();
        assert!(
            routes
                .lines()
                .any(|line| line.split_whitespace().next() == Some(&name))
        );
        assert_eq!(ipv4.prefix_len, 8);

        node.leave(network).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while interface_exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        runtime.shutdown().await.unwrap();
        task.await.unwrap();
    }
}
