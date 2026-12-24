//! Verify TAP policy and guarded frame behavior against the Linux kernel and node runtime.

use std::ffi::CString;
use std::future::pending;
use std::time::Duration;

use rusttier::{
    AddressPrefix, DirectoryStateStore, IncomingPacket, ManagedDns, ManagedRoute, NetworkStatus,
    NodeOptions, NodeRuntime, OutgoingPacket, RuntimeError, WireTransport,
};

use crate::policy::NetworkPolicies;
use crate::tap::frames::{HEADER_LEN, decode_frame, forward_frame};
use crate::tap::{TapState, run};

use super::*;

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

#[test]
fn mac_reconciliation_falls_back_to_link_bounce_on_ebusy() {
    use std::cell::{Cell, RefCell};

    let expected = [2, 0, 1, 2, 3, 4];
    let current = Cell::new([2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    let events = RefCell::new(Vec::new());
    let mut first_write = true;
    let outcome = reconcile_mac_with(
        expected,
        || Ok(current.get()),
        |mac| {
            if first_write {
                first_write = false;
                events.borrow_mut().push("write-busy");
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            events.borrow_mut().push("write-ok");
            current.set(mac);
            Ok(())
        },
        |up| {
            events.borrow_mut().push(if up { "up" } else { "down" });
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(outcome, MacSync::Restored);
    assert_eq!(*events.borrow(), ["write-busy", "down", "write-ok", "up"]);

    let failed_events = RefCell::new(Vec::new());
    let mut bounce_write = false;
    let error = reconcile_mac_with(
        expected,
        || Ok([2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
        |_| {
            if !bounce_write {
                bounce_write = true;
                failed_events.borrow_mut().push("write-busy");
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            } else {
                failed_events.borrow_mut().push("write-fail");
                Err(io::Error::from_raw_os_error(libc::EPERM))
            }
        },
        |up| {
            failed_events
                .borrow_mut()
                .push(if up { "up" } else { "down" });
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    assert_eq!(
        *failed_events.borrow(),
        ["write-busy", "down", "write-fail", "up"]
    );
}

#[test]
fn mac_reconciliation_tolerates_transient_race_until_streak_limit() {
    let mut streak = 0;
    for _ in 1..MAX_CONSECUTIVE_MAC_DRIFT {
        assert!(!track_mac_drift(&mut streak, MacSync::DriftPersisted).unwrap());
    }
    assert!(track_mac_drift(&mut streak, MacSync::Restored).unwrap());
    assert_eq!(streak, 0);

    assert!(!track_mac_drift(&mut streak, MacSync::DriftPersisted).unwrap());
    assert!(!track_mac_drift(&mut streak, MacSync::Unchanged).unwrap());
    assert_eq!(streak, 0);

    for _ in 1..MAX_CONSECUTIVE_MAC_DRIFT {
        assert!(!track_mac_drift(&mut streak, MacSync::DriftPersisted).unwrap());
    }
    let error = track_mac_drift(&mut streak, MacSync::DriftPersisted).unwrap_err();
    assert!(error.to_string().contains("repeated reconciliation"));
}

fn prefix(ip: &str, prefix_len: u8) -> AddressPrefix {
    AddressPrefix {
        address: ip.parse().unwrap(),
        prefix_len,
    }
}

fn route_fixture() -> NetworkConfig {
    NetworkConfig {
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
        multicast_subscriptions: Vec::new(),
        dns: ManagedDns {
            domain: String::new(),
            servers: Vec::new(),
        },
        authentication_url: String::new(),
        sso: None,
    }
}

fn tap_addresses(tap: &Tap) -> BTreeSet<IpAddr> {
    let index = rusttier_linux::link::if_index(&tap.name).unwrap();
    rusttier_linux::interface_addresses(index, &tap.name)
        .unwrap()
        .into_iter()
        .map(|net| net.addr())
        .collect()
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_managed_mac_recovers_from_external_drift_without_new_config() {
    let config = route_fixture();
    let mut tap = Tap::open(&config, &TapStates::default(), false)
        .await
        .unwrap();
    tap.apply(&config, &NetworkPolicy::default()).await.unwrap();
    let index = rusttier_linux::link::if_index(&tap.name).unwrap();
    let addresses = tap_addresses(&tap);

    ip(&[
        "link",
        "set",
        "dev",
        &tap.name,
        "address",
        "02:aa:bb:cc:dd:ee",
    ]);
    assert_ne!(
        rusttier_linux::link::mac_address(&tap.name).unwrap(),
        config.mac
    );
    assert!(tap.reconcile_link().await.unwrap());
    assert_eq!(
        rusttier_linux::link::mac_address(&tap.name).unwrap(),
        config.mac
    );
    assert_eq!(rusttier_linux::link::if_index(&tap.name).unwrap(), index);
    assert_eq!(tap_addresses(&tap), addresses);
    assert!(!tap.reconcile_link().await.unwrap());

    ip(&[
        "link",
        "set",
        "dev",
        &tap.name,
        "address",
        "02:aa:bb:cc:dd:ee",
    ]);
    tap.apply(&config, &NetworkPolicy::default()).await.unwrap();
    assert_eq!(
        rusttier_linux::link::mac_address(&tap.name).unwrap(),
        config.mac
    );
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_managed_addresses_survive_primary_removal() {
    use ipnet::IpNet;

    let mut config = route_fixture();
    config.assigned_addresses.push(prefix("10.219.2.2", 24));
    let policy = NetworkPolicy::default();
    let mut tap = Tap::open(&config, &TapStates::default(), false)
        .await
        .unwrap();
    let promotion = format!("/proc/sys/net/ipv4/conf/{}/promote_secondaries", tap.name);
    assert_eq!(fs::read_to_string(&promotion).unwrap().trim(), "1");
    fs::write(&promotion, "0\n").unwrap();
    tap.apply(&config, &policy).await.unwrap();

    config.assigned_addresses.remove(0);
    tap.apply(&config, &policy).await.unwrap();
    let assigned = tap_addresses(&tap);
    assert!(!assigned.contains(&"10.219.2.1".parse().unwrap()));
    assert!(assigned.contains(&"10.219.2.2".parse().unwrap()));

    ip(&["address", "del", "fd18:1234::12/64", "dev", &tap.name]);
    assert!(!tap_addresses(&tap).contains(&"fd18:1234::12".parse().unwrap()));
    tap.reconcile_link().await.unwrap();
    assert!(tap_addresses(&tap).contains(&"fd18:1234::12".parse().unwrap()));

    fs::write(&promotion, "1\n").unwrap();
    ip(&["address", "add", "10.219.2.3/24", "dev", &tap.name]);
    ip(&["address", "add", "10.219.2.2/25", "dev", &tap.name]);
    config.assigned_addresses.push(prefix("10.219.2.2", 25));
    tap.apply(&config, &policy).await.unwrap();

    config.assigned_addresses.clear();
    tap.apply(&config, &policy).await.unwrap();
    let assigned = |net: &str| {
        tap.addresses
            .actual()
            .contains(&net.parse::<IpNet>().unwrap())
    };
    assert!(!assigned("10.219.2.2/24"));
    assert!(!assigned("fd18:1234::12/64"));
    assert!(assigned("10.219.2.2/25"));
    assert!(assigned("10.219.2.3/24"));
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn ipv4_point_to_point_prefix_treats_the_other_endpoint_as_unicast() {
    let mut config = route_fixture();
    config.assigned_addresses = vec![prefix("10.55.5.10", 31), prefix("10.55.5.12", 32)];
    let policy = NetworkPolicy::default();
    let mut tap = Tap::open(&config, &TapStates::default(), false)
        .await
        .unwrap();
    tap.apply(&config, &policy).await.unwrap();
    let route = ip(&["-4", "route", "get", "10.55.5.11", "oif", &tap.name]);
    assert!(
        route.starts_with("10.55.5.11 "),
        "unexpected point-to-point route {route:?}"
    );
    let addresses = ip(&["-4", "address", "show", "dev", &tap.name]);
    assert!(addresses.contains("10.55.5.12/32"));
    assert!(!addresses.contains(" brd "));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_managed_routes_are_reconciled() {
    use route_manager::AsyncRouteManager;

    let mut config = route_fixture();
    config.routes[0].via = Some("192.168.231.254".parse().unwrap());
    config.routes.push(ManagedRoute {
        target: prefix("192.168.231.0", 24),
        via: None,
        metric: 0,
        flags: 0,
    });
    let policy = NetworkPolicy::default();
    let mut tap = Tap::open(&config, &TapStates::default(), false)
        .await
        .unwrap();
    let index = tap.device.if_index().unwrap();
    let mut manager = AsyncRouteManager::new().unwrap();
    tap.apply(&config, &policy).await.unwrap();
    let source_route = route_manager::Route::new("fd18:4321::".parse().unwrap(), 64)
        .with_source("fd18:1234::".parse().unwrap(), 64)
        .with_if_index(index)
        .with_metric(1024)
        .with_table(libc::RT_TABLE_MAIN);
    manager.add(&source_route).await.unwrap();
    ip(&[
        "-4",
        "route",
        "add",
        "192.168.229.0/24",
        "tos",
        "0x10",
        "via",
        "192.168.231.254",
        "dev",
        &tap.name,
        "onlink",
        "src",
        "10.219.2.1",
        "metric",
        "5000",
        "proto",
        "boot",
    ]);
    tap.apply_routes(&config, &policy, false).await;
    assert!(ip(&["-4", "route", "get", "192.168.229.38"]).contains(&tap.name));
    assert!(
        ip(&[
            "-4",
            "route",
            "show",
            "exact",
            "192.168.229.0/24",
            "proto",
            "boot"
        ])
        .contains("tos")
    );
    let routes = manager.list().await.unwrap();
    let installed = |target: &str, routes: &[route_manager::Route]| {
        let target: IpAddr = target.parse().unwrap();
        routes.iter().any(|route| {
            route.if_index() == Some(index)
                && route.destination() == target
                && route.source_prefix() == 0
        })
    };
    let source_route_present = |routes: &[route_manager::Route]| {
        routes.iter().any(|route| {
            route.if_index() == Some(index)
                && route.destination() == source_route.destination()
                && route.source() == source_route.source()
                && route.source_prefix() == source_route.source_prefix()
        })
    };
    assert!(routes.iter().any(|route| route.if_index() == Some(index)
        && route.destination() == "192.168.229.0".parse::<IpAddr>().unwrap()
        && route.gateway() == Some("192.168.231.254".parse().unwrap())
        && route.metric() == Some(5000)));
    assert!(installed("192.168.231.0", &routes));
    assert!(installed("fd18:4321::", &routes));
    assert!(source_route_present(&routes));
    assert!(!installed("8.8.8.0", &routes));

    let external = route_manager::Route::new("192.168.230.0".parse().unwrap(), 24)
        .with_table(libc::RT_TABLE_MAIN)
        .with_if_index(index)
        .with_metric(174);
    manager.add(&external).await.unwrap();
    config.routes[0].via = Some("192.168.231.253".parse().unwrap());
    config.routes.remove(1);
    tap.apply_routes(&config, &policy, false).await;
    let routes = manager.list().await.unwrap();
    assert!(routes.iter().any(|route| route.if_index() == Some(index)
        && route.gateway() == Some("192.168.231.253".parse().unwrap())
        && route.metric() == Some(5000)));
    assert!(!installed("fd18:4321::", &routes));
    assert!(source_route_present(&routes));
    assert!(installed("192.168.230.0", &routes));

    config.routes.clear();
    tap.apply_routes(&config, &policy, false).await;
    let routes = manager.list().await.unwrap();
    assert!(
        ip(&[
            "-4",
            "route",
            "show",
            "exact",
            "192.168.229.0/24",
            "proto",
            "252"
        ])
        .is_empty()
    );
    assert!(
        ip(&[
            "-4",
            "route",
            "show",
            "exact",
            "192.168.229.0/24",
            "proto",
            "boot"
        ])
        .contains("tos")
    );
    assert!(!installed("192.168.231.0", &routes));
    assert!(installed("192.168.230.0", &routes));
    assert!(source_route_present(&routes));
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_withdrawn_routes_stay_unmanaged_after_an_admin_replaces_them() {
    let mut config = route_fixture();
    let policy = NetworkPolicy::default();
    let mut tap = Tap::open(&config, &TapStates::default(), false)
        .await
        .unwrap();
    tap.apply(&config, &policy).await.unwrap();
    tap.apply_routes(&config, &policy, false).await;

    let name = tap.name.clone();
    let targets = [("-4", "192.168.229.0/24"), ("-6", "fd18:4321::/64")];
    let assert_routes = |protocol| {
        for (family, prefix) in targets {
            let routes = ip(&[
                family, "route", "show", "exact", prefix, "dev", &name, "proto", protocol,
            ]);
            assert!(
                !routes.is_empty(),
                "missing {prefix} with protocol {protocol}"
            );
        }
    };
    let replace = |protocol| {
        ip(&[
            "-4",
            "route",
            "replace",
            targets[0].1,
            "via",
            "10.219.2.254",
            "dev",
            &name,
            "src",
            "10.219.2.1",
            "metric",
            "5000",
            "proto",
            protocol,
        ]);
        ip(&[
            "-6",
            "route",
            "replace",
            targets[1].1,
            "dev",
            &name,
            "metric",
            "1024",
            "proto",
            protocol,
        ]);
    };
    assert_routes("252");

    replace("99");
    config.routes.clear();
    tap.apply_routes(&config, &policy, false).await;
    assert_routes("99");

    // The administrator can later use the same fields as the old managed route.
    replace("static");
    tap.apply_routes(&config, &policy, false).await;
    assert_routes("static");
}

fn ip(args: &[&str]) -> String {
    let result = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_default_routes_keep_device_bound_udp_on_underlay() {
    struct Underlay(String);
    impl Drop for Underlay {
        fn drop(&mut self) {
            let _ = std::process::Command::new("ip")
                .args(["link", "del", &self.0])
                .output();
        }
    }
    let name = format!("phy{:x}", std::process::id());
    ip(&["link", "add", &name, "type", "dummy"]);
    let physical = Underlay(name);
    ip(&["link", "set", &physical.0, "up"]);
    ip(&["address", "add", "192.0.2.36/24", "dev", &physical.0]);
    ip(&[
        "-6",
        "address",
        "add",
        "2001:db8:9::36/64",
        "dev",
        &physical.0,
    ]);
    ip(&["route", "add", "default", "dev", &physical.0]);
    ip(&["-6", "route", "add", "default", "dev", &physical.0]);

    let lookup = |destination: &str| {
        let result = ip(&["-j", "route", "get", destination]);
        serde_json::from_str::<serde_json::Value>(&result).unwrap()[0]["dev"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let packets = || {
        let result = ip(&["-j", "-s", "link", "show", "dev", &physical.0]);
        serde_json::from_str::<serde_json::Value>(&result).unwrap()[0]["stats64"]["tx"]["packets"]
            .as_u64()
            .unwrap()
    };
    let addresses = ["198.51.100.96", "2001:db8:19::96"];
    let states = TapStates::default();
    let (interfaces, transport, _) = crate::wire::Interfaces::bind(
        crate::wire::Underlay::new(crate::wire::UnderlayPolicy::default(), states.clone()),
        0,
        crate::wire::TransportOptions::default(),
    )
    .unwrap();
    let mut config = route_fixture();
    config.routes = vec![
        ManagedRoute {
            target: prefix("0.0.0.0", 0),
            via: Some("10.219.2.254".parse().unwrap()),
            metric: 75,
            flags: 0,
        },
        ManagedRoute {
            target: prefix("::", 0),
            via: None,
            metric: 75,
            flags: 0,
        },
    ];
    let mut policy = NetworkPolicy::default();
    let mut tap = Tap::open(&config, &states, false).await.unwrap();
    tap.apply(&config, &policy).await.unwrap();
    tap.apply_routes(&config, &policy, true).await;
    assert_eq!(lookup(addresses[0]), physical.0);
    assert_eq!(lookup(addresses[1]), physical.0);
    policy.default_route = true;
    tap.apply_routes(&config, &policy, false).await;
    assert_eq!(lookup(addresses[0]), physical.0);
    tap.apply_routes(&config, &policy, true).await;

    for destination in addresses {
        assert_eq!(lookup(destination), tap.name);
        let before = packets();
        transport
            .send(OutgoingPacket {
                socket: -1,
                remote: (destination.parse::<IpAddr>().unwrap(), 9993).into(),
                payload: b"underlay routing test".to_vec(),
                ttl: 0,
            })
            .await
            .unwrap();
        assert!(packets() > before);
    }

    // The known exit remains selected if the node loses upstream reachability.
    tap.apply_routes(&config, &policy, false).await;
    for destination in addresses {
        assert_eq!(lookup(destination), tap.name);
    }

    ip(&[
        "route",
        "del",
        "128.0.0.0/1",
        "via",
        "10.219.2.254",
        "dev",
        &tap.name,
    ]);
    tap.apply_routes(&config, &policy, false).await;
    assert_eq!(lookup(addresses[0]), physical.0);
    assert_eq!(lookup(addresses[1]), tap.name);
    tap.apply_routes(&config, &policy, true).await;
    assert_eq!(lookup(addresses[0]), tap.name);

    policy.default_route = false;
    tap.apply_routes(&config, &policy, false).await;
    assert_eq!(lookup(addresses[0]), physical.0);
    assert_eq!(lookup(addresses[1]), physical.0);
    drop(interfaces);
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
async fn an_unauthorized_tap_frame_does_not_fail_the_worker() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let network = 0x123456789a000001;
    node.join(network).await.unwrap();
    let port = node.frame_port(network).await.unwrap();
    let sender = port.sender();
    let frame = decode_frame(&[0; HEADER_LEN + 1]).unwrap();
    assert!(matches!(
        sender.send(frame.clone()).await,
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
    ));
    forward_frame(&sender, frame.clone()).await.unwrap();
    node.leave(network).await.unwrap();
    assert!(forward_frame(&sender, frame).await.is_err());
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_tap_follows_authorized_membership() {
    let directory = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(directory.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let states = TapStates::default();
    let policies = NetworkPolicies::open(directory.path()).unwrap();
    let task = tokio::spawn(run(node.clone(), states.clone(), policies, 2));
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

    let index = getifaddrs::if_nametoindex(&name).unwrap();
    let assigned = format!("{}/{}", ipv4.address, ipv4.prefix_len);
    ip(&["address", "del", &assigned, "dev", &name]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !getifaddrs::getifaddrs().unwrap().any(|entry| {
            entry.index == Some(index) && entry.address.ip_addr() == Some(ipv4.address)
        }) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(states.get(network), Some(TapState::Ready(name.clone())));

    node.leave(network).await.unwrap();
    node.join(network).await.unwrap();
    let recreated = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Some(TapState::Ready(device)) = states.get(network)
                && getifaddrs::if_nametoindex(&device).is_ok_and(|current| current != index)
            {
                break device;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(recreated, name);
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

#[tokio::test]
#[ignore = "requires CAP_NET_ADMIN in an isolated loopback namespace"]
async fn kernel_tap_link_ioctls_round_trip() {
    let (name, _device) = device::create(0x123456789abcdef0, None, false).unwrap();
    let index = rusttier_linux::link::if_index(&name).unwrap();
    assert!(index > 0);

    let expected_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    rusttier_linux::link::set_mtu(&name, 1400).unwrap();
    rusttier_linux::link::set_mac_address(&name, expected_mac).unwrap();
    rusttier_linux::link::set_enabled(&name, true).unwrap();
    assert_eq!(
        rusttier_linux::link::mac_address(&name).unwrap(),
        expected_mac
    );
    rusttier_linux::link::set_enabled(&name, false).unwrap();
}

struct DummyLinkGuard(String);

impl Drop for DummyLinkGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["link", "del", &self.0])
            .output();
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&byte) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([byte, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.extend_from_slice(&[0, proto]);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

fn l4_checksum_v6(src: [u8; 16], dst: [u8; 16], next_header: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_header]);
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

fn eth_frame(dst_mac: [u8; 6], src_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&[64, proto, 0, 0]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    let csum = internet_checksum(&pkt);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn ipv6_packet(
    src: [u8; 16],
    dst: [u8; 16],
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&[next_header, hop_limit]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.extend_from_slice(payload);
    pkt
}

fn arp_request_frame(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut arp = Vec::with_capacity(28);
    arp.extend_from_slice(&1u16.to_be_bytes());
    arp.extend_from_slice(&0x0800u16.to_be_bytes());
    arp.extend_from_slice(&[6, 4]);
    arp.extend_from_slice(&1u16.to_be_bytes());
    arp.extend_from_slice(&src_mac);
    arp.extend_from_slice(&src_ip);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&target_ip);
    eth_frame([0xff; 6], src_mac, 0x0806, &arp)
}

fn icmpv4_echo_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    id: u16,
    seq: u16,
) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"rt-ping");
    let csum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x0800,
        &ipv4_packet(src_ip, dst_ip, 1, &icmp),
    )
}

fn ndp_ns_frame(src_mac: [u8; 6], src_ip: [u8; 16], target_ip: [u8; 16]) -> Vec<u8> {
    let solicited = [
        0xff,
        0x02,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x01,
        0xff,
        target_ip[13],
        target_ip[14],
        target_ip[15],
    ];
    let dst_mac = [
        0x33,
        0x33,
        0xff,
        target_ip[13],
        target_ip[14],
        target_ip[15],
    ];
    let mut icmp = Vec::with_capacity(32);
    icmp.extend_from_slice(&[135, 0, 0, 0, 0, 0, 0, 0]);
    icmp.extend_from_slice(&target_ip);
    icmp.extend_from_slice(&[1, 1]);
    icmp.extend_from_slice(&src_mac);
    let csum = l4_checksum_v6(src_ip, solicited, 58, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x86dd,
        &ipv6_packet(src_ip, solicited, 58, 255, &icmp),
    )
}

fn icmpv6_echo_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    id: u16,
    seq: u16,
) -> Vec<u8> {
    let mut icmp = vec![128, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"rt-ping6");
    let csum = l4_checksum_v6(src_ip, dst_ip, 58, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x86dd,
        &ipv6_packet(src_ip, dst_ip, 58, 64, &icmp),
    )
}

fn tcp_segment(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + payload.len());
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.extend_from_slice(&[0x50, flags]);
    seg.extend_from_slice(&65535u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0, 0, 0]);
    seg.extend_from_slice(payload);
    seg
}

fn tcpv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = tcp_segment(sport, dport, seq, ack, flags, payload);
    let csum = l4_checksum_v4(src_ip, dst_ip, 6, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x0800,
        &ipv4_packet(src_ip, dst_ip, 6, &seg),
    )
}

fn tcpv6_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = tcp_segment(sport, dport, seq, ack, flags, payload);
    let csum = l4_checksum_v6(src_ip, dst_ip, 6, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x86dd,
        &ipv6_packet(src_ip, dst_ip, 6, 64, &seg),
    )
}

fn udpv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(len as usize);
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&len.to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(payload);
    let csum = l4_checksum_v4(src_ip, dst_ip, 17, &seg);
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x0800,
        &ipv4_packet(src_ip, dst_ip, 17, &seg),
    )
}

fn udpv6_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(len as usize);
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&len.to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(payload);
    let csum = l4_checksum_v6(src_ip, dst_ip, 17, &seg);
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    eth_frame(
        dst_mac,
        src_mac,
        0x86dd,
        &ipv6_packet(src_ip, dst_ip, 17, 64, &seg),
    )
}

async fn recv_matching_frame<F>(device: &AsyncDevice, timeout: Duration, mut pred: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let mut buf = vec![0u8; 2048];
    tokio::time::timeout(timeout, async {
        loop {
            let n = device.recv(&mut buf).await.unwrap();
            let frame = &buf[..n];
            if pred(frame) {
                return frame.to_vec();
            }
        }
    })
    .await
    .expect("timed out waiting for expected reply frame on TAP")
}

fn echo_udp_v4_pktinfo(reply_bytes: &'static [u8]) -> (u16, std::thread::JoinHandle<()>) {
    use std::mem::zeroed;
    use std::os::fd::AsRawFd;

    let socket = std::net::UdpSocket::bind(("0.0.0.0", 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let fd = socket.as_raw_fd();
    let enable: libc::c_int = 1;
    // SAFETY: Valid UDP socket fd and initialized c_int option value.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            (&raw const enable).cast(),
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt(IP_PKTINFO) failed");
    let handle = std::thread::spawn(move || {
        let fd = socket.as_raw_fd();

        let mut payload = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: Zeroed sockaddr_in and control buffer are valid storage for recvmsg.
        let mut src_addr: libc::sockaddr_in = unsafe { zeroed() };
        let cbuf_len = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) };
        let mut cbuf = vec![0u8; cbuf_len as usize];
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&raw mut src_addr).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len();

        let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
        assert!(n > 0, "recvmsg on wildcard UDPv4 failed: {n}");
        assert_eq!(&payload[..n as usize], b"udp4-wild-req");

        let mut pktinfo: Option<libc::in_pktinfo> = None;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                    let info =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>());
                    pktinfo = Some(info);
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
            }
        }
        let info = pktinfo.expect("missing IP_PKTINFO ancillary data");

        let mut out_iov = libc::iovec {
            iov_base: reply_bytes.as_ptr().cast_mut().cast(),
            iov_len: reply_bytes.len(),
        };
        let mut out_cbuf = vec![0u8; cbuf_len as usize];
        let mut out_msg: libc::msghdr = unsafe { zeroed() };
        out_msg.msg_name = (&raw mut src_addr).cast();
        out_msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        out_msg.msg_iov = &raw mut out_iov;
        out_msg.msg_iovlen = 1;
        out_msg.msg_control = out_cbuf.as_mut_ptr().cast();
        out_msg.msg_controllen = out_cbuf.len();
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw mut out_msg);
            (*cmsg).cmsg_level = libc::IPPROTO_IP;
            (*cmsg).cmsg_type = libc::IP_PKTINFO;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
            let mut send_info: libc::in_pktinfo = zeroed();
            send_info.ipi_spec_dst = info.ipi_spec_dst;
            send_info.ipi_ifindex = info.ipi_ifindex;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(), send_info);
            let sent = libc::sendmsg(fd, &raw const out_msg, 0);
            assert_eq!(
                sent as usize,
                reply_bytes.len(),
                "sendmsg(IP_PKTINFO) failed"
            );
        }
    });
    (port, handle)
}

#[tokio::test]
#[ignore = "requires ip, /dev/net/tun, and CAP_NET_ADMIN in an isolated Linux network namespace"]
async fn kernel_tap_inbound_return_routing_and_per_app_isolation() {
    use crate::routes::{ManagedProtocol, ManagedRulePriority, ManagedTable};
    use rusttier_management_client::per_app_routing::{PerAppRoutingConfig, PerAppRoutingMode};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let table = ManagedTable::custom(249).unwrap();
    let priority = ManagedRulePriority::new(9501).unwrap();
    let states = TapStates::new(Path::new("/tmp"), ManagedProtocol::default(), table);

    // Simulated Android + MZ (table 1009, prio 11000) and LXC (table 1008, prio 10500) layout.
    let mz_name = format!("mz{}", std::process::id());
    let lxc_name = format!("lx{}", std::process::id());
    ip(&["link", "add", &mz_name, "type", "dummy"]);
    let _mz = DummyLinkGuard(mz_name.clone());
    ip(&["link", "set", &mz_name, "up"]);
    ip(&["address", "add", "172.19.0.1/30", "dev", &mz_name]);
    ip(&["-6", "address", "add", "fd19::1/64", "dev", &mz_name]);
    ip(&["route", "add", "default", "dev", &mz_name, "table", "1009"]);
    ip(&[
        "-6", "route", "add", "default", "dev", &mz_name, "table", "1009",
    ]);
    ip(&[
        "rule", "add", "prio", "11000", "from", "all", "lookup", "1009",
    ]);
    ip(&[
        "-6", "rule", "add", "prio", "11000", "from", "all", "lookup", "1009",
    ]);

    ip(&["link", "add", &lxc_name, "type", "dummy"]);
    let _lxc = DummyLinkGuard(lxc_name.clone());
    ip(&["link", "set", &lxc_name, "up"]);
    ip(&["address", "add", "10.0.3.1/24", "dev", &lxc_name]);
    ip(&[
        "route",
        "add",
        "10.0.3.0/24",
        "dev",
        &lxc_name,
        "table",
        "1008",
    ]);
    ip(&[
        "rule",
        "add",
        "prio",
        "10500",
        "to",
        "10.0.3.0/24",
        "lookup",
        "1008",
    ]);

    let dir = tempfile::tempdir().unwrap();
    let packages_list = dir.path().join("packages.list");
    let users_dir = dir.path().join("user");
    fs::create_dir_all(users_dir.join("0")).unwrap();
    fs::write(
        &packages_list,
        "com.example.other 10200 0 /data/user/0/com.example.other default\n",
    )
    .unwrap();
    let catalog = crate::per_app::PackageCatalogPaths {
        packages_list,
        users_dir,
    };
    let initial_policy = PerAppRoutingConfig {
        mode: PerAppRoutingMode::Allow,
        packages: vec!["com.missing.app".into()],
        include_root: false,
        all_users: true,
    };
    let controller = crate::per_app::PolicyRuleController::install(
        table,
        priority,
        initial_policy,
        states.return_route_sources(),
        catalog,
    )
    .await
    .unwrap();
    let sync_task = controller.spawn_source_sync(states.subscribe_source_addresses());

    let mut cfg0 = route_fixture();
    cfg0.id = 0x1001;
    cfg0.mac = [0x02, 0x10, 0x01, 0x00, 0x00, 0x55];
    cfg0.assigned_addresses = vec![prefix("10.244.4.55", 16), prefix("fd18:1234::55", 64)];
    cfg0.routes.clear();
    let mut rt0 = Tap::open(&cfg0, &states, false).await.unwrap();
    let _ = fs::write(
        format!("/proc/sys/net/ipv6/conf/{}/accept_dad", rt0.name),
        "0\n",
    );
    let _ = fs::write(
        format!("/proc/sys/net/ipv6/conf/{}/dad_transmits", rt0.name),
        "0\n",
    );
    let _ = fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", "1\n");
    let _ = fs::write(
        format!("/proc/sys/net/ipv4/conf/{}/rp_filter", rt0.name),
        "1\n",
    );
    rt0.apply(&cfg0, &NetworkPolicy::default()).await.unwrap();
    rt0.apply_routes(&cfg0, &NetworkPolicy::default(), false)
        .await;

    let rt0_ip4: IpAddr = "10.244.4.55".parse().unwrap();
    let rt0_ip6: IpAddr = "fd18:1234::55".parse().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = controller.status().await;
            if status.active.return_route_sources.contains(&rt0_ip4)
                && status.active.return_route_sources.contains(&rt0_ip6)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    println!("=== IPv4 rules ===\n{}", ip(&["-4", "rule", "show"]));
    println!("=== IPv6 rules ===\n{}", ip(&["-6", "rule", "show"]));
    println!(
        "=== table 249 ===\n{}{}",
        ip(&["-4", "route", "show", "table", "249"]),
        ip(&["-6", "route", "show", "table", "249"])
    );

    let peer_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10];
    let peer_ip4 = [10, 244, 4, 10];
    let host_ip4 = [10, 244, 4, 55];
    let peer_ip6 = "fd18:1234::10".parse::<Ipv6Addr>().unwrap().octets();
    let host_ip6 = "fd18:1234::55".parse::<Ipv6Addr>().unwrap().octets();

    // 1. ARP + ICMPv4 Echo Reply
    rt0.device
        .send(&arp_request_frame(peer_mac, peer_ip4, host_ip4))
        .await
        .unwrap();
    let arp_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 42 && f[12..14] == [0x08, 0x06] && f[20..22] == [0x00, 0x02]
    })
    .await;
    assert_eq!(&arp_reply[28..32], &host_ip4);
    rt0.device
        .send(&icmpv4_echo_frame(
            cfg0.mac, peer_mac, peer_ip4, host_ip4, 7, 1,
        ))
        .await
        .unwrap();
    let icmp4_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 42 && f[12..14] == [0x08, 0x00] && f[23] == 1 && f[34] == 0
    })
    .await;
    assert_eq!(&icmp4_reply[26..30], &host_ip4);
    assert_eq!(&icmp4_reply[30..34], &peer_ip4);
    println!("CAPTURED ICMPv4 Echo Reply: 10.244.4.55 -> 10.244.4.10");

    // 2. NDP Neighbor Solicitation + ICMPv6 Echo Reply
    rt0.device
        .send(&ndp_ns_frame(peer_mac, peer_ip6, host_ip6))
        .await
        .unwrap();
    let ndp_na = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 78 && f[12..14] == [0x86, 0xdd] && f[20] == 58 && f[54] == 136
    })
    .await;
    assert_eq!(&ndp_na[62..78], &host_ip6);
    rt0.device
        .send(&icmpv6_echo_frame(
            cfg0.mac, peer_mac, peer_ip6, host_ip6, 9, 1,
        ))
        .await
        .unwrap();
    let icmp6_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 62 && f[12..14] == [0x86, 0xdd] && f[20] == 58 && f[54] == 129
    })
    .await;
    assert_eq!(&icmp6_reply[22..38], &host_ip6);
    assert_eq!(&icmp6_reply[38..54], &peer_ip6);
    println!("CAPTURED ICMPv6 Echo Reply: fd18:1234::55 -> fd18:1234::10");

    // 3. TCPv4 to wildcard 0.0.0.0 listener (CPH2747 sshd repro with includeRoot=false)
    let tcp4_listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let tcp4_port = tcp4_listener.local_addr().unwrap().port();
    let server4 = tokio::spawn(async move {
        let (mut stream, _) = tcp4_listener.accept().await.unwrap();
        let mut req = [0u8; 13];
        stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"client-hello\n");
        stream.write_all(b"SSH-2.0-RT\n").await.unwrap();
    });
    rt0.device
        .send(&tcpv4_frame(
            cfg0.mac, peer_mac, peer_ip4, host_ip4, 41001, tcp4_port, 1000, 0, 0x02, b"",
        ))
        .await
        .unwrap();
    let syn_ack4 = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 54
            && f[12..14] == [0x08, 0x00]
            && f[23] == 6
            && u16::from_be_bytes([f[34], f[35]]) == tcp4_port
            && (f[47] & 0x12) == 0x12
    })
    .await;
    let srv_seq4 = u32::from_be_bytes(syn_ack4[38..42].try_into().unwrap());
    rt0.device
        .send(&tcpv4_frame(
            cfg0.mac,
            peer_mac,
            peer_ip4,
            host_ip4,
            41001,
            tcp4_port,
            1001,
            srv_seq4.wrapping_add(1),
            0x10,
            b"",
        ))
        .await
        .unwrap();
    rt0.device
        .send(&tcpv4_frame(
            cfg0.mac,
            peer_mac,
            peer_ip4,
            host_ip4,
            41001,
            tcp4_port,
            1001,
            srv_seq4.wrapping_add(1),
            0x18,
            b"client-hello\n",
        ))
        .await
        .unwrap();
    let data4 = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        if f.len() < 54 || f[12..14] != [0x08, 0x00] || f[23] != 6 {
            return false;
        }
        let ihl = ((f[14] & 0x0f) as usize) * 4;
        let tcp_off = 14 + ihl;
        if f.len() < tcp_off + 20 {
            return false;
        }
        let data_off = ((f[tcp_off + 12] >> 4) as usize) * 4;
        f.len() >= tcp_off + data_off
            && u16::from_be_bytes([f[tcp_off], f[tcp_off + 1]]) == tcp4_port
            && &f[tcp_off + data_off..] == b"SSH-2.0-RT\n"
    })
    .await;
    assert_eq!(&data4[26..30], &host_ip4);
    server4.await.unwrap();
    println!("CAPTURED TCPv4 wildcard reply: 10.244.4.55:{tcp4_port} -> SSH-2.0-RT");

    // 4. TCPv6 to wildcard [::] listener
    let tcp6_listener = tokio::net::TcpListener::bind("[::]:0").await.unwrap();
    let tcp6_port = tcp6_listener.local_addr().unwrap().port();
    let server6 = tokio::spawn(async move {
        let (mut stream, _) = tcp6_listener.accept().await.unwrap();
        let mut req = [0u8; 7];
        stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"hello6\n");
        stream.write_all(b"SSH6-OK\n").await.unwrap();
    });
    rt0.device
        .send(&tcpv6_frame(
            cfg0.mac, peer_mac, peer_ip6, host_ip6, 41002, tcp6_port, 2000, 0, 0x02, b"",
        ))
        .await
        .unwrap();
    let syn_ack6 = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        f.len() >= 74
            && f[12..14] == [0x86, 0xdd]
            && f[20] == 6
            && u16::from_be_bytes([f[54], f[55]]) == tcp6_port
            && (f[67] & 0x12) == 0x12
    })
    .await;
    let srv_seq6 = u32::from_be_bytes(syn_ack6[58..62].try_into().unwrap());
    rt0.device
        .send(&tcpv6_frame(
            cfg0.mac,
            peer_mac,
            peer_ip6,
            host_ip6,
            41002,
            tcp6_port,
            2001,
            srv_seq6.wrapping_add(1),
            0x10,
            b"",
        ))
        .await
        .unwrap();
    rt0.device
        .send(&tcpv6_frame(
            cfg0.mac,
            peer_mac,
            peer_ip6,
            host_ip6,
            41002,
            tcp6_port,
            2001,
            srv_seq6.wrapping_add(1),
            0x18,
            b"hello6\n",
        ))
        .await
        .unwrap();
    let data6 = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        if f.len() < 74 || f[12..14] != [0x86, 0xdd] || f[20] != 6 {
            return false;
        }
        let data_off = ((f[66] >> 4) as usize) * 4;
        f.len() >= 54 + data_off
            && u16::from_be_bytes([f[54], f[55]]) == tcp6_port
            && &f[54 + data_off..] == b"SSH6-OK\n"
    })
    .await;
    assert_eq!(&data6[22..38], &host_ip6);
    server6.await.unwrap();
    println!("CAPTURED TCPv6 wildcard reply: [fd18:1234::55]:{tcp6_port} -> SSH6-OK");

    // 5. UDPv4 (bound + wildcard IP_PKTINFO) & UDPv6 (bound)
    let udp4_bound = tokio::net::UdpSocket::bind("10.244.4.55:0").await.unwrap();
    let udp4_bound_port = udp4_bound.local_addr().unwrap().port();
    let udp4_srv = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, peer) = udp4_bound.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"udp4-req");
        udp4_bound.send_to(b"udp4-ok", peer).await.unwrap();
    });
    rt0.device
        .send(&udpv4_frame(
            cfg0.mac,
            peer_mac,
            peer_ip4,
            host_ip4,
            42001,
            udp4_bound_port,
            b"udp4-req",
        ))
        .await
        .unwrap();
    let udp4_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        if f.len() < 42 || f[12..14] != [0x08, 0x00] || f[23] != 17 {
            return false;
        }
        let udp_len = u16::from_be_bytes([f[38], f[39]]) as usize;
        udp_len >= 8
            && f.len() >= 34 + udp_len
            && u16::from_be_bytes([f[34], f[35]]) == udp4_bound_port
            && &f[42..34 + udp_len] == b"udp4-ok"
    })
    .await;
    assert_eq!(&udp4_reply[26..30], &host_ip4);
    udp4_srv.await.unwrap();
    println!("CAPTURED UDPv4 bound reply: 10.244.4.55:{udp4_bound_port} -> udp4-ok");

    let (udp4_wild_port, wild_srv) = echo_udp_v4_pktinfo(b"udp4-wild-ok");
    rt0.device
        .send(&udpv4_frame(
            cfg0.mac,
            peer_mac,
            peer_ip4,
            host_ip4,
            42002,
            udp4_wild_port,
            b"udp4-wild-req",
        ))
        .await
        .unwrap();
    let udp4_wild_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        if f.len() < 42 || f[12..14] != [0x08, 0x00] || f[23] != 17 {
            return false;
        }
        let udp_len = u16::from_be_bytes([f[38], f[39]]) as usize;
        udp_len >= 8
            && f.len() >= 34 + udp_len
            && u16::from_be_bytes([f[34], f[35]]) == udp4_wild_port
            && &f[42..34 + udp_len] == b"udp4-wild-ok"
    })
    .await;
    assert_eq!(&udp4_wild_reply[26..30], &host_ip4);
    wild_srv.join().unwrap();
    println!(
        "CAPTURED UDPv4 wildcard IP_PKTINFO reply: 10.244.4.55:{udp4_wild_port} -> udp4-wild-ok"
    );

    let udp6_bound = tokio::net::UdpSocket::bind("[fd18:1234::55]:0")
        .await
        .unwrap();
    let udp6_bound_port = udp6_bound.local_addr().unwrap().port();
    let udp6_srv = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, peer) = udp6_bound.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"udp6-req");
        udp6_bound.send_to(b"udp6-ok", peer).await.unwrap();
    });
    rt0.device
        .send(&udpv6_frame(
            cfg0.mac,
            peer_mac,
            peer_ip6,
            host_ip6,
            42003,
            udp6_bound_port,
            b"udp6-req",
        ))
        .await
        .unwrap();
    let udp6_reply = recv_matching_frame(&rt0.device, Duration::from_secs(2), |f| {
        if f.len() < 62 || f[12..14] != [0x86, 0xdd] || f[20] != 17 {
            return false;
        }
        let udp_len = u16::from_be_bytes([f[58], f[59]]) as usize;
        udp_len >= 8
            && f.len() >= 54 + udp_len
            && u16::from_be_bytes([f[54], f[55]]) == udp6_bound_port
            && &f[62..54 + udp_len] == b"udp6-ok"
    })
    .await;
    assert_eq!(&udp6_reply[22..38], &host_ip6);
    udp6_srv.await.unwrap();
    println!("CAPTURED UDPv6 bound reply: [fd18:1234::55]:{udp6_bound_port} -> udp6-ok");

    // 6. Outbound isolation & coexistence assertions (includeRoot = false)
    assert!(ip(&["-4", "route", "get", "10.244.4.10"]).contains(&format!("dev {mz_name}")));
    assert!(ip(&["-6", "route", "get", "fd18:1234::10"]).contains(&format!("dev {mz_name}")));
    assert!(ip(&["-4", "route", "get", "1.1.1.1"]).contains(&format!("dev {mz_name}")));
    assert!(ip(&["-4", "route", "get", "10.0.3.20"]).contains(&format!("dev {lxc_name}")));
    assert!(
        ip(&["-4", "route", "get", "10.244.4.10", "from", "10.244.4.55"])
            .contains(&format!("dev {}", rt0.name))
    );
    assert!(
        ip(&[
            "-6",
            "route",
            "get",
            "fd18:1234::10",
            "from",
            "fd18:1234::55"
        ])
        .contains(&format!("dev {}", rt0.name))
    );

    // 7. Toggle includeRoot = true
    controller
        .apply(PerAppRoutingConfig {
            mode: PerAppRoutingMode::Allow,
            packages: vec!["com.missing.app".into()],
            include_root: true,
            all_users: true,
        })
        .await
        .unwrap();
    let root_rt_route = ip(&["-4", "route", "get", "10.244.4.10"]);
    assert!(
        root_rt_route.contains(&format!("dev {}", rt0.name))
            && root_rt_route.contains(&format!("src {}", Ipv4Addr::from(host_ip4))),
        "unexpected route with includeRoot=true: {root_rt_route}"
    );
    assert!(ip(&["-4", "route", "get", "1.1.1.1"]).contains(&format!("dev {mz_name}")));
    assert!(ip(&["-4", "route", "get", "10.0.3.20"]).contains(&format!("dev {lxc_name}")));

    // 8. Multi-network add, address change, remove, and shutdown cleanup
    let mut cfg1 = route_fixture();
    cfg1.id = 0x1002;
    cfg1.mac = [0x02, 0x10, 0x02, 0x00, 0x00, 0x55];
    cfg1.assigned_addresses = vec![prefix("172.28.0.55", 24)];
    cfg1.routes.clear();
    let mut rt1 = Tap::open(&cfg1, &states, false).await.unwrap();
    rt1.apply(&cfg1, &NetworkPolicy::default()).await.unwrap();
    let ip_b: IpAddr = "172.28.0.55".parse().unwrap();
    let ip_c: IpAddr = "172.28.0.88".parse().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !controller
            .status()
            .await
            .active
            .return_route_sources
            .contains(&ip_b)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    cfg1.assigned_addresses = vec![prefix("172.28.0.88", 24)];
    rt1.apply(&cfg1, &NetworkPolicy::default()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let srcs = controller.status().await.active.return_route_sources;
            if srcs.contains(&ip_c) && !srcs.contains(&ip_b) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop(rt1);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let srcs = controller.status().await.active.return_route_sources;
            if !srcs.contains(&ip_c) && srcs.contains(&rt0_ip4) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    drop(rt0);
    sync_task.abort();
    let _ = sync_task.await;
    controller.remove().await;
    let v4_after = ip(&["-4", "rule", "show"]);
    let v6_after = ip(&["-6", "rule", "show"]);
    assert!(!v4_after.contains("9501:") && !v4_after.contains("9500:"));
    assert!(!v6_after.contains("9501:") && !v6_after.contains("9500:"));
}
