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
