//! Pure and private-socket regressions for the manually started observer.

use netlink_packet_core::{NLM_F_MULTIPART, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN};

use super::super::tests::message;
use super::{
    Barrier, EpochHandoff, Incomplete, NLM_F_DUMP_INTR, Observation, Observer, ROWS, SocketAddr,
    SocketRole,
};

#[tokio::test]
async fn async_epoch_late_or_duplicate_done_cannot_replace_current_publication() {
    let (mut owner, mut reader) = EpochHandoff::new();
    let stale = owner.begin();
    let (release, wait) = tokio::sync::oneshot::channel();
    let delayed = tokio::spawn(async move {
        wait.await.unwrap();
        stale
    });

    owner.invalidate(); // route change while the previous worker is pending
    owner.invalidate(); // change back; still a distinct topology observation
    let current = owner.begin();
    assert!(owner.complete(&current, Observation::Ready(7)));
    reader.changed().await.unwrap();
    let published = reader.borrow_and_update().clone().unwrap();
    assert_eq!(published.observed, 7);

    release.send(()).unwrap();
    let stale = delayed.await.unwrap();
    assert!(!owner.complete(&stale, Observation::Ready(999)));
    assert!(!owner.complete(&current, Observation::Ready(999)));
    assert!(published.is_current());
    assert!(!reader.has_changed().unwrap());
    assert_eq!(reader.borrow().as_ref().unwrap().observed, 7);
}

#[tokio::test]
async fn async_epoch_cancellation_and_incomplete_refresh_keep_old_ticket_invalid() {
    let (mut owner, mut reader) = EpochHandoff::new();
    let first = owner.begin();
    assert!(owner.complete(&first, Observation::Ready(3)));
    let old = reader.borrow_and_update().clone().unwrap();
    assert!(old.is_current());

    let cancelled = owner.begin();
    assert!(!old.is_current()); // synchronous, before polling any next future
    assert!(reader.borrow_and_update().is_none());
    let worker = tokio::spawn(std::future::pending::<()>());
    owner.invalidate();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    assert!(!owner.complete(&cancelled, Observation::Ready(4)));

    let next = owner.begin();
    assert!(owner.complete(&next, Observation::NotReady(Incomplete::Deadline)));
    assert!(reader.borrow_and_update().is_none());
    assert!(!old.is_current());
    assert!(!owner.complete(&next, Observation::Ready(5)));
}

#[tokio::test]
async fn async_epoch_publisher_drop_revokes_even_an_already_cloned_ticket() {
    let (mut owner, reader) = EpochHandoff::new();
    let first = owner.begin();
    assert!(owner.complete(&first, Observation::Ready(1)));
    let old = reader.borrow().clone().unwrap();
    drop(owner);
    assert!(!old.is_current());
    assert!(reader.has_changed().is_err());

    let (mut replacement, replacement_reader) = EpochHandoff::new();
    let second = replacement.begin();
    assert!(!replacement.complete(&first, Observation::Ready(1)));
    assert!(replacement_reader.borrow().is_none());
    assert!(replacement.complete(&second, Observation::Ready(1)));
    let new = replacement_reader.borrow().clone().unwrap();
    assert_eq!(old.observed, new.observed);
    assert!(new.is_current());
    assert!(!old.is_current());
}

#[tokio::test]
async fn async_epoch_foreign_failure_cannot_clear_independent_valid_result() {
    let (mut a, a_reader) = EpochHandoff::new();
    let (mut b, mut b_reader) = EpochHandoff::new();
    let a_permit = a.begin();
    let b_permit = b.begin();
    assert!(!b.complete(&a_permit, Observation::NotReady(Incomplete::SocketLoss)));
    assert!(b.complete(&b_permit, Observation::Ready(1)));
    let b_ready = b_reader.borrow_and_update().clone().unwrap();
    a.invalidate();
    assert!(a_reader.borrow().is_none());
    assert!(b_ready.is_current());
    assert!(!b_reader.has_changed().unwrap());
}

fn done(sequence: u32, status: i32) -> Vec<u8> {
    message(NLMSG_DONE, sequence, NLM_F_MULTIPART, &status.to_ne_bytes())
}

fn row(index: usize, sequence: u32) -> Vec<u8> {
    let (kind, family) = ROWS[index];
    let mut body = [0; 12];
    body[0] = family;
    message(kind, sequence, NLM_F_MULTIPART, &body)
}

fn dump(barrier: &mut Barrier, seq: u32, bytes: &[u8]) {
    assert!(barrier.request(seq));
    barrier.receive(SocketRole::Dump, SocketAddr::new(0, 0), Some(bytes));
}

fn notification(barrier: &mut Barrier, group: u32, bytes: Option<&[u8]>) {
    barrier.receive(
        SocketRole::Multicast,
        SocketAddr::new(0, 1 << (group - 1)),
        bytes,
    );
}

fn complete_four(barrier: &mut Barrier, base: u32) {
    barrier.start();
    for index in 0..4 {
        assert_eq!(barrier.checkpoint_after_notification_drain(), None);
        let seq = base + index as u32;
        let mut bytes = row(index, seq);
        bytes.extend(done(seq, 0));
        dump(barrier, seq, &bytes);
    }
}

#[test]
fn serial_dumps_require_all_four_matching_done_and_notification_drain() {
    let mut barrier = Barrier::default();
    barrier.start();
    assert!(!barrier.request(0));
    assert!(barrier.request(10));
    assert!(!barrier.request(11)); // one in-flight dump per request socket
    barrier.receive(SocketRole::Dump, SocketAddr::new(42, 0), Some(&done(10, 0)));
    barrier.receive(SocketRole::Dump, SocketAddr::new(0, 0), Some(&done(11, 0)));
    assert!(!barrier.request(11)); // neither datagram finished sequence 10
    barrier.receive(SocketRole::Dump, SocketAddr::new(0, 0), Some(&done(10, 0)));
    for seq in 11..=13 {
        assert_eq!(barrier.checkpoint_after_notification_drain(), None);
        dump(&mut barrier, seq, &done(seq, 0));
    }
    assert_eq!(barrier.ticket(), None);
    assert!(barrier.checkpoint_after_notification_drain().is_some());
}

#[test]
fn multicast_sequence_collision_requires_fresh_baseline_even_after_final_done() {
    let mut barrier = Barrier::default();
    complete_four(&mut barrier, 10);
    assert_eq!(barrier.ticket(), None);
    // ACK Linux retains the originating userspace request seq/port in a
    // multicast route event. The outer group, not that header, distinguishes it.
    notification(&mut barrier, libc::RTNLGRP_IPV4_ROUTE, Some(&row(0, 13)));
    assert_eq!(barrier.checkpoint_after_notification_drain(), None);
    assert!(!barrier.request(14));
    complete_four(&mut barrier, 20);
    let prior = barrier.checkpoint_after_notification_drain().unwrap();
    notification(&mut barrier, libc::RTNLGRP_IPV6_RULE, Some(&row(3, 23)));
    assert_eq!(barrier.ticket(), None);
    complete_four(&mut barrier, 30);
    assert!(barrier.checkpoint_after_notification_drain().unwrap() > prior);
}

#[test]
fn malformed_wrong_role_interrupted_and_failed_dumps_cannot_publish() {
    for (group, bytes) in [
        (1 << (libc::RTNLGRP_IPV4_ROUTE - 1), Some(done(1, 0))),
        (0, None),
        (0, Some(vec![0; 3])),
        (0, Some(row(1, 1))),
        (0, Some(done(1, -libc::EINTR))),
        (
            0,
            Some(message(
                NLMSG_DONE,
                1,
                NLM_F_MULTIPART | NLM_F_DUMP_INTR,
                &[0; 4],
            )),
        ),
        (0, Some(message(NLMSG_ERROR, 1, 0, &[0; 4]))),
        (0, Some(message(NLMSG_OVERRUN, 0, 0, &[]))),
    ] {
        let mut barrier = Barrier::default();
        barrier.start();
        assert!(barrier.request(1));
        barrier.receive(
            SocketRole::Dump,
            SocketAddr::new(0, group),
            bytes.as_deref(),
        );
        assert_eq!(barrier.checkpoint_after_notification_drain(), None);
        assert!(!barrier.request(2));
        complete_four(&mut barrier, 10);
        assert!(barrier.checkpoint_after_notification_drain().is_some());
    }
}

#[test]
fn route_notification_loss_cancels_even_an_already_completed_dump_set() {
    let mut barrier = Barrier::default();
    complete_four(&mut barrier, 1);
    notification(&mut barrier, libc::RTNLGRP_NEXTHOP, None);
    assert_eq!(barrier.checkpoint_after_notification_drain(), None);
    // No old dump seq may be reused when resynchronizing after loss.
    barrier.start();
    assert!(!barrier.request(4));
    complete_four(&mut barrier, 5);
    assert!(barrier.checkpoint_after_notification_drain().is_some());
}

#[test]
fn would_block_waits_do_not_consume_snapshot_read_bound() {
    use std::cell::Cell;
    use std::io;
    use std::time::{Duration, Instant};

    let mut barrier = Barrier::default();
    barrier.start();
    assert!(barrier.request(1));
    let mut payload = row(0, 1);
    payload.extend(done(1, 0));
    let mut buffer = vec![0; 128];
    let start = Instant::now();
    let deadline = start + Duration::from_secs(2);
    let clock = Cell::new(start);
    let mut waits = 0;
    let outcome = super::read_snapshot_dump(
        &mut barrier,
        &mut buffer,
        1,
        deadline,
        super::MAX_SNAPSHOT_READS,
        || clock.get(),
        |buf| {
            if waits < 300 {
                waits += 1;
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                buf[..payload.len()].copy_from_slice(&payload);
                Ok((payload.len(), SocketAddr::new(0, 0)))
            }
        },
        |delay| clock.set(clock.get() + delay),
    )
    .unwrap();
    assert_eq!(outcome, None);
    assert_eq!(waits, 300);
    assert_eq!(barrier.next, Some(1));
    assert!(clock.get() < deadline);
}

#[test]
fn snapshot_read_bound_still_enforces_actual_datagram_limit() {
    use std::time::{Duration, Instant};

    let mut barrier = Barrier::default();
    barrier.start();
    assert!(barrier.request(1));
    let payload = row(0, 1);
    let mut buffer = vec![0; 128];
    let start = Instant::now();
    let mut reads = 0;
    let outcome = super::read_snapshot_dump(
        &mut barrier,
        &mut buffer,
        1,
        start + Duration::from_secs(2),
        super::MAX_SNAPSHOT_READS,
        || start,
        |buf| {
            reads += 1;
            buf[..payload.len()].copy_from_slice(&payload);
            Ok((payload.len(), SocketAddr::new(0, 0)))
        },
        |_| panic!("row datagrams should not wait"),
    )
    .unwrap();
    assert_eq!(outcome, Some(Incomplete::SnapshotReadBound));
    assert_eq!(reads, super::MAX_SNAPSHOT_READS);
}

#[test]
fn snapshot_would_block_stops_at_deadline() {
    use std::cell::Cell;
    use std::io;
    use std::time::{Duration, Instant};

    let mut barrier = Barrier::default();
    barrier.start();
    assert!(barrier.request(1));
    let mut buffer = vec![0; 128];
    let start = Instant::now();
    let deadline = start + Duration::from_millis(5);
    let clock = Cell::new(start);
    let outcome = super::read_snapshot_dump(
        &mut barrier,
        &mut buffer,
        1,
        deadline,
        super::MAX_SNAPSHOT_READS,
        || clock.get(),
        |_| Err(io::ErrorKind::WouldBlock.into()),
        |delay| clock.set(clock.get() + delay),
    )
    .unwrap();
    assert_eq!(outcome, Some(Incomplete::Deadline));
    assert_eq!(clock.get(), deadline);
}

#[test]
#[ignore = "opt-in Linux integration: uses two local, read-only netlink sockets"]
fn real_linux_explicit_observer_with_fresh_serial_snapshot() -> std::io::Result<()> {
    let mut observer = Observer::new()?;
    let first = match observer.observe_once()? {
        Observation::Ready(epoch) => epoch,
        other => panic!("first isolated read was not ready: {other:?}"),
    };
    assert_eq!(
        observer.observe_before(std::time::Instant::now())?,
        Observation::NotReady(Incomplete::Deadline)
    );
    assert_eq!(observer.barrier.ticket(), None);
    let second = match observer.observe_once()? {
        Observation::Ready(epoch) => epoch,
        other => panic!("isolated refresh was not ready: {other:?}"),
    };
    assert!(second > first);
    Ok(())
}

// The launched tests require a fresh user and network namespace and never
// allow their active fixture to run next to a non-loopback interface. The
// launch wrapper below passes the actual outer namespace identifiers:
//
// export RTO_OUTER_NETNS=$(readlink /proc/self/ns/net)
// export RTO_OUTER_USERNS=$(readlink /proc/self/ns/user)
// unshare -Urn sh -ec 'ip link set lo up; cargo test -p rusttier-daemon --lib wire::interfaces -- --include-ignored --test-threads=1 --skip real_linux_private_veth'
// On a kernel with built-in or already-loaded veth, run the dedicated veth
// test in its own fresh namespace using the filter real_linux_private_veth
// and the test-harness flag --ignored instead.
fn require_isolated_loopback() -> std::io::Result<u32> {
    use std::{io, path::Path};
    for (name, variable) in [("net", "RTO_OUTER_NETNS"), ("user", "RTO_OUTER_USERNS")] {
        let outside = std::env::var_os(variable)
            .ok_or_else(|| io::Error::other("fixture requires the private namespace launcher"))?;
        let current = std::fs::read_link(format!("/proc/thread-self/ns/{name}"))?;
        if outside.is_empty() || current == Path::new(&outside) {
            return Err(io::Error::other(
                "fixture is not in a distinct private namespace",
            ));
        }
    }
    let interfaces: Vec<_> = getifaddrs::getifaddrs()?.collect();
    if interfaces.is_empty() || interfaces.iter().any(|site| site.name != "lo") {
        return Err(io::Error::other("fixture namespace is not loopback-only"));
    }
    // SAFETY: the C string is NUL-terminated and lives for this call.
    match unsafe { libc::if_nametoindex(c"lo".as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

#[test]
#[ignore = "opt-in: run in a new user/net namespace via the private fixture launcher"]
fn real_linux_route_aba_after_done_invalidates_and_resnapshots() -> std::io::Result<()> {
    use std::{
        io,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    require_isolated_loopback()?;

    fn toggle(action: &str) -> io::Result<()> {
        let status = Command::new("ip")
            .args(["-4", "route", action, "blackhole", "192.0.2.0/24"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("private route fixture command failed"))
        }
    }

    let mut observer = Observer::new()?;
    let Observation::Ready(before) = observer.observe_once()? else {
        panic!("private baseline was not ready before changing a route")
    };
    // Do both transitions after the final DONE and before WouldBlock can
    // authorize its epoch. Final topology is byte-for-byte what it was before.
    let raced =
        observer.observe_with_checkpoint(Instant::now() + Duration::from_secs(2), || {
            toggle("add")?;
            toggle("del")
        })?;
    assert_eq!(
        raced,
        Observation::NotReady(Incomplete::NotificationChanged)
    );
    assert_eq!(observer.barrier.ticket(), None);
    let Observation::Ready(after) = observer.observe_once()? else {
        panic!("private baseline did not recover after the balanced route changes")
    };
    assert!(after > before);
    Ok(())
}

#[derive(Clone, Copy)]
struct TcpRouteQuery {
    source: std::net::SocketAddr,
    destination: std::net::SocketAddr,
    output_index: u32,
    uid: u32,
    mark: u32,
    traffic_class: u8,
    lookup_table: bool,
}

impl TcpRouteQuery {
    fn request(self, sequence: u32, local_port: u32) -> Vec<u8> {
        use netlink_packet_core::{NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload};
        use netlink_packet_route::{
            AddressFamily, RouteNetlinkMessage,
            route::{RouteAttribute, RouteFlags, RouteMessage},
        };
        let mut route = RouteMessage::default();
        let (family, prefix) = if self.destination.is_ipv4() {
            (AddressFamily::Inet, 32)
        } else {
            (AddressFamily::Inet6, 128)
        };
        route.header.address_family = family;
        route.header.source_prefix_length = prefix;
        route.header.destination_prefix_length = prefix;
        route.header.tos = self.traffic_class;
        if self.lookup_table {
            route.header.flags = RouteFlags::LookupTable;
        }
        route.attributes = vec![
            RouteAttribute::Source(self.source.ip().into()),
            RouteAttribute::Destination(self.destination.ip().into()),
            RouteAttribute::Oif(self.output_index),
            RouteAttribute::Uid(self.uid),
            RouteAttribute::Mark(self.mark),
            RouteAttribute::IpProto(libc::IPPROTO_TCP as u8),
            RouteAttribute::Sport(self.source.port()),
            RouteAttribute::Dport(self.destination.port()),
        ];
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST;
        header.sequence_number = sequence;
        header.port_number = local_port;
        let mut message = NetlinkMessage::new(
            header,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(route)),
        );
        message.finalize();
        let mut buffer = vec![0; message.buffer_len()];
        message.serialize(&mut buffer);
        buffer
    }

    fn read(self) -> std::io::Result<netlink_packet_route::route::RouteMessage> {
        use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
        use netlink_packet_route::RouteNetlinkMessage;
        use std::{
            io,
            time::{Duration, Instant},
        };

        let (socket, sender) = super::local_socket()?;
        socket.set_netlink_get_strict_chk(true)?;
        let request = self.request(1, sender.port_number());
        if socket.send_to(&request, &SocketAddr::new(0, 0), 0)? != request.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial TCP route lookup",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut buffer = [0; 8192];
        while Instant::now() < deadline {
            match socket.recv_from(&mut &mut buffer[..], libc::MSG_TRUNC) {
                Ok((size, source)) => {
                    if source.port_number() != 0 || source.multicast_groups() != 0 {
                        continue;
                    }
                    let bytes = buffer
                        .get(..size)
                        .ok_or_else(|| io::Error::other("TCP route reply truncated"))?;
                    let (header, rest) = super::next_message(bytes)
                        .ok_or_else(|| io::Error::other("TCP route reply malformed"))?;
                    if header.sequence_number() != 1 || !rest.is_empty() {
                        return Err(io::Error::other("TCP route reply identity mismatch"));
                    }
                    let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes)
                        .map_err(|_| io::Error::other("TCP route reply could not be parsed"))?;
                    return match message.payload {
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                            Ok(route)
                        }
                        NetlinkPayload::Error(error) => Err(io::Error::from_raw_os_error(
                            error.code.map_or(libc::EINVAL, |code| -code.get()),
                        )),
                        _ => Err(io::Error::other("TCP route lookup did not return a route")),
                    };
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP route lookup timed out",
        ))
    }
}

#[test]
fn tcp_route_request_retains_network_order_ports_and_policy_attributes() {
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::{RouteNetlinkMessage, route::RouteAttribute};
    for (source, destination) in [
        ("127.0.0.1:12345", "127.0.0.1:54321"),
        ("[::1]:12345", "[::1]:54321"),
    ] {
        let query = TcpRouteQuery {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
            output_index: 23,
            uid: 1024,
            mark: 0xabcd,
            traffic_class: 0x28,
            lookup_table: source.contains('.'),
        };
        let request = query.request(41, 73);
        let encoded = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&request).unwrap();
        assert_eq!(encoded.header.port_number, 73);
        assert_eq!(encoded.header.sequence_number, 41);
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(route)) = encoded.payload
        else {
            panic!("expected an exact-flow route query")
        };
        assert_eq!(route.header.tos, 0x28);
        assert_eq!(
            route
                .header
                .flags
                .contains(netlink_packet_route::route::RouteFlags::LookupTable),
            query.lookup_table
        );
        assert_eq!(
            route.attributes,
            [
                RouteAttribute::Source(query.source.ip().into()),
                RouteAttribute::Destination(query.destination.ip().into()),
                RouteAttribute::Oif(23),
                RouteAttribute::Uid(1024),
                RouteAttribute::Mark(0xabcd),
                RouteAttribute::IpProto(libc::IPPROTO_TCP as u8),
                RouteAttribute::Sport(12345),
                RouteAttribute::Dport(54321),
            ]
        );
        // Matching parser/serializer alone would not catch a byte-order error.
        let raw_options = &request[28..];
        let options = netlink_packet_core::NlasIterator::new(&raw_options)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(options[6].value(), &12345_u16.to_be_bytes());
        assert_eq!(options[7].value(), &54321_u16.to_be_bytes());
    }
}

#[test]
#[ignore = "opt-in: run in a new user/net namespace via the private fixture launcher"]
fn real_linux_tcp_route_readback_uses_bound_ipv4_and_ipv6_flow() -> std::io::Result<()> {
    use netlink_packet_route::route::{RouteAttribute, RouteType};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr as IpSocket, TcpListener},
        time::Duration,
    };

    let output_index = require_isolated_loopback()?;
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let listener = TcpListener::bind(IpSocket::new(ip, 0))?;
        let destination = listener.local_addr()?;
        let socket = Socket::new(
            Domain::for_address(destination),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.bind_device(Some(b"lo"))?;
        socket.bind(&IpSocket::new(ip, 0).into())?;
        socket.set_mark(0x524f)?;
        let traffic_class = if ip.is_ipv4() {
            socket.set_tos_v4(0x28)?;
            socket.tos_v4()?
        } else {
            socket.set_tclass_v6(0x28)?;
            socket.tclass_v6()?
        };
        let source = socket.local_addr()?.as_socket().expect("IP socket");
        assert_ne!(source.port(), 0);
        // SAFETY: the fixture creates sockets as the invoking process's uid.
        let uid = unsafe { libc::getuid() };
        let route = TcpRouteQuery {
            source,
            destination,
            output_index,
            uid,
            mark: socket.mark()?,
            traffic_class: traffic_class as u8,
            lookup_table: false,
        }
        .read()?;
        assert_eq!(route.header.kind, RouteType::Local);
        assert!(
            route
                .attributes
                .contains(&RouteAttribute::Oif(output_index))
        );
        assert!(
            route
                .attributes
                .contains(&RouteAttribute::Destination(destination.ip().into()))
        );
        assert!(
            route
                .attributes
                .contains(&RouteAttribute::Source(source.ip().into()))
                || route
                    .attributes
                    .contains(&RouteAttribute::PrefSource(source.ip().into()))
        );
        socket.connect_timeout(&destination.into(), Duration::from_secs(1))?;
        assert_eq!(socket.local_addr()?.as_socket(), Some(source));
        assert_eq!(socket.peer_addr()?.as_socket(), Some(destination));
    }
    Ok(())
}

fn veth_already_available() -> bool {
    use std::{path::Path, process::Command};
    if Path::new("/sys/module/veth").is_dir()
        || std::fs::read_to_string("/proc/modules")
            .is_ok_and(|modules| modules.lines().any(|line| line.starts_with("veth ")))
    {
        return true;
    }
    // Some built-in drivers have no module directory. Checking config is
    // read-only and does not try to load a module on the Linux host.
    Command::new("zcat")
        .arg("/proc/config.gz")
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line == "CONFIG_VETH=y")
        })
}

fn route_table(route: &netlink_packet_route::route::RouteMessage) -> u32 {
    use netlink_packet_route::route::RouteAttribute;
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(route.header.table))
}

#[test]
fn ipv4_policy_reply_uses_extended_table_attribute_when_present() {
    use netlink_packet_route::route::{RouteAttribute, RouteMessage};
    let mut route = RouteMessage::default();
    route.header.table = 190;
    assert_eq!(route_table(&route), 190);
    route.attributes.push(RouteAttribute::Table(1190));
    assert_eq!(route_table(&route), 1190);
}

#[test]
#[ignore = "opt-in veth: private user/net namespace plus built-in or already-loaded veth"]
fn real_linux_private_veth_bound_policy_and_epoch() -> std::io::Result<()> {
    use netlink_packet_route::route::{RouteAttribute, RouteType};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        io,
        net::SocketAddr as IpSocket,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    require_isolated_loopback()?;
    if !veth_already_available() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "veth must be built in or already loaded; this fixture never loads a host module",
        ));
    }
    fn ip(args: &[&str]) -> io::Result<()> {
        if Command::new("ip")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success()
        {
            Ok(())
        } else {
            Err(io::Error::other("isolated veth setup command failed"))
        }
    }
    // Both ends stay in the same fresh namespace. There is no peer
    // namespace, default route, NAT, external interface or TCP connect.
    const EGRESS: &str = "rto-veth-a";
    const PEER: &str = "rto-veth-b";
    const SRC: &str = "198.51.100.10";
    const DST: &str = "198.51.100.20";
    const DST_PREFIX: &str = "198.51.100.20/32";
    const OLD_GATEWAY: &str = "198.51.100.30";
    const NEW_GATEWAY: &str = "198.51.100.31";
    const NEW_TABLE: u32 = 191;
    const OLD_TABLE: u32 = 190;

    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = ip(&["-4", "rule", "del", "priority", "101"]);
            let _ = ip(&["-4", "rule", "del", "priority", "100"]);
            let _ = ip(&["link", "del", EGRESS]);
        }
    }
    ip(&["link", "add", EGRESS, "type", "veth", "peer", "name", PEER])?;
    let _cleanup = Cleanup;
    ip(&["link", "set", EGRESS, "up"])?;
    ip(&["link", "set", PEER, "up"])?;
    ip(&["addr", "add", "198.51.100.10/24", "dev", EGRESS])?;
    ip(&[
        "-4", "route", "add", DST_PREFIX, "dev", EGRESS, "table", "190",
    ])?;
    ip(&[
        "-4",
        "route",
        "add",
        DST_PREFIX,
        "via",
        OLD_GATEWAY,
        "dev",
        EGRESS,
        "onlink",
        "table",
        "191",
    ])?;

    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind_device(Some(EGRESS.as_bytes()))?;
    socket.set_mark(0x524f)?;
    socket.bind(&IpSocket::new(SRC.parse().unwrap(), 0).into())?;
    let source = socket.local_addr()?.as_socket().expect("bound IPv4 socket");
    assert_ne!(source.port(), 0);
    assert_eq!(socket.device()?.as_deref(), Some(EGRESS.as_bytes()));
    let sport = source.port().to_string();
    ip(&[
        "-4", "rule", "add", "priority", "100", "fwmark", "0x524f", "ipproto", "tcp", "sport",
        &sport, "dport", "23001", "lookup", "190",
    ])?;
    ip(&[
        "-4", "rule", "add", "priority", "101", "fwmark", "0x524f", "ipproto", "tcp", "sport",
        &sport, "dport", "23002", "lookup", "191",
    ])?;

    // SAFETY: c"rto-veth-a" is a NUL-terminated string; getuid has no input.
    let (output_index, uid) =
        unsafe { (libc::if_nametoindex(c"rto-veth-a".as_ptr()), libc::getuid()) };
    assert_ne!(output_index, 0);
    let first = TcpRouteQuery {
        source,
        destination: IpSocket::new(DST.parse().unwrap(), 23001),
        output_index,
        uid,
        mark: socket.mark()?,
        traffic_class: socket.tos_v4()? as u8,
        lookup_table: true,
    };
    let second = TcpRouteQuery {
        destination: IpSocket::new(DST.parse().unwrap(), 23002),
        ..first
    };
    let read = |flow: TcpRouteQuery, table: u32, gateway: Option<&str>| -> io::Result<()> {
        let route = flow.read()?;
        assert_eq!(route.header.kind, RouteType::Unicast);
        assert_eq!(route_table(&route), table);
        assert!(
            route
                .attributes
                .contains(&RouteAttribute::Oif(output_index))
        );
        assert!(
            route
                .attributes
                .contains(&RouteAttribute::Destination(flow.destination.ip().into()))
        );
        let actual_gateway = route
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Gateway(gateway) => Some(gateway.clone()),
                _ => None,
            });
        assert_eq!(
            actual_gateway,
            gateway.map(|ip| ip.parse::<std::net::IpAddr>().unwrap().into())
        );
        Ok(())
    };
    let mut observer = Observer::new()?;
    let Observation::Ready(before) = observer.observe_once()? else {
        panic!("veth baseline not ready")
    };
    read(first, OLD_TABLE, None)?;
    read(second, NEW_TABLE, Some(OLD_GATEWAY))?;

    let raced =
        observer.observe_with_checkpoint(Instant::now() + Duration::from_secs(2), || {
            ip(&[
                "-4",
                "route",
                "replace",
                DST_PREFIX,
                "via",
                NEW_GATEWAY,
                "dev",
                EGRESS,
                "onlink",
                "table",
                "191",
            ])
        })?;
    assert_eq!(
        raced,
        Observation::NotReady(Incomplete::NotificationChanged)
    );
    assert_eq!(observer.barrier.ticket(), None);
    let Observation::Ready(after) = observer.observe_once()? else {
        panic!("veth resnapshot not ready")
    };
    assert!(after > before);
    read(first, OLD_TABLE, None)?;
    read(second, NEW_TABLE, Some(NEW_GATEWAY))?;
    Ok(())
}

#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
#[tokio::test]
#[ignore = "private user/net namespace plus built-in or already-loaded veth"]
async fn real_linux_private_veth_moon_udp_filters_non_egress_and_loses_removed_interface()
-> std::io::Result<()> {
    use crate::tap::TapStates;
    use crate::wire::{Interfaces, RelaySettings, TransportOptions, Underlay, UnderlayPolicy};
    use std::{io, process::Command};

    require_isolated_loopback()?;
    if !veth_already_available() {
        return Err(io::Error::other("fixture requires preloaded veth"));
    }
    fn ip(args: &[&str]) -> io::Result<()> {
        if Command::new("ip").args(args).status()?.success() {
            Ok(())
        } else {
            Err(io::Error::other("private UDP fixture command failed"))
        }
    }
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = ip(&["link", "del", "moon-eth"]);
        }
    }
    ip(&[
        "link", "add", "moon-eth", "type", "veth", "peer", "name", "moon-vm",
    ])?;
    let _cleanup = Cleanup;
    ip(&["link", "set", "moon-eth", "up"])?;
    ip(&["link", "set", "moon-vm", "up"])?;
    ip(&["addr", "add", "198.51.100.10/24", "dev", "moon-eth"])?;
    ip(&["addr", "add", "192.0.2.10/24", "dev", "moon-vm"])?;
    let local = "198.51.100.10".parse().unwrap();
    let virtual_ip = "192.0.2.10".parse().unwrap();
    let policy = UnderlayPolicy::new(vec![local, virtual_ip], vec![], vec![], Default::default());
    let (_interfaces, _transport, status) = Interfaces::bind(
        Underlay::new(policy, TapStates::default()),
        0,
        TransportOptions {
            relay: RelaySettings {
                allowed: false,
                ..Default::default()
            },
            ..Default::default()
        },
    )?;
    assert_eq!(status.config()["listeningOn"].as_array().unwrap().len(), 2);
    let remote = "198.51.100.20:9993".parse().unwrap();
    let candidates = status.moon_udp_candidates(1, &[remote]).await;
    assert_eq!(candidates.len(), 1);
    let path = &candidates[0];
    assert_eq!(path.local.ip(), local);
    assert_eq!(path.interface, "moon-eth");
    assert!(path.is_usable(&status).await);
    ip(&["addr", "del", "198.51.100.10/24", "dev", "moon-eth"])?;
    assert!(!path.is_usable(&status).await);
    assert!(status.moon_udp_candidates(1, &[remote]).await.is_empty());
    Ok(())
}
