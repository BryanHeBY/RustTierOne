use super::*;

const NETWORK: u64 = 0x123456789a000001;
const ENTRANCE: Ipv4Addr = Ipv4Addr::new(10, 244, 4, 0);
const TUN: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
const A: Ipv4Addr = Ipv4Addr::new(10, 244, 4, 21);
const B: Ipv4Addr = Ipv4Addr::new(10, 245, 3, 22);
const C: Ipv4Addr = Ipv4Addr::new(10, 246, 3, 23);

fn origin(member: u64, source: Ipv4Addr) -> OwnedIpOrigin {
    OwnedIpOrigin {
        network: NETWORK,
        controller: NETWORK >> 24,
        member,
        receiver: 9,
        source,
        destination: ENTRANCE,
    }
}

fn packet(source: Ipv4Addr, protocol: u8) -> Packet {
    Packet {
        src: source,
        dst: ENTRANCE,
        src_port: 45000,
        dst_port: 30022,
        protocol,
        flags: 2,
    }
}

fn for_sources(prefixes: Vec<ServiceSourcePrefix>) -> ServicePortPolicy {
    let rules = vec![
        ServiceNetworkPortRule {
            protocol: TCP,
            first: 30022,
            last: 30022,
            target_first: 31022,
        },
        ServiceNetworkPortRule {
            protocol: UDP,
            first: 30022,
            last: 30022,
            target_first: 32022,
        },
    ];
    ServicePortPolicy::for_authorized_network(NETWORK, ENTRANCE, TUN, prefixes, rules).unwrap()
}

#[test]
fn all_authorized_sources_use_one_mapping() {
    let policy = for_sources(vec![]);
    assert_eq!(policy.target(origin(1, A), packet(A, TCP)), Some(31022));
    assert_eq!(policy.target(origin(2, B), packet(B, UDP)), Some(32022));
}

#[test]
fn source_prefixes_form_a_union() {
    let policy = for_sources(vec![
        ServiceSourcePrefix::new(Ipv4Addr::new(10, 244, 4, 0), 24).unwrap(),
        ServiceSourcePrefix::new(Ipv4Addr::new(10, 245, 0, 0), 16).unwrap(),
    ]);
    assert_eq!(policy.target(origin(1, A), packet(A, TCP)), Some(31022));
    assert_eq!(policy.target(origin(2, B), packet(B, TCP)), Some(31022));
    assert_eq!(policy.target(origin(3, C), packet(C, TCP)), None);
    assert!(ServiceSourcePrefix::new(A, 24).is_none());
    assert!(ServiceSourcePrefix::new(A, 33).is_none());
}

#[test]
fn a_prefix_cannot_replace_network_and_origin_checks() {
    let policy = for_sources(vec![]);
    assert_eq!(policy.target(origin(1, A), packet(B, TCP)), None);
    assert_eq!(policy.target(origin(0, A), packet(A, TCP)), None);
    assert_eq!(
        policy.target(
            OwnedIpOrigin {
                network: NETWORK + 1,
                ..origin(1, A)
            },
            packet(A, TCP)
        ),
        None,
    );
    assert_eq!(
        policy.target(
            OwnedIpOrigin {
                controller: 3,
                ..origin(1, A)
            },
            packet(A, TCP)
        ),
        None,
    );
}

#[test]
fn debug_ports_and_overlapping_ranges_are_rejected() {
    let debug = ServiceNetworkPortRule {
        protocol: TCP,
        first: 5555,
        last: 5555,
        target_first: 31022,
    };
    let valid = ServiceNetworkPortRule {
        protocol: TCP,
        first: 30022,
        last: 30022,
        target_first: 31022,
    };
    assert!(
        ServicePortPolicy::for_authorized_network(NETWORK, ENTRANCE, TUN, vec![], vec![debug])
            .is_err()
    );
    assert!(
        ServicePortPolicy::for_authorized_network(
            NETWORK,
            ENTRANCE,
            TUN,
            vec![],
            vec![valid, valid]
        )
        .is_err()
    );
}

#[test]
fn tcp_close_tracks_both_sides_and_never_renews_a_closing_flow() {
    // Use the validated TCP layout, with four option bytes and three data bytes.
    let now = Instant::now();
    let mut bytes = [0u8; 47];
    bytes[32] = 6 << 4;
    let fin = Packet {
        flags: 0x11,
        ..packet(A, TCP)
    };
    let ack = Packet { flags: 0x10, ..fin };
    for side in [false, true] {
        let mut close = TcpClose::default();
        bytes[24..28].copy_from_slice(&(u32::MAX - 2).to_be_bytes());
        close.observe(fin, &bytes, side, now);
        assert_eq!(close.expires(now + IDLE), now + IDLE);
        assert!(!close.reclaimable());
        bytes[24..28].copy_from_slice(&40u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&1u32.to_be_bytes());
        close.observe(fin, &bytes, !side, now);
        assert_eq!(close.expires(now + IDLE), now + CLOSE_GRACE);
        assert!(!close.reclaimable());
        close.observe(fin, &bytes, !side, now + Duration::from_secs(1));
        close.observe(ack, &bytes, side, now);
        assert!(!close.reclaimable(), "incorrect ACK");
        bytes[28..32].copy_from_slice(&44u32.to_be_bytes());
        close.observe(ack, &bytes, side, now);
        assert!(close.reclaimable());
        assert_eq!(close.expires(now + IDLE), now + CLOSE_GRACE);
        assert_eq!(close.expires(now), now, "no extension of ingress lease");
    }
}

#[test]
fn datagrams_never_enter_tcp_close_grace() {
    let mut close = TcpClose::default();
    let now = Instant::now();
    for side in [false, true] {
        close.observe(packet(A, UDP), &[0; 28], side, now);
    }
    assert_eq!(close.expires(now + IDLE), now + IDLE);
    assert!(!close.reclaimable());
}
