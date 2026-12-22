use super::*;

const NETWORK: u64 = 0x123456789a000001;
const ENTRANCE: Ipv4Addr = Ipv4Addr::new(10, 244, 4, 0);
const TUN: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
const A: Ipv4Addr = Ipv4Addr::new(10, 244, 4, 21);
const B: Ipv4Addr = Ipv4Addr::new(10, 245, 3, 22);
const C: Ipv4Addr = Ipv4Addr::new(10, 246, 3, 23);

fn origin(member: u64, source: Ipv4Addr) -> OwnedIpOrigin {
    OwnedIpOrigin { network: NETWORK, controller: NETWORK >> 24, member, receiver: 9, source, destination: ENTRANCE }
}

fn packet(source: Ipv4Addr, protocol: u8) -> Packet {
    Packet { src: source, dst: ENTRANCE, src_port: 45000, dst_port: 30022, protocol, flags: 2 }
}

fn for_sources(prefixes: Vec<ServiceSourcePrefix>) -> ServicePortPolicy {
    let rules = vec![
        ServiceNetworkPortRule { protocol: TCP, first: 30022, last: 30022, target_first: 31022 },
        ServiceNetworkPortRule { protocol: UDP, first: 30022, last: 30022, target_first: 32022 },
    ];
    ServicePortPolicy::for_authorized_network(NETWORK, ENTRANCE, TUN, prefixes, rules).unwrap()
}

#[test]
fn final_transport_guard_follows_the_port_policy() {
    let shared = for_sources(vec![]);
    let dedicated = ServicePortPolicy::new(NETWORK, Ipv4Addr::new(10, 244, 4, 1), TUN, vec![]).unwrap();

    assert!(!shared.uses_legacy_debug_guard());
    assert!(dedicated.uses_legacy_debug_guard());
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
        policy.target(OwnedIpOrigin { network: NETWORK + 1, ..origin(1, A) }, packet(A, TCP)),
        None,
    );
    assert_eq!(
        policy.target(OwnedIpOrigin { controller: 3, ..origin(1, A) }, packet(A, TCP)),
        None,
    );
}

#[test]
fn debug_ports_and_overlapping_ranges_are_rejected() {
    let debug = ServiceNetworkPortRule { protocol: TCP, first: 5555, last: 5555, target_first: 31022 };
    let valid = ServiceNetworkPortRule { protocol: TCP, first: 30022, last: 30022, target_first: 31022 };
    assert!(ServicePortPolicy::for_authorized_network(NETWORK, ENTRANCE, TUN, vec![], vec![debug]).is_err());
    assert!(ServicePortPolicy::for_authorized_network(NETWORK, ENTRANCE, TUN, vec![], vec![valid, valid]).is_err());
}
