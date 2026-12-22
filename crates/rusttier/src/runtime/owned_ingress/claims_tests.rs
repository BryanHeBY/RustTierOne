use std::net::Ipv4Addr;
use std::sync::Arc;

use super::super::OwnedIpInbox;
use crate::private_service_ports::{
    ServiceNetworkPortRule, ServicePortPolicy, ServiceSourcePrefix,
};
use crate::{EthernetFrame, OwnedIpOrigin};

const NETWORK: u64 = 0x1234_5678_9a12_3456;
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 244, 4, 81);
const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 244, 5, 1);
const SOURCE_NET: Ipv4Addr = Ipv4Addr::new(10, 244, 5, 0);
const TUN: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);

fn packet(protocol: u8, port: u16) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = protocol;
    bytes[12..16].copy_from_slice(&SOURCE.octets());
    bytes[16..20].copy_from_slice(&ADDRESS.octets());
    bytes[20..22].copy_from_slice(&42000u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&port.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = 0x02;
    bytes
}

fn policy(prefix: Ipv4Addr, port: u16, protocol: u8) -> ServicePortPolicy {
    ServicePortPolicy::for_authorized_network(
        NETWORK,
        ADDRESS,
        TUN,
        vec![ServiceSourcePrefix::new(prefix, 24).unwrap()],
        vec![ServiceNetworkPortRule {
            protocol,
            first: port,
            last: port + 1,
            target_first: 39002,
        }],
    )
    .unwrap()
}

fn claims(inbox: &OwnedIpInbox, network: u64, bytes: &[u8]) -> bool {
    inbox.claims_frame(
        network,
        &EthernetFrame {
            source: [1; 6],
            destination: [2; 6],
            ether_type: 0x0800,
            vlan_id: 0,
            payload: bytes,
        },
    )
}

#[test]
fn shared_mapping_keeps_ordinary_packets_through_the_same_rt_address() {
    let inbox = Arc::new(OwnedIpInbox::default());
    let icmp = packet(1, 30022);
    let other_tcp = packet(6, 32100);
    let other_udp = packet(17, 30022);
    assert!(!claims(&inbox, NETWORK, &icmp));
    let mapping = inbox
        .attach_service(inbox.epoch(), policy(SOURCE_NET, 30022, 6))
        .unwrap();
    for ordinary in [icmp, other_tcp, other_udp] {
        assert!(!claims(&inbox, NETWORK, &ordinary));
    }
    assert!(claims(&inbox, NETWORK, &packet(6, 30022)));
    assert!(claims(&inbox, NETWORK, &packet(6, 30023)));
    assert!(!claims(&inbox, NETWORK + 1, &packet(6, 30022)));
    let mut matching_first = packet(6, 30022);
    matching_first[6] = 0x20;
    assert!(claims(&inbox, NETWORK, &matching_first));
    let mut unrelated_first = packet(6, 32100);
    unrelated_first[6] = 0x20;
    assert!(!claims(&inbox, NETWORK, &unrelated_first));
    drop(mapping);
    assert!(claims(&inbox, NETWORK, &packet(6, 30022)));
    assert!(!claims(&inbox, NETWORK, &icmp));
    assert!(!claims(&inbox, NETWORK, &other_tcp));
}

#[test]
fn claimed_port_denial_never_falls_back_and_retired_ports_do_not_claim_the_address() {
    let inbox = Arc::new(OwnedIpInbox::default());
    let previous = policy(Ipv4Addr::new(10, 242, 1, 0), 30022, 6);
    let bytes = crate::private_service_ports::rewrite(&packet(6, 30022), true, ADDRESS, 30022);
    assert!(policy(SOURCE_NET, 30022, 6).accepts(
        OwnedIpOrigin {
            network: NETWORK,
            controller: NETWORK >> 24,
            member: 7,
            receiver: 2,
            source: SOURCE,
            destination: ADDRESS
        },
        &bytes,
    ));
    let origin = OwnedIpOrigin {
        network: NETWORK,
        controller: NETWORK >> 24,
        member: 7,
        receiver: 2,
        source: SOURCE,
        destination: ADDRESS,
    };
    assert!(!previous.accepts(origin, &bytes));
    let first = inbox.attach_service(inbox.epoch(), previous).unwrap();
    // A matching port remains owned even when its source is ineligible.
    assert!(claims(&inbox, NETWORK, &bytes));
    inbox.advance();
    assert!(!first.is_current());
    let next = inbox
        .attach_service(inbox.epoch(), policy(SOURCE_NET, 30025, 17))
        .unwrap();
    drop(first);
    assert!(next.is_current());
    assert!(claims(&inbox, NETWORK, &bytes));
    assert!(claims(&inbox, NETWORK, &packet(17, 30025)));
    assert!(!claims(&inbox, NETWORK, &packet(1, 30025)));
    assert!(!claims(&inbox, NETWORK, &packet(17, 30022)));
    assert!(!claims(&inbox, NETWORK, &packet(6, 30025)));
}

#[test]
fn legacy_dedicated_address_keeps_its_existing_exclusive_contract() {
    let inbox = Arc::new(OwnedIpInbox::default());
    let legacy = ServicePortPolicy::new(NETWORK, ADDRESS, TUN, vec![]).unwrap();
    let dedicated = inbox.attach_service(inbox.epoch(), legacy).unwrap();
    assert!(claims(&inbox, NETWORK, &packet(1, 0)));
    drop(dedicated);
    assert!(claims(&inbox, NETWORK, &packet(1, 0)));
    assert!(
        inbox
            .attach_service(inbox.epoch(), policy(SOURCE_NET, 30022, 6))
            .is_err()
    );
}
