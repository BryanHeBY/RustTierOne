//! Parse IP, ARP, and NDP packets and encode Ethernet frames for neighbor discovery.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::OwnedFrame;

pub(super) const ARP: u16 = 0x0806;
pub(super) const IPV4: u16 = 0x0800;
pub(super) const IPV6: u16 = 0x86dd;
pub(super) const BROADCAST: [u8; 6] = [0xff; 6];
pub(super) const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub(super) type Mac = [u8; 6];

const ARP_FORMAT: [u8; 6] = [0, 1, 8, 0, 6, 4];

pub(super) struct IpHeader {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub length: usize,
    pub ether_type: u16,
}

impl IpHeader {
    pub fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => {
                let header = packet.get(..20)?;
                let header_length = usize::from(header[0] & 0xf) * 4;
                let length = u16::from_be_bytes([header[2], header[3]]) as usize;
                if header_length < 20 || header_length > length || length > packet.len() {
                    return None;
                }
                Some(Self {
                    source: Ipv4Addr::new(header[12], header[13], header[14], header[15]).into(),
                    destination: Ipv4Addr::new(header[16], header[17], header[18], header[19])
                        .into(),
                    length,
                    ether_type: IPV4,
                })
            }
            6 => {
                let header = packet.get(..40)?;
                let length = 40 + u16::from_be_bytes([header[4], header[5]]) as usize;
                (length <= packet.len()).then(|| Self {
                    source: v6(&header[8..24]).into(),
                    destination: v6(&header[24..40]).into(),
                    length,
                    ether_type: IPV6,
                })
            }
            _ => None,
        }
    }
}

pub(super) fn resolution_group(ip: IpAddr) -> (Mac, u32) {
    match ip {
        IpAddr::V4(ip) => (BROADCAST, u32::from(ip)),
        IpAddr::V6(ip) => (ipv6_multicast(solicited_node(ip)), 0),
    }
}

pub(super) fn multicast_mac(ip: IpAddr) -> Option<Mac> {
    match ip {
        IpAddr::V4(ip) if ip.is_multicast() => {
            let [_, b, c, d] = ip.octets();
            Some([1, 0, 0x5e, b & 0x7f, c, d])
        }
        IpAddr::V6(ip) if ip.is_multicast() => Some(ipv6_multicast(ip)),
        _ => None,
    }
}

pub(super) fn link_local(mac: Mac) -> Ipv6Addr {
    let [a, b, c, d, e, f] = mac;
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        a ^ 2,
        b,
        c,
        0xff,
        0xfe,
        d,
        e,
        f,
    ])
}

pub(super) fn unicast_mac(mac: Mac) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

fn solicited_node(ip: Ipv6Addr) -> Ipv6Addr {
    let octets = ip.octets();
    Ipv6Addr::from([
        0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, octets[13], octets[14], octets[15],
    ])
}

fn ipv6_multicast(ip: Ipv6Addr) -> Mac {
    let octets = ip.octets();
    [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]]
}

pub(super) fn frame(
    source: Mac,
    destination: Mac,
    ether_type: u16,
    payload: Vec<u8>,
) -> OwnedFrame {
    OwnedFrame {
        source,
        destination,
        ether_type,
        vlan_id: 0,
        payload,
    }
}

pub(super) struct ArpMessage {
    pub reply: bool,
    pub source_mac: Mac,
    pub source_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

impl ArpMessage {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let arp = bytes.get(..28)?;
        if arp[..6] != ARP_FORMAT || !matches!(arp[6..8], [0, 1] | [0, 2]) {
            return None;
        }
        Some(Self {
            reply: arp[7] == 2,
            source_mac: arp[8..14].try_into().unwrap(),
            source_ip: Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]),
            target_mac: arp[18..24].try_into().unwrap(),
            target_ip: Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]),
        })
    }

    pub fn into_frame(self) -> OwnedFrame {
        let mut packet = Vec::with_capacity(28);
        packet.extend(ARP_FORMAT);
        packet.extend([0, if self.reply { 2 } else { 1 }]);
        packet.extend(self.source_mac);
        packet.extend(self.source_ip.octets());
        packet.extend(self.target_mac);
        packet.extend(self.target_ip.octets());
        frame(
            self.source_mac,
            if self.reply {
                self.target_mac
            } else {
                BROADCAST
            },
            ARP,
            packet,
        )
    }
}

pub(super) enum Discovery {
    Solicitation {
        source: Ipv6Addr,
        target: Ipv6Addr,
        source_mac: Option<Mac>,
    },
    Advertisement {
        target: Ipv6Addr,
        target_mac: Mac,
        solicited: bool,
        override_mac: bool,
    },
}

/// Returns None for ordinary IPv6 data and Some(None) for invalid discovery.
pub(super) fn discovery(packet: &[u8]) -> Option<Option<Discovery>> {
    let (ip, mut data) = packet.split_at_checked(40)?;
    let mut next = ip[6];
    let mut first = true;
    let mut options_valid = true;
    let mut fragmented = false;
    loop {
        let length = match next {
            0 | 43 | 60 => (usize::from(*data.get(1)?) + 1) * 8,
            44 => 8,
            58 => break,
            // Leave other protocols, including IPsec, to the host stack.
            _ => return None,
        };
        let (extension, remaining) = data.split_at_checked(length)?;
        match next {
            0 | 60 => {
                options_valid &= (next != 0 || first) && options_can_be_skipped(&extension[2..]);
            }
            // A Routing header with segments remaining belongs to the host stack.
            43 if extension[3] != 0 => return None,
            44 => {
                if u16::from_be_bytes([extension[2], extension[3]]) >> 3 != 0 {
                    return None;
                }
                fragmented = true;
            }
            _ => {}
        }
        next = extension[0];
        data = remaining;
        first = false;
    }

    let message = *data.first()?;
    // RFC 6980 forbids a Fragment header on ND, even with an offset of zero.
    if fragmented && matches!(message, 133..=137 | 148) {
        return Some(None);
    }
    if !matches!(message, 135 | 136) {
        return None;
    }
    Some(if options_valid {
        parse_discovery(ip, data)
    } else {
        None
    })
}

fn options_can_be_skipped(mut options: &[u8]) -> bool {
    while let Some((&kind, rest)) = options.split_first() {
        if kind == 0 {
            options = rest;
            continue;
        }
        let Some((&length, bytes)) = rest.split_first() else {
            return false;
        };
        let Some(remaining) = bytes.get(usize::from(length)..) else {
            return false;
        };
        // Only options whose action permits skipping an unrecognized option.
        if kind & 0xc0 != 0 {
            return false;
        }
        options = remaining;
    }
    true
}

fn parse_discovery(packet: &[u8], data: &[u8]) -> Option<Discovery> {
    if data.len() < 24 || packet[7] != 255 || data[1] != 0 {
        return None;
    }
    let source = v6(&packet[8..24]);
    let destination = v6(&packet[24..40]);
    let target = v6(&data[8..24]);
    if target.is_multicast()
        || source.is_multicast()
        || icmp_checksum(source, destination, data) != 0
    {
        return None;
    }
    let mut options = &data[24..];
    let mut mac = None;
    let expected = if data[0] == 135 { 1 } else { 2 };
    while !options.is_empty() {
        let length = usize::from(*options.get(1)?) * 8;
        if length == 0 {
            return None;
        }
        let (option, rest) = options.split_at_checked(length)?;
        if option[0] == expected {
            if length != 8 || mac.is_some() {
                return None;
            }
            mac = Some(option[2..8].try_into().unwrap());
        }
        options = rest;
    }
    if data[0] == 135 {
        if source.is_unspecified() && (mac.is_some() || destination != solicited_node(target)) {
            return None;
        }
        Some(Discovery::Solicitation {
            source,
            target,
            source_mac: mac,
        })
    } else {
        let solicited = data[4] & 0x40 != 0;
        if source.is_unspecified() || (destination.is_multicast() && solicited) {
            return None;
        }
        Some(Discovery::Advertisement {
            target,
            target_mac: mac?,
            solicited,
            override_mac: data[4] & 0x20 != 0,
        })
    }
}

pub(super) fn solicit(mac: Mac, source: Ipv6Addr, target: Ipv6Addr) -> OwnedFrame {
    let destination = solicited_node(target);
    discovery_frame(
        mac,
        ipv6_multicast(destination),
        source,
        destination,
        target,
        false,
        0,
    )
}

pub(super) fn advertise(mac: Mac, remote: Mac, target: Ipv6Addr, source: Ipv6Addr) -> OwnedFrame {
    let (destination, remote, flags) = if source.is_unspecified() {
        (ALL_NODES, ipv6_multicast(ALL_NODES), 0x20)
    } else {
        (source, remote, 0x60)
    };
    discovery_frame(mac, remote, target, destination, target, true, flags)
}

fn discovery_frame(
    mac: Mac,
    remote: Mac,
    source: Ipv6Addr,
    destination: Ipv6Addr,
    target: Ipv6Addr,
    reply: bool,
    flags: u8,
) -> OwnedFrame {
    let mut packet = vec![0; 72];
    packet[0] = 0x60;
    packet[5..8].copy_from_slice(&[32, 58, 255]);
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40] = if reply { 136 } else { 135 };
    packet[44] = flags;
    packet[48..64].copy_from_slice(&target.octets());
    packet[64] = if reply { 2 } else { 1 };
    packet[65] = 1;
    packet[66..72].copy_from_slice(&mac);
    let checksum = icmp_checksum(source, destination, &packet[40..]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    frame(mac, remote, IPV6, packet)
}

fn v6(bytes: &[u8]) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap())
}

fn icmp_checksum(source: Ipv6Addr, destination: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum = 58 + payload.len() as u32;
    for bytes in [&source.octets()[..], &destination.octets()[..], payload] {
        for word in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
        }
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_headers(mut packet: Vec<u8>, first: u8, extensions: &[u8]) -> Vec<u8> {
        packet.splice(40..40, extensions.iter().copied());
        let length = u16::try_from(packet.len() - 40).unwrap();
        packet[4..6].copy_from_slice(&length.to_be_bytes());
        packet[6] = first;
        packet
    }

    #[test]
    fn recognizes_neighbor_discovery_after_ipv6_padding_headers() {
        let mac = [2, 0, 0, 0, 0, 1];
        let source = "fe80::1".parse().unwrap();
        let target = "fe80::2".parse().unwrap();
        let ns = solicit(mac, source, target);
        let ns = with_headers(
            ns.payload,
            0,
            &[60, 0, 0, 0, 0, 0, 0, 0, 58, 0, 1, 4, 0, 0, 0, 0],
        );
        assert!(matches!(discovery(&ns), Some(Some(Discovery::Solicitation {
            source: actual_source, target: actual_target, source_mac: Some(actual_mac),
        })) if actual_source == source && actual_target == target && actual_mac == mac));
        let na = advertise(mac, [2, 0, 0, 0, 0, 2], source, target);
        let na = with_headers(na.payload, 60, &[58, 0, 1, 4, 0, 0, 0, 0]);
        assert!(
            matches!(discovery(&na), Some(Some(Discovery::Advertisement {
            target, target_mac, solicited: true, override_mac: true,
        })) if target == source && target_mac == mac)
        );
    }

    #[test]
    fn rejects_invalid_nd_options_and_fragment_headers() {
        let ns = solicit(
            [2, 0, 0, 0, 0, 1],
            "fe80::1".parse().unwrap(),
            "fe80::2".parse().unwrap(),
        );
        let bad_options = with_headers(ns.payload.clone(), 60, &[58, 0, 1, 7, 0, 0, 0, 0]);
        assert!(matches!(discovery(&bad_options), Some(None)));
        let fragment = with_headers(ns.payload, 44, &[58, 0, 0, 0, 0, 0, 0, 1]);
        assert!(matches!(discovery(&fragment), Some(None)));
        let mut ordinary = fragment;
        ordinary[48] = 128;
        assert!(discovery(&ordinary).is_none());
    }
}
