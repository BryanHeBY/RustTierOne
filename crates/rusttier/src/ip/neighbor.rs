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
    },
}

/// Returns None for ordinary IPv6 data and Some(None) for invalid discovery.
pub(super) fn discovery(packet: &[u8]) -> Option<Option<Discovery>> {
    let next = *packet.get(6)?;
    let data = packet.get(40..)?;
    if next != 58 || !matches!(data.first(), Some(135 | 136)) {
        return None;
    }
    Some(parse_discovery(packet, data))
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
