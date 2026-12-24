//! Observe Linux underlay address and interface changes through netlink.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;

use netlink_packet_core::{
    NLM_F_DUMP_INTR, NetlinkBuffer, NetlinkMessage, NetlinkPayload, NlasIterator,
};
use netlink_packet_route::{RouteNetlinkMessage, address::AddressAttribute, link::LinkFlags};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::Binding;

// ABI-frozen Linux rtnetlink multicast masks and group numbers (absent from libc's Android module).
const RTMGRP_LINK: u32 = 1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTNLGRP_IPV4_ROUTE: u32 = 0x07;
const RTNLGRP_IPV4_RULE: u32 = 0x08;
const RTNLGRP_IPV6_ROUTE: u32 = 0x0b;
const RTNLGRP_IPV6_RULE: u32 = 0x13;

#[cfg(all(test, target_os = "linux"))]
#[path = "route_observer.rs"]
mod route_observer;

pub(super) struct Monitor {
    socket: AsyncFd<Socket>,
    buffer: Vec<u8>,
}

/// Dedicated netlink socket observing kernel route and policy-rule transitions
/// without tearing down healthy bound UDP sockets on route bursts or overruns.
pub(super) struct RouteMonitor {
    socket: AsyncFd<Socket>,
    buffer: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Changes {
    lost: bool,
    links: BTreeSet<u32>,
    addresses: BTreeSet<(u32, IpAddr)>,
    // A notification can change route selection without changing any bound
    // address. Do not treat it as a reason to retire a socket.
    route_transitions: u32,
}

fn raise_netlink_rcvbuf(socket: &Socket) {
    let size: libc::c_int = 512 * 1024;
    // SAFETY: `socket` owns a live netlink descriptor and `size` matches `c_int`.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of_val(&size) as libc::socklen_t,
        );
    }
}

fn next_message(datagram: &[u8]) -> Option<(NetlinkBuffer<&[u8]>, &[u8])> {
    let header = NetlinkBuffer::new_checked(datagram).ok()?;
    let length = header.length() as usize;
    // A terminal frame need not include alignment bytes. A nonterminal frame
    // does: missing alignment would make the next header ambiguous.
    let advance = if length == datagram.len() {
        length
    } else {
        length.checked_next_multiple_of(4)?
    };
    Some((header, datagram.get(advance..)?))
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        !self.lost
            && self.links.is_empty()
            && self.addresses.is_empty()
            && self.route_transitions == 0
    }

    pub fn invalidates(&self, binding: &Binding) -> bool {
        self.lost
            || self.links.contains(&binding.index)
            || self.addresses.contains(&(binding.index, binding.address))
    }

    fn received(&mut self, source: SocketAddr, datagram: Option<&[u8]>) -> bool {
        if source.port_number() != 0 {
            return false;
        }
        if let Some(datagram) = datagram {
            self.add(datagram);
        } else {
            self.lost = true;
        }
        true
    }

    fn route_transition(&mut self) {
        self.route_transitions = self.route_transitions.saturating_add(1);
    }

    fn add_fallback_message(&mut self, header: &NetlinkBuffer<&[u8]>) -> bool {
        const RTM_NEWLINK: u16 = 16;
        const RTM_DELLINK: u16 = 17;
        const RTM_NEWADDR: u16 = 20;
        const RTM_DELADDR: u16 = 21;
        const RTM_NEWROUTE: u16 = 24;
        const RTM_DELROUTE: u16 = 25;
        const RTM_NEWRULE: u16 = 32;
        const RTM_DELRULE: u16 = 33;
        const IFA_ADDRESS: u16 = 1;
        const IFA_LOCAL: u16 = 2;

        let payload = header.payload();
        match header.message_type() {
            RTM_NEWLINK | RTM_DELLINK => {
                let Some(attrs) = payload.get(16..) else {
                    return false;
                };
                if NlasIterator::new(attrs).any(|attribute| attribute.is_err()) {
                    return false;
                }
                let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                self.route_transition();
                if header.message_type() == RTM_DELLINK || flags & (libc::IFF_UP as u32) == 0 {
                    self.links.insert(index);
                }
                true
            }
            RTM_NEWADDR | RTM_DELADDR => {
                let Some(attrs) = payload.get(8..) else {
                    return false;
                };
                let family = payload[0];
                let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let mut local = None;
                let mut address_attr = None;
                for attribute in NlasIterator::new(attrs) {
                    let Ok(nla) = attribute else {
                        return false;
                    };
                    if header.message_type() == RTM_DELADDR {
                        let ip = match (family as i32, nla.value()) {
                            (libc::AF_INET, bytes) if bytes.len() == 4 => {
                                Some(IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()))
                            }
                            (libc::AF_INET6, bytes) if bytes.len() == 16 => {
                                Some(IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()))
                            }
                            _ => None,
                        };
                        match nla.kind() {
                            IFA_LOCAL => {
                                if let Some(ip) = ip {
                                    local = Some(ip);
                                }
                            }
                            IFA_ADDRESS => {
                                if let Some(ip) = ip {
                                    address_attr = Some(ip);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                self.route_transition();
                if header.message_type() == RTM_DELADDR {
                    if let Some(ip) = local.or(address_attr) {
                        self.addresses.insert((index, ip));
                    } else {
                        self.links.insert(index);
                    }
                }
                true
            }
            RTM_NEWROUTE | RTM_DELROUTE | RTM_NEWRULE | RTM_DELRULE => {
                let Some(attrs) = payload.get(12..) else {
                    return false;
                };
                if NlasIterator::new(attrs).any(|attribute| attribute.is_err()) {
                    return false;
                }
                self.route_transition();
                true
            }
            _ => false,
        }
    }

    fn add(&mut self, mut datagram: &[u8]) {
        while !datagram.is_empty() {
            let Some((header, rest)) = next_message(datagram) else {
                self.lost = true;
                return;
            };
            let length = header.length() as usize;
            if header.flags() & NLM_F_DUMP_INTR != 0 {
                self.lost = true;
                return;
            }
            // netlink-packet-route does not decode nexthops yet. For route
            // invalidation we only need a well-framed nhmsg and attributes,
            // not nexthop interpretation. The opcodes are Linux UAPI values.
            const RTM_NEWNEXTHOP: u16 = 104;
            const RTM_DELNEXTHOP: u16 = 105;
            const RTM_NEWNEXTHOPBUCKET: u16 = 116;
            const RTM_DELNEXTHOPBUCKET: u16 = 117;
            if matches!(
                header.message_type(),
                RTM_NEWNEXTHOP | RTM_DELNEXTHOP | RTM_NEWNEXTHOPBUCKET | RTM_DELNEXTHOPBUCKET
            ) {
                let Some(attributes) = header.payload().get(8..) else {
                    self.lost = true;
                    return;
                };
                if NlasIterator::new(&attributes).any(|attribute| attribute.is_err()) {
                    self.lost = true;
                    return;
                }
                self.route_transition();
                datagram = rest;
                continue;
            }
            let Ok(message) =
                NetlinkMessage::<RouteNetlinkMessage>::deserialize(&datagram[..length])
            else {
                if !self.add_fallback_message(&header) {
                    self.lost = true;
                    return;
                }
                datagram = rest;
                continue;
            };
            match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(link)) => {
                    self.route_transition();
                    self.links.insert(link.header.index);
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                    self.route_transition();
                    if !link.header.flags.contains(LinkFlags::Up) {
                        self.links.insert(link.header.index);
                    }
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelAddress(address)) => {
                    self.route_transition();
                    let mut local = None;
                    let mut address_attr = None;
                    for attribute in address.attributes {
                        match attribute {
                            AddressAttribute::Local(ip) => local = Some(ip),
                            AddressAttribute::Address(ip) => address_attr = Some(ip),
                            _ => {}
                        }
                    }
                    if let Some(ip) = local.or(address_attr) {
                        self.addresses.insert((address.header.index, ip));
                    } else {
                        self.links.insert(address.header.index);
                    }
                }
                NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::NewAddress(_)
                    | RouteNetlinkMessage::NewRoute(_)
                    | RouteNetlinkMessage::DelRoute(_)
                    | RouteNetlinkMessage::NewRule(_)
                    | RouteNetlinkMessage::DelRule(_),
                ) => self.route_transition(),
                NetlinkPayload::Overrun(_) => self.lost = true,
                _ => {}
            }
            datagram = rest;
        }
    }
}

impl Monitor {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        raise_netlink_rcvbuf(&socket);
        socket.set_non_blocking(true)?;
        let groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR;
        // Keep route/rule subscriptions out of this binding monitor so route
        // bursts or overruns never retire healthy bound UDP sockets.
        socket.bind(&SocketAddr::new(0, groups))?;
        // SAFETY: Socket owns this descriptor and exposes the same descriptor
        // until AsyncFd drops or returns it.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
        Ok(Self {
            socket,
            buffer: vec![0; 65536],
        })
    }

    pub async fn changed(&mut self) -> io::Result<Changes> {
        loop {
            let mut readable = self.socket.readable().await?;
            let mut changes = Changes::default();
            let mut notified = false;
            // Drain a bounded batch so deletion and recreation can be applied
            // together, while other daemon tasks still get time to run.
            for _ in 0..64 {
                let result = readable.try_io(|socket| {
                    socket
                        .get_ref()
                        .recv_from(&mut &mut self.buffer[..], libc::MSG_TRUNC)
                });
                match result {
                    Ok(Ok((length, source))) => {
                        notified |= changes.received(source, self.buffer.get(..length));
                    }
                    Ok(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        changes.lost = true;
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(error)) => return Err(error),
                    Err(_) => break,
                }
            }
            if notified || changes.lost {
                return Ok(changes);
            }
        }
    }
}

impl RouteMonitor {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        raise_netlink_rcvbuf(&socket);
        socket.set_non_blocking(true)?;
        socket.bind_auto()?;
        for group in [
            RTNLGRP_IPV4_ROUTE,
            RTNLGRP_IPV4_RULE,
            RTNLGRP_IPV6_ROUTE,
            RTNLGRP_IPV6_RULE,
        ] {
            socket.add_membership(group)?;
        }
        // SAFETY: Socket owns this descriptor and exposes the same descriptor
        // until AsyncFd drops or returns it.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
        Ok(Self {
            socket,
            buffer: vec![0; 65536],
        })
    }

    pub async fn changed(&mut self) -> io::Result<()> {
        loop {
            let mut readable = self.socket.readable().await?;
            let mut notified = false;
            for _ in 0..64 {
                let result = readable.try_io(|socket| {
                    socket
                        .get_ref()
                        .recv_from(&mut &mut self.buffer[..], libc::MSG_TRUNC)
                });
                match result {
                    Ok(Ok((_, source))) => {
                        if source.port_number() == 0 {
                            notified = true;
                        }
                    }
                    Ok(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        notified = true;
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(error)) => return Err(error),
                    Err(_) => break,
                }
            }
            if notified {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn uapi_multicast_constants_match_linux_libc() {
        assert_eq!(RTMGRP_LINK, libc::RTMGRP_LINK as u32);
        assert_eq!(RTMGRP_IPV4_IFADDR, libc::RTMGRP_IPV4_IFADDR as u32);
        assert_eq!(RTMGRP_IPV6_IFADDR, libc::RTMGRP_IPV6_IFADDR as u32);
        assert_eq!(RTNLGRP_IPV4_ROUTE, libc::RTNLGRP_IPV4_ROUTE);
        assert_eq!(RTNLGRP_IPV4_RULE, libc::RTNLGRP_IPV4_RULE);
        assert_eq!(RTNLGRP_IPV6_ROUTE, libc::RTNLGRP_IPV6_ROUTE);
        assert_eq!(RTNLGRP_IPV6_RULE, libc::RTNLGRP_IPV6_RULE);
    }

    pub(super) fn message(kind: u16, seq: u32, flags: u16, body: &[u8]) -> Vec<u8> {
        let length = (16 + body.len()) as u32;
        let mut bytes = length.to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(flags.to_ne_bytes());
        bytes.extend(seq.to_ne_bytes());
        // Multicast notifications can retain the originating request's port.
        // The actual sender, not this header field, is authoritative.
        bytes.extend(42_u32.to_ne_bytes());
        bytes.extend(body);
        bytes.resize((length as usize).next_multiple_of(4), 0);
        bytes
    }

    fn binding() -> Binding {
        Binding {
            index: 7,
            name: "fixture".into(),
            address: "192.0.2.1".parse().unwrap(),
        }
    }

    #[test]
    fn route_and_rule_add_delete_aba_does_not_invalidate_binding() {
        let mut messages = Vec::new();
        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            let mut row = [0; 12];
            row[0] = family;
            for kind in [
                libc::RTM_NEWROUTE,
                libc::RTM_DELROUTE,
                libc::RTM_NEWRULE,
                libc::RTM_DELRULE,
            ] {
                messages.extend(message(kind, 731, 0, &row));
            }
        }
        let mut changes = Changes::default();
        assert!(!changes.received(SocketAddr::new(42, 0), Some(&messages)));
        assert_eq!(changes.route_transitions, 0);
        assert!(changes.received(SocketAddr::new(0, 0), Some(&messages)));
        assert_eq!(changes.route_transitions, 8);
        assert!(!changes.invalidates(&binding()));
    }

    #[test]
    fn nexthop_objects_and_buckets_do_not_invalidate_binding() {
        let mut changes = Changes::default();
        let mut body = [0; 16];
        body[8..10].copy_from_slice(&8_u16.to_ne_bytes());
        body[10..12].copy_from_slice(&1_u16.to_ne_bytes());
        for kind in [104, 105, 116, 117] {
            changes.add(&message(kind, 0, 0, &body));
        }
        assert_eq!(changes.route_transitions, 4);
        assert!(!changes.invalidates(&binding()));
    }

    #[test]
    fn link_up_is_a_route_event_without_retiring_binding() {
        let mut link = [0; 16];
        link[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        link[8..12].copy_from_slice(&libc::IFF_UP.to_ne_bytes());
        let mut changes = Changes::default();
        changes.add(&message(libc::RTM_NEWLINK, 0, 0, &link));
        assert_eq!(changes.route_transitions, 1);
        assert!(!changes.invalidates(&binding()));
        changes.add(&message(libc::RTM_DELLINK, 0, 0, &link));
        assert_eq!(changes.route_transitions, 2);
        assert!(changes.invalidates(&binding()));
    }

    #[test]
    fn incomplete_interrupted_and_malformed_datagrams_fail_closed() {
        for malformed in [
            None,
            Some(vec![0; 3]),
            Some(message(libc::RTM_NEWROUTE, 1, NLM_F_DUMP_INTR, &[0; 12])),
            Some(message(104, 0, 0, &[0; 7])),
            Some(message(104, 0, 0, &[0; 12])),
            Some(message(104, 0, 0, &[0; 9])[..26].to_vec()),
        ] {
            let mut changes = Changes::default();
            assert!(changes.received(SocketAddr::new(0, 0), malformed.as_deref()));
            assert_eq!(changes.route_transitions, 0);
            assert!(changes.invalidates(&binding()));
        }
    }

    #[test]
    fn tolerates_unknown_vendor_attributes_while_failing_closed_on_malformed_nlas() {
        let mut link = vec![0u8; 16];
        link[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        link[8..12].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        // Append an unknown vendor attribute (kind 0x7fff, length 8).
        link.extend(8_u16.to_ne_bytes());
        link.extend(0x7fff_u16.to_ne_bytes());
        link.extend([0xde, 0xad, 0xbe, 0xef]);

        let mut del_addr = vec![0u8; 8];
        del_addr[0] = libc::AF_INET as u8;
        del_addr[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        // IFA_LOCAL = 192.0.2.1 (len 8, kind 2)
        del_addr.extend(8_u16.to_ne_bytes());
        del_addr.extend(2_u16.to_ne_bytes());
        del_addr.extend([192, 0, 2, 1]);
        // Unknown vendor attribute (kind 0x7ffe, len 8)
        del_addr.extend(8_u16.to_ne_bytes());
        del_addr.extend(0x7ffe_u16.to_ne_bytes());
        del_addr.extend([1, 2, 3, 4]);

        let mut route = vec![0u8; 12];
        route[0] = libc::AF_INET as u8;
        route.extend(8_u16.to_ne_bytes());
        route.extend(0x7ffd_u16.to_ne_bytes());
        route.extend([5, 6, 7, 8]);

        let mut changes = Changes::default();
        let link_msg = message(libc::RTM_NEWLINK, 0, 0, &link);
        let addr_msg = message(libc::RTM_DELADDR, 0, 0, &del_addr);
        let route_msg = message(libc::RTM_NEWROUTE, 0, 0, &route);
        let rule_msg = message(libc::RTM_NEWRULE, 0, 0, &route);
        assert!(
            changes.add_fallback_message(&NetlinkBuffer::new_checked(link_msg.as_slice()).unwrap())
        );
        assert!(!changes.lost);
        assert!(!changes.invalidates(&binding()));
        assert!(
            changes.add_fallback_message(&NetlinkBuffer::new_checked(addr_msg.as_slice()).unwrap())
        );
        assert!(!changes.lost);
        assert!(changes.invalidates(&binding()));
        let mut route_changes = Changes::default();
        assert!(
            route_changes
                .add_fallback_message(&NetlinkBuffer::new_checked(route_msg.as_slice()).unwrap())
        );
        assert!(
            route_changes
                .add_fallback_message(&NetlinkBuffer::new_checked(rule_msg.as_slice()).unwrap())
        );
        assert_eq!(route_changes.route_transitions, 2);
        assert!(!route_changes.invalidates(&binding()));

        // Truncated NLA inside fallback must fail closed.
        let mut bad_link = vec![0u8; 16];
        bad_link.extend(12_u16.to_ne_bytes());
        bad_link.extend(0x7fff_u16.to_ne_bytes());
        bad_link.extend([1, 2, 3, 4]);
        let bad_msg = message(libc::RTM_NEWLINK, 0, 0, &bad_link);
        let mut bad_changes = Changes::default();
        assert!(
            !bad_changes
                .add_fallback_message(&NetlinkBuffer::new_checked(bad_msg.as_slice()).unwrap())
        );
    }
}
