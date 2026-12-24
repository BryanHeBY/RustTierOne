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
                self.lost = true;
                return;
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
}
