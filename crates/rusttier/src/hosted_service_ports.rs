//! Exact IPv4 service port mapping policy and reply tracking for hosted runtimes.
use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusttier_sys as ffi;

pub use crate::owned_ip_ingress::ServiceReplyAuthority;
use crate::{OwnedIpFrame, OwnedIpOrigin};

const MAX_RULES: usize = 32;
const MAX_WIDTH: u16 = 32;
const MAX_PORTS: usize = 128;
const MAX_FLOWS: usize = 128;
const IDLE: Duration = Duration::from_secs(60);
const TCP: u8 = 6;
const UDP: u8 = 17;

/// Rule matching an approved peer, its exact source IPv4 address, and port range.
#[derive(Clone, Copy, Debug)]
pub struct ServicePortRule {
    /// Authorized 40-bit remote member address.
    pub member: u64,
    /// Controller-certified IPv4 source address.
    pub source: Ipv4Addr,
    /// IP protocol number (6 for TCP, 17 for UDP).
    pub protocol: u8,
    /// First entrance port on the overlay address.
    pub first: u16,
    /// Last entrance port on the overlay address (inclusive).
    pub last: u16,
    /// First target port on the installed local TUN address.
    pub target_first: u16,
}

/// Port numbers for one rule shared by the authenticated origins of a network.
#[derive(Clone, Copy, Debug)]
pub struct ServiceNetworkPortRule {
    /// IP protocol number (6 for TCP, 17 for UDP).
    pub protocol: u8,
    /// First entrance port on the overlay address.
    pub first: u16,
    /// Last entrance port on the overlay address (inclusive).
    pub last: u16,
    /// First target port on the installed local TUN address.
    pub target_first: u16,
}

/// Canonical IPv4 CIDR prefix restricting authorized remote sources.
#[derive(Clone, Copy, Debug)]
pub struct ServiceSourcePrefix {
    network: u32,
    mask: u32,
}

impl ServiceSourcePrefix {
    /// Construct a canonical prefix if `length <= 32` and host bits are zero.
    pub fn new(network: Ipv4Addr, length: u8) -> Option<Self> {
        if length > 32 {
            return None;
        }
        let mask = if length == 0 {
            0
        } else {
            u32::MAX << (32 - length)
        };
        let network = u32::from(network);
        (network & mask == network).then_some(Self { network, mask })
    }

    fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask == self.network
    }
}

#[derive(Clone)]
struct AuthorizedNetworkRules {
    source_prefixes: Vec<ServiceSourcePrefix>,
    ports: Vec<ServiceNetworkPortRule>,
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

pub(crate) fn usable_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() && !matches!(ip.octets()[3], 0 | 255)
}

fn includes_debug(first: u16, last: u16) -> bool {
    [5037, 5554, 5555]
        .into_iter()
        .any(|port| (first..=last).contains(&port))
}

/// Validated port-forwarding policy for one overlay entrance address and local TUN address.
#[derive(Clone)]
pub struct ServicePortPolicy {
    network: u64,
    entrance: Ipv4Addr,
    tun: Ipv4Addr,
    rules: Vec<ServicePortRule>,
    authorized_network: Option<AuthorizedNetworkRules>,
}

impl ServicePortPolicy {
    /// An empty policy claims the exact entrance and accepts no packets.
    pub fn new(
        network: u64,
        entrance: Ipv4Addr,
        installed_tun: Ipv4Addr,
        rules: Vec<ServicePortRule>,
    ) -> io::Result<Self> {
        if network >> 24 == 0
            || !usable_ip(entrance)
            || !usable_ip(installed_tun)
            || rules.len() > MAX_RULES
        {
            return Err(invalid());
        }
        let mut ports = 0;
        for (index, rule) in rules.iter().enumerate() {
            let Some(width) = rule.last.checked_sub(rule.first) else {
                return Err(invalid());
            };
            let Some(target_end) = rule.target_first.checked_add(width) else {
                return Err(invalid());
            };
            ports += usize::from(width) + 1;
            if !matches!(rule.protocol, TCP | UDP)
                || rule.member == 0
                || rule.member >> 40 != 0
                || !usable_ip(rule.source)
                || rule.source == entrance
                || rule.source == installed_tun
                || rule.first == 0
                || rule.target_first == 0
                || width >= MAX_WIDTH
                || ports > MAX_PORTS
                || includes_debug(rule.first, rule.last)
                || includes_debug(rule.target_first, target_end)
            {
                return Err(invalid());
            }
            for other in &rules[..index] {
                if other.source == rule.source {
                    if other.member != rule.member {
                        return Err(invalid());
                    }
                    if other.protocol == rule.protocol
                        && ((rule.first <= other.last && other.first <= rule.last)
                            || (rule.target_first
                                <= other.target_first + (other.last - other.first)
                                && other.target_first <= target_end))
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        Ok(Self {
            network,
            entrance,
            tun: installed_tun,
            rules,
            authorized_network: None,
        })
    }

    /// The native RT ingress supplies the authenticated source of every packet.
    /// Prefixes only narrow that existing authorization. No source ID is caller-supplied.
    pub fn for_authorized_network(
        network: u64,
        entrance: Ipv4Addr,
        installed_tun: Ipv4Addr,
        source_prefixes: Vec<ServiceSourcePrefix>,
        rules: Vec<ServiceNetworkPortRule>,
    ) -> io::Result<Self> {
        if network >> 24 == 0
            || !entrance.is_private()
            || !installed_tun.is_private()
            || source_prefixes.len() > MAX_RULES
            || rules.len() > MAX_RULES
        {
            return Err(invalid());
        }
        let mut count = 0;
        for (index, rule) in rules.iter().enumerate() {
            let width = rule.last.checked_sub(rule.first).ok_or_else(invalid)?;
            let end = rule.target_first.checked_add(width).ok_or_else(invalid)?;
            count += usize::from(width) + 1;
            if !matches!(rule.protocol, TCP | UDP)
                || rule.first == 0
                || rule.target_first == 0
                || width >= MAX_WIDTH
                || count > MAX_PORTS
                || includes_debug(rule.first, rule.last)
                || includes_debug(rule.target_first, end)
                || rules[..index].iter().any(|other| {
                    other.protocol == rule.protocol
                        && (rule.first <= other.last && other.first <= rule.last
                            || rule.target_first <= other.target_first + (other.last - other.first)
                                && other.target_first <= end)
                })
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            network,
            entrance,
            tun: installed_tun,
            rules: Vec::new(),
            authorized_network: Some(AuthorizedNetworkRules {
                source_prefixes,
                ports: rules,
            }),
        })
    }

    /// A shared entrance owns configured port tuples, independently of whether a
    /// particular peer is authorized. Legacy scopes reserve the whole address.
    pub(crate) fn shared_entrance_ports(
        &self,
    ) -> Option<impl Iterator<Item = (u8, std::ops::RangeInclusive<u16>)> + '_> {
        self.authorized_network.as_ref().map(|network| {
            network
                .ports
                .iter()
                .map(|rule| (rule.protocol, rule.first..=rule.last))
        })
    }

    pub(crate) fn accepts_managed_route_source(&self) -> bool {
        self.authorized_network.is_some()
    }

    pub(crate) fn key(&self) -> (u64, Ipv4Addr) {
        (self.network, self.entrance)
    }

    fn target(&self, origin: OwnedIpOrigin, ip: Packet) -> Option<u16> {
        if origin.network != self.network
            || origin.controller != self.network >> 24
            || origin.destination != self.entrance
            || ip.dst != self.entrance
            || ip.src != origin.source
        {
            return None;
        }
        if let Some(net) = &self.authorized_network {
            if origin.member == 0
                || origin.member >> 40 != 0
                || origin.source == self.entrance
                || origin.source == self.tun
                || (!net.source_prefixes.is_empty()
                    && !net
                        .source_prefixes
                        .iter()
                        .any(|prefix| prefix.contains(origin.source)))
            {
                return None;
            }
            return net
                .ports
                .iter()
                .find(|rule| {
                    rule.protocol == ip.protocol && (rule.first..=rule.last).contains(&ip.dst_port)
                })
                .map(|rule| rule.target_first + (ip.dst_port - rule.first));
        }
        self.rules
            .iter()
            .find(|rule| {
                rule.member == origin.member
                    && rule.source == origin.source
                    && rule.protocol == ip.protocol
                    && (rule.first..=rule.last).contains(&ip.dst_port)
            })
            .map(|rule| rule.target_first + (ip.dst_port - rule.first))
    }

    pub(crate) fn accepts(&self, origin: OwnedIpOrigin, bytes: &[u8]) -> bool {
        Packet::parse(bytes)
            .and_then(|packet| self.target(origin, packet))
            .is_some()
    }
}

#[derive(Clone, Copy)]
struct Packet {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    flags: u8,
}

impl Packet {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let (ip, transport) = bytes.split_first_chunk::<20>()?;
        if ip[0] != 0x45
            || usize::from(be(ip, 2)) != bytes.len()
            || be(ip, 6) & !0x4000 != 0
            || !matches!(ip[9], TCP | UDP)
            || checksum(ip, 0) != 0
        {
            return None;
        }
        let proto = ip[9];
        let minimum = if proto == TCP { 20 } else { 8 };
        if transport.len() < minimum {
            return None;
        }
        if proto == TCP {
            let header = usize::from(transport[12] >> 4) * 4;
            if header < minimum || header > transport.len() {
                return None;
            }
        } else if usize::from(be(transport, 4)) != transport.len() {
            return None;
        }
        if !(proto == UDP && be(transport, 6) == 0)
            && checksum(transport, pseudo(ip, transport.len())) != 0
        {
            return None;
        }
        let src_port = be(transport, 0);
        let dst_port = be(transport, 2);
        if src_port == 0 || dst_port == 0 {
            return None;
        }
        Some(Self {
            src: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
            dst: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
            src_port,
            dst_port,
            protocol: proto,
            flags: if proto == TCP { transport[13] } else { 0 },
        })
    }

    fn opens(self) -> bool {
        self.protocol == UDP || self.flags & 0x17 == 0x02
    }
    fn resets(self) -> bool {
        self.protocol == TCP && self.flags & 0x04 != 0
    }
}

fn be(bytes: &[u8], start: usize) -> u16 {
    u16::from_be_bytes([bytes[start], bytes[start + 1]])
}
fn sum_words(bytes: &[u8], mut sum: u32) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for word in chunks {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    if let Some(byte) = remainder.first() {
        sum += u32::from(*byte) << 8;
    }
    sum
}
fn checksum(bytes: &[u8], base: u32) -> u16 {
    let mut sum = sum_words(bytes, base);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn pseudo(ip: &[u8], len: usize) -> u32 {
    sum_words(&ip[12..20], u32::from(ip[9]) + len as u32)
}

pub(crate) fn rewrite(bytes: &[u8], forward: bool, address: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    let (ip, transport) = copy.split_at_mut(20);
    if forward {
        ip[8] = 1;
    } // Host-local delivery only, even during a link cutover.
    let address_at = if forward { 16 } else { 12 };
    let port_at = if forward { 2 } else { 0 };
    ip[address_at..address_at + 4].copy_from_slice(&address.octets());
    transport[port_at..port_at + 2].copy_from_slice(&port.to_be_bytes());
    ip[10..12].fill(0);
    let ip_sum = checksum(ip, 0);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let check = if ip[9] == TCP { 16 } else { 6 };
    transport[check..check + 2].fill(0);
    let sum = checksum(transport, pseudo(ip, transport.len()));
    let sum = if sum == 0 && ip[9] == UDP {
        0xffff
    } else {
        sum
    };
    transport[check..check + 2].copy_from_slice(&sum.to_be_bytes());
    copy
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Tuple {
    protocol: u8,
    peer: Ipv4Addr,
    remote: u16,
    local: u16,
}

// Keep the reverse tuple available for the last ACK and retransmitted FINs.
// This is a bounded relay cache, not the kernel TCP TIME_WAIT timer. A single
// FIN must leave the opposite stream usable for as long as ingress is active.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Default)]
struct TcpClose {
    fin_end: [Option<u32>; 2],
    acknowledged: [bool; 2],
    deadline: Option<Instant>,
}

impl TcpClose {
    // Call only after Packet::parse checked the IPv4 and TCP header lengths.
    fn observe(&mut self, ip: Packet, bytes: &[u8], from_peer: bool, now: Instant) {
        if ip.protocol != TCP {
            return;
        }
        let side = usize::from(from_peer);
        let other = 1 - side;
        if ip.flags & 0x10 != 0 {
            let ack = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
            self.acknowledged[other] |= self.fin_end[other] == Some(ack);
        }
        if ip.flags & 0x01 != 0 && self.fin_end[side].is_none() {
            // FIN consumes one byte of sequence space, after any final data.
            let seq = u32::from_be_bytes(bytes[24..28].try_into().unwrap());
            let data = bytes.len() - 20 - usize::from(bytes[32] >> 4) * 4;
            self.fin_end[side] = Some(seq.wrapping_add(data as u32 + 1));
            if self.fin_end[other].is_some() {
                self.deadline = Some(now + CLOSE_GRACE);
            }
        }
    }

    fn expires(self, limit: Instant) -> Instant {
        self.deadline.map_or(limit, |deadline| limit.min(deadline))
    }

    fn reclaimable(self) -> bool {
        self.acknowledged == [true, true]
    }
}

struct Flow {
    member: u64,
    entrance_port: u16,
    until: Instant,
    close: TcpClose,
    authority: Arc<ServiceReplyAuthority>,
}

/// One installed generation. Close discards all reverse mappings.
pub struct ServicePortTable {
    policy: ServicePortPolicy,
    flows: BTreeMap<Tuple, Flow>,
}

impl ServicePortTable {
    /// Create an empty reverse-mapping table governed by `policy`.
    pub fn new(policy: ServicePortPolicy) -> Self {
        Self {
            policy,
            flows: BTreeMap::new(),
        }
    }

    /// Write one verified original frame under its native one-packet lease.
    ///
    /// # Safety
    /// The caller holds the installed TUN generation across `write`. The writer
    /// submits one complete packet synchronously to that nonblocking TUN.
    pub unsafe fn inbound(
        &mut self,
        frame: &mut OwnedIpFrame,
        now: Instant,
        write: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let origin = frame.origin();
        let ip = Packet::parse(frame.ip_bytes()).ok_or_else(denied)?;
        let port = self.policy.target(origin, ip).ok_or_else(denied)?;
        let key = Tuple {
            protocol: ip.protocol,
            peer: origin.source,
            remote: ip.src_port,
            local: port,
        };
        self.flows.retain(|_, flow| now < flow.until);
        let mut close = TcpClose::default();
        let mut reclaim = None;
        if let Some(flow) = self.flows.get(&key) {
            if flow.member != origin.member || flow.entrance_port != ip.dst_port {
                return Err(denied());
            }
            if !ip.opens() {
                close = flow.close;
            }
        } else if !ip.opens() {
            return Err(denied());
        } else if self.flows.len() >= MAX_FLOWS {
            // Only a fully acknowledged close may lose its grace period early.
            // Never evict a half-closed stream or a live datagram association.
            reclaim = self
                .flows
                .iter()
                .filter(|(_, flow)| flow.close.reclaimable())
                .min_by_key(|(_, flow)| flow.until)
                .map(|(key, _)| *key);
            if reclaim.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "service flow table full",
                ));
            }
        }
        close.observe(ip, frame.ip_bytes(), true, now);
        let authority = Arc::new(frame.service_reply_authority()?);
        frame.write_mapped_service(self.policy.tun, port, write)?;
        // A transient TUN failure must not commit the staged FIN or eviction.
        if let Some(retired) = reclaim {
            self.flows.remove(&retired);
        }
        if ip.resets() {
            self.flows.remove(&key);
        } else {
            self.flows.insert(
                key,
                Flow {
                    member: origin.member,
                    entrance_port: ip.dst_port,
                    until: close.expires(now + IDLE),
                    close,
                    authority,
                },
            );
        }
        Ok(())
    }

    /// Classify only configured private service return traffic. A claim is not a write lease.
    #[doc(hidden)]
    pub fn claims_reply(&self, bytes: &[u8]) -> bool {
        let Some(ip) = Packet::parse(bytes) else {
            return false;
        };
        if ip.src != self.policy.tun {
            return false;
        }
        if let Some(net) = &self.policy.authorized_network {
            // Protect reserved relay ports even if a reply's destination is no longer authorized.
            return net.ports.iter().any(|rule| {
                let last = rule.target_first + (rule.last - rule.first);
                rule.protocol == ip.protocol && (rule.target_first..=last).contains(&ip.src_port)
            });
        }
        self.policy.rules.iter().any(|rule| {
            let last = rule.target_first + (rule.last - rule.first);
            rule.source == ip.dst
                && rule.protocol == ip.protocol
                && (rule.target_first..=last).contains(&ip.src_port)
        })
    }

    /// Build an authorized reply for the exact reverse tuple. A missing flow is a drop.
    /// The returned object stays guarded through the native protected send.
    pub fn reply(&mut self, bytes: &[u8], now: Instant) -> io::Result<ServiceReply> {
        let ip = Packet::parse(bytes).ok_or_else(denied)?;
        if ip.src != self.policy.tun {
            return Err(denied());
        }
        let key = Tuple {
            protocol: ip.protocol,
            peer: ip.dst,
            remote: ip.dst_port,
            local: ip.src_port,
        };
        let flow = self
            .flows
            .get_mut(&key)
            .filter(|flow| now < flow.until && flow.authority.current())
            .ok_or_else(denied)?;
        let packet = ServiceReply {
            bytes: rewrite(bytes, false, self.policy.entrance, flow.entrance_port),
            authority: flow.authority.clone(),
            settlement: None,
        };
        if ip.resets() {
            self.flows.remove(&key);
        } else {
            // Replies may shorten a closing lease but can never extend ingress authorization.
            flow.close.observe(ip, bytes, false, now);
            flow.until = flow.close.expires(flow.until);
        }
        Ok(packet)
    }
}

/// One opaque, peer-pinned outbound packet. Untrusted bytes cannot create it.
pub struct ServiceReply {
    pub(crate) bytes: Vec<u8>,
    pub(crate) authority: Arc<ServiceReplyAuthority>,
    settlement: Option<QueuedReply>,
}

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as SettlementOrdering};

/// Counts native reply commands until the worker has consumed or dropped each one.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct ServiceReplySettlement(Arc<ReplySettlementState>);

#[derive(Default)]
struct ReplySettlementState {
    queued: AtomicUsize,
    fenced: AtomicBool,
}

impl ServiceReplySettlement {
    /// Return whether no queued replies remain in flight.
    pub fn is_empty(&self) -> bool {
        self.0.queued.load(SettlementOrdering::Acquire) == 0
    }

    /// Prevent any further queued replies from entering the native core.
    pub fn fence(&self) {
        self.0.fenced.store(true, SettlementOrdering::Release);
    }

    fn permits_submission(&self) -> bool {
        !self.0.fenced.load(SettlementOrdering::Acquire)
    }

    /// Associate a queued reply with this settlement counter.
    pub fn track(&self, mut reply: ServiceReply) -> ServiceReply {
        if reply.settlement.is_none() {
            self.0.queued.fetch_add(1, SettlementOrdering::AcqRel);
            reply.settlement = Some(QueuedReply(self.clone()));
        }
        reply
    }
}

struct QueuedReply(ServiceReplySettlement);

impl Drop for QueuedReply {
    fn drop(&mut self) {
        self.0.0.queued.fetch_sub(1, SettlementOrdering::Release);
    }
}

use std::cell::RefCell;

thread_local! {
    // Android's TLS fallback macro expansion triggers a false positive in clippy.
    #[allow(clippy::missing_const_for_thread_local)]
    static EGRESS: RefCell<Option<Arc<ServiceReplyAuthority>>> = const { RefCell::new(None) };
}

pub(crate) fn direct_egress() -> Option<Arc<ServiceReplyAuthority>> {
    EGRESS.with_borrow(Clone::clone)
}

struct ResetEgress;
impl Drop for ResetEgress {
    fn drop(&mut self) {
        EGRESS.replace(None);
    }
}

pub(crate) fn submit_native<S: crate::StateStore>(node: &mut crate::Node<S>, reply: ServiceReply) {
    if reply
        .settlement
        .as_ref()
        .is_some_and(|queued| !queued.0.permits_submission())
        || !reply.authority.current()
    {
        return;
    }
    // Authorization is also evaluated in native filtering and held across
    // final transport submission. Do not hold the write lease into native.
    let _ = node.with_private_service(|raw| {
        EGRESS.replace(Some(reply.authority.clone()));
        let _reset = ResetEgress;
        // SAFETY: `raw` is live on the node owner thread and `reply.authority` stays retained.
        let _ = unsafe {
            ffi::ZT_RustTier_sendServiceReply(
                raw,
                reply.authority.native(),
                reply.bytes.as_ptr(),
                reply.bytes.len() as u32,
            )
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_packet(
        proto: u8,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
    ) -> Vec<u8> {
        let transport_len = if proto == TCP { 20 } else { 8 };
        let total = 20 + transport_len;
        let mut bytes = vec![0u8; total];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        bytes[8] = 64;
        bytes[9] = proto;
        bytes[12..16].copy_from_slice(&src.octets());
        bytes[16..20].copy_from_slice(&dst.octets());
        let ip_sum = checksum(&bytes[..20], 0);
        bytes[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        bytes[20..22].copy_from_slice(&src_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
        if proto == TCP {
            bytes[32] = 0x50;
            bytes[33] = flags;
            let sum = checksum(&bytes[20..], pseudo(&bytes[..20], transport_len));
            bytes[36..38].copy_from_slice(&sum.to_be_bytes());
        } else {
            bytes[24..26].copy_from_slice(&(transport_len as u16).to_be_bytes());
            let sum = checksum(&bytes[20..], pseudo(&bytes[..20], transport_len));
            let sum = if sum == 0 { 0xffff } else { sum };
            bytes[26..28].copy_from_slice(&sum.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn rewrite_recomputes_valid_tcp_and_udp_checksums() {
        let src = Ipv4Addr::new(10, 244, 4, 21);
        let entrance = Ipv4Addr::new(10, 244, 4, 1);
        let tun = Ipv4Addr::new(172, 19, 0, 1);

        let tcp = build_ipv4_packet(TCP, src, entrance, 40000, 30022, 0x02);
        let mapped_tcp = rewrite(&tcp, true, tun, 31022);
        let parsed = Packet::parse(&mapped_tcp).expect("rewritten TCP checksum must validate");
        assert_eq!(parsed.dst, tun);
        assert_eq!(parsed.dst_port, 31022);
        assert_eq!(mapped_tcp[8], 1);

        let udp = build_ipv4_packet(UDP, src, entrance, 40001, 30023, 0);
        let mapped_udp = rewrite(&udp, true, tun, 31023);
        let parsed = Packet::parse(&mapped_udp).expect("rewritten UDP checksum must validate");
        assert_eq!(parsed.dst, tun);
        assert_eq!(parsed.dst_port, 31023);

        let reply_udp = rewrite(&mapped_udp, false, entrance, 30023);
        let parsed = Packet::parse(&reply_udp).expect("reverse-mapped UDP checksum must validate");
        assert_eq!(parsed.src, entrance);
        assert_eq!(parsed.src_port, 30023);
    }

    #[test]
    fn per_member_policy_rejects_debug_ports_and_overlaps() {
        let entrance = Ipv4Addr::new(10, 244, 4, 1);
        let tun = Ipv4Addr::new(172, 19, 0, 1);
        let source = Ipv4Addr::new(10, 244, 4, 20);
        let valid = ServicePortRule {
            member: 7,
            source,
            protocol: TCP,
            first: 30022,
            last: 30023,
            target_first: 31022,
        };
        assert!(ServicePortPolicy::new(0x1234_5678_9a00_0001, entrance, tun, vec![valid]).is_ok());
        assert!(
            ServicePortPolicy::new(0x1234_5678_9a00_0001, entrance, tun, vec![valid, valid])
                .is_err()
        );
        let debug = ServicePortRule {
            first: 5555,
            last: 5555,
            target_first: 32000,
            ..valid
        };
        assert!(ServicePortPolicy::new(0x1234_5678_9a00_0001, entrance, tun, vec![debug]).is_err());
    }

    #[test]
    fn settlement_fence_blocks_new_submissions_and_tracks_drops() {
        let settlement = ServiceReplySettlement::default();
        assert!(settlement.is_empty());
        assert!(settlement.permits_submission());
        settlement.fence();
        assert!(!settlement.permits_submission());
    }
}

#[cfg(test)]
mod network_scope;
