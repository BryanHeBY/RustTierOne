//! Private service-port ABI. The existing app packet actor owns the single TUN.
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use rusttier::private_service_ports::{
    ServiceNetworkPortRule, ServicePortPolicy, ServicePortRule, ServicePortTable, ServiceSourcePrefix,
};
use rusttier::{NodeHandle, OwnedIpFrame, OwnedIpSubscription};

use crate::session::hosted::HostedOwnedIpGate;


#[cfg(feature = "private-hosted-service-evidence")]
pub(super) fn tun_matches_name(fd: c_int, expected: &[u8]) -> bool {
    Tun::name(fd).is_some_and(|name| {
        let bytes: Vec<u8> = name.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect();
        !expected.is_empty() && bytes == expected
    })
}

#[cfg(feature = "private-hosted-service-evidence")]
pub(super) fn socket_matches_binding(fd: c_int, ipv4: u32, protocol: c_int, port: u16) -> bool {
    if fd < 0 || port == 0 || !matches!(protocol, libc::IPPROTO_TCP | libc::IPPROTO_UDP) {
        return false;
    }
    // Pin the explicit borrow during inspection; never retain a descriptor after returning.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return false;
    }
    let socket = unsafe { OwnedFd::from_raw_fd(duplicated) };
    let socket = socket.as_raw_fd();
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of_val(&address) as libc::socklen_t;
    let mut len = expected;
    if unsafe { libc::getsockname(socket, (&mut address as *mut libc::sockaddr_in).cast(), &mut len) } != 0
        || len != expected || i32::from(address.sin_family) != libc::AF_INET
        || u32::from_be(address.sin_addr.s_addr) != ipv4 || u16::from_be(address.sin_port) != port
    {
        return false;
    }
    let option = |name| {
        let mut value: c_int = 0;
        let expected = std::mem::size_of_val(&value) as libc::socklen_t;
        let mut len = expected;
        let result = unsafe {
            libc::getsockopt(socket, libc::SOL_SOCKET, name, (&mut value as *mut c_int).cast(), &mut len)
        };
        (result == 0 && len == expected).then_some(value)
    };
    if option(libc::SO_PROTOCOL) != Some(protocol) {
        return false;
    }
    match (option(libc::SO_TYPE), protocol) {
        (Some(libc::SOCK_STREAM), libc::IPPROTO_TCP) => option(libc::SO_ACCEPTCONN) == Some(1),
        (Some(libc::SOCK_DGRAM), libc::IPPROTO_UDP) => {
            let result = unsafe {
                libc::getpeername(socket, (&mut address as *mut libc::sockaddr_in).cast(), &mut len)
            };
            result != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOTCONN)
        }
        _ => false,
    }
}

struct ServiceNode {
    node: NodeHandle,
    #[cfg(feature = "private-hosted-service-evidence")]
    hosted_thread: std::thread::ThreadId,
}

static NODES: LazyLock<Mutex<HashMap<i64, ServiceNode>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) struct PublishedNode(i64);

impl PublishedNode {
    pub(super) fn new(session: i64, node: NodeHandle) -> Self {
        NODES.lock().unwrap().insert(session, ServiceNode {
            node,
            #[cfg(feature = "private-hosted-service-evidence")]
            hosted_thread: std::thread::current().id(),
        });
        Self(session)
    }
}

#[cfg(feature = "private-hosted-service-evidence")]
pub(super) fn peer_ipv4(
    session: i64, member: u64, network: u64, revision: u64,
) -> Option<std::net::Ipv4Addr> {
    let node = {
        let nodes = NODES.lock().ok()?;
        let owner = nodes.get(&session)?;
        if owner.hosted_thread == std::thread::current().id() {
            return None;
        }
        owner.node.clone()
    };
    node.private_service_peer_ipv4(member, network, revision)
}

impl Drop for PublishedNode {
    fn drop(&mut self) {
        NODES.lock().unwrap().remove(&self.0);
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TunSnapshot {
    generation: u64,
    fd: c_int,
    installed_ipv4: [u8; 4],
}

#[repr(C)]
struct Rule {
    member: u64,
    signed_source: [u8; 4],
    protocol: u8,
    reserved: [u8; 3],
    first: u16,
    last: u16,
    target_first: u16,
    reserved_end: u16,
}

struct NetworkRules {
    prefixes: Vec<ServiceSourcePrefix>,
    ports: Vec<ServiceNetworkPortRule>,
}

struct Scope {
    inbound: OwnedIpSubscription,
    route: HostedOwnedIpGate,
    node: NodeHandle,
    map: ServicePortTable,
    pending: Option<OwnedIpFrame>,
    observed: TunSnapshot,
    legacy_debug_guard: bool,
    tun: Tun,
    current_tun: CurrentTun,
    context: *mut c_void,
    #[cfg(feature = "private-hosted-service-evidence")]
    reply_settlement: Option<rusttier::private_service_ports::ServiceReplySettlement>,
}

type CurrentTun = unsafe extern "C" fn(*mut c_void, *mut TunSnapshot) -> c_int;

fn snapshot(callback: CurrentTun, context: *mut c_void) -> Option<TunSnapshot> {
    let mut observed = TunSnapshot::default();
    // SAFETY: The caller supplies the live packet actor's bounded snapshot callback.
    (unsafe { callback(context, &mut observed) } == 1
        && observed.generation != 0
        && observed.fd >= 0)
        .then_some(observed)
}

// Wireless debugging can use dynamic ports. A numerical port filter alone
// cannot authorize a local service while adbd is running or its state is unknown.
pub(super) fn adbd_stopped() -> bool {
    unsafe extern "C" {
        fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> c_int;
    }
    let mut value = [0u8; 92]; // Android PROP_VALUE_MAX
    let count =
        unsafe { __system_property_get(c"init.svc.adbd".as_ptr(), value.as_mut_ptr().cast()) };
    count == 7 && &value[..7] == b"stopped"
}

// The application supplies the existing VpnService descriptor. It never
// supplies a writer or target socket. The extra socket is never bound or used
// to send; its only purpose is to query the retained TUN interface's address.
struct Tun {
    data: OwnedFd,
    ioctl: OwnedFd,
}

impl Tun {
    fn duplicate(observed: TunSnapshot) -> Option<Self> {
        let fd = unsafe { libc::fcntl(observed.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let data = unsafe { OwnedFd::from_raw_fd(fd) };
        if Self::name(fd).is_none() {
            return None;
        }
        let ioctl =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if ioctl < 0 {
            return None;
        }
        let retained = Self {
            data,
            ioctl: unsafe { OwnedFd::from_raw_fd(ioctl) },
        };
        retained.current(observed).then_some(retained)
    }

    fn name(fd: c_int) -> Option<[libc::c_char; libc::IFNAMSIZ]> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || flags & libc::O_NONBLOCK == 0 || flags & libc::O_ACCMODE != libc::O_RDWR {
            return None;
        }
        let mut req = unsafe { std::mem::zeroed::<libc::ifreq>() };
        if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut req) } < 0 {
            return None;
        }
        let flags = i32::from(unsafe { req.ifr_ifru.ifru_flags });
        let mask = libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR;
        (flags & mask == libc::IFF_TUN | libc::IFF_NO_PI && req.ifr_name[0] != 0)
            .then_some(req.ifr_name)
    }

    fn current(&self, observed: TunSnapshot) -> bool {
        let Some(name) = Self::name(self.data.as_raw_fd()) else {
            return false;
        };
        if Self::name(observed.fd) != Some(name) {
            return false;
        }
        let mut req = unsafe { std::mem::zeroed::<libc::ifreq>() };
        req.ifr_name = name;
        if unsafe { libc::ioctl(self.ioctl.as_raw_fd(), libc::SIOCGIFADDR as _, &mut req) } < 0 {
            return false;
        }
        let addr = unsafe { req.ifr_ifru.ifru_addr };
        if i32::from(addr.sa_family) != libc::AF_INET {
            return false;
        }
        let address: [u8; 4] = std::array::from_fn(|i| addr.sa_data[i + 2] as u8);
        address == observed.installed_ipv4
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        let size =
            unsafe { libc::write(self.data.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        if size as usize != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
extern "C" fn rto_private_service_port_v1_abi() -> u32 {
    1
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rto_private_service_port_v1_open(
    session: i64,
    route_handle: i64,
    epoch: u64,
    network: u64,
    entrance: *const [u8; 4],
    rules: *const Rule,
    count: usize,
    current_tun: Option<CurrentTun>,
    context: *mut c_void,
    out: *mut *mut Scope,
) -> c_int {
    // Keep the v1 C result contract; only the hosted JNI reports the reason.
    match unsafe {
        open_service_port(
            session, route_handle, epoch, network, entrance, rules, count, None, current_tun, context, out,
        )
    } {
        SERVICE_OPEN_DEBUG_SAFETY_DENIED => -1,
        result => result,
    }
}

const SERVICE_OPEN_DEBUG_SAFETY_DENIED: c_int = -2;

unsafe fn open_service_port(
    session: i64,
    route_handle: i64,
    epoch: u64,
    network: u64,
    entrance: *const [u8; 4],
    rules: *const Rule,
    count: usize,
    network_rules: Option<NetworkRules>,
    current_tun: Option<CurrentTun>,
    context: *mut c_void,
    out: *mut *mut Scope,
) -> c_int {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return -1;
    };
    *out = ptr::null_mut();
    let (Some(entrance), Some(current_tun), Some(inbox), Some(node)) = (
        unsafe { entrance.as_ref() },
        current_tun,
        crate::private_ingress::lookup(session),
        NODES
            .lock()
            .ok()
            .and_then(|nodes| nodes.get(&session).map(|owner| owner.node.clone())),
    ) else {
        return -1;
    };
    let Some(route) =
        crate::bridge::owned_ip_gate(session, route_handle, network, (*entrance).into())
    else {
        return -1;
    };
    // The legacy C entry owns a dedicated address, including on validation
    // failure. Android's shared entrance must publish nothing until the set
    // of mapped ports and the current TUN are both known and verified.
    if network_rules.is_none() && route
        .with_current(|| {
            let empty = ServicePortPolicy::new(
                network, (*entrance).into(), (*entrance).into(), vec![],
            )?;
            inbox.attach_service(epoch, empty).map(drop)
        })
        .is_none_or(|result| result.is_err())
    {
        return -1;
    }
    if count > 32 || (count != 0 && rules.is_null())
        || (network_rules.is_some() && count != 0)
    {
        return -1;
    }
    let raw = if count == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(rules, count) }
    };
    let mut checked = Vec::with_capacity(count);
    for rule in raw {
        if rule.reserved != [0; 3] || rule.reserved_end != 0 {
            return -1;
        }
        checked.push(ServicePortRule {
            member: rule.member,
            source: rule.signed_source.into(),
            protocol: rule.protocol,
            first: rule.first,
            last: rule.last,
            target_first: rule.target_first,
        });
    }
    let legacy_debug_guard = network_rules.is_none();
    if legacy_debug_guard && count != 0 && !adbd_stopped() {
        return SERVICE_OPEN_DEBUG_SAFETY_DENIED;
    }
    let Some((observed, tun, inbound, policy)) = route
        .with_current(|| {
            let observed = snapshot(current_tun, context)?;
            let tun = Tun::duplicate(observed)?;
            let policy = if let Some(network_rules) = network_rules {
                ServicePortPolicy::for_authorized_network(
                    network, (*entrance).into(), observed.installed_ipv4.into(),
                    network_rules.prefixes, network_rules.ports,
                )
            } else {
                ServicePortPolicy::new(
                    network, (*entrance).into(), observed.installed_ipv4.into(), checked,
                )
            }.ok()?;
            let inbound = inbox.attach_service(epoch, policy.clone()).ok()?;
            Some((observed, tun, inbound, policy))
        })
        .flatten()
    else {
        return -1;
    };
    *out = Box::into_raw(Box::new(Scope {
        inbound,
        route,
        node,
        map: ServicePortTable::new(policy),
        pending: None,
        observed,
        legacy_debug_guard,
        tun,
        current_tun,
        context,
        #[cfg(feature = "private-hosted-service-evidence")]
        reply_settlement: None,
    }));
    0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServiceDispatch {
    Empty,
    Wrote,
    Retry,
    Dropped,
    Denied,
}

impl ServiceDispatch {
    fn code(self) -> c_int {
        match self {
            Self::Empty => 0,
            Self::Wrote => 1,
            Self::Retry => 2,
            Self::Dropped | Self::Denied => -1,
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rto_private_service_port_v1_dispatch(scope: *mut Scope) -> c_int {
    let Some(scope) = (unsafe { scope.as_mut() }) else {
        return ServiceDispatch::Denied.code();
    };
    dispatch_one(scope).code()
}

fn dispatch_one(scope: &mut Scope) -> ServiceDispatch {
    scope
        .route
        .with_current(|| {
            if (scope.legacy_debug_guard && !adbd_stopped())
                || snapshot(scope.current_tun, scope.context) != Some(scope.observed)
                || !scope.tun.current(scope.observed)
            {
                return ServiceDispatch::Denied;
            }
            let current = scope
                .pending
                .take()
                .or_else(|| scope.inbound.next().ok().flatten());
            let Some(mut frame) = current else {
                return if scope.inbound.is_current() {
                    ServiceDispatch::Empty
                } else {
                    ServiceDispatch::Denied
                };
            };
            // The route guard and current install checks cover one nonblocking
            // TUN write. A rejected frame never calls the writer.
            let mut attempted_write = false;
            let result = unsafe {
                scope.map.inbound(&mut frame, Instant::now(), |packet| {
                    attempted_write = true;
                    scope.tun.write(packet)
                })
            };
            match result {
                Ok(()) => ServiceDispatch::Wrote,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    scope.pending = Some(frame);
                    ServiceDispatch::Retry
                }
                // The next frame can be independently valid. Do not retry a
                // real writer failure or continue under a revoked scope.
                Err(error)
                    if !attempted_write
                        && matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::StorageFull)
                        && scope.inbound.is_current() =>
                {
                    ServiceDispatch::Dropped
                }
                Err(_) => ServiceDispatch::Denied,
            }
        })
        .unwrap_or(ServiceDispatch::Denied)
}

#[cfg(feature = "private-hosted-service-evidence")]
fn dispatch_hosted(scope: &mut Scope) -> c_int {
    if scope.legacy_debug_guard {
        return dispatch_one(scope).code();
    }
    let result = dispatch_shared(|| dispatch_one(scope));
    if result == ServiceDispatch::Dropped {
        // The write budget was never entered. Yield to ordinary traffic,
        // then wake for any queued work instead of waiting for POLLOUT.
        scope.inbound.rearm_if_queued();
        return ServiceDispatch::Empty.code();
    }
    result.code()
}

#[cfg(feature = "private-hosted-service-evidence")]
fn dispatch_shared(mut dispatch: impl FnMut() -> ServiceDispatch) -> ServiceDispatch {
    // Several queued frames can share one owner wake. Consume bounded drops
    // without treating them as an empty queue. Stop after the first write.
    for _ in 0..16 {
        let result = dispatch();
        if result != ServiceDispatch::Dropped {
            return result;
        }
    }
    // This is a fairness boundary. Only a real pending TUN writer returns Retry.
    ServiceDispatch::Dropped
}

#[cfg(all(test, feature = "private-hosted-service-evidence"))]
mod dispatch_tests {
    use super::{ServiceDispatch, dispatch_shared};

    #[test]
    fn a_dropped_frame_does_not_hide_a_queued_write() {
        use ServiceDispatch::{Dropped, Wrote};
        let mut frames = [Dropped, Wrote, Wrote].into_iter();
        assert!(dispatch_shared(|| frames.next().unwrap()) == Wrote);
        assert!(frames.next() == Some(Wrote));
    }

    #[test]
    fn revoked_scope_and_writer_failures_stop_this_turn() {
        use ServiceDispatch::{Denied, Dropped, Retry, Wrote};
        for terminal in [Denied, Retry] {
            let mut frames = [Dropped, terminal, Wrote].into_iter();
            assert!(dispatch_shared(|| frames.next().unwrap()) == terminal);
            assert!(frames.next() == Some(Wrote));
        }
    }

    #[test]
    fn repeated_drops_yield_to_ordinary_work() {
        use ServiceDispatch::{Dropped, Wrote};
        let mut frames = std::iter::repeat_n(Dropped, 16).chain([Wrote]);
        assert!(dispatch_shared(|| frames.next().unwrap()) == Dropped);
        assert!(dispatch_shared(|| frames.next().unwrap()) == Wrote);
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rto_private_service_port_v1_reply(
    scope: *mut Scope,
    bytes: *const u8,
    len: usize,
) -> c_int {
    let Some(scope) = (unsafe { scope.as_mut() }) else {
        return -1;
    };
    if bytes.is_null() || !(28..=usize::from(u16::MAX)).contains(&len) {
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, len) };
    scope
        .route
        .with_current(|| {
            if (scope.legacy_debug_guard && !adbd_stopped())
                || snapshot(scope.current_tun, scope.context) != Some(scope.observed)
                || !scope.tun.current(scope.observed)
            {
                return -1;
            }
            let Ok(reply) = scope.map.reply(bytes, Instant::now()) else {
                return -1;
            };
            #[cfg(feature = "private-hosted-service-evidence")]
            let reply = if let Some(settlement) = &scope.reply_settlement {
                settlement.track(reply)
            } else { reply };
            match scope.node.try_service_reply(reply) {
                Ok(()) => 0,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => 2,
                Err(_) => -1,
            }
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rto_private_service_port_v1_close(scope: *mut Scope) {
    if !scope.is_null() {
        drop(unsafe { Box::from_raw(scope) });
    }
}

#[cfg(feature = "private-hosted-service-evidence")]
#[path = "private_service_forwarding_jni.rs"]
mod hosted_forwarding;
