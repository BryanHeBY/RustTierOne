//! Official hosted service-port forwarding JNI adapter over the shared TUN packet actor.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use jni::JNIEnv;
use jni::objects::{JByteArray, JIntArray, JLongArray, JObject};
use jni::sys::{jboolean, jint, jlong};
use rusttier::hosted_service_ports::{
    ServiceNetworkPortRule, ServicePortPolicy, ServicePortRule, ServicePortTable,
    ServiceReplySettlement, ServiceSourcePrefix,
};
use rusttier::{NodeHandle, OwnedIpFrame, OwnedIpSubscription};

use crate::hosted_bridge;
use crate::hosted_evidence::{socket_matches_binding, tun_name};
use crate::hosted_session::HostedOwnedIpGate;

const ABI_VERSION: jint = 1;
const MAX_READBACKS: usize = 128;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TunSnapshot {
    generation: u64,
    fd: c_int,
    installed_ipv4: [u8; 4],
}

struct Rule {
    member: u64,
    signed_source: [u8; 4],
    protocol: u8,
    first: u16,
    last: u16,
    target_first: u16,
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
    tun: Tun,
    current_tun: CurrentTun,
    context: *mut c_void,
    reply_settlement: Option<ServiceReplySettlement>,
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

// The host supplies its existing VpnService descriptor. It never supplies a
// writer or target socket. The extra socket is only used to query the retained
// TUN interface's IPv4 address.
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
        tun_name(fd)?;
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

    fn current(&self, observed: TunSnapshot) -> bool {
        let Some(name) = tun_name(self.data.as_raw_fd()) else {
            return false;
        };
        if tun_name(observed.fd) != Some(name) {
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

fn dispatch_one(scope: &mut Scope) -> ServiceDispatch {
    scope
        .route
        .with_current(|| {
            if snapshot(scope.current_tun, scope.context) != Some(scope.observed)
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
                Err(error)
                    if !attempted_write
                        && matches!(
                            error.kind(),
                            io::ErrorKind::PermissionDenied | io::ErrorKind::StorageFull
                        )
                        && scope.inbound.is_current() =>
                {
                    ServiceDispatch::Dropped
                }
                Err(_) => ServiceDispatch::Denied,
            }
        })
        .unwrap_or(ServiceDispatch::Denied)
}

fn dispatch_hosted(scope: &mut Scope) -> c_int {
    let result = dispatch_shared(|| dispatch_one(scope));
    if result == ServiceDispatch::Dropped {
        scope.inbound.rearm_if_queued();
        return ServiceDispatch::Empty.code();
    }
    result.code()
}

fn dispatch_shared(mut dispatch: impl FnMut() -> ServiceDispatch) -> ServiceDispatch {
    for _ in 0..16 {
        let result = dispatch();
        if result != ServiceDispatch::Dropped {
            return result;
        }
    }
    ServiceDispatch::Dropped
}

fn reply_packet(scope: &mut Scope, bytes: &[u8]) -> c_int {
    if !(28..=usize::from(u16::MAX)).contains(&bytes.len()) {
        return -1;
    }
    scope
        .route
        .with_current(|| {
            if snapshot(scope.current_tun, scope.context) != Some(scope.observed)
                || !scope.tun.current(scope.observed)
            {
                return -1;
            }
            let Ok(reply) = scope.map.reply(bytes, Instant::now()) else {
                return -1;
            };
            let reply = if let Some(settlement) = &scope.reply_settlement {
                settlement.track(reply)
            } else {
                reply
            };
            match scope.node.try_service_reply(reply) {
                Ok(()) => 0,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => 2,
                Err(_) => -1,
            }
        })
        .unwrap_or(-1)
}

struct Readback {
    session: i64,
    active: AtomicBool,
    retired: AtomicBool,
    replies: ServiceReplySettlement,
}

struct TunSource {
    snapshot: TunSnapshot,
    readback: Arc<Readback>,
}

struct ActorLane {
    handle: i64,
    scope: Option<Box<Scope>>,
    tun: Box<TunSource>,
}

impl Drop for ActorLane {
    fn drop(&mut self) {
        self.tun.readback.active.store(false, Ordering::Release);
        self.tun.readback.replies.fence();
        drop(self.scope.take());
        self.tun.readback.retired.store(true, Ordering::Release);
    }
}

static NEXT: AtomicI64 = AtomicI64::new(1);
type ReadbackSlots = HashMap<i64, Option<Arc<Readback>>>;
static READBACKS: LazyLock<Mutex<ReadbackSlots>> = LazyLock::new(|| Mutex::new(HashMap::new()));

struct ReadbackReservation<'a> {
    slots: &'a Mutex<ReadbackSlots>,
    handle: i64,
    published: bool,
}

impl<'a> ReadbackReservation<'a> {
    fn new(slots: &'a Mutex<ReadbackSlots>, handle: i64) -> Option<Self> {
        let mut records = slots.lock().ok()?;
        if records.len() >= MAX_READBACKS || records.contains_key(&handle) {
            return None;
        }
        records.insert(handle, None);
        Some(Self {
            slots,
            handle,
            published: false,
        })
    }

    fn publish(mut self, readback: Arc<Readback>) -> Option<()> {
        let mut records = self.slots.lock().ok()?;
        let pending = records
            .get_mut(&self.handle)
            .filter(|slot| slot.is_none())?;
        *pending = Some(readback);
        self.published = true;
        Some(())
    }
}

impl Drop for ReadbackReservation<'_> {
    fn drop(&mut self) {
        if !self.published
            && let Ok(mut records) = self.slots.lock()
            && records.get(&self.handle).is_some_and(Option::is_none)
        {
            records.remove(&self.handle);
        }
    }
}

thread_local! {
    // Android's TLS fallback macro expansion triggers a false positive in clippy.
    #[allow(clippy::missing_const_for_thread_local)]
    static ACTOR: RefCell<Option<ActorLane>> = const { RefCell::new(None) };
}

unsafe extern "C" fn tun_source(context: *mut c_void, result: *mut TunSnapshot) -> c_int {
    let (Some(source), Some(result)) = (unsafe { context.cast::<TunSource>().as_ref() }, unsafe {
        result.as_mut()
    }) else {
        return 0;
    };
    if !source.readback.active.load(Ordering::Acquire) {
        return 0;
    }
    *result = source.snapshot;
    1
}

fn reading(session: i64, handle: i64) -> Option<Arc<Readback>> {
    READBACKS
        .lock()
        .ok()?
        .get(&handle)
        .and_then(Option::as_ref)
        .filter(|state| state.session == session)
        .cloned()
}

fn on_actor<R>(session: i64, handle: i64, call: impl FnOnce(&mut Scope) -> R) -> Option<R> {
    ACTOR.with(|slot| {
        let mut current = slot.try_borrow_mut().ok()?;
        let lane = current.as_mut()?;
        if lane.handle != handle || lane.tun.readback.session != session {
            return None;
        }
        lane.scope.as_deref_mut().map(call)
    })
}

type RuleBindings = BTreeSet<(jint, jint)>;

fn input_rules(values: &[jlong]) -> Option<(Vec<Rule>, RuleBindings)> {
    if values.is_empty() || !values.len().is_multiple_of(6) || values.len() > 32 * 6 {
        return None;
    }
    let mut native = Vec::with_capacity(values.len() / 6);
    let mut ports = BTreeSet::new();
    for row in values.as_chunks::<6>().0 {
        let member = u64::try_from(row[0]).ok()?;
        let signed_source = u32::try_from(row[1]).ok()?.to_be_bytes();
        let protocol = u8::try_from(row[2]).ok().filter(|n| matches!(n, 6 | 17))?;
        let first = u16::try_from(row[3]).ok()?;
        let last = u16::try_from(row[4]).ok()?;
        let target_first = u16::try_from(row[5]).ok()?;
        let width = last.checked_sub(first).filter(|n| *n < 32)?;
        let target_last = target_first.checked_add(width)?;
        for port in target_first..=target_last {
            ports.insert((jint::from(protocol), jint::from(port)));
        }
        if ports.len() > 128 {
            return None;
        }
        native.push(Rule {
            member,
            signed_source,
            protocol,
            first,
            last,
            target_first,
        });
    }
    Some((native, ports))
}

fn input_network_rules(
    port_values: &[jlong],
    prefix_values: &[jlong],
) -> Option<(NetworkRules, RuleBindings)> {
    if port_values.is_empty()
        || !port_values.len().is_multiple_of(4)
        || port_values.len() > 32 * 4
        || !prefix_values.len().is_multiple_of(2)
        || prefix_values.len() > 32 * 2
    {
        return None;
    }
    let mut bindings = BTreeSet::new();
    let mut ports = Vec::with_capacity(port_values.len() / 4);
    for row in port_values.as_chunks::<4>().0 {
        let protocol = u8::try_from(row[0]).ok().filter(|n| matches!(n, 6 | 17))?;
        let first = u16::try_from(row[1]).ok()?;
        let last = u16::try_from(row[2]).ok()?;
        let target_first = u16::try_from(row[3]).ok()?;
        let width = last.checked_sub(first).filter(|n| *n < 32)?;
        let target_last = target_first.checked_add(width)?;
        for port in target_first..=target_last {
            if !bindings.insert((jint::from(protocol), jint::from(port))) {
                return None;
            }
        }
        if bindings.len() > 128 {
            return None;
        }
        ports.push(ServiceNetworkPortRule {
            protocol,
            first,
            last,
            target_first,
        });
    }
    let prefixes = prefix_values
        .as_chunks::<2>()
        .0
        .iter()
        .map(|row| {
            let network = u32::try_from(row[0]).ok()?;
            let length = u8::try_from(row[1]).ok()?;
            ServiceSourcePrefix::new(network.into(), length)
        })
        .collect::<Option<Vec<_>>>()?;
    Some((NetworkRules { prefixes, ports }, bindings))
}

#[allow(clippy::too_many_arguments)]
fn open(
    env: &JNIEnv<'_>,
    session: i64,
    route: i64,
    generation: jlong,
    network: jlong,
    entrance: jint,
    fd: jint,
    local: jint,
    rules: JLongArray<'_>,
    bindings: JIntArray<'_>,
    prefixes: Option<JLongArray<'_>>,
) -> Option<jlong> {
    if session <= 0 || route <= 0 || generation <= 0 || network == 0 || fd < 0 {
        return None;
    }
    if !ACTOR.with(|slot| slot.borrow().is_none()) {
        return None;
    }
    let rule_len = env.get_array_length(&rules).ok()? as usize;
    let bind_len = env.get_array_length(&bindings).ok()? as usize;
    if rule_len > 32 * 6 || bind_len > 128 * 3 || !bind_len.is_multiple_of(3) {
        return None;
    }
    let mut data = vec![0; rule_len];
    let mut borrowed = vec![0; bind_len];
    env.get_long_array_region(&rules, 0, &mut data).ok()?;
    env.get_int_array_region(&bindings, 0, &mut borrowed).ok()?;
    let (member_rules, network_rules, mut expected) = if let Some(prefixes) = prefixes {
        let count = env.get_array_length(&prefixes).ok()? as usize;
        if count > 32 * 2 {
            return None;
        }
        let mut ranges = vec![0; count];
        env.get_long_array_region(&prefixes, 0, &mut ranges).ok()?;
        let (network_rules, expected) = input_network_rules(&data, &ranges)?;
        (Vec::new(), Some(network_rules), expected)
    } else {
        let (member_rules, expected) = input_rules(&data)?;
        (member_rules, None, expected)
    };
    let local = local as u32;
    for binding in borrowed.as_chunks::<3>().0 {
        let port = u16::try_from(binding[1]).ok()?;
        if !expected.remove(&(binding[0], binding[1]))
            || !socket_matches_binding(binding[2], local, binding[0], port)
        {
            return None;
        }
    }
    if !expected.is_empty() {
        return None;
    }
    let entrance_bytes = (entrance as u32).to_be_bytes();
    let inbox = hosted_bridge::owned_ip_inbox(session)?;
    let node = hosted_bridge::node_handle_for_session(session)?;
    let route_gate = hosted_bridge::owned_ip_gate(
        session,
        route,
        network as u64,
        entrance_bytes.into(),
        local.into(),
    )?;
    let epoch = inbox.epoch();
    if epoch == 0 {
        return None;
    }
    let checked: Vec<ServicePortRule> = member_rules
        .into_iter()
        .map(|rule| ServicePortRule {
            member: rule.member,
            source: rule.signed_source.into(),
            protocol: rule.protocol,
            first: rule.first,
            last: rule.last,
            target_first: rule.target_first,
        })
        .collect();
    let handle = {
        let mut current = NEXT.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(1)?;
            match NEXT.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(old) => break old,
                Err(observed) => current = observed,
            }
        }
    };
    let reservation = ReadbackReservation::new(&READBACKS, handle)?;
    let readback = Arc::new(Readback {
        session,
        active: AtomicBool::new(true),
        retired: AtomicBool::new(false),
        replies: ServiceReplySettlement::default(),
    });
    let mut tun = Box::new(TunSource {
        snapshot: TunSnapshot {
            generation: generation as u64,
            fd,
            installed_ipv4: local.to_be_bytes(),
        },
        readback: readback.clone(),
    });
    let context: *mut c_void = (&mut *tun as *mut TunSource).cast();
    let (observed, dup_tun, inbound, policy) = route_gate
        .with_current(|| {
            let observed = snapshot(tun_source, context)?;
            let dup_tun = Tun::duplicate(observed)?;
            let policy = if let Some(network_rules) = network_rules {
                ServicePortPolicy::for_authorized_network(
                    network as u64,
                    entrance_bytes.into(),
                    observed.installed_ipv4.into(),
                    network_rules.prefixes,
                    network_rules.ports,
                )
            } else {
                ServicePortPolicy::new(
                    network as u64,
                    entrance_bytes.into(),
                    observed.installed_ipv4.into(),
                    checked,
                )
            }
            .ok()?;
            let inbound = inbox.attach_service(epoch, policy.clone()).ok()?;
            Some((observed, dup_tun, inbound, policy))
        })
        .flatten()?;
    let scope = Box::new(Scope {
        inbound,
        route: route_gate,
        node,
        map: ServicePortTable::new(policy),
        pending: None,
        observed,
        tun: dup_tun,
        current_tun: tun_source,
        context,
        reply_settlement: Some(readback.replies.clone()),
    });
    if scope
        .route
        .with_current(|| scope.inbound.is_current() && scope.tun.current(tun.snapshot))
        != Some(true)
    {
        return None;
    }
    reservation.publish(readback)?;
    ACTOR.with(|slot| {
        *slot.borrow_mut() = Some(ActorLane {
            handle,
            scope: Some(scope),
            tun,
        });
    });
    Some(handle)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_abi(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
) -> jint {
    ABI_VERSION
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_hasNetworkRules(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
) -> jboolean {
    1
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_open(
    env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    route: jlong,
    generation: jlong,
    network: jlong,
    entrance: jint,
    fd: jint,
    local: jint,
    rules: JLongArray<'_>,
    bindings: JIntArray<'_>,
) -> jlong {
    open(
        &env, session, route, generation, network, entrance, fd, local, rules, bindings, None,
    )
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_openNetwork(
    env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    route: jlong,
    generation: jlong,
    network: jlong,
    entrance: jint,
    fd: jint,
    local: jint,
    rules: JLongArray<'_>,
    bindings: JIntArray<'_>,
    prefixes: JLongArray<'_>,
) -> jlong {
    open(
        &env,
        session,
        route,
        generation,
        network,
        entrance,
        fd,
        local,
        rules,
        bindings,
        Some(prefixes),
    )
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_dispatch(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    handle: jlong,
) -> jint {
    if !reading(session, handle).is_some_and(|r| r.active.load(Ordering::Acquire)) {
        return -1;
    }
    on_actor(session, handle, dispatch_hosted).unwrap_or(-1)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_reply(
    env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    handle: jlong,
    packet: JByteArray<'_>,
    claim_only: jboolean,
) -> jint {
    if !env.get_array_length(&packet).is_ok_and(|n| n <= 65535) {
        return -1;
    }
    let Ok(bytes) = env.convert_byte_array(packet) else {
        return -1;
    };
    on_actor(session, handle, |scope| {
        if !scope.map.claims_reply(&bytes) {
            return 3;
        }
        if claim_only != 0 {
            return -1;
        }
        reply_packet(scope, &bytes)
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_fence(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    handle: jlong,
) {
    if let Some(state) = reading(session, handle) {
        state.active.store(false, Ordering::Release);
        state.replies.fence();
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_close(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    handle: jlong,
) {
    let old = ACTOR.with(|slot| {
        let mut current = slot.borrow_mut();
        current
            .as_ref()
            .filter(|old| old.handle == handle && old.tun.readback.session == session)?;
        current.take()
    });
    drop(old);
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_readback(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
    session: jlong,
    handle: jlong,
    consume_terminal: jboolean,
) -> jint {
    let Some(state) = reading(session, handle) else {
        return 0;
    };
    if state.active.load(Ordering::Acquire) {
        return 1;
    }
    if !state.retired.load(Ordering::Acquire) {
        return 0;
    }
    if !state.replies.is_empty() {
        return 2;
    }
    if consume_terminal == 0 {
        return 3;
    }
    if let Ok(mut records) = READBACKS.lock()
        && records
            .get(&handle)
            .and_then(Option::as_ref)
            .is_some_and(|current| Arc::ptr_eq(current, &state))
    {
        records.remove(&handle);
        return 3;
    }
    0
}

#[cfg(test)]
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

#[cfg(test)]
mod readback_tests {
    use super::{MAX_READBACKS, Readback, ReadbackReservation, ReadbackSlots};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    #[test]
    fn reserve_capacity_before_install_and_publish_only_success() {
        let slots = Mutex::new(ReadbackSlots::new());
        let mut pending = (0..MAX_READBACKS as i64)
            .map(|handle| ReadbackReservation::new(&slots, handle).unwrap())
            .collect::<Vec<_>>();
        assert!(slots.lock().unwrap().values().all(Option::is_none));
        assert!(ReadbackReservation::new(&slots, MAX_READBACKS as i64).is_none());

        drop(pending.pop().unwrap());
        let handle = MAX_READBACKS as i64;
        let reservation = ReadbackReservation::new(&slots, handle).unwrap();
        let readback = Arc::new(Readback {
            session: 5,
            active: AtomicBool::new(true),
            retired: AtomicBool::new(false),
            replies: Default::default(),
        });
        reservation.publish(readback.clone()).unwrap();
        assert!(Arc::ptr_eq(
            slots.lock().unwrap()[&handle].as_ref().unwrap(),
            &readback
        ));
        assert!(ReadbackReservation::new(&slots, handle).is_none());
    }
}
