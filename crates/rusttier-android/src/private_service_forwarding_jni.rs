//! Android SDK adapter over the existing authenticated service scope. No native pointers cross JNI.
use super::*;
use jni::JNIEnv;
use jni::objects::{JByteArray, JIntArray, JLongArray, JObject};
use jni::sys::{jboolean, jint, jlong};
use rusttier::private_service_ports::ServiceReplySettlement;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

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
        // Includes the actual OwnedIpSubscription Drop and its write lease fence.
        drop(self.scope.take());
        self.tun.readback.retired.store(true, Ordering::Release);
    }
}

static NEXT: AtomicI64 = AtomicI64::new(1);
type ReadbackSlots = HashMap<i64, Option<Arc<Readback>>>;

static READBACKS: LazyLock<Mutex<ReadbackSlots>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const MAX_READBACKS: usize = 128;

/// Reserve bounded space before publishing a native ingress claim. A pending
/// slot consumes capacity but is invisible to readers until open succeeds.
struct ReadbackReservation<'a> {
    slots: &'a Mutex<ReadbackSlots>,
    handle: i64,
    published: bool,
}

impl<'a> ReadbackReservation<'a> {
    fn new(slots: &'a Mutex<ReadbackSlots>, handle: i64) -> Result<Self, OpenFailure> {
        let mut records = slots.lock().map_err(|_| OpenFailure::NotInstalled)?;
        if records.len() >= MAX_READBACKS || records.contains_key(&handle) {
            return Err(OpenFailure::NotInstalled);
        }
        records.insert(handle, None);
        Ok(Self { slots, handle, published: false })
    }

    fn publish(mut self, readback: Arc<Readback>) -> Result<(), OpenFailure> {
        let mut records = self.slots.lock().map_err(|_| OpenFailure::NotInstalled)?;
        let pending = records
            .get_mut(&self.handle)
            .filter(|slot| slot.is_none())
            .ok_or(OpenFailure::NotInstalled)?;
        *pending = Some(readback);
        self.published = true;
        Ok(())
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

fn input_rules(values: &[jlong]) -> Option<(Vec<Rule>, BTreeSet<(jint, jint)>)> {
    if values.is_empty() || values.len() % 6 != 0 || values.len() > 32 * 6 {
        return None;
    }
    let mut native = Vec::with_capacity(values.len() / 6);
    let mut ports = BTreeSet::new();
    for row in values.chunks_exact(6) {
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
            reserved: [0; 3],
            reserved_end: 0,
        });
    }
    Some((native, ports))
}

fn input_network_rules(
    port_values: &[jlong], prefix_values: &[jlong],
) -> Option<(NetworkRules, BTreeSet<(jint, jint)>)> {
    if port_values.is_empty() || port_values.len() % 4 != 0 || port_values.len() > 32 * 4
        || prefix_values.len() % 2 != 0 || prefix_values.len() > 32 * 2
    { return None; }
    let mut bindings = BTreeSet::new();
    let mut ports = Vec::with_capacity(port_values.len() / 4);
    for row in port_values.chunks_exact(4) {
        let protocol = u8::try_from(row[0]).ok().filter(|n| matches!(n, 6 | 17))?;
        let first = u16::try_from(row[1]).ok()?;
        let last = u16::try_from(row[2]).ok()?;
        let target_first = u16::try_from(row[3]).ok()?;
        let width = last.checked_sub(first).filter(|n| *n < 32)?;
        let target_last = target_first.checked_add(width)?;
        for port in target_first..=target_last {
            if !bindings.insert((jint::from(protocol), jint::from(port))) { return None; }
        }
        if bindings.len() > 128 { return None; }
        ports.push(ServiceNetworkPortRule { protocol, first, last, target_first });
    }
    let prefixes = prefix_values.chunks_exact(2).map(|row| {
        let network = u32::try_from(row[0]).ok()?;
        let length = u8::try_from(row[1]).ok()?;
        ServiceSourcePrefix::new(network.into(), length)
    }).collect::<Option<Vec<_>>>()?;
    Some((NetworkRules { prefixes, ports }, bindings))
}

enum OpenFailure {
    NotInstalled,
    DebugSafetyDenied,
}

impl OpenFailure {
    fn jni_code(self) -> jlong {
        match self {
            Self::NotInstalled => 0,
            Self::DebugSafetyDenied => jlong::from(SERVICE_OPEN_DEBUG_SAFETY_DENIED),
        }
    }
}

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
) -> Result<jlong, OpenFailure> {
    if session <= 0 || route <= 0 || generation <= 0 || network == 0 || fd < 0 {
        return Err(OpenFailure::NotInstalled);
    }
    if prefixes.is_none() && !adbd_stopped() {
        return Err(OpenFailure::DebugSafetyDenied);
    }
    if !ACTOR.with(|slot| slot.borrow().is_none()) {
        return Err(OpenFailure::NotInstalled);
    }
    let rule_len = env
        .get_array_length(&rules)
        .map_err(|_| OpenFailure::NotInstalled)? as usize;
    let bind_len = env
        .get_array_length(&bindings)
        .map_err(|_| OpenFailure::NotInstalled)? as usize;
    if rule_len > 32 * 6 || bind_len > 128 * 3 || bind_len % 3 != 0 {
        return Err(OpenFailure::NotInstalled);
    }
    let mut data = vec![0; rule_len];
    let mut borrowed = vec![0; bind_len];
    env.get_long_array_region(&rules, 0, &mut data)
        .map_err(|_| OpenFailure::NotInstalled)?;
    env.get_int_array_region(&bindings, 0, &mut borrowed)
        .map_err(|_| OpenFailure::NotInstalled)?;
    let (rules, network_rules, mut expected) = if let Some(prefixes) = prefixes {
        let count = env.get_array_length(&prefixes).map_err(|_| OpenFailure::NotInstalled)? as usize;
        if count > 32 * 2 { return Err(OpenFailure::NotInstalled); }
        let mut ranges = vec![0; count];
        env.get_long_array_region(&prefixes, 0, &mut ranges).map_err(|_| OpenFailure::NotInstalled)?;
        let (network_rules, expected) = input_network_rules(&data, &ranges).ok_or(OpenFailure::NotInstalled)?;
        (Vec::new(), Some(network_rules), expected)
    } else {
        let (rules, expected) = input_rules(&data).ok_or(OpenFailure::NotInstalled)?;
        (rules, None, expected)
    };
    let local = local as u32;
    for binding in borrowed.chunks_exact(3) {
        let port = u16::try_from(binding[1]).map_err(|_| OpenFailure::NotInstalled)?;
        if !expected.remove(&(binding[0], binding[1]))
            || !socket_matches_binding(binding[2], local, binding[0], port)
        {
            return Err(OpenFailure::NotInstalled);
        }
    }
    if !expected.is_empty() {
        return Err(OpenFailure::NotInstalled);
    }

    let epoch = crate::private_ingress::lookup(session)
        .ok_or(OpenFailure::NotInstalled)?
        .epoch();
    let handle = NEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            old.checked_add(1)
        })
        .map_err(|_| OpenFailure::NotInstalled)?;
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
    let mut raw = ptr::null_mut();
    // SAFETY: Both arrays are live for this call. The boxed callback context remains
    // on this actor until Scope drops. Only the actor owns the private native pointer.
    let result = unsafe {
        open_service_port(
            session,
            route,
            epoch,
            network as u64,
            &(entrance as u32).to_be_bytes(),
            rules.as_ptr(),
            rules.len(),
            network_rules,
            Some(tun_source),
            (&mut *tun as *mut TunSource).cast(),
            &mut raw,
        )
    };
    if result == SERVICE_OPEN_DEBUG_SAFETY_DENIED {
        return Err(OpenFailure::DebugSafetyDenied);
    }
    if result != 0 || raw.is_null() {
        return Err(OpenFailure::NotInstalled);
    }
    let mut scope = unsafe { Box::from_raw(raw) };
    // Establish the receipt from the actual installed subscription, current route,
    // verified TUN, and exact kernel binding checks above.
    if scope
        .route
        .with_current(|| scope.inbound.is_current() && scope.tun.current(tun.snapshot))
        != Some(true)
    {
        return Err(OpenFailure::NotInstalled);
    }
    scope.reply_settlement = Some(readback.replies.clone());
    reservation.publish(readback)?;
    ACTOR.with(|slot| {
        *slot.borrow_mut() = Some(ActorLane {
            handle,
            scope: Some(scope),
            tun,
        });
    });
    Ok(handle)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_abi(
    _env: JNIEnv<'_>,
    _self: JObject<'_>,
) -> jint {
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
    .unwrap_or_else(OpenFailure::jni_code)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierServiceForwardingNative_hasNetworkRules(
    _env: JNIEnv<'_>, _self: JObject<'_>,
) -> jboolean { 1 }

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
    open(&env, session, route, generation, network, entrance, fd, local, rules, bindings, Some(prefixes))
        .unwrap_or_else(OpenFailure::jni_code)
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
        unsafe { rto_private_service_port_v1_reply(scope, bytes.as_ptr(), bytes.len()) }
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
    // Terminal receipt can be consumed once, by the owning SDK object.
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
mod readback_tests {
    use super::{MAX_READBACKS, Readback, ReadbackReservation, ReadbackSlots};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    #[test]
    fn reserve_capacity_before_install_and_publish_only_success() {
        let slots = Mutex::new(ReadbackSlots::new());
        let mut pending = (0..MAX_READBACKS as i64)
            .map(|handle| ReadbackReservation::new(&slots, handle).ok().unwrap())
            .collect::<Vec<_>>();
        assert!(slots.lock().unwrap().values().all(Option::is_none));
        assert!(ReadbackReservation::new(&slots, MAX_READBACKS as i64).is_err());

        // Modeling an open that returned early frees its slot and publishes nothing.
        drop(pending.pop().unwrap());
        let handle = MAX_READBACKS as i64;
        let reservation = ReadbackReservation::new(&slots, handle).ok().unwrap();
        let readback = Arc::new(Readback {
            session: 5,
            active: AtomicBool::new(true),
            retired: AtomicBool::new(false),
            replies: Default::default(),
        });
        reservation.publish(readback.clone()).ok().unwrap();
        assert!(Arc::ptr_eq(
            slots.lock().unwrap()[&handle].as_ref().unwrap(),
            &readback
        ));
        assert!(ReadbackReservation::new(&slots, handle).is_err());
    }
}
