//! Official JNI bridge for RustTier's hosted single-TUN Android SDK.

use std::collections::HashMap;
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use jni::objects::{GlobalRef, JByteArray, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
#[cfg(feature = "hosted-service-ports")]
use rusttier::{NodeHandle, OwnedIpInbox};

use crate::hosted_evidence::{socket_matches_binding, tun_matches_name};
#[cfg(feature = "hosted-service-ports")]
use crate::hosted_session::HostedOwnedIpGate;
use crate::hosted_session::{self, HostedSessionHandle, ManagementRefusal};
use crate::moon_paths::MoonHost;

struct SessionRegistry<T> {
    sessions: HashMap<jlong, Arc<T>>,
}

impl<T> SessionRegistry<T> {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    fn insert(&mut self, id: jlong, handle: Arc<T>) {
        self.sessions.insert(id, handle);
    }

    fn get(&self, id: jlong) -> Option<Arc<T>> {
        self.sessions.get(&id).cloned()
    }

    fn remove(&mut self, id: jlong) -> Option<Arc<T>> {
        self.sessions.remove(&id)
    }
}

static NEXT: AtomicI64 = AtomicI64::new(1);
static SESSIONS: LazyLock<Mutex<SessionRegistry<HostedSessionHandle>>> =
    LazyLock::new(|| Mutex::new(SessionRegistry::new()));

pub(super) struct HostedHost {
    vm: JavaVM,
    callback: GlobalRef,
}

impl HostedHost {
    fn call<T>(
        &self,
        use_host: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> io::Result<T> {
        let mut env = self.vm.attach_current_thread().map_err(io::Error::other)?;
        let result = env.with_local_frame(8, |env| use_host(env, self.callback.as_obj()));
        if env.exception_check().unwrap_or(false) {
            env.exception_clear().map_err(io::Error::other)?;
        }
        result.map_err(io::Error::other)
    }

    pub(super) fn open_binding(&self, id: i64) -> io::Result<Arc<crate::wire::Binding>> {
        crate::wire::Binding::open(id, |fd| self.protect_socket(fd, id))
    }

    fn protect_socket(&self, fd: RawFd, binding: i64) -> io::Result<Vec<IpAddr>> {
        let addresses = self.call(|env, callback| {
            let value = env
                .call_method(
                    callback,
                    "protectSocket",
                    "(IJ)Ljava/lang/String;",
                    &[JValue::Int(fd), JValue::Long(binding)],
                )?
                .l()?;
            if value.is_null() {
                return Ok(None);
            }
            let value = JString::from(value);
            Ok(Some(String::from(env.get_string(&value)?)))
        })?;
        let addresses = addresses
            .ok_or_else(|| io::Error::other("could not protect the RustTier transport socket"))?;
        serde_json::from_str(&addresses).map_err(io::Error::other)
    }

    pub(super) fn protect_moon_with_receipt(&self, fd: RawFd, binding: i64) -> io::Result<i32> {
        self.call(|env, callback| {
            env.call_method(
                callback,
                "protectMoonSocketWithReceipt",
                "(IJ)I",
                &[JValue::Int(fd), JValue::Long(binding)],
            )?
            .i()
        })
    }

    pub(super) fn publish_status(&self, encoded: &str) -> io::Result<()> {
        self.call_void_string("publishStatus", encoded)
    }

    pub(super) fn publish_management(&self, encoded: &str) -> io::Result<()> {
        self.call_void_string("publishManagement", encoded)
    }

    pub(super) fn hosted_changed(&self) -> io::Result<()> {
        self.call(|env, callback| env.call_method(callback, "hostedChanged", "()V", &[])?.v())
    }

    pub(super) fn write_hosted_packet(&self, packet: &[u8]) -> io::Result<i32> {
        self.call(|env, callback| {
            let array = env.byte_array_from_slice(packet)?;
            env.call_method(
                callback,
                "writeHostedPacket",
                "([B)I",
                &[JValue::Object(array.as_ref())],
            )?
            .i()
        })
    }

    fn call_void_string(&self, method: &str, encoded: &str) -> io::Result<()> {
        self.call(|env, callback| {
            let value = env.new_string(encoded)?;
            env.call_method(
                callback,
                method,
                "(Ljava/lang/String;)V",
                &[JValue::Object(value.as_ref())],
            )?
            .v()
        })
    }
}

impl MoonHost for HostedHost {
    fn protect_moon(&self, fd: RawFd, binding: i64) -> io::Result<()> {
        let protected = self.call(|env, callback| {
            env.call_method(
                callback,
                "protectMoonSocket",
                "(IJ)Z",
                &[JValue::Int(fd), JValue::Long(binding)],
            )?
            .z()
        })?;
        if protected {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the Android Moon transport binding is unavailable",
            ))
        }
    }

    fn resolve_moon(&self, name: &str, binding: i64) -> io::Result<Vec<IpAddr>> {
        let addresses = self.call(|env, callback| {
            let name = env.new_string(name)?;
            let value = env
                .call_method(
                    callback,
                    "resolveMoonHost",
                    "(Ljava/lang/String;J)Ljava/lang/String;",
                    &[JValue::Object(name.as_ref()), JValue::Long(binding)],
                )?
                .l()?;
            if value.is_null() {
                return Ok(None);
            }
            let value = JString::from(value);
            Ok(Some(String::from(env.get_string(&value)?)))
        })?;
        let addresses = addresses.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "DNS lookup on the Android transport binding failed",
            )
        })?;
        serde_json::from_str(&addresses).map_err(io::Error::other)
    }
}

fn lookup_session(id: jlong) -> Option<Arc<HostedSessionHandle>> {
    SESSIONS.lock().ok()?.get(id)
}

#[cfg(feature = "hosted-service-ports")]
pub(super) fn owned_ip_inbox(session: i64) -> Option<Arc<OwnedIpInbox>> {
    lookup_session(session)?.owned_ip_inbox()
}

#[cfg(feature = "hosted-service-ports")]
pub(super) fn owned_ip_gate(
    session: i64,
    route: i64,
    network: u64,
    entrance: Ipv4Addr,
    local: Ipv4Addr,
) -> Option<HostedOwnedIpGate> {
    lookup_session(session)?.owned_ip_gate(route, network, entrance, Some(local))
}

#[cfg(feature = "hosted-service-ports")]
pub(super) fn node_handle_for_session(session: i64) -> Option<NodeHandle> {
    lookup_session(session)?.node_handle_external()
}

fn to_jstring(env: &JNIEnv<'_>, value: Option<String>) -> jstring {
    value
        .and_then(|text| env.new_string(text).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_inspectMoon(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    definition: JByteArray<'_>,
) -> jstring {
    crate::bridge::inspect_moon(env, definition)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_create(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    owner: JObject<'_>,
    responder: jboolean,
) -> jlong {
    let Ok(vm) = env.get_java_vm() else {
        return 0;
    };
    let Ok(callback) = env.new_global_ref(owner) else {
        return 0;
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let host = Arc::new(HostedHost { vm, callback });
    let handle = Arc::new(HostedSessionHandle::new(host, responder != 0));
    SESSIONS.lock().unwrap().insert(id, handle);
    id
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_run(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    directory: JString<'_>,
) -> jstring {
    let Some(handle) = lookup_session(session) else {
        return to_jstring(&env, Some("hosted session not found".to_owned()));
    };
    if !handle.try_begin_run() {
        return to_jstring(
            &env,
            Some("hosted session already started or stopped".to_owned()),
        );
    }
    struct RunCleanup {
        session: jlong,
        handle: Arc<HostedSessionHandle>,
    }
    impl Drop for RunCleanup {
        fn drop(&mut self) {
            self.handle.mark_stopped();
            if let Ok(mut sessions) = SESSIONS.lock() {
                sessions.remove(self.session);
            }
        }
    }
    let _cleanup = RunCleanup {
        session,
        handle: handle.clone(),
    };
    let Ok(directory) = env.get_string(&directory).map(String::from) else {
        return to_jstring(&env, Some("invalid hosted state directory".to_owned()));
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<(), Box<dyn Error>> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let result =
                runtime.block_on(hosted_session::run(handle.clone(), Path::new(&directory)));
            runtime.shutdown_background();
            result
        },
    ));
    drop(_cleanup);
    match result {
        Ok(Ok(())) => std::ptr::null_mut(),
        Ok(Err(error)) => to_jstring(&env, Some(error.to_string())),
        Err(_) => to_jstring(
            &env,
            Some("RustTier hosted session stopped unexpectedly".to_owned()),
        ),
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_replaceProfiles(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    encoded: JString<'_>,
) -> jstring {
    let Some(handle) = lookup_session(session) else {
        return std::ptr::null_mut();
    };
    let Ok(encoded) = env.get_string(&encoded).map(String::from) else {
        return std::ptr::null_mut();
    };
    to_jstring(&env, handle.replace_profiles(&encoded))
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_routeProposal(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
) -> jstring {
    let Some(handle) = lookup_session(session) else {
        return std::ptr::null_mut();
    };
    to_jstring(&env, handle.route_proposal())
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_managementEpoch(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
) -> jlong {
    lookup_session(session).map_or(0, |handle| handle.management_epoch())
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_requestManagement(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    epoch: jlong,
    encoded: JString<'_>,
) -> jlong {
    let Some(handle) = lookup_session(session) else {
        return ManagementRefusal::Revoked as jlong;
    };
    let Ok(encoded) = env.get_string(&encoded).map(String::from) else {
        return ManagementRefusal::Rejected as jlong;
    };
    handle
        .request_management(epoch, encoded)
        .unwrap_or_else(|reason| reason as jlong)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_cancelManagement(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    epoch: jlong,
    token: jlong,
) -> jboolean {
    lookup_session(session).is_some_and(|handle| handle.cancel_management(epoch, token)) as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_acknowledge(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
    selection: jlong,
    physical: jlong,
    verdict: jint,
) -> jboolean {
    lookup_session(session)
        .is_some_and(|handle| handle.acknowledge(route, selection, physical, verdict))
        as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_acknowledgeTransport(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
    selection: jlong,
    physical: jlong,
    local: jint,
) -> jboolean {
    let addr = Ipv4Addr::from((local as u32).to_be_bytes());
    lookup_session(session)
        .is_some_and(|handle| handle.acknowledge_transport(route, selection, physical, addr))
        as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_privatePeerCredential(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
    network: jlong,
    member: jlong,
) -> jstring {
    let Some(handle) = lookup_session(session) else {
        return std::ptr::null_mut();
    };
    to_jstring(
        &env,
        handle.private_peer_credential(route, network as u64, member as u64),
    )
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_serviceEvidenceScope(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
    network: jlong,
    entrance: jint,
    tun: jint,
    interface_name: JString<'_>,
) -> jint {
    let Some(handle) = lookup_session(session) else {
        return 0;
    };
    let Ok(interface_name) = env.get_string(&interface_name).map(String::from) else {
        return 0;
    };
    if !tun_matches_name(tun, interface_name.as_bytes()) {
        return 0;
    }
    let entrance_addr = Ipv4Addr::from((entrance as u32).to_be_bytes());
    if handle
        .owned_ip_gate(route, network as u64, entrance_addr, None)
        .is_some()
    {
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_serviceEvidenceBinding(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    fd: jint,
    address: jint,
    protocol: jint,
    port: jint,
) -> jboolean {
    let Ok(port) = u16::try_from(port) else {
        return 0;
    };
    socket_matches_binding(fd, address as u32, protocol, port) as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_submit(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
    packet: JByteArray<'_>,
) -> jint {
    let Some(handle) = lookup_session(session) else {
        return -1;
    };
    let Ok(length) = env.get_array_length(&packet) else {
        return -2;
    };
    if !(20..=u16::MAX as i32).contains(&length) {
        return -2;
    }
    let Ok(bytes) = env.convert_byte_array(packet) else {
        return -2;
    };
    handle.submit(route, bytes)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_writeNext(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
) -> jint {
    lookup_session(session).map_or(-1, |handle| handle.write_next(route))
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_refresh(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
) -> jboolean {
    lookup_session(session).is_some_and(|handle| handle.refresh()) as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_revoke(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
    route: jlong,
) -> jboolean {
    lookup_session(session).is_some_and(|handle| handle.revoke(route)) as jboolean
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_RustTierHostedNative_stop(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    session: jlong,
) {
    // Release the registry lock before calling stop() so callbacks cannot re-enter and deadlock.
    let handle = SESSIONS
        .lock()
        .ok()
        .and_then(|mut sessions| sessions.remove(session));
    if let Some(handle) = handle {
        handle.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct TrackedSession(Arc<AtomicUsize>);

    impl Drop for TrackedSession {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn registry_releases_unstarted_session_on_immediate_stop_and_guards_concurrent_run() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut registry = SessionRegistry::new();

        // create -> immediate stop without run: Arc & Drop execute immediately.
        let handle = Arc::new(TrackedSession(drops.clone()));
        let weak = Arc::downgrade(&handle);
        registry.insert(1, handle);
        let removed = registry.remove(1).expect("entry present");
        drop(removed);
        assert!(weak.upgrade().is_none());
        assert!(registry.get(1).is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // create -> run retains Arc -> concurrent stop removes entry -> run exits -> dropped once.
        let handle = Arc::new(TrackedSession(drops.clone()));
        let weak = Arc::downgrade(&handle);
        registry.insert(2, handle);
        let run_ref = registry.get(2).unwrap();
        let stop_ref = registry.remove(2).unwrap();
        drop(stop_ref);
        assert!(registry.get(2).is_none());
        assert!(weak.upgrade().is_some());
        drop(run_ref);
        assert!(weak.upgrade().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }
}
