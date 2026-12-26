//! Transfer TUN ownership and lifecycle signals between Rust and VpnService.

use std::collections::HashMap;
use std::error::Error;
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{LazyLock, Mutex};

use jni::objects::{GlobalRef, JByteArray, JObject, JString, JValue};
use jni::sys::{jboolean, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use tokio::sync::{mpsc, watch};

use super::session::{self, Signals};

struct Controls {
    active: watch::Sender<bool>,
    network: watch::Sender<()>,
    peers: watch::Sender<bool>,
    peer_ip_request: Option<mpsc::Sender<(u64, u64)>>,
    moon_edits: watch::Sender<String>,
    moon_preferences: watch::Sender<String>,
    moon_probe: watch::Sender<String>,
    peer_speed: watch::Sender<String>,
    peer_speed_support: watch::Sender<String>,
    peer_speed_responder: watch::Sender<bool>,
    names: watch::Sender<String>,
    profiles: watch::Sender<String>,
    started: bool,
}

static NEXT: AtomicI64 = AtomicI64::new(1);
static SESSIONS: LazyLock<Mutex<HashMap<jlong, Controls>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) struct Host {
    vm: JavaVM,
    service: GlobalRef,
}

impl Host {
    fn call<T>(
        &self,
        use_host: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> io::Result<T> {
        let mut env = self.vm.attach_current_thread().map_err(io::Error::other)?;
        let result = env.with_local_frame(8, |env| use_host(env, self.service.as_obj()));
        // Turn callback failures into Rust errors without leaving a pending
        // Java exception on this long-lived JNI call.
        if env.exception_check().unwrap_or(false) {
            env.exception_clear().map_err(io::Error::other)?;
        }
        result.map_err(io::Error::other)
    }

    pub(super) fn open_binding(&self, id: i64) -> io::Result<std::sync::Arc<super::wire::Binding>> {
        // Probe the optional standalone callback before any side effects. A
        // failed preparation must never fall back to a second, legacy protect.
        let staged = self.call(|env, service| {
            let class = env.get_object_class(service)?;
            match env.get_method_id(&class, "prepareSocket", "(IJ)Ljava/lang/String;") {
                Ok(_) => {
                    // An incomplete callback pair cannot be rolled back. Fail
                    // before protection and leave the current binding intact.
                    env.get_method_id(&class, "finishSocket", "(JZ)Z")?;
                    Ok(true)
                }
                Err(error) if env.exception_check()? => {
                    let cause = env.exception_occurred()?;
                    env.exception_clear()?;
                    if env.is_instance_of(cause, "java/lang/NoSuchMethodError")? {
                        Ok(false)
                    } else {
                        Err(error)
                    }
                }
                Err(jni::errors::Error::MethodNotFound { .. }) => Ok(false),
                Err(error) => Err(error),
            }
        })?;
        let method = if staged {
            "prepareSocket"
        } else {
            "protectSocket"
        };
        let opened = super::wire::Binding::open(id, |fd| self.protect(fd, id, method));
        if staged {
            // The callback is synchronous. No DNS or Moon operation can
            // observe a prepared network before decoding, bind and registration.
            let finished = self.call(|env, service| {
                env.call_method(
                    service,
                    "finishSocket",
                    "(JZ)Z",
                    &[JValue::Long(id), JValue::Bool(opened.is_ok().into())],
                )?
                .z()
            });
            if opened.is_ok() && !finished? {
                return Err(io::Error::other("transport socket generation retired"));
            }
        }
        opened
    }

    fn protect(&self, fd: RawFd, binding: i64, method: &str) -> io::Result<Vec<IpAddr>> {
        let addresses = self.call(|env, service| {
            let value = env
                .call_method(
                    service,
                    method,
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

    pub(super) fn protect_moon(&self, fd: RawFd, binding: i64) -> io::Result<()> {
        let protected = self.call(|env, service| {
            env.call_method(
                service,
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

    pub(super) fn resolve_moon(&self, name: &str, binding: i64) -> io::Result<Vec<IpAddr>> {
        let addresses = self.call(|env, service| {
            let name = env.new_string(name)?;
            let value = env
                .call_method(
                    service,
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

    pub(super) fn establish(&self, plan: &str) -> io::Result<RawFd> {
        let fd = self.call(|env, service| {
            let plan = env.new_string(plan)?;
            env.call_method(
                service,
                "establishTunnel",
                "(Ljava/lang/String;)I",
                &[JValue::Object(plan.as_ref())],
            )?
            .i()
        })?;
        if fd < 0 {
            return Err(io::Error::other("VpnService could not establish the TUN"));
        }
        Ok(fd)
    }

    pub(super) fn publish(&self, status: &str) -> io::Result<()> {
        self.call(|env, service| {
            let status = env.new_string(status)?;
            env.call_method(
                service,
                "publishStatus",
                "(Ljava/lang/String;)V",
                &[JValue::Object(status.as_ref())],
            )?
            .v()
        })
    }

    pub(super) fn publish_moons(&self, status: &str) -> io::Result<()> {
        self.call(|env, service| {
            let status = env.new_string(status)?;
            env.call_method(
                service,
                "publishMoons",
                "(Ljava/lang/String;)V",
                &[JValue::Object(status.as_ref())],
            )?
            .v()
        })
    }

    pub(super) fn publish_moon_probe(&self, status: &str) -> io::Result<()> {
        self.call(|env, service| {
            let status = env.new_string(status)?;
            env.call_method(
                service,
                "publishMoonProbe",
                "(Ljava/lang/String;)V",
                &[JValue::Object(status.as_ref())],
            )?
            .v()
        })
    }

    pub(super) fn publish_peer_speed(&self, status: &str) -> io::Result<()> {
        self.call(|env, service| {
            let status = env.new_string(status)?;
            env.call_method(
                service,
                "publishPeerSpeed",
                "(Ljava/lang/String;)V",
                &[JValue::Object(status.as_ref())],
            )?
            .v()
        })
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_create(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    peer_speed_responder: jboolean,
) -> jlong {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    SESSIONS.lock().unwrap().insert(
        id,
        Controls {
            active: watch::Sender::new(true),
            network: watch::Sender::new(()),
            peers: watch::Sender::new(false),
            peer_ip_request: None,
            moon_edits: watch::Sender::new("[]".to_owned()),
            moon_preferences: watch::Sender::new("[]".to_owned()),
            moon_probe: watch::Sender::new(String::new()),
            peer_speed: watch::Sender::new(String::new()),
            peer_speed_support: watch::Sender::new(String::new()),
            peer_speed_responder: watch::Sender::new(peer_speed_responder != 0),
            names: watch::Sender::new("{}".to_owned()),
            profiles: watch::Sender::new(r#"{"generation":0,"profiles":[]}"#.to_owned()),
            started: false,
        },
    );
    id
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_inspectMoon(
    env: JNIEnv<'_>,
    _this: JObject<'_>,
    definition: JByteArray<'_>,
) -> jstring {
    inspect_moon(env, definition)
}

// Both Android entry points preview the exact same bytes without a session.
// Bound the JNI copy before allocating. Applying the confirmed file separately
// rechecks the world ID and enforces the installed world's update policy.
pub(super) fn inspect_moon(env: JNIEnv<'_>, definition: JByteArray<'_>) -> jstring {
    if !matches!(env.get_array_length(&definition), Ok(n) if n > 0 && n as usize <= rusttier::WORLD_MAX_SIZE)
    {
        return std::ptr::null_mut();
    }
    env.convert_byte_array(definition)
        .ok()
        .and_then(|bytes| rusttier::moon_id(&bytes).ok())
        .and_then(|id| env.new_string(format!("{id:016x}")).ok())
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_updateMoons(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    edits: JString<'_>,
) {
    let Ok(edits) = env.get_string(&edits) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.moon_edits.send_replace(edits.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_updateMoonPreferences(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    preferences: JString<'_>,
) {
    let Ok(preferences) = env.get_string(&preferences) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.moon_preferences.send_replace(preferences.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_probeMoon(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    world: JString<'_>,
) {
    let Ok(world) = env.get_string(&world) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.moon_probe.send_replace(world.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_testPeerSpeed(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    request: JString<'_>,
) {
    let Ok(request) = env.get_string(&request) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.peer_speed.send_replace(request.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_setPeerSpeedResponder(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    enabled: jboolean,
) {
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.peer_speed_responder.send_replace(enabled != 0);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_checkPeerSpeedSupport(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    request: JString<'_>,
) {
    let Ok(request) = env.get_string(&request) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.peer_speed_support.send_replace(request.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_updateProfiles(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    profiles: JString<'_>,
) {
    let Ok(profiles) = env.get_string(&profiles) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.profiles.send_replace(profiles.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_updatePeerNames(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    settings: JString<'_>,
) {
    let Ok(settings) = env.get_string(&settings) else {
        return;
    };
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.names.send_replace(settings.into());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_observePeers(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    enabled: jboolean,
) {
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        // Repeating an active observation requests fresh peer and Moon snapshots.
        controls.peers.send_replace(enabled != 0);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_requestPeerIps(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    peer: jlong,
    network: jlong,
) -> jboolean {
    // One request per user action. A watch slot would silently replace an
    // earlier accepted network query when several buttons are tapped.
    SESSIONS
        .lock()
        .unwrap()
        .get(&id)
        .filter(|controls| *controls.active.borrow())
        .and_then(|controls| controls.peer_ip_request.as_ref())
        .is_some_and(|tx| tx.try_send((peer as u64, network as u64)).is_ok())
        .into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_refresh(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
) {
    if let Some(controls) = SESSIONS.lock().unwrap().get(&id) {
        controls.network.send_replace(());
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_stop(
    _env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
) {
    if let Some(controls) = SESSIONS.lock().unwrap().remove(&id) {
        controls.active.send_replace(false);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_org_rusttier_android_NativeVpn_run(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    id: jlong,
    service: JObject<'_>,
    home: JString<'_>,
) -> jstring {
    let signals = {
        let mut sessions = SESSIONS.lock().unwrap();
        let Some(controls) = sessions.get_mut(&id).filter(|controls| !controls.started) else {
            return std::ptr::null_mut();
        };
        controls.started = true;
        let (tx, peer_ip_request) = mpsc::channel(16);
        controls.peer_ip_request = Some(tx);
        Signals {
            active: controls.active.subscribe(),
            network_changes: controls.network.subscribe(),
            peers: controls.peers.subscribe(),
            moon_edits: controls.moon_edits.subscribe(),
            moon_preferences: controls.moon_preferences.subscribe(),
            moon_probe: controls.moon_probe.subscribe(),
            peer_speed: controls.peer_speed.subscribe(),
            peer_speed_support: controls.peer_speed_support.subscribe(),
            peer_speed_responder: controls.peer_speed_responder.subscribe(),
            peer_ip_request,
            names: controls.names.subscribe(),
            profiles: controls.profiles.subscribe(),
        }
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<(), Box<dyn Error>> {
            let home: String = env.get_string(&home)?.into();
            let host = Host {
                vm: env.get_java_vm()?,
                service: env.new_global_ref(service)?,
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let result = runtime.block_on(session::run(host, Path::new(&home), signals));
            // Network.getAllByName is a blocking Android API and may still be
            // unwinding a canceled lookup after the node has stopped.
            runtime.shutdown_background();
            result
        },
    ));
    SESSIONS.lock().unwrap().remove(&id);
    let error = match result {
        Ok(Ok(())) => return std::ptr::null_mut(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "RustTier VPN stopped unexpectedly".to_owned(),
    };
    env.new_string(error)
        .map_or(std::ptr::null_mut(), JString::into_raw)
}
