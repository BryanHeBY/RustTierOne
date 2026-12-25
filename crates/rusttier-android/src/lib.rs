//! Connect Android's VpnService to the RustTier node runtime.

#![allow(
    non_snake_case,
    reason = "The library target sets the JNI library filename"
)]
#![cfg(target_os = "android")]

mod bridge;
#[cfg(feature = "hosted-sdk")]
mod hosted_bridge;
#[cfg(feature = "hosted-sdk")]
mod hosted_evidence;
#[cfg(feature = "hosted-service-ports")]
mod hosted_service_ports;
#[cfg(feature = "hosted-sdk")]
mod hosted_session;
mod moon_paths;
mod moons;
mod names;
mod peer_speed;
mod session;
mod wire;
