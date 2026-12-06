//! Connect Android's VpnService to the RustTier node runtime.

#![allow(
    non_snake_case,
    reason = "The library target sets the JNI library filename"
)]
#![cfg(target_os = "android")]

mod bridge;
mod moon_paths;
mod moons;
mod names;
mod peer_speed;
mod session;
mod wire;
