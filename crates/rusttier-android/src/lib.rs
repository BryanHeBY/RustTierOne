//! Connect Android's VpnService to the RustTier node runtime.

#![cfg(target_os = "android")]
#![allow(
    non_snake_case,
    reason = "The library target sets the JNI library filename"
)]

mod bridge;
mod session;
mod wire;
