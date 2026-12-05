//! Connect Android's VpnService to the RustTier node runtime.

#![cfg(target_os = "android")]

mod bridge;
mod session;
mod wire;
