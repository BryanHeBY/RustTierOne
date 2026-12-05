//! Raw bindings to the vendored ZeroTier One core and RustTier's native extensions.
//!
//! The generated declarations use the calling convention and data layout of
//! the Cargo target. Callers must uphold the native API's pointer lifetimes,
//! callback ownership rules, and thread-affinity requirements.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

// Keep the core before its C++ runtime when linking with --as-needed.
#[link(name = "zerotiercore", kind = "static")]
unsafe extern "C" {}

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

#[cfg(test)]
mod tests {
    #[test]
    fn linked_core_matches_the_vendored_release() {
        let (mut major, mut minor, mut revision) = (0, 0, 0);
        // SAFETY: Each argument points to a separate writable C integer.
        unsafe { super::ZT_version(&mut major, &mut minor, &mut revision) };
        assert_eq!((major, minor, revision), (1, 16, 2));
    }
}
