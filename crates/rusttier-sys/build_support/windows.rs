//! Build the vendored protocol core with the MSVC toolchain on Windows x64.

use std::path::Path;

pub(super) fn build(source: &Path) {
    super::native_build(source)
        .cpp_link_stdlib(None)
        .flag("/EHsc")
        .define("ZT_RUSTTIER_STATIC", None)
        .define("ZT_BUILD_PLATFORM", "2")
        .define("ZT_BUILD_ARCHITECTURE", "2")
        .define("NOMINMAX", None)
        .compile("zerotiercore");
    for library in ["ws2_32", "advapi32", "iphlpapi", "shell32"] {
        println!("cargo::rustc-link-lib={library}");
    }
}
