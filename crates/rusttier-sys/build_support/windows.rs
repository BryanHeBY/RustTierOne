//! Build the vendored protocol core with the MSVC toolchain on Windows x64.

use std::fs;
use std::path::Path;

pub(super) fn build(source: &Path) {
    let manifest = fs::read_to_string(source.join("objects.mk")).expect("read native object list");
    let sources = manifest
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.strip_suffix(".o"))
        .map(|stem| source.join(format!("{stem}.cpp")));

    let prometheus = source.join("ext/prometheus-cpp-lite-1.0");
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .cpp_link_stdlib(None)
        .std("c++17")
        .opt_level(2)
        .flag("/EHsc")
        .define("ZT_RUSTTIER_STATIC", None)
        .define("ZT_BUILD_PLATFORM", "2")
        .define("ZT_BUILD_ARCHITECTURE", "2")
        .define("NOMINMAX", None)
        .include(source.join("ext"))
        .include(prometheus.join("core/include"))
        .include(prometheus.join("simpleapi/include"))
        .include(prometheus.join("3rdparty/http-client-lite/include"))
        .files(sources);
    if cfg!(feature = "trace") {
        build.define("ZT_TRACE", None);
    }
    build.compile("zerotiercore");
    for library in ["ws2_32", "advapi32", "iphlpapi", "shell32"] {
        println!("cargo::rustc-link-lib={library}");
    }
}
