//! Builds the vendored ZeroTier core and generates Rust bindings for its C ABI.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "build_support/apple.rs"]
mod apple;
#[path = "build_support/toolchain.rs"]
mod toolchain;
#[path = "build_support/windows.rs"]
mod windows;

use toolchain::{AndroidNdk, configure_tools, target_env};

fn native_build(source: &Path) -> cc::Build {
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
        .std("c++17")
        .opt_level(2)
        .include(source.join("ext"))
        .include(prometheus.join("core/include"))
        .include(prometheus.join("simpleapi/include"))
        .include(prometheus.join("3rdparty/http-client-lite/include"))
        .files(sources);
    if cfg!(feature = "trace") {
        build.define("ZT_TRACE", None);
    }
    build
}

fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("could not run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed with {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn main() {
    let host = env::var("HOST").expect("HOST");
    let target = env::var("TARGET").expect("TARGET");
    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS");
    let cross = host != target;
    let windows = target == "x86_64-pc-windows-msvc";
    let apple = apple::AppleSdk::for_target(&target);
    assert!(
        windows
            || (apple.is_some() && host.ends_with("-apple-darwin"))
            || (matches!(target_os.as_str(), "linux" | "android")
                && host.split('-').any(|part| part == "linux")),
        "the ZeroTier core supports Linux and Android from a Linux host, Apple targets from macOS, and Windows x64 MSVC"
    );
    let android = (target_os == "android").then(|| AndroidNdk::new(&host, &target));

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let source = manifest.join("../../vendor/zerotier-one");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let build = out.join("zerotier-one");
    println!("cargo::rerun-if-changed={}", source.display());

    if windows {
        windows::build(&source);
    } else if let Some(apple) = &apple {
        apple.build(&source);
    } else {
        // Upstream make writes objects beside the source. Isolate each Cargo
        // target/profile and rebuild after header changes as well as source edits.
        if build.exists() {
            fs::remove_dir_all(&build).expect("remove previous native build");
        }
        run(Command::new("cp").arg("-R").arg(&source).arg(&build));
        let jobs = env::var("NUM_JOBS").expect("NUM_JOBS");
        let mut make = Command::new("make");
        make.current_dir(&build)
            .args(["-j", &jobs, "ZT_NONFREE=0", "ZT_CONTROLLER=0"]);
        if cfg!(feature = "trace") {
            make.arg("ZT_TRACE=1");
        }
        if android.is_some() {
            make.arg("ZT_CORE_ANDROID=1");
        }
        configure_tools(&mut make, &target, cross, android.as_ref());
        run(make.arg("core"));
        println!("cargo::rustc-link-search=native={}", build.display());
        if android.is_none() && env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("musl") {
            println!("cargo::rustc-link-lib=dylib=pthread");
        }
    }

    let mut bindings = bindgen::Builder::default()
        .header_contents(
            "rusttier.h",
            "#include <stdbool.h>\n#include \"ZeroTierOne.h\"\n",
        )
        .clang_arg(format!("-I{}", source.join("include").display()))
        .allowlist_function("ZT_.*")
        .allowlist_type("ZT_.*")
        .allowlist_var("ZT_.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .prepend_enum_name(false);
    if windows {
        bindings = bindings.clang_args(["-DZT_RUSTTIER_STATIC", "-DNOMINMAX"]);
    }
    if let Some(ndk) = &android {
        let sysroot = ndk.sysroot();
        bindings = bindings
            .clang_arg(format!("--target={}", ndk.clang_target()))
            .clang_arg(format!("--sysroot={}", sysroot.display()));
    }
    if let Some(apple) = &apple {
        bindings = apple.configure_bindgen(bindings);
    }
    let cpp = target_env("CXXSTDLIB", &target, cross).unwrap_or_else(|| {
        match (windows, android.is_some()) {
            (true, _) => "",
            (_, true) => "c++_static",
            _ => "stdc++",
        }
        .into()
    });
    if !windows && apple.is_none() && !cpp.is_empty() {
        let cpp = cpp.to_str().expect("UTF-8 C++ library name");
        // Cargo omits crt-static from the build script's feature list. Let the
        // target crate select linkage and the final linker locate its C++ library.
        let declaration = if android.is_some() && cpp == "c++_static" {
            r#"#[link(name = "c++_static", kind = "static", modifiers = "-bundle")]
unsafe extern "C" {}
#[link(name = "c++abi", kind = "static", modifiers = "-bundle")]
unsafe extern "C" {}"#
                .to_owned()
        } else {
            format!(
                r#"#[cfg_attr(target_feature = "crt-static", link(name = {cpp:?}, kind = "static", modifiers = "-bundle"))]
#[cfg_attr(not(target_feature = "crt-static"), link(name = {cpp:?}, kind = "dylib"))]
unsafe extern "C" {{}}"#
            )
        };
        bindings = bindings.raw_line(declaration);
    }
    bindings
        .generate()
        .expect("generate ZeroTier One C bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("write generated bindings");
}
