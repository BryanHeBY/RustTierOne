use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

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

fn target_env(name: &str, target: &str, cross: bool) -> Option<OsString> {
    let kind = if cross { "TARGET" } else { "HOST" };
    let names = [
        format!("{name}_{target}"),
        format!("{name}_{}", target.replace(['-', '.'], "_")),
        format!("{kind}_{name}"),
        name.to_owned(),
    ];
    for name in &names {
        println!("cargo::rerun-if-env-changed={name}");
    }
    names.iter().find_map(env::var_os)
}

fn configure_tools(make: &mut Command, target: &str, cross: bool) {
    println!("cargo::rerun-if-env-changed=CROSS_COMPILE");
    let prefix = cross.then(|| {
        env::var_os("CROSS_COMPILE").unwrap_or_else(|| {
            // GNU tool prefixes omit the ISA baselines in these Rust target names.
            let tool_target = target
                .replacen("riscv64gc-", "riscv64-", 1)
                .replacen("armv7-", "arm-", 1);
            format!("{}-", tool_target.replace("-unknown-", "-")).into()
        })
    });
    for (name, tool) in [
        ("CC", "gcc"),
        ("CXX", "g++"),
        ("AR", "ar"),
        ("RANLIB", "ranlib"),
    ] {
        let selected = target_env(name, target, cross).or_else(|| {
            let mut executable = prefix.clone()?;
            executable.push(tool);
            Some(executable)
        });
        if let Some(selected) = selected {
            make.env(name, selected);
        }
    }
    for name in ["CFLAGS", "CXXFLAGS", "CPPFLAGS"] {
        if let Some(flags) = target_env(name, target, cross) {
            make.env(name, flags);
        }
    }
    // These names match the Makefile's architecture table. This also works
    // when a Clang wrapper selects the target through CFLAGS.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("target architecture");
    if target.starts_with("armv7-") {
        make.args(["CC_MACH=armv7", "ZT_CORE_ARMV7=1"]);
    } else if cross && matches!(arch.as_str(), "aarch64" | "riscv64" | "x86_64") {
        make.arg(format!("CC_MACH={arch}"));
    }
}

fn main() {
    let host = env::var("HOST").expect("HOST");
    let target = env::var("TARGET").expect("TARGET");
    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS");
    let cross = host != target;
    assert!(
        target_os == "linux" && host.split('-').any(|part| part == "linux"),
        "the ZeroTier core build requires a Linux build host and target"
    );

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let source = manifest.join("../../vendor/zerotier-one");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let build = out.join("zerotier-one");
    println!("cargo::rerun-if-changed={}", source.display());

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
    configure_tools(&mut make, &target, cross);
    run(make.arg("core"));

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
    let cpp = target_env("CXXSTDLIB", &target, cross).unwrap_or_else(|| "stdc++".into());
    if !cpp.is_empty() {
        let cpp = cpp.to_str().expect("UTF-8 C++ library name");
        // Cargo omits crt-static from the build script's feature list. Let the
        // target crate select linkage and the final linker locate its C++ library.
        bindings = bindings.raw_line(format!(
            r#"#[cfg_attr(target_feature = "crt-static", link(name = {cpp:?}, kind = "static", modifiers = "-bundle"))]
#[cfg_attr(not(target_feature = "crt-static"), link(name = {cpp:?}, kind = "dylib"))]
unsafe extern "C" {{}}"#
        ));
    }
    bindings
        .generate()
        .expect("generate ZeroTier One C bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("write generated bindings");

    println!("cargo::rustc-link-search=native={}", build.display());
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("musl") {
        println!("cargo::rustc-link-lib=dylib=pthread");
    }
}
