use std::env;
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

fn main() {
    let host = env::var("HOST").expect("HOST");
    let target = env::var("TARGET").expect("TARGET");
    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS");
    assert!(
        host == target && target_os == "linux",
        "the ZeroTier core build currently supports native Linux toolchains"
    );

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let source = manifest.join("../../vendor/zerotier-one");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let build = out.join("zerotier-one");
    println!("cargo::rerun-if-changed={}", source.display());
    for variable in ["CC", "CXX", "CFLAGS", "CXXFLAGS"] {
        println!("cargo::rerun-if-env-changed={variable}");
    }

    // Upstream make writes objects beside the source. Isolate each Cargo
    // target/profile and rebuild after header changes as well as source edits.
    if build.exists() {
        fs::remove_dir_all(&build).expect("remove previous native build");
    }
    run(Command::new("cp").arg("-R").arg(&source).arg(&build));
    let jobs = env::var("NUM_JOBS").expect("NUM_JOBS");
    run(Command::new("make").current_dir(&build).args([
        "-j",
        &jobs,
        "ZT_NONFREE=0",
        "ZT_CONTROLLER=0",
        "core",
    ]));

    bindgen::Builder::default()
        .header_contents(
            "rusttier.h",
            "#include <stdbool.h>\n#include \"ZeroTierOne.h\"\n",
        )
        .clang_arg(format!("-I{}", source.join("include").display()))
        .allowlist_function("ZT_.*")
        .allowlist_type("ZT_.*")
        .allowlist_var("ZT_.*")
        .prepend_enum_name(false)
        .generate()
        .expect("generate ZeroTier One C bindings")
        .write_to_file(out.join("bindings.rs"))
        .expect("write generated bindings");

    println!("cargo::rustc-link-search=native={}", build.display());
    println!("cargo::rustc-link-lib=static=zerotiercore");
    println!("cargo::rustc-link-lib=dylib=stdc++");
    println!("cargo::rustc-link-lib=dylib=pthread");
}
