use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct AndroidNdk {
    tools: PathBuf,
    clang_target: String,
}

impl AndroidNdk {
    fn new(host: &str, target: &str) -> Self {
        println!("cargo::rerun-if-env-changed=ANDROID_NDK_HOME");
        let root = PathBuf::from(env::var_os("ANDROID_NDK_HOME").expect("set ANDROID_NDK_HOME"));
        let host_tag = if host.starts_with("aarch64-") {
            "linux-arm64"
        } else {
            "linux-x86_64"
        };
        let tools = root.join("toolchains/llvm/prebuilt").join(host_tag);
        assert!(
            tools.is_dir(),
            "Android NDK toolchain missing at {}",
            tools.display()
        );
        let compiler = if target == "armv7-linux-androideabi" {
            "armv7a-linux-androideabi"
        } else {
            target
        };
        Self {
            tools,
            clang_target: format!("{compiler}24"),
        }
    }

    fn tool(&self, name: &str) -> OsString {
        let binary = match name {
            "CC" => format!("{}-clang", self.clang_target),
            "CXX" => format!("{}-clang++", self.clang_target),
            "AR" => "llvm-ar".into(),
            "RANLIB" => "llvm-ranlib".into(),
            _ => unreachable!("unknown build tool {name}"),
        };
        self.tools.join("bin").join(binary).into_os_string()
    }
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

fn configure_tools(make: &mut Command, target: &str, cross: bool, android: Option<&AndroidNdk>) {
    println!("cargo::rerun-if-env-changed=CROSS_COMPILE");
    let prefix = (cross && android.is_none()).then(|| {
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
            if let Some(ndk) = android {
                return Some(ndk.tool(name));
            }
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
        matches!(target_os.as_str(), "linux" | "android")
            && host.split('-').any(|part| part == "linux"),
        "the ZeroTier core build requires a Linux build host and a Linux or Android target"
    );
    let android = (target_os == "android").then(|| AndroidNdk::new(&host, &target));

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
    if android.is_some() {
        make.arg("ZT_CORE_ANDROID=1");
    }
    configure_tools(&mut make, &target, cross, android.as_ref());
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
    if let Some(ndk) = &android {
        let sysroot = ndk.tools.join("sysroot");
        bindings = bindings
            .clang_arg(format!("--target={}", ndk.clang_target))
            .clang_arg(format!("--sysroot={}", sysroot.display()));
    }
    let cpp = target_env("CXXSTDLIB", &target, cross).unwrap_or_else(|| {
        if android.is_some() {
            "c++_static"
        } else {
            "stdc++"
        }
        .into()
    });
    if !cpp.is_empty() {
        let cpp = cpp.to_str().expect("UTF-8 C++ library name");
        // Cargo omits crt-static from the build script's feature list. Let the
        // target crate select linkage and the final linker locate its C++ library.
        let declaration = if android.is_some() && cpp == "c++_static" {
            r#"#[link(name = "c++_static", kind = "static", modifiers = "-bundle")]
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

    println!("cargo::rustc-link-search=native={}", build.display());
    if android.is_none() && env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("musl") {
        println!("cargo::rustc-link-lib=dylib=pthread");
    }
}
