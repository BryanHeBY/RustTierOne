//! Selects the C-family toolchain and Makefile architecture for the Cargo target.

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

pub(super) struct AndroidNdk {
    tools: PathBuf,
    clang_target: String,
}

impl AndroidNdk {
    pub(super) fn new(host: &str, target: &str) -> Self {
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

    pub(super) fn sysroot(&self) -> PathBuf {
        self.tools.join("sysroot")
    }

    pub(super) fn clang_target(&self) -> &str {
        &self.clang_target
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

pub(super) fn target_env(name: &str, target: &str, cross: bool) -> Option<OsString> {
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

pub(super) fn configure_tools(
    make: &mut Command,
    target: &str,
    cross: bool,
    android: Option<&AndroidNdk>,
) {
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
