//! Select the Xcode SDK and build the core for macOS or iOS.

use std::path::Path;
use std::process::Command;

pub(super) struct AppleSdk {
    sdk: &'static str,
    clang_target: &'static str,
}

impl AppleSdk {
    pub(super) fn for_target(target: &str) -> Option<Self> {
        let (sdk, clang_target) = match target {
            "aarch64-apple-darwin" => ("macosx", "arm64-apple-macos"),
            "x86_64-apple-darwin" => ("macosx", "x86_64-apple-macos"),
            "aarch64-apple-ios" => ("iphoneos", "arm64-apple-ios"),
            "aarch64-apple-ios-sim" => ("iphonesimulator", "arm64-apple-ios-simulator"),
            "x86_64-apple-ios" => ("iphonesimulator", "x86_64-apple-ios-simulator"),
            _ => return None,
        };
        Some(Self { sdk, clang_target })
    }

    pub(super) fn build(&self, source: &Path) {
        let architecture = if self.clang_target.starts_with("arm64-") {
            "4"
        } else {
            "2"
        };
        super::native_build(source)
            .cpp_link_stdlib("c++")
            // Callback implementations in the pinned core leave optional arguments unused.
            .flag("-Wno-unused-parameter")
            .define("ZT_BUILD_PLATFORM", "3")
            .define("ZT_BUILD_ARCHITECTURE", architecture)
            .compile("zerotiercore");
    }

    pub(super) fn configure_bindgen(&self, bindings: bindgen::Builder) -> bindgen::Builder {
        for variable in ["DEVELOPER_DIR", "SDKROOT"] {
            println!("cargo::rerun-if-env-changed={variable}");
        }
        let output = Command::new("xcrun")
            .args(["--sdk", self.sdk, "--show-sdk-path"])
            .output()
            .expect("locate Xcode SDK");
        assert!(
            output.status.success(),
            "xcrun could not locate {}: {}",
            self.sdk,
            String::from_utf8_lossy(&output.stderr)
        );
        let sysroot = String::from_utf8(output.stdout).expect("UTF-8 Xcode SDK path");
        bindings
            .clang_arg(format!("--target={}", self.clang_target))
            .clang_args(["-isysroot", sysroot.trim()])
    }
}
