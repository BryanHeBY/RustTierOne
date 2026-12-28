//! Exposes the vendored ZeroTier version to the CLI at compile time.

use std::fs;

fn main() {
    const VERSION_HEADER: &str = "../rusttier-sys/vendor/zerotier-one/version.h";
    println!("cargo::rerun-if-changed={VERSION_HEADER}");
    let header = fs::read_to_string(VERSION_HEADER).expect("read the pinned ZeroTier version");
    let [major, minor, revision] = [
        "ZEROTIER_ONE_VERSION_MAJOR",
        "ZEROTIER_ONE_VERSION_MINOR",
        "ZEROTIER_ONE_VERSION_REVISION",
    ]
    .map(|name| {
        header
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                match (fields.next(), fields.next(), fields.next()) {
                    (Some("#define"), Some(key), Some(value)) if key == name => Some(value),
                    _ => None,
                }
            })
            .unwrap_or_else(|| panic!("missing {name} in {VERSION_HEADER}"))
            .parse::<u16>()
            .unwrap_or_else(|error| panic!("invalid {name} in {VERSION_HEADER}: {error}"))
    });
    println!("cargo::rustc-env=RUSTTIER_UPSTREAM_VERSION={major}.{minor}.{revision}");
}
