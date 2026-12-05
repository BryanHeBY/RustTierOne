//! Embed the RustTierOne icon into the native Windows desktop executable.

fn main() {
    println!("cargo:rerun-if-changed=resources.rc");
    println!("cargo:rerun-if-changed=assets/rusttier.ico");
    #[cfg(windows)]
    embed_resource::compile("resources.rc", embed_resource::NONE)
        .manifest_optional()
        .expect("embed the RustTier desktop icon");
}
