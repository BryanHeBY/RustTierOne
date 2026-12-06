//! Embed the RustTierOne icon into the native Windows desktop executable.

fn main() {
    println!("cargo:rerun-if-changed=resources.rc");
    println!("cargo:rerun-if-changed=assets/rusttier.ico");
    println!("cargo:rerun-if-changed=assets/windows.manifest");
    println!("cargo:rerun-if-env-changed=RC");
    #[cfg(all(windows, target_env = "msvc"))]
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        embed_icon();
    }
}

#[cfg(all(windows, target_env = "msvc"))]
fn embed_icon() {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    let compiler = env::var_os("RC").map(PathBuf::from).or_else(|| {
        find_msvc_tools::find_windows_sdk(env::consts::ARCH)?
            .path()
            .map(|directory| directory.join("rc.exe"))
            .find(|path| path.is_file())
    });
    let output =
        PathBuf::from(env::var_os("OUT_DIR").expect("Cargo must set OUT_DIR")).join("rusttier.res");
    let result = Command::new(compiler.unwrap_or_else(|| PathBuf::from("rc.exe")))
        .args(["/nologo", "/fo"])
        .arg(&output)
        .arg("resources.rc")
        .status()
        .expect("run the Windows SDK resource compiler");
    assert!(result.success(), "compile the RustTier desktop icon");
    println!(
        "cargo:rustc-link-arg-bin=rusttier-desktop-ui={}",
        output.display()
    );
}
