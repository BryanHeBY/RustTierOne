//! Request elevation for the installed Unix migration helper and decode its report.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Command, Output};

use rusttier_management_client::migration::{Report, default_source_dir};

pub(crate) fn preview(state: &Path, source: Option<&Path>) -> io::Result<Report> {
    let default = default_source_dir();
    let mut args = command_args(source.unwrap_or(&default), state);
    args.push("--dry-run".into());
    request(&args)
}

pub(crate) fn apply(preview: &Report) -> io::Result<Report> {
    let mut args = command_args(&preview.source, &preview.destination);
    if preview
        .previous_address
        .as_ref()
        .is_some_and(|previous| previous != &preview.address)
    {
        args.push("--replace-identity".into());
    }
    args.extend(["--expected-address".into(), preview.address.clone().into()]);
    request(&args)
}

fn command_args(source: &Path, destination: &Path) -> Vec<OsString> {
    vec![
        "migrate".into(),
        "zerotier".into(),
        "--json".into(),
        "--from".into(),
        source.into(),
        "--state-dir".into(),
        destination.into(),
    ]
}

fn request(args: &[OsString]) -> io::Result<Report> {
    let output = elevated(args)?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[cfg(target_os = "linux")]
fn elevated(args: &[OsString]) -> io::Result<Output> {
    Command::new("/usr/bin/pkexec")
        .arg("/usr/bin/rusttier-one")
        .args(args)
        .output()
}

#[cfg(target_os = "macos")]
fn elevated(args: &[OsString]) -> io::Result<Output> {
    let mut command = "/Library/PrivilegedHelperTools/org.rusttier.one".to_owned();
    for arg in args {
        let arg = arg
            .to_str()
            .filter(|arg| !arg.contains(['\n', '\r', '\0']))
            .ok_or(io::ErrorKind::InvalidInput)?;
        command.push_str(" '");
        command.push_str(&arg.replace('\'', "'\"'\"'"));
        command.push('\'');
    }
    let literal = command.replace('\\', "\\\\").replace('"', "\\\"");
    Command::new("/usr/bin/osascript")
        .args([
            "-e",
            &format!(r#"do shell script "{literal}" with administrator privileges"#),
        ])
        .output()
}
