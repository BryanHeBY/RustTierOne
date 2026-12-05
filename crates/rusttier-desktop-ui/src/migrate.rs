//! Preview and execute the shared offline importer from the elevated desktop helper.

use std::error::Error;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use rusttier_management_client::migration::{Report, helper_executable};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_OK, MB_YESNO, MessageBoxW,
};
use windows_sys::core::w;

use crate::strings::Strings;
use crate::tray::{show_error, wide};

pub(crate) fn run_elevated(
    home: &Path,
    source: &Path,
    strings: &Strings,
) -> Result<(), Box<dyn Error>> {
    if let Err(error) = preview_and_import(home, source, strings) {
        show_error(
            ptr::null_mut(),
            &format!("{}\n\n{error}", strings.import_failed),
        );
    }
    Ok(())
}

fn preview_and_import(home: &Path, source: &Path, strings: &Strings) -> Result<(), Box<dyn Error>> {
    let helper = helper_executable()?;
    let command = || {
        let mut command = Command::new(&helper);
        command
            .creation_flags(CREATE_NO_WINDOW)
            .args(["migrate", "zerotier", "--json", "--from"])
            .arg(source)
            .arg("--state-dir")
            .arg(home);
        command
    };
    let preview = report(command().arg("--dry-run"))?;
    let replace_identity = preview
        .previous_address
        .as_ref()
        .is_some_and(|id| id != &preview.address);
    let mut question = format!(
        "{}: {}\n{}: {}\n{}: {}\n{}: {}\n{}: {}\n{}: {}\n\n{}",
        strings.source_directory,
        preview.source.display(),
        strings.destination_directory,
        preview.destination.display(),
        strings.node_address,
        preview.address,
        strings.networks,
        summarize(&preview.networks),
        strings.moons,
        summarize(&preview.moons),
        strings.global_settings,
        summarize(&preview.settings),
        if preview.source_running {
            strings.old_service_running
        } else {
            strings.old_service_stopped
        },
    );
    if replace_identity {
        question.push('\n');
        question.push_str(strings.existing_identity);
    }
    question.push_str("\n\n");
    question.push_str(if preview.can_activate {
        strings.import_ready
    } else {
        strings.import_offline_ready
    });
    let prompt = wide(&question);
    let title = wide(strings.import_title);
    // SAFETY: Both strings remain live and NUL-terminated throughout the modal dialog.
    if unsafe {
        MessageBoxW(
            ptr::null_mut(),
            prompt.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
        )
    } != IDYES
    {
        return Ok(());
    }
    let mut command = command();
    if preview.can_activate {
        command.arg("--activate");
    }
    if replace_identity {
        command.arg("--replace-identity");
    }
    command.args(["--expected-address", &preview.address]);
    let imported = report(&mut command)?;
    let mut message = format!(
        "{}\n{}: {}",
        strings.import_completed, strings.node_address, imported.address
    );
    if let Some(backup) = imported.backup {
        message.push_str(&format!("\n{}: {}", strings.backup, backup.display()));
    }
    let message = wide(&message);
    // SAFETY: The message buffer remains live while the dialog is displayed.
    unsafe { MessageBoxW(ptr::null_mut(), message.as_ptr(), w!("RustTierOne"), MB_OK) };
    Ok(())
}

fn report(command: &mut Command) -> Result<Report, Box<dyn Error>> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(
            io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_owned()).into(),
        );
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn summarize(ids: &[String]) -> String {
    let first = ids.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
    if ids.len() > 6 {
        format!("{first} … ({})", ids.len())
    } else if ids.is_empty() {
        "—".into()
    } else {
        first
    }
}
