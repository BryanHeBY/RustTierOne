//! Preview and execute the shared offline importer from the elevated desktop helper.

use std::error::Error;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use rusttier_management_client::migration::{Report, helper_executable};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDF_ALLOW_DIALOG_CANCELLATION, TaskDialogIndirect,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{IDCANCEL, IDYES, MB_OK, MessageBoxW};
use windows_sys::core::w;

use crate::platform::windows::{show_error, wide};
use crate::strings::Strings;

pub(crate) fn run_elevated(
    home: &Path,
    source: &Path,
    strings: &Strings,
) -> Result<(), Box<dyn Error>> {
    if let Err(error) = preview_and_import(home, source, strings) {
        show_error(&format!("{}\n\n{error}", strings.import_failed));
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
    let replace_identity = preview.replaces_identity();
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
    let action = if preview.can_activate {
        strings.import_switch_action
    } else {
        strings.import_start_action
    };
    if !confirm_import(
        strings.import_title,
        strings.import_summary,
        &question,
        action,
        strings.import_cancel,
    )? {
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

fn confirm_import(
    title: &str,
    summary: &str,
    details: &str,
    action: &str,
    cancel: &str,
) -> io::Result<bool> {
    let title = wide(title);
    let summary = wide(summary);
    let details = wide(details);
    let action = wide(action);
    let cancel = wide(cancel);
    let buttons = [
        TASKDIALOG_BUTTON {
            nButtonID: IDYES,
            pszButtonText: action.as_ptr(),
        },
        TASKDIALOG_BUTTON {
            nButtonID: IDCANCEL,
            pszButtonText: cancel.as_ptr(),
        },
    ];
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        pszWindowTitle: title.as_ptr(),
        pszMainInstruction: summary.as_ptr(),
        pszContent: details.as_ptr(),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDCANCEL,
        ..Default::default()
    };
    let mut selected = 0;
    // SAFETY: The dialog borrows live UTF-16 strings and writes only to selected.
    let result =
        unsafe { TaskDialogIndirect(&config, &mut selected, ptr::null_mut(), ptr::null_mut()) };
    if result < 0 {
        return Err(io::Error::other(format!(
            "could not open the import confirmation ({result:#x})"
        )));
    }
    Ok(selected == IDYES)
}

fn report(command: &mut Command) -> Result<Report, Box<dyn Error>> {
    let output = command.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        let message = if detail.is_empty() {
            format!(
                "Migration helper exited with {} and returned no diagnostic.",
                output.status
            )
        } else {
            format!("{}: {detail}", output.status)
        };
        return Err(io::Error::other(message).into());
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
