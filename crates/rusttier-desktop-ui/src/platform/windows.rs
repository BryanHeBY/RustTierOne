//! Retain Windows elevation and identity-import dialogs for the shared UI.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use rusttier_i18n::Language;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL,
};
use windows_sys::core::w;

pub(crate) struct Instance(HANDLE);

impl Instance {
    pub(crate) fn acquire() -> io::Result<Option<Self>> {
        // SAFETY: The mutex name has static lifetime and the returned handle is owned.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, w!("Local\\RustTierOneDesktop")) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: No Windows call has changed the last error since CreateMutexW.
        let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        Ok((!already_running).then_some(Self(handle)))
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: The wrapper owns the handle.
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) fn authorize(state: &Path, language: Language) -> io::Result<()> {
    elevate(&format!(
        "--language {} --state-dir {} --authorize",
        language.tag(),
        quote_path(state)?
    ))
}

pub(crate) fn import(state: &Path, language: Language, source: Option<&Path>) -> io::Result<()> {
    let default = rusttier_management_client::migration::default_source_dir();
    let source = source.unwrap_or(&default);
    elevate(&format!(
        "--language {} --state-dir {} --import-from {}",
        language.tag(),
        quote_path(state)?,
        quote_path(source)?
    ))
}

pub(crate) fn elevate(arguments: &str) -> io::Result<()> {
    let executable: Vec<_> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let arguments = wide(arguments);
    // SAFETY: ShellExecuteW consumes NUL-terminated strings during this call.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            w!("runas"),
            executable.as_ptr(),
            arguments.as_ptr(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as usize <= 32 {
        return Err(io::Error::other(
            "Windows could not start the elevated RustTierOne helper",
        ));
    }
    Ok(())
}

fn quote_path(path: &Path) -> io::Result<String> {
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if path.contains(['\0', '"']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let extra_slashes = path.len() - path.trim_end_matches('\\').len();
    Ok(format!(r#""{path}{}""#, "\\".repeat(extra_slashes)))
}

pub(crate) fn show_error(error: &str) {
    let message = wide(error);
    // SAFETY: The text and title are valid for this synchronous dialog.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            message.as_ptr(),
            w!("RustTierOne"),
            MB_OK | MB_ICONERROR,
        )
    };
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
