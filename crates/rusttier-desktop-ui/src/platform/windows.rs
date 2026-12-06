//! Retain Windows elevation and identity-import dialogs for the shared UI.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use rusttier_i18n::Language;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::{
    Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenProcessToken, SetEvent, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL,
};
use windows_sys::core::w;

pub(crate) struct Instance {
    _mutex: Handle,
    show_window: Handle,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: The wrapper owns the handle.
        unsafe { CloseHandle(self.0) };
    }
}

impl Instance {
    pub(crate) fn acquire(tray_only: bool) -> io::Result<Option<Self>> {
        // SAFETY: A named auto-reset event delivers normal launches to the running tray.
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, w!("Local\\RustTierOneShowWindow")) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let show_window = Handle(event);
        // SAFETY: The mutex name has static lifetime and the returned handle is owned.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, w!("Local\\RustTierOneDesktop")) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: No Windows call has changed the last error since CreateMutexW.
        let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let mutex = Handle(handle);
        if already_running {
            // SAFETY: The event remains live for the call.
            if !tray_only && unsafe { SetEvent(show_window.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(None);
        }
        Ok(Some(Self {
            _mutex: mutex,
            show_window,
        }))
    }

    pub(crate) fn take_open_request(&self) -> bool {
        // SAFETY: Both handles remain owned by the instance; the wait never blocks.
        unsafe { WaitForSingleObject(self.show_window.0, 0) == 0 }
    }
}

pub(crate) fn authorize(state: &Path, language: Language) -> io::Result<()> {
    elevate(&format!(
        "--language {} --state-dir {} --authorize {}",
        language.tag(),
        quote_path(state)?,
        current_user_sid()?,
    ))
}

pub(crate) fn current_user_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: The process pseudo-handle is always valid and the output slot is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = token_user_sid(token);
    // SAFETY: Opening the token succeeded and transferred ownership of this handle.
    unsafe { CloseHandle(token) };
    result
}

fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let mut length = 0;
    // SAFETY: With size zero Windows only reports the required length.
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut length) };
    if (length as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: The aligned buffer holds at least length bytes for the token user and its SID.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut string = ptr::null_mut();
    // SAFETY: Windows populated the buffer with a TOKEN_USER and a SID owned by that buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: The SID remains alive and string is a writable output slot.
    if unsafe { ConvertSidToStringSidW(sid, &mut string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The API returns an owned NUL-terminated string.
    let result = unsafe {
        let length = (0..).find(|&offset| *string.add(offset) == 0).unwrap();
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(string, length));
        LocalFree(string.cast());
        result
    };
    Ok(result)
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
