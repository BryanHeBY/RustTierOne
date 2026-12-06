//! Maintain the current Windows user's native Startup shortcut.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize, IPersistFile,
};
use windows::Win32::UI::Shell::{
    FOLDERID_Startup, IShellLinkW, KF_FLAG_CREATE, KF_FLAG_DEFAULT, SHGetKnownFolderPath, ShellLink,
};
use windows::core::{Interface, PCWSTR, w};

use super::Status;

fn path(create: bool) -> io::Result<PathBuf> {
    let flags = if create {
        KF_FLAG_CREATE
    } else {
        KF_FLAG_DEFAULT
    };
    // SAFETY: The known-folder ID is static and None uses the caller's user token.
    let folder = unsafe { SHGetKnownFolderPath(&FOLDERID_Startup, flags, None) }
        .map_err(io::Error::other)?;
    // SAFETY: The OS returns an owned, NUL-terminated string allocated by COM.
    let path = unsafe {
        let result = OsString::from_wide(folder.as_wide());
        CoTaskMemFree(Some(folder.0.cast()));
        result
    };
    Ok(PathBuf::from(path).join("RustTierOne Tray.lnk"))
}

pub(crate) fn status() -> io::Result<Status> {
    Ok(if path(false)?.try_exists()? {
        Status::On
    } else {
        Status::Off
    })
}

pub(crate) fn set(enabled: bool) -> io::Result<()> {
    let link_path = path(enabled)?;
    if !enabled {
        return match fs::remove_file(link_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
    }
    let executable = std::env::current_exe()?;
    let parent = executable
        .parent()
        .expect("the executable has a parent directory");
    let staging = tempfile::tempdir_in(
        link_path
            .parent()
            .expect("the shortcut has a parent directory"),
    )?;
    let draft = staging.path().join("RustTierOne Tray.lnk");

    let _com = Com::initialize()?;
    let target = wide(executable.as_os_str());
    let working_directory = wide(parent.as_os_str());
    let output = wide(draft.as_os_str());
    // SAFETY: COM is initialized on this thread and all wide strings remain live.
    unsafe {
        let shell: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(io::Error::other)?;
        shell
            .SetPath(PCWSTR(target.as_ptr()))
            .map_err(io::Error::other)?;
        shell
            .SetWorkingDirectory(PCWSTR(working_directory.as_ptr()))
            .map_err(io::Error::other)?;
        shell.SetArguments(w!("--tray")).map_err(io::Error::other)?;
        let file: IPersistFile = shell.cast().map_err(io::Error::other)?;
        file.Save(PCWSTR(output.as_ptr()), true)
            .map_err(io::Error::other)?;
    }
    fs::rename(draft, link_path)
}

struct Com(bool);

impl Com {
    fn initialize() -> io::Result<Self> {
        // SAFETY: This initializes COM for the calling thread only.
        let result = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if result == RPC_E_CHANGED_MODE {
            return Ok(Self(false));
        }
        result.ok().map_err(io::Error::other)?;
        Ok(Self(true))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: A successful initialization on this thread must be balanced.
            unsafe { CoUninitialize() };
        }
    }
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}
