//! Resolve Windows state paths through the system's common application data folder.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::MAX_PATH;
use windows_sys::Win32::UI::Shell::{CSIDL_COMMON_APPDATA, SHGFP_TYPE_CURRENT, SHGetFolderPathW};

pub(super) fn common_app_data() -> Option<PathBuf> {
    let mut path = [0u16; MAX_PATH as usize];
    // SAFETY: A MAX_PATH buffer and null optional window and token are valid for this call.
    let result = unsafe {
        SHGetFolderPathW(
            ptr::null_mut(),
            CSIDL_COMMON_APPDATA as i32,
            ptr::null_mut(),
            SHGFP_TYPE_CURRENT as u32,
            path.as_mut_ptr(),
        )
    };
    if result < 0 {
        return None;
    }
    let length = path.iter().position(|&unit| unit == 0)?;
    let path = PathBuf::from(OsString::from_wide(&path[..length]));
    path.is_absolute().then_some(path)
}
