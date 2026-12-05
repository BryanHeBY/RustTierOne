//! Store the management token in the current user's Windows Credential Manager.

use std::error::Error;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use rusttier_management_client::read_text_file;
use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW, CredWriteW,
};
use zeroize::Zeroizing;

fn target(state: &Path) -> Vec<u16> {
    // Canonicalize when possible so two spellings of the same folder share credentials.
    let path = state.canonicalize().unwrap_or_else(|_| state.to_owned());
    "RustTierOne management "
        .encode_utf16()
        .chain(path.as_os_str().encode_wide())
        .chain([0])
        .collect()
}

fn service_token(state: &Path) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let contents = Zeroizing::new(read_text_file(&state.join("authtoken.secret"), 4096)?);
    let token = contents.trim_matches([' ', '\t', '\r', '\n', '\0']);
    validate(token)?;
    Ok(Zeroizing::new(token.to_owned()))
}

fn validate(token: &str) -> io::Result<()> {
    if !(24..=128).contains(&token.len()) || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RustTier management token",
        ));
    }
    Ok(())
}

pub(crate) fn authorize(state: &Path) -> Result<(), Box<dyn Error>> {
    let mut token = service_token(state)?;
    let mut name = target(state);
    // Credential Manager copies the blob during CredWriteW. Its UTF-8 bytes come from our token file.
    // SAFETY: The string is not modified while the Win32 call reads its bytes.
    let blob = unsafe { token.as_bytes_mut() };
    let value = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // SAFETY: The credential and every non-null string and buffer remain valid for the call.
    if unsafe { CredWriteW(&raw const value, 0) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) fn get(state: &Path) -> Result<Option<Zeroizing<String>>, Box<dyn Error>> {
    if let Ok(token) = service_token(state) {
        return Ok(Some(token));
    }
    let name = target(state);
    let mut data = ptr::null_mut();
    // SAFETY: The target is NUL terminated and data is a writable slot for an owned allocation.
    if unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut data) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            return Ok(None);
        }
        return Err(error.into());
    }
    let token = unsafe {
        // SAFETY: CredReadW returned a valid allocation. Copy its bytes before releasing it.
        let credential = &*data;
        let token = if credential.CredentialBlob.is_null() || credential.CredentialBlobSize > 128 {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored RustTier credential",
            ))
        } else {
            let bytes = std::slice::from_raw_parts(
                credential.CredentialBlob,
                credential.CredentialBlobSize as usize,
            );
            std::str::from_utf8(bytes)
                .map(|token| Zeroizing::new(token.to_owned()))
                .map_err(io::Error::other)
        };
        CredFree(data.cast());
        token
    }?;
    validate(&token)?;
    Ok(Some(token))
}
