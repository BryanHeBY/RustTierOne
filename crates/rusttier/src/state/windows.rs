//! Use Windows file locks, file identities, and ACLs for embedded node state.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FileBasicInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, WRITE_DAC,
};
use windows_sys::core::w;

pub(super) type DirectoryVersion = (u64, u64);

pub(super) fn directory_version(metadata: &Metadata) -> DirectoryVersion {
    (metadata.creation_time(), metadata.last_write_time())
}

pub(super) fn open_lock(path: &Path, new: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(new)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn open_state(path: &Path, secret: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    if secret {
        options
            .access_mode(FILE_GENERIC_READ | WRITE_DAC)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

pub(super) fn restrict_identity(file: &File, _metadata: &Metadata) -> io::Result<()> {
    set_descriptor(file, w!("D:P(A;;FA;;;OW)(A;;FA;;;SY)"))
}

pub(super) fn restrict_management(file: &File) -> io::Result<()> {
    set_descriptor(file, w!("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FR;;;BA)"))
}

pub(super) fn restrict_discovery(file: &File) -> io::Result<()> {
    set_descriptor(file, w!("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FR;;;AU)"))
}

fn set_descriptor(file: &File, sddl: windows_sys::core::PCWSTR) -> io::Result<()> {
    let mut descriptor = ptr::null_mut();
    // SAFETY: The descriptor string is NUL terminated. Windows allocates
    // the descriptor and keeps the ACL alive within it until LocalFree.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl = ptr::null_mut();
        let result =
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) == 0 {
                Err(io::Error::last_os_error())
            } else if present == 0 || acl.is_null() {
                Err(io::Error::other("private identity descriptor has no ACL"))
            } else {
                let status = SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    acl,
                    ptr::null(),
                );
                if status == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(status as i32))
                }
            };
        LocalFree(descriptor);
        result
    }
}

pub(super) fn temporary_state(parent: &Path, secret: bool) -> io::Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".rusttier-");
    if !secret {
        return builder.tempfile_in(parent);
    }
    let file = builder.make_in(parent, |path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
            .open(path)
    })?;
    restrict_identity(file.as_file(), &file.as_file().metadata()?)?;
    Ok(file)
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

pub(super) fn sync_directory(_directory: &Path) -> io::Result<()> {
    // Windows does not expose the POSIX directory fsync operation. State
    // writes flush the file before publishing it with an atomic replacement.
    Ok(())
}

pub(super) fn same_record(canonical: &Path, alternate: &Path) -> io::Result<bool> {
    let kept = file_id(canonical)?;
    match file_id(alternate) {
        Ok(id) => Ok(id == kept),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn file_id(path: &Path) -> io::Result<(u32, u32, u32)> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = file_info(&file)?;
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn file_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle and writable information structure outlive the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// Snapshot used to detect file replacement and in-place edits.
#[derive(PartialEq, Eq)]
pub struct FileVersion {
    volume: u32,
    index: (u32, u32),
    length: (u32, u32),
    modified: i64,
    changed: i64,
}

impl FileVersion {
    /// Capture the current file or directory, returning `None` if it is missing.
    pub fn read(path: &Path) -> io::Result<Option<Self>> {
        let file = match OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let info = file_info(&file)?;
        let mut times = FILE_BASIC_INFO::default();
        // SAFETY: The owned handle and writable output structure are valid for this call.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw mut times).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(Self {
            volume: info.dwVolumeSerialNumber,
            index: (info.nFileIndexHigh, info.nFileIndexLow),
            length: (info.nFileSizeHigh, info.nFileSizeLow),
            modified: times.LastWriteTime,
            changed: times.ChangeTime,
        }))
    }
}

pub(super) fn open_nofollow(path: &Path, restrict: bool) -> io::Result<File> {
    let access = if restrict {
        FILE_GENERIC_READ | WRITE_DAC
    } else {
        FILE_GENERIC_READ
    };
    let file = OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected state reparse point",
        ));
    }
    Ok(file)
}
