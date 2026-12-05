//! Provide POSIX permissions, file identity checks, and durability for node state.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(super) type DirectoryVersion = (u64, u64, i64, i64, i64, i64);

pub(super) fn directory_version(metadata: &Metadata) -> DirectoryVersion {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

pub(super) fn open_lock(path: &Path, new: bool) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(new)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

pub(super) fn open_state(path: &Path, _secret: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

pub(super) fn restrict_identity(file: &File, metadata: &Metadata) -> io::Result<()> {
    if metadata.mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub(super) fn temporary_state(parent: &Path, _secret: bool) -> io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new()
        .prefix(".rusttier-")
        .tempfile_in(parent)
}

pub(super) fn create_directory(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

pub(super) fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

pub(super) fn same_record(canonical: &Path, alternate: &Path) -> io::Result<bool> {
    let kept = fs::symlink_metadata(canonical)?;
    match fs::symlink_metadata(alternate) {
        Ok(metadata) => Ok(metadata.dev() == kept.dev() && metadata.ino() == kept.ino()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(target_vendor = "apple")]
pub(super) fn persist_alias(file: tempfile::NamedTempFile, alias: &Path) -> io::Result<()> {
    match file.persist(alias) {
        Ok(_) => Ok(()),
        Err(error)
            if error.error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(alias)?.is_symlink() =>
        {
            use std::ffi::CString;

            let source = CString::new(error.file.path().as_os_str().as_encoded_bytes())?;
            let destination = CString::new(alias.as_os_str().as_encoded_bytes())?;
            // SAFETY: Both paths are NUL terminated. After a swap, dropping the
            // temporary path removes the old symlink and keeps the new record.
            if unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_SWAP) }
                == 0
            {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        Err(error) => Err(error.into()),
    }
}

/// Snapshot used to detect file replacement and in-place edits.
#[derive(PartialEq, Eq)]
pub struct FileVersion {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileVersion {
    /// Capture the current file or directory, returning `None` if it is missing.
    pub fn read(path: &Path) -> io::Result<Option<Self>> {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }))
    }
}

pub(super) fn open_nofollow(path: &Path, _restrict: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}
