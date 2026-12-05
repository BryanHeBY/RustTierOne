//! Stages identity and world files, then syncs their containing directory on publication.

use std::error::Error;
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use tempfile::NamedTempFile;

pub(super) fn check_destination(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", path.display()),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
pub(super) fn same_destination(first: &Path, second: &Path) -> io::Result<bool> {
    if first.file_name() != second.file_name() {
        return Ok(false);
    }
    let first = fs::metadata(parent(first))?;
    let second = fs::metadata(parent(second))?;
    Ok(first.dev() == second.dev() && first.ino() == second.ino())
}

#[cfg(windows)]
pub(super) fn same_destination(first: &Path, second: &Path) -> io::Result<bool> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};

    fn win32_name(name: &OsStr) -> Vec<u16> {
        // Win32 often strips these suffixes before reaching the file system.
        let mut name: Vec<_> = name.encode_wide().collect();
        while matches!(name.last(), Some(32 | 46)) {
            name.pop();
        }
        name
    }

    let Some((first_name, second_name)) = first.file_name().zip(second.file_name()) else {
        return Ok(false);
    };
    let first_name = win32_name(first_name);
    let second_name = win32_name(second_name);
    let length = |name: &[u16]| {
        i32::try_from(name.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))
    };
    // SAFETY: Both buffers are immutable and valid for their explicit lengths.
    let comparison = unsafe {
        CompareStringOrdinal(
            first_name.as_ptr(),
            length(&first_name)?,
            second_name.as_ptr(),
            length(&second_name)?,
            1,
        )
    };
    if comparison == 0 {
        return Err(io::Error::last_os_error());
    }
    if comparison != CSTR_EQUAL {
        return Ok(false);
    }
    same_file::is_same_file(parent(first), parent(second))
}

pub(super) fn stage_secret(path: &Path, data: &[u8]) -> io::Result<NamedTempFile> {
    rusttier::state_files::stage_private(parent(path), data)
}

pub(super) fn stage(path: &Path, data: &[u8]) -> io::Result<NamedTempFile> {
    let mut file = NamedTempFile::new_in(parent(path))?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(super) fn publish_new(file: NamedTempFile, path: &Path) -> io::Result<()> {
    // The early existence check saves work. persist_noclobber enforces it even
    // if another invocation creates the destination before we publish.
    file.persist_noclobber(path)?;
    sync_parent(path)
}

pub(super) fn replace(path: &Path, data: &[u8]) -> Result<(), Box<dyn Error>> {
    stage(path, data)?.persist(path)?;
    sync_parent(path)?;
    Ok(())
}

fn sync_parent(path: &Path) -> io::Result<()> {
    rusttier::state_files::sync_directory(parent(path))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_identity_outputs_reject_case_and_suffix_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("identity.secret");
        let alias = directory.path().join("IDENTITY.SECRET. ");
        assert!(same_destination(&first, &alias).unwrap());
        assert!(!same_destination(&first, &directory.path().join("identity.public")).unwrap());
    }
}
