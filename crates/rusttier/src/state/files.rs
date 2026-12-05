//! Provide the portable file operations shared by the state store and executables.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

pub use super::platform::FileVersion;

/// Open a state file for reading without following its final link.
/// Enable `restrict` if the caller will tighten the open file's permissions.
pub fn open_nofollow(path: &Path, restrict: bool) -> io::Result<File> {
    super::platform::open_nofollow(path, restrict)
}

/// Stage and flush data in a temporary file with private permissions.
pub fn stage_private(directory: &Path, data: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let mut file = super::temporary_state(directory, true)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

/// Flush a directory entry after publication where the platform permits it.
pub fn sync_directory(directory: &Path) -> io::Result<()> {
    super::sync_directory(directory)
}

/// Create a private state directory and any missing parents.
pub fn ensure_directory(directory: &Path) -> io::Result<()> {
    super::create_private_directory(directory)
}

/// Restrict an open secret file to the owner using the platform's permissions.
pub fn restrict_private(file: &File) -> io::Result<()> {
    super::restrict_identity(file, &file.metadata()?)
}

/// Permit elevated local administrators to read service discovery or credentials.
#[cfg(windows)]
pub fn restrict_management(file: &File) -> io::Result<()> {
    super::platform::restrict_management(file)
}

/// Permit authenticated users to read the service address without granting credential access.
#[cfg(windows)]
pub fn restrict_discovery(file: &File) -> io::Result<()> {
    super::platform::restrict_discovery(file)
}

/// Check whether two paths name the same directory entry without following links.
pub fn same_record(canonical: &Path, alternate: &Path) -> io::Result<bool> {
    super::same_record(canonical, alternate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn distinguishes_replacements_from_an_unchanged_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config");
        assert!(FileVersion::read(directory.path()).unwrap().is_some());
        assert!(FileVersion::read(&path).unwrap().is_none());
        fs::write(&path, b"old").unwrap();
        let version = FileVersion::read(&path).unwrap();
        assert!(version == FileVersion::read(&path).unwrap());
        stage_private(directory.path(), b"new")
            .unwrap()
            .persist(&path)
            .unwrap();
        assert!(version != FileVersion::read(&path).unwrap());
    }
}
