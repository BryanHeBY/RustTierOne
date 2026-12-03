//! Stages identity and world files, then syncs their containing directory on publication.

use std::error::Error;
use std::fs;
use std::io::{self, Write};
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

pub(super) fn same_destination(first: &Path, second: &Path) -> io::Result<bool> {
    if first.file_name() != second.file_name() {
        return Ok(false);
    }
    let first = fs::metadata(parent(first))?;
    let second = fs::metadata(parent(second))?;
    Ok(first.dev() == second.dev() && first.ino() == second.ino())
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
    fs::File::open(parent(path))?.sync_all()
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
