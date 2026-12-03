//! Read management tokens and write private daemon state through durable replacement.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) const TOKEN_FILE: &str = "authtoken.secret";
pub(crate) const METRICS_TOKEN_FILE: &str = "metricstoken.secret";

#[derive(PartialEq, Eq)]
pub(crate) struct FileVersion {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileVersion {
    pub(crate) fn read(path: &Path) -> io::Result<Option<Self>> {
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

pub(crate) fn read_config(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            "expected a regular file",
        ));
    }
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration file exceeds size limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn ensure_state_subdirectory(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => fs::File::open(path.parent().unwrap())?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn load_or_create_token(path: &Path) -> io::Result<String> {
    const MAX_FILE_BYTES: usize = 4096;
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must be a private regular file", path.display()),
                ));
            }
            if metadata.permissions().mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            let mut contents = String::new();
            file.take((MAX_FILE_BYTES + 1) as u64)
                .read_to_string(&mut contents)?;
            let token = contents.trim_matches([' ', '\t', '\r', '\n', '\0']);
            if contents.len() > MAX_FILE_BYTES
                || !(24..=128).contains(&token.len())
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid token in {}", path.display()),
                ));
            }
            Ok(token.to_owned())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
            let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            write_private(path, token.as_bytes())?;
            Ok(token)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn write_private(path: &Path, value: &[u8]) -> io::Result<()> {
    stage_private(path, value)?.persist(path)?;
    fs::File::open(path.parent().unwrap())?.sync_all()
}

pub(crate) fn stage_private(path: &Path, value: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let parent = path.parent().unwrap();
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    staging.write_all(value)?;
    staging.as_file().sync_all()?;
    Ok(staging)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_padded_token_without_accepting_a_truncated_file() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(TOKEN_FILE);
        let token = "a".repeat(128);
        let padded = format!(" \0\t{token}\r\n\0");
        write_private(&path, padded.as_bytes()).unwrap();
        assert_eq!(load_or_create_token(&path).unwrap(), token);
        assert_eq!(fs::read(&path).unwrap(), padded.as_bytes());

        let oversized = format!("{padded}{}another-token", " ".repeat(4096));
        write_private(&path, oversized.as_bytes()).unwrap();
        assert_eq!(
            load_or_create_token(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
