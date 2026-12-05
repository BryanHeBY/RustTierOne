//! Read management tokens and write private daemon state through durable replacement.

#[cfg(test)]
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusttier::state_files;
pub(crate) use state_files::{FileVersion, ensure_directory as ensure_state_subdirectory};

pub(crate) const TOKEN_FILE: &str = "authtoken.secret";
pub(crate) const METRICS_TOKEN_FILE: &str = "metricstoken.secret";

pub(crate) fn read_config(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    let file = options.open(path)?;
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

pub(crate) fn open_nofollow(path: &Path) -> io::Result<File> {
    state_files::open_nofollow(path, false)
}

pub(crate) fn load_or_create_token(path: &Path) -> io::Result<String> {
    const MAX_FILE_BYTES: usize = 4096;
    match state_files::open_nofollow(path, true) {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must be a private regular file", path.display()),
                ));
            }
            #[cfg(unix)]
            state_files::restrict_private(&file)?;
            #[cfg(windows)]
            state_files::restrict_management(&file)?;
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
            write_management(path, token.as_bytes())?;
            Ok(token)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn write_private(path: &Path, value: &[u8]) -> io::Result<()> {
    stage_private(path, value)?.persist(path)?;
    state_files::sync_directory(path.parent().unwrap())
}

pub(crate) fn write_management(path: &Path, value: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    return write_private(path, value);
    #[cfg(windows)]
    {
        let file = stage_private(path, value)?;
        state_files::restrict_management(file.as_file())?;
        file.persist(path)?;
        Ok(())
    }
}

pub(crate) fn write_discovery(path: &Path, value: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    return write_private(path, value);
    #[cfg(windows)]
    {
        let file = stage_private(path, value)?;
        state_files::restrict_discovery(file.as_file())?;
        file.persist(path)?;
        Ok(())
    }
}

pub(crate) fn stage_private(path: &Path, value: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    state_files::stage_private(path.parent().unwrap(), value)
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
