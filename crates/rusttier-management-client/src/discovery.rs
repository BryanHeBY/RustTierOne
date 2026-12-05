//! Resolve the port and authentication token used by local management clients.

use std::error::Error;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::num::NonZeroU16;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use hyper::header::HeaderValue;

/// Filename used to publish the daemon's local HTTP management port.
pub const MANAGEMENT_PORT_FILE: &str = "rusttier-one.port";

const MAX_PORT_FILE_BYTES: u64 = 64;
const MAX_TOKEN_FILE_BYTES: u64 = 4096;

pub(super) fn connection_credentials(
    state_dir: &Path,
    port: Option<NonZeroU16>,
    token: Option<&str>,
) -> Result<(NonZeroU16, HeaderValue), Box<dyn Error>> {
    let port = match port {
        Some(port) => port,
        None => {
            let path = state_dir.join(MANAGEMENT_PORT_FILE);
            let contents = read_text_file(&path, MAX_PORT_FILE_BYTES)
                .map_err(|error| format!("could not read {}: {error}", path.display()))?;
            contents
                .trim()
                .parse()
                .map_err(|_| format!("invalid port in {}", path.display()))?
        }
    };
    let mut auth = match token {
        Some(token) => {
            HeaderValue::from_str(token.trim()).map_err(|_| "invalid authentication token")?
        }
        None => discover_auth_token(state_dir)?,
    };
    if auth.is_empty() {
        return Err("missing authentication token".into());
    }
    auth.set_sensitive(true);
    Ok((port, auth))
}

fn discover_auth_token(state_dir: &Path) -> Result<HeaderValue, Box<dyn Error>> {
    let state_token = state_dir.join("authtoken.secret");
    if let Some(token) = read_auth_token(&state_token)? {
        return Ok(token);
    }
    // The CLI user can keep a copy of an otherwise unreadable daemon token here.
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let copied_token = PathBuf::from(home).join(".zeroTierOneAuthToken");
        if let Some(token) = read_auth_token(&copied_token)? {
            return Ok(token);
        }
    }
    let searched = state_token.display();
    #[cfg(unix)]
    let searched = format!("{searched} or ~/.zeroTierOneAuthToken");
    Err(format!("no readable authentication token in {searched}").into())
}

fn read_auth_token(path: &Path) -> Result<Option<HeaderValue>, Box<dyn Error>> {
    let contents = match read_text_file(path, MAX_TOKEN_FILE_BYTES) {
        Ok(contents) => contents,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(format!("could not read {}: {error}", path.display()).into()),
    };
    let contents =
        contents.trim_matches(|character: char| character.is_whitespace() || character == '\0');
    if contents.is_empty() {
        return Ok(None);
    }
    let token = HeaderValue::from_str(contents)
        .map_err(|_| format!("invalid authentication token in {}", path.display()))?;
    Ok(Some(token))
}

/// Read UTF-8 configuration from a regular file, bounded by `limit` bytes.
pub fn read_text_file(path: &Path, limit: u64) -> io::Result<String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut contents = Vec::new();
    if metadata.len() <= limit {
        file.take(limit + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 <= limit {
            return String::from_utf8(contents)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::FileTooLarge,
        "file exceeds the size limit",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn discovers_a_token_with_legacy_boundary_padding() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        fs::write(&path, b" \0\ttest-token\r\n\0").unwrap();
        assert_eq!(read_auth_token(&path).unwrap().unwrap(), "test-token");

        fs::write(&path, b"test\0-token").unwrap();
        assert!(read_auth_token(&path).is_err());
    }

    #[test]
    fn discovers_only_the_rusttier_port_file() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path();
        fs::write(dir.join("zerotier-one.port"), "9993").unwrap();
        let token = Some("test-token");
        let error = connection_credentials(dir, None, token).unwrap_err();
        assert!(error.to_string().contains(MANAGEMENT_PORT_FILE));

        fs::write(dir.join(MANAGEMENT_PORT_FILE), "9994").unwrap();
        assert_eq!(
            connection_credentials(dir, None, token).unwrap().0.get(),
            9994
        );
        let explicit = NonZeroU16::new(9993).unwrap();
        assert_eq!(
            connection_credentials(dir, Some(explicit), token)
                .unwrap()
                .0,
            explicit
        );
    }

    #[test]
    fn bounds_daemon_port_and_token_discovery_files() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path();
        let port = dir.join(MANAGEMENT_PORT_FILE);
        let token = dir.join("authtoken.secret");
        fs::write(&port, format!("{:<64}", 9993)).unwrap();
        fs::write(&token, vec![b' '; MAX_TOKEN_FILE_BYTES as usize]).unwrap();
        assert!(read_auth_token(&token).unwrap().is_none());
        fs::write(&token, format!("{:<4096}", "test-token")).unwrap();
        assert_eq!(
            connection_credentials(dir, None, None).unwrap().0.get(),
            9993
        );
        fs::write(&port, format!("{:<65}", 9993)).unwrap();
        assert!(
            connection_credentials(dir, None, None)
                .unwrap_err()
                .to_string()
                .contains("size limit")
        );
        fs::write(&token, vec![b't'; MAX_TOKEN_FILE_BYTES as usize + 1]).unwrap();
        assert!(
            read_auth_token(&token)
                .unwrap_err()
                .to_string()
                .contains("size limit")
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_discovery_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt;

        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(
            read_auth_token(&path)
                .unwrap_err()
                .to_string()
                .contains("regular file")
        );
    }
}
