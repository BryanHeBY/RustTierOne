//! Use the XDG Autostart entry for the current Linux user.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::Status;

const ENTRY: &str = "org.rusttier.desktop.desktop";

fn user_entry() -> io::Result<PathBuf> {
    Ok(dirs::config_dir()
        .ok_or_else(|| io::Error::other("user configuration directory is unavailable"))?
        .join("autostart")
        .join(ENTRY))
}

fn system_entry() -> Option<PathBuf> {
    let dirs = std::env::var_os("XDG_CONFIG_DIRS")
        .filter(|dirs| !dirs.is_empty())
        .unwrap_or_else(|| "/etc/xdg".into());
    std::env::split_paths(&dirs)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("autostart").join(ENTRY))
        .find(|path| path.is_file())
}

fn read(path: &Path) -> io::Result<Option<Status>> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let entry = content
        .lines()
        .skip_while(|line| line.trim() != "[Desktop Entry]")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['));
    let mut has_command = false;
    for (key, value) in entry.filter_map(|line| line.trim().split_once('=')) {
        match (key, value.trim()) {
            ("Hidden", "true") | ("X-GNOME-Autostart-enabled", "false") => {
                return Ok(Some(Status::Off));
            }
            ("Exec", command) => has_command = !command.is_empty(),
            _ => {}
        }
    }
    Ok(Some(if has_command { Status::On } else { Status::Off }))
}

pub(crate) fn status() -> io::Result<Status> {
    if let Some(status) = read(&user_entry()?)? {
        return Ok(status);
    }
    system_entry().map_or(Ok(Status::Off), |path| {
        Ok(read(&path)?.unwrap_or(Status::Off))
    })
}

pub(crate) fn set(enabled: bool) -> io::Result<()> {
    let path = user_entry()?;
    let system = system_entry();
    if !enabled && system.is_none() {
        return match fs::remove_file(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
    }
    let entry = if enabled {
        render(&std::env::current_exe()?)?
    } else {
        "[Desktop Entry]\nType=Application\nName=RustTierOne\nHidden=true\n".into()
    };
    let parent = path
        .parent()
        .expect("the entry belongs to an autostart directory");
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(entry.as_bytes())?;
    file.persist(path)?;
    Ok(())
}

fn render(executable: &Path) -> io::Result<String> {
    let path = executable
        .to_str()
        .filter(|path| !path.chars().any(char::is_control))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid desktop executable path",
            )
        })?;
    // Exec is unescaped as a desktop-entry string before it is unquoted as a command.
    let mut quoted = String::new();
    for ch in path.chars() {
        match ch {
            '\\' => quoted.push_str(r"\\\\"),
            '"' | '$' | '`' => {
                quoted.push_str(r"\\");
                quoted.push(ch);
            }
            '%' => quoted.push_str("%%"),
            ch => quoted.push(ch),
        }
    }
    let try_exec = path.replace('\\', r"\\");
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=RustTierOne\nExec=\"{quoted}\" --tray\nTryExec={try_exec}\nTerminal=false\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_entry_quotes_paths_and_honors_a_hidden_override() {
        let entry = render(Path::new("/opt/Desk top/$release%/rusttier")).unwrap();
        assert!(entry.contains(r#"Exec="/opt/Desk top/\\$release%%/rusttier" --tray"#));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(ENTRY);
        assert_eq!(read(&path).unwrap(), None);
        fs::write(&path, &entry).unwrap();
        assert_eq!(read(&path).unwrap(), Some(Status::On));
        fs::write(&path, format!("{entry}Hidden=true\n")).unwrap();
        assert_eq!(read(&path).unwrap(), Some(Status::Off));
    }
}
