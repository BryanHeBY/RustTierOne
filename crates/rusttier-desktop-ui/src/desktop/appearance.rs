//! Persist a per-user appearance choice and apply it to the shared desktop theme.

use std::io::{self, Write};
use std::path::PathBuf;

use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Window};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

fn settings_file() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("RustTierOne").join("desktop-appearance"))
}

impl Appearance {
    pub(super) fn load() -> Self {
        let contents = settings_file().and_then(|path| std::fs::read_to_string(path).ok());
        match contents.as_deref().map(str::trim) {
            Some("light") => Self::Light,
            Some("dark") => Self::Dark,
            _ => Self::System,
        }
    }

    pub(super) fn save(self) -> io::Result<()> {
        let file = settings_file()
            .ok_or_else(|| io::Error::other("user configuration directory is unavailable"))?;
        let parent = file
            .parent()
            .expect("appearance path has a parent directory");
        std::fs::create_dir_all(parent)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(match self {
            Self::System => b"system\n",
            Self::Light => b"light\n",
            Self::Dark => b"dark\n",
        })?;
        temporary.persist(file)?;
        Ok(())
    }

    pub(super) fn apply(self, window: &mut Window, cx: &mut App) {
        match self {
            Self::System => Theme::sync_system_appearance(Some(window), cx),
            Self::Light => Theme::change(ThemeMode::Light, Some(window), cx),
            Self::Dark => Theme::change(ThemeMode::Dark, Some(window), cx),
        }
    }
}
