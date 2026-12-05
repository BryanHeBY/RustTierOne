//! Find legacy case aliases without rescanning state directories on every load.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::directory_watch::{StateDirectoryWatch, is_state_alias};
use super::platform::{DirectoryVersion, directory_version};

#[derive(Default)]
pub(super) struct StateAliases {
    directories: Mutex<HashMap<PathBuf, AliasIndex>>,
}

struct AliasIndex {
    version: DirectoryVersion,
    paths: HashMap<String, Vec<PathBuf>>,
    watch: Option<StateDirectoryWatch>,
}

impl StateAliases {
    pub(super) fn find(
        &self,
        canonical: &Path,
        suffix: &str,
        refresh: bool,
    ) -> io::Result<Vec<PathBuf>> {
        let directory = canonical.parent().expect("state path has a parent");
        let mut aliases = self
            .directories
            .lock()
            .map_err(|_| io::Error::other("state alias index lock poisoned"))?;
        let metadata = match fs::metadata(directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                aliases.remove(directory);
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let version = directory_version(&metadata);
        let changed = aliases.get_mut(directory).is_none_or(|index| {
            if let Some(watch) = &mut index.watch {
                !watch.watches(directory)
                    || watch
                        .changed(|name| is_state_alias(name, suffix.as_bytes()))
                        .unwrap_or(true)
            } else {
                index.version != version
            }
        });
        if refresh || changed {
            // Start watching before enumeration so a concurrent rename can
            // invalidate the newly built index on the following lookup.
            let watch = StateDirectoryWatch::new(directory).ok();
            let mut paths = HashMap::<String, Vec<PathBuf>>::new();
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let filename = entry.file_name();
                if let Some(name) = filename.to_str()
                    && is_state_alias(name.as_bytes(), suffix.as_bytes())
                {
                    let kind = entry.file_type()?;
                    if kind.is_file() || kind.is_symlink() {
                        paths
                            .entry(name.to_ascii_lowercase())
                            .or_default()
                            .push(entry.path());
                    }
                }
            }
            for paths in paths.values_mut() {
                paths.sort_unstable();
            }
            aliases.insert(
                directory.to_owned(),
                AliasIndex {
                    version,
                    paths,
                    watch,
                },
            );
        }
        let name = canonical
            .file_name()
            .and_then(|name| name.to_str())
            .expect("ASCII state file name");
        Ok(aliases[directory]
            .paths
            .get(name)
            .cloned()
            .unwrap_or_default())
    }
}
