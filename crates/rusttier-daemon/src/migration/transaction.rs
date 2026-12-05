//! Stage imported state, preserve the displaced files, and recover interrupted copies.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rusttier::state_files::sync_directory;
use serde::{Deserialize, Serialize};
use tempfile::{Builder, TempDir};

use super::{ensure_dir, input::Import};
use crate::credentials::{read_config, write_private};

pub(super) const PENDING: &str = ".zerotier-import";
const JOURNAL: &str = "journal.json";

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Entry {
    Secret,
    Public,
    Networks,
    Moons,
    Peers,
    Settings,
    Initializing,
}

impl Entry {
    fn name(self) -> &'static str {
        match self {
            Self::Secret => "identity.secret",
            Self::Public => "identity.public",
            Self::Networks => "networks.d",
            Self::Moons => "moons.d",
            Self::Peers => "peers.d",
            Self::Settings => "local.conf",
            Self::Initializing => "identity.initializing",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    entry: Entry,
    original: bool,
}

pub(super) fn reserve_backup(home: &Path) -> io::Result<TempDir> {
    Builder::new().prefix("zerotier-backup-").tempdir_in(home)
}

pub(super) fn install(home: &Path, data: Import, backup: TempDir) -> io::Result<PathBuf> {
    let mut entries = vec![
        Entry::Secret,
        Entry::Public,
        Entry::Networks,
        Entry::Moons,
        Entry::Peers,
        Entry::Initializing,
    ];
    let stage = Builder::new().prefix(".zerotier-stage-").tempdir_in(home)?;
    let incoming = stage.path().join("incoming");
    ensure_dir(&incoming.join("networks.d"))?;
    ensure_dir(&incoming.join("moons.d"))?;
    ensure_dir(&stage.path().join("original"))?;

    write_private(&incoming.join("identity.secret"), data.secret.as_bytes())?;
    write_private(&incoming.join("identity.public"), data.public.as_bytes())?;
    for (id, policy) in data.networks {
        let dir = incoming.join("networks.d");
        write_private(&dir.join(format!("{id}.conf")), b"")?;
        if let Some(policy) = policy {
            write_private(&dir.join(format!("{id}.local.conf")), &policy)?;
        }
    }
    for (id, bytes) in data.moons {
        write_private(&incoming.join("moons.d").join(format!("{id}.moon")), &bytes)?;
    }
    if let Some(settings) = data.local_config {
        write_private(&incoming.join("local.conf"), &settings)?;
        entries.push(Entry::Settings);
    }
    #[cfg(unix)]
    transfer_incoming_ownership(home, &incoming)?;
    let mut records = Vec::new();
    for entry in entries {
        records.push(Record {
            original: exists(&home.join(entry.name()))?,
            entry,
        });
    }
    write_private(
        &stage.path().join(JOURNAL),
        &serde_json::to_vec(&records).map_err(io::Error::other)?,
    )?;
    let pending = home.join(PENDING);
    fs::rename(stage.path(), &pending)?;
    let result = (|| {
        sync_directory(home)?;
        copy_staged(home, &pending, &records)?;
        let retained = backup.path().join("state");
        fs::rename(&pending, &retained)?;
        let _ = backup.keep();
        if let Err(error) = sync_directory(home) {
            rollback(home, &retained)?;
            return Err(error);
        }
        Ok(retained)
    })();
    if result.is_err() && exists(&pending)? {
        recover(home)?;
    }
    result
}

#[cfg(unix)]
fn transfer_incoming_ownership(home: &Path, incoming: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, lchown};

    let home = fs::metadata(home)?;
    let change = |entry: fs::DirEntry| -> io::Result<()> {
        let metadata = fs::symlink_metadata(entry.path())?;
        if (metadata.uid(), metadata.gid()) != (home.uid(), home.gid()) {
            lchown(entry.path(), Some(home.uid()), Some(home.gid()))?;
            fs::File::open(entry.path())?.sync_all()?;
        }
        Ok(())
    };
    // Only traverse the freshly written, private staging area. Originals and
    // transaction bookkeeping keep their existing owners and permissions.
    for entry in fs::read_dir(incoming)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            for child in fs::read_dir(entry.path())? {
                change(child?)?;
            }
        }
        change(entry)?;
    }
    sync_directory(incoming)
}

fn copy_staged(home: &Path, pending: &Path, records: &[Record]) -> io::Result<()> {
    let original = pending.join("original");
    let incoming = pending.join("incoming");
    for record in records {
        let name = record.entry.name();
        let target = home.join(name);
        if record.original {
            fs::rename(&target, original.join(name))?;
            sync_directory(&original)?;
        }
        let file = incoming.join(name);
        if exists(&file)? {
            fs::rename(&file, &target)?;
        }
        sync_directory(home)?;
    }
    Ok(())
}

pub(super) fn recover(home: &Path) -> io::Result<()> {
    let pending = home.join(PENDING);
    if exists(&pending)? {
        rollback(home, &pending)?;
        fs::remove_dir_all(pending)?;
        sync_directory(home)?;
    }
    Ok(())
}

pub(super) fn rollback(home: &Path, backup: &Path) -> io::Result<()> {
    let records: Vec<Record> = serde_json::from_slice(&read_config(&backup.join(JOURNAL), 8192)?)
        .map_err(io::Error::other)?;
    for record in records {
        let current = home.join(record.entry.name());
        let original = backup.join("original").join(record.entry.name());
        if exists(&original)? {
            remove(&current)?;
            fs::rename(original, current)?;
        } else if !record.original {
            remove(&current)?;
        }
    }
    sync_directory(home)
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
