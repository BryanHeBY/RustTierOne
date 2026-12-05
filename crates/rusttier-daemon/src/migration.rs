//! Import ZeroTier state offline and optionally switch the local Windows services.

mod input;
mod service;
mod transaction;

use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use rusttier::{DirectoryStateStore, state_files};
use rusttier_cli::migration::{HelperOptions, ImportOptions, Migration};
use rusttier_management_client::migration::{Report, default_source_dir};

pub(crate) fn run_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let options = HelperOptions::parse_from(args);
    let Migration::Zerotier(import) = options.migration;
    match run(import, &options.state_dir).and_then(|report| print_report(report, options.json)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rusttier-one migrate: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: ImportOptions, destination: &Path) -> Result<Report, Box<dyn Error>> {
    let destination = destination_path(destination)?;
    recover_service_switch(&destination, options.dry_run)?;
    let source = options.from.clone().unwrap_or_else(default_source_dir);
    let source = source.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("ZeroTier source {}: {error}", source.display()),
        )
    })?;
    if source.starts_with(&destination) || destination.starts_with(&source) {
        return Err(
            "ZeroTier and RustTier must use separate, non-overlapping state directories".into(),
        );
    }

    let running = service::source_running(&source)?;
    let can_activate = service::can_activate()?;
    if options.dry_run {
        let data = input::Import::read(&source, &destination)?;
        return Ok(data.report(source, destination, running, can_activate));
    }
    if running && !options.activate {
        return Err(
            "ZeroTier is still running. Stop it before importing, or use --activate on Windows"
                .into(),
        );
    }
    if options.activate && !can_activate {
        return Err("--activate requires an installed RustTierOne Windows service".into());
    }

    // Prepare and validate everything before touching a service. The stopped
    // source is read again before committing, so this preview cannot race a
    // last-minute change to its saved state.
    if !destination.join(transaction::PENDING).try_exists()? {
        let data = input::Import::read(&source, &destination)?;
        verify_import(&data, &options)?;
    }
    let _migration_lock = service::lock(&destination)?;
    let mut reserved_backup = if options.activate {
        Some(transaction::reserve_backup(&destination)?)
    } else {
        None
    };
    let services = service::Switch::begin(
        options.activate,
        &destination,
        reserved_backup.as_ref().map(tempfile::TempDir::path),
    )?;
    let mut safely_rolled_back = true;
    let result = (|| {
        if service::source_running(&source)? {
            return Err("the ZeroTier instance using this state is still running".into());
        }
        let store = DirectoryStateStore::open(&destination)?;
        transaction::recover(&destination)?;
        let data = input::Import::read(&source, &destination)?;
        verify_import(&data, &options)?;
        if service::source_running(&source)? {
            return Err(
                "ZeroTier restarted while reading its state; stop it and retry the import".into(),
            );
        }
        let mut report = data.report(source, destination.clone(), false, can_activate);
        let backup = match reserved_backup.take() {
            Some(backup) => backup,
            None => transaction::reserve_backup(&destination)?,
        };
        let backup = transaction::install(&destination, data, backup)?;
        drop(store);

        if let Err(error) = services
            .activate(&destination, &report.address)
            .and_then(|()| services.commit())
        {
            safely_rolled_back = false;
            let rollback = || -> Result<(), Box<dyn Error>> {
                services.stop_destination()?;
                let _store = DirectoryStateStore::open(&destination)?;
                transaction::rollback(&destination, &backup)?;
                Ok(())
            };
            rollback().map_err(|rollback| {
                io::Error::other(format!(
                    "{error}; rolling back from {} failed: {rollback}",
                    backup.display()
                ))
            })?;
            safely_rolled_back = true;
            return Err(error);
        }
        report.backup = Some(backup.join("original"));
        report.applied = true;
        report.activated = options.activate;
        Ok(report)
    })();
    if let Err(error) = result {
        if safely_rolled_back && !destination.join(transaction::PENDING).try_exists()? {
            services.restore().map_err(|restore| {
                io::Error::other(format!(
                    "{error}; restoring the previous services failed: {restore}"
                ))
            })?;
        }
        return Err(error);
    }
    result
}

fn recover_service_switch(destination: &Path, dry_run: bool) -> Result<(), Box<dyn Error>> {
    if !service::has_recovery(destination)? {
        return Ok(());
    }
    if dry_run {
        return Err("a previous service switch was interrupted; rerun the import without --dry-run to restore it".into());
    }
    let _lock = service::lock(destination)?;
    service::recover(destination)?;
    Err("the interrupted import was restored; preview the import again before retrying".into())
}

fn verify_import(data: &input::Import, options: &ImportOptions) -> Result<(), Box<dyn Error>> {
    if options
        .expected_address
        .as_ref()
        .is_some_and(|address| address != &data.address)
    {
        return Err(
            "the source identity changed after the preview; refresh the preview before importing"
                .into(),
        );
    }
    if data
        .previous_address
        .as_ref()
        .is_some_and(|address| !data.previous_address_verified || address != &data.address)
        && !options.replace_identity
    {
        return Err("the target already has a different identity; preview the import and use --replace-identity to back it up and replace it".into());
    }
    Ok(())
}

fn destination_path(path: &Path) -> io::Result<PathBuf> {
    // Resolve the existing ancestor as well as a target that already exists.
    let absolute = std::path::absolute(path)?;
    let mut ancestor = absolute.as_path();
    let resolved = loop {
        match ancestor.canonicalize() {
            Ok(path) => break path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    };
    let mut path = resolved;
    for component in absolute
        .strip_prefix(ancestor)
        .expect("ancestor prefix")
        .components()
    {
        match component {
            std::path::Component::Normal(name) => path.push(name),
            std::path::Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid destination path",
                ));
            }
        }
    }
    Ok(path)
}

pub(crate) fn check_ready(home: &Path) -> io::Result<()> {
    if home.join(transaction::PENDING).try_exists()? {
        return Err(io::Error::other(
            "an interrupted ZeroTier import must be recovered by running the offline migration command again",
        ));
    }
    Ok(())
}

fn print_report(report: Report, json: bool) -> Result<(), Box<dyn Error>> {
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!("Source: {}", report.source.display());
    println!("Destination: {}", report.destination.display());
    println!("Node address: {}", report.address);
    if let Some(previous) = report.previous_address {
        let verification = if report.previous_address_verified {
            ""
        } else {
            " (public copy only, unverified)"
        };
        println!("Previous destination node: {previous}{verification}");
    }
    println!("Networks: {}", report.networks.join(", "));
    println!("Moons: {}", report.moons.join(", "));
    println!("Global settings: {}", report.settings.join(", "));
    println!("Source running: {}", report.source_running);
    if let Some(backup) = report.backup {
        println!("Backup: {}", backup.display());
    }
    if report.activated {
        println!("RustTierOne is running with the imported identity.");
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    state_files::ensure_directory(path)
}

#[cfg(test)]
mod tests;
