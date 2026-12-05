//! Parse offline import options and delegate to the installed daemon executable.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand};

/// A supported source of imported state.
#[derive(Subcommand)]
pub enum Migration {
    /// Import identity, saved memberships, network policies, and Moons from ZeroTier One.
    Zerotier(ImportOptions),
}

/// Options shared by the public CLI and the offline importer.
#[derive(Args)]
pub struct ImportOptions {
    /// ZeroTier source directory. Defaults to ZEROTIER_HOME or the platform's ZeroTier directory.
    #[arg(long)]
    pub from: Option<PathBuf>,
    /// Preview the import without writing to the target.
    #[arg(long, conflicts_with = "activate")]
    pub dry_run: bool,
    /// Back up and replace a different existing identity at the destination.
    #[arg(long)]
    pub replace_identity: bool,
    /// Stop ZeroTier and switch to the installed Windows service.
    #[arg(long)]
    pub activate: bool,
    /// Require the source identity to match the preview.
    #[arg(long, hide = true)]
    pub expected_address: Option<String>,
}

/// Arguments for the daemon's offline importer.
#[derive(Parser)]
#[command(name = "rusttier-cli migrate")]
pub struct HelperOptions {
    /// Destination state directory.
    #[arg(short = 'D', long, global = true, default_value_os_t = crate::default_state_dir())]
    pub state_dir: PathBuf,
    /// Emit the migration report as JSON.
    #[arg(long, global = true)]
    pub json: bool,
    /// Source type and import options.
    #[command(subcommand)]
    pub migration: Migration,
}

pub(super) async fn run(mode: Migration, home: &Path, json: bool) -> io::Result<ExitCode> {
    let Migration::Zerotier(options) = mode;
    let mut args = vec![
        OsString::from("migrate"),
        OsString::from("zerotier"),
        OsString::from("--state-dir"),
        home.as_os_str().to_owned(),
    ];
    if let Some(source) = options.from {
        args.extend([OsString::from("--from"), source.into_os_string()]);
    }
    if let Some(address) = options.expected_address {
        args.extend([OsString::from("--expected-address"), address.into()]);
    }
    for flag in [
        options.dry_run.then_some("--dry-run"),
        options.replace_identity.then_some("--replace-identity"),
        options.activate.then_some("--activate"),
        json.then_some("--json"),
    ]
    .into_iter()
    .flatten()
    {
        args.push(flag.into());
    }
    tokio::task::spawn_blocking(move || {
        let helper = rusttier_management_client::migration::helper_executable()?;
        let status = Command::new(helper).args(args).status()?;
        Ok(
            match status.code().and_then(|code| u8::try_from(code).ok()) {
                Some(code) => ExitCode::from(code),
                None => ExitCode::FAILURE,
            },
        )
    })
    .await
    .map_err(io::Error::other)?
}
