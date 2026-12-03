//! Starts the RustTier management CLI with the process's arguments.

use std::process::ExitCode;

fn main() -> ExitCode {
    rusttier_cli::run_from(std::env::args_os())
}
