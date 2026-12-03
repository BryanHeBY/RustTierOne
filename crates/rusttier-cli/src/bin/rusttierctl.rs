//! Starts the management CLI under its former executable name for existing scripts.

fn main() -> std::process::ExitCode {
    rusttier_cli::run_from(std::env::args_os())
}
