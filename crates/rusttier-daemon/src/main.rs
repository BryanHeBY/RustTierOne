//! Primary entry point for the rusttier-one daemon.

fn main() -> std::process::ExitCode {
    rusttier_daemon::run_from_env()
}
