//! Compatibility entry point for scripts using the former rusttierd executable name.

fn main() -> std::process::ExitCode {
    rusttier_daemon::run_from_env()
}
