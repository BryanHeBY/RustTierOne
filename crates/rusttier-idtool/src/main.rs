use std::process::ExitCode;

fn main() -> ExitCode {
    rusttier_idtool::run_from(std::env::args_os())
}
