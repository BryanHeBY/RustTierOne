//! Start the native Windows tray in the logged-in user's desktop session.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod management;
#[cfg(windows)]
mod tray;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use clap::Parser;
    use std::path::PathBuf;

    #[derive(Parser)]
    struct Options {
        #[arg(short = 'D', long, default_value_os_t = rusttier_management_client::default_state_dir())]
        state_dir: PathBuf,
        #[arg(long, hide = true)]
        authorize: bool,
    }

    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let options = Options::try_parse()?;
        let state_dir = std::path::absolute(options.state_dir)?;
        if options.authorize {
            credential::authorize(&state_dir)?;
            return Ok(());
        }
        tray::run(state_dir)
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tray::show_error(std::ptr::null_mut(), &error.to_string());
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("rusttier-desktop-ui requires Windows");
    std::process::ExitCode::FAILURE
}
