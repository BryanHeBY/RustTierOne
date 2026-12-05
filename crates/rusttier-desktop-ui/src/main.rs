//! Start the native Windows tray in the logged-in user's desktop session.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod management;
#[cfg(windows)]
mod migrate;
#[cfg(windows)]
mod strings;
#[cfg(windows)]
mod tray;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use clap::Parser;
    use std::path::PathBuf;
    use strings::{LanguageOption, Strings};

    #[derive(Parser)]
    struct Options {
        #[arg(short = 'D', long, default_value_os_t = rusttier_management_client::default_state_dir())]
        state_dir: PathBuf,
        /// UI language. Auto follows the Windows display language.
        #[arg(long, value_enum, ignore_case = true, default_value = "auto")]
        language: LanguageOption,
        #[arg(long, hide = true, conflicts_with = "import_from")]
        authorize: bool,
        #[arg(long, hide = true)]
        import_from: Option<PathBuf>,
    }

    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(error) if !error.use_stderr() => {
            let _ = error.print();
            return std::process::ExitCode::SUCCESS;
        }
        Err(error) => {
            let strings = Strings::for_language(LanguageOption::Auto.resolve());
            tray::show_error(
                std::ptr::null_mut(),
                &format!("{}\n\n{error}", strings.startup_failed),
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let language = options.language.resolve();
    let strings = Strings::for_language(language);
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let state_dir = std::path::absolute(options.state_dir)?;
        if options.authorize {
            credential::authorize(&state_dir)?;
            return Ok(());
        }
        if let Some(source) = options.import_from {
            return migrate::run_elevated(&state_dir, &source, strings);
        }
        tray::run(state_dir, language)
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tray::show_error(
                std::ptr::null_mut(),
                &format!("{}\n\n{error}", strings.startup_failed),
            );
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("rusttier-desktop-ui requires Windows");
    std::process::ExitCode::FAILURE
}
