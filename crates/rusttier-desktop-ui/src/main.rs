//! Start the shared RustTier desktop application and native elevation helpers.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod credential;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod desktop;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod management;
#[cfg(windows)]
mod migrate;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod platform;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod strings;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() -> std::process::ExitCode {
    use clap::Parser;
    use std::path::PathBuf;
    use strings::LanguageOption;

    #[derive(Parser)]
    #[command(version)]
    struct Options {
        #[arg(short = 'D', long, default_value_os_t = rusttier_management_client::default_state_dir())]
        state_dir: PathBuf,
        /// UI language. Auto follows the system language.
        #[arg(long, value_enum, ignore_case = true, default_value = "auto")]
        language: LanguageOption,
        /// Start in the system tray.
        #[arg(long)]
        tray: bool,
        #[cfg(target_os = "macos")]
        #[arg(long, hide = true)]
        launch_login_app: bool,
        #[cfg(windows)]
        #[arg(long, hide = true, conflicts_with = "import_from")]
        authorize: Option<String>,
        #[cfg(windows)]
        #[arg(long, hide = true)]
        import_from: Option<PathBuf>,
        #[cfg(windows)]
        #[arg(long, hide = true)]
        service_action: Option<String>,
    }

    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(error) => {
            let status = if error.use_stderr() {
                std::process::ExitCode::FAILURE
            } else {
                std::process::ExitCode::SUCCESS
            };
            let _ = error.print();
            return status;
        }
    };
    let language = options.language.resolve();
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        #[cfg(target_os = "macos")]
        if options.launch_login_app {
            return Ok(platform::autostart::launch_tray()?);
        }
        let state_dir = std::path::absolute(options.state_dir)?;
        #[cfg(windows)]
        {
            if let Some(caller) = options.authorize {
                if caller != platform::windows::current_user_sid()? {
                    return Err(strings::localized(
                        language,
                        "Authorization opened under a different Windows account. Approve from the same administrator account that runs RustTierOne.",
                        "授权程序使用了另一个 Windows 账号。请使用运行 RustTierOne 的同一管理员账号确认授权。",
                    ).into());
                }
                return credential::authorize(&state_dir);
            }
            if let Some(source) = options.import_from {
                return migrate::run_elevated(
                    &state_dir,
                    &source,
                    strings::Strings::for_language(language),
                );
            }
            if let Some(action) = options.service_action {
                use rusttier_management_client::service::{self, Operation};
                let operation = match action.as_str() {
                    "start" => Operation::Start,
                    "stop" => Operation::Stop,
                    "restart" => Operation::Restart,
                    "enable" => Operation::Enable,
                    "disable" => Operation::Disable,
                    _ => return Err("invalid service operation".into()),
                };
                return Ok(service::operate(operation).map(|_| ())?);
            }
        }
        #[cfg(windows)]
        let Some(instance) = platform::windows::Instance::acquire(options.tray)? else {
            return Ok(());
        };
        desktop::run(
            state_dir,
            language,
            options.tray,
            #[cfg(windows)]
            instance,
        )
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            #[cfg(windows)]
            platform::windows::show_error(&error.to_string());
            #[cfg(unix)]
            eprintln!("rusttier-desktop-ui: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() -> std::process::ExitCode {
    eprintln!("rusttier-desktop-ui requires a desktop operating system");
    std::process::ExitCode::FAILURE
}
