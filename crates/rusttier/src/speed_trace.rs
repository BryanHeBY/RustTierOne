//! Opt-in reason and phase logging for a diagnostic build or a single troubleshooting run.
//! Do not add endpoint addresses, network identifiers, identity keys or payload bytes.
use std::io::{self, Write};
use std::sync::OnceLock;

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        option_env!("RUSTTIER_SPEED_DIAGNOSTICS") == Some("1")
            || std::env::var_os("RUSTTIER_SPEED_DIAGNOSTICS").is_some_and(|v| v == "1")
    })
}

pub(crate) fn emit(args: std::fmt::Arguments<'_>) {
    if enabled() {
        let _ = writeln!(io::stderr().lock(), "rusttier-speed: {args}");
    }
}
