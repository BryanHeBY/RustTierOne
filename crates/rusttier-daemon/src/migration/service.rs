//! Check for a live source and coordinate the installed service switch.

#[cfg(unix)]
use std::{error::Error, path::Path};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(super) use windows::{Switch, can_activate, has_recovery, lock, recover, source_running};

#[cfg(target_os = "linux")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    let systemd_running = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "zerotier-one.service"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    Ok(systemd_running || crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(target_os = "android")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    Ok(crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(target_os = "macos")]
pub(super) fn source_running(source: &Path) -> Result<bool, Box<dyn Error>> {
    let running = std::process::Command::new("/bin/launchctl")
        .args(["print", "system/com.zerotier.one"])
        .output()
        .is_ok_and(|result| {
            result.status.success()
                && String::from_utf8_lossy(&result.stdout)
                    .lines()
                    .any(|line| line.trim() == "state = running")
        });
    Ok(running || crate::lifecycle::migration_source_in_use(source)?)
}

#[cfg(unix)]
pub(super) fn can_activate() -> Result<bool, Box<dyn Error>> {
    Ok(false)
}

#[cfg(unix)]
pub(super) struct Switch;

#[cfg(unix)]
pub(super) fn has_recovery(_home: &Path) -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
pub(super) struct Lock;

#[cfg(unix)]
pub(super) fn lock(_home: &Path) -> std::io::Result<Lock> {
    Ok(Lock)
}

#[cfg(unix)]
pub(super) fn recover(_home: &Path) -> Result<(), Box<dyn Error>> {
    Ok(())
}

#[cfg(unix)]
impl Switch {
    pub fn begin(
        _activate: bool,
        _home: &Path,
        _backup: Option<&Path>,
    ) -> Result<Self, Box<dyn Error>> {
        Ok(Self)
    }

    pub fn activate(&self, _destination: &Path, _address: &str) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    pub fn stop_destination(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    pub fn restore(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    pub fn commit(&self) -> Result<(), Box<dyn Error>> {
        Ok(())
    }
}

#[cfg(any(windows, test))]
mod readiness {
    use std::error::Error;
    use std::future::Future;
    use std::io;
    use std::time::Duration;

    pub(super) const VERIFY_DEADLINE: Duration = Duration::from_secs(6);
    pub(super) const VERIFY_RETRY_DELAY: Duration = Duration::from_millis(250);
    pub(super) const VERIFY_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);

    pub(super) fn stage_error(stage: &str, error: impl std::fmt::Display) -> io::Error {
        io::Error::other(format!("{stage}: {error}"))
    }

    pub(super) async fn wait_for_identity<F, Fut>(
        expected_address: &str,
        total_wait: Duration,
        retry_delay: Duration,
        attempt_timeout: Duration,
        mut probe: F,
    ) -> Result<(), Box<dyn Error>>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<Option<String>, Box<dyn Error>>>,
    {
        let deadline = tokio::time::Instant::now() + total_wait;
        let mut last_reason = None;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let timeout = match last_reason {
                None if remaining.is_zero() => attempt_timeout,
                Some(reason) if remaining.is_zero() => {
                    return Err(stage_error(
                        "wait for the destination management interface",
                        reason,
                    )
                    .into());
                }
                _ => attempt_timeout.min(remaining),
            };
            let reason = match tokio::time::timeout(timeout, probe()).await {
                Ok(Ok(Some(actual))) if actual == expected_address => return Ok(()),
                Ok(Ok(_)) => {
                    return Err(
                        "verify the imported identity: the RustTierOne service returned a different node identity"
                            .into(),
                    );
                }
                Ok(Err(error)) => error.to_string(),
                Err(error) => error.to_string(),
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(
                    stage_error("wait for the destination management interface", reason).into(),
                );
            }
            last_reason = Some(reason);
            tokio::time::sleep(retry_delay.min(remaining)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use super::readiness::{
        VERIFY_ATTEMPT_TIMEOUT, VERIFY_DEADLINE, VERIFY_RETRY_DELAY, wait_for_identity,
    };

    #[tokio::test(start_paused = true)]
    async fn readiness_wait_survives_fast_failures_across_monotonic_deadline() {
        let start = tokio::time::Instant::now();
        let mut attempts = 0;
        wait_for_identity(
            "0123456789",
            VERIFY_DEADLINE,
            VERIFY_RETRY_DELAY,
            VERIFY_ATTEMPT_TIMEOUT,
            || {
                attempts += 1;
                let ready = attempts == 13;
                async move {
                    if ready {
                        Ok(Some("0123456789".to_owned()))
                    } else {
                        Err(io::Error::new(io::ErrorKind::NotFound, "missing credentials").into())
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(attempts, 13);
        assert_eq!(start.elapsed(), VERIFY_RETRY_DELAY * 12);
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_wait_fails_immediately_on_identity_mismatch() {
        let start = tokio::time::Instant::now();
        let mut attempts = 0;
        let error = wait_for_identity(
            "0123456789",
            VERIFY_DEADLINE,
            VERIFY_RETRY_DELAY,
            VERIFY_ATTEMPT_TIMEOUT,
            || {
                attempts += 1;
                async move { Ok(Some("9876543210".to_owned())) }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(error.to_string().contains("different node identity"));
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_wait_stops_at_deadline_and_reports_last_reason() {
        let start = tokio::time::Instant::now();
        let error = wait_for_identity(
            "0123456789",
            VERIFY_DEADLINE,
            VERIFY_RETRY_DELAY,
            VERIFY_ATTEMPT_TIMEOUT,
            || async {
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "port closed").into())
            },
        )
        .await
        .unwrap_err();
        assert_eq!(start.elapsed(), VERIFY_DEADLINE);
        let text = error.to_string();
        assert!(text.contains("wait for the destination management interface"));
        assert!(text.contains("port closed"));

        let timeout_start = tokio::time::Instant::now();
        let timeout_error = wait_for_identity(
            "0123456789",
            Duration::from_millis(600),
            VERIFY_RETRY_DELAY,
            VERIFY_ATTEMPT_TIMEOUT,
            || async { std::future::pending().await },
        )
        .await
        .unwrap_err();
        assert_eq!(timeout_start.elapsed(), Duration::from_millis(600));
        assert!(
            timeout_error
                .to_string()
                .contains("wait for the destination management interface")
        );
    }
}
