//! Select UDP ports and decide when an offline automatic secondary port should be retried.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::Instant;

use super::RelaySettings;

const SECONDARY_OFFLINE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortOptions {
    pub secondary: Option<u16>,
    pub mapped: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportOptions {
    pub ports: PortOptions,
    pub relay: RelaySettings,
    pub bonding_enabled: bool,
}

impl TransportOptions {
    pub fn with_bonding(mut self, enabled: bool) -> Self {
        self.bonding_enabled = enabled;
        if enabled {
            self.relay.allowed = false;
            self.relay.forced = false;
        }
        self
    }

    pub(super) fn automatic_secondary(self) -> bool {
        !self.relay.forced && self.ports.secondary == Some(0)
    }
}

pub(super) struct SecondaryRecovery {
    next_attempt: Instant,
    was_online: bool,
}

impl SecondaryRecovery {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_attempt: now + SECONDARY_OFFLINE_TIMEOUT,
            was_online: false,
        }
    }

    pub(super) fn poll(&mut self, now: Instant, online: bool, resumed: bool) -> bool {
        // The core may have expired its root paths before the interface poll notices
        // the pause. Peers can still be using the secondary port from before it.
        let was_online = std::mem::replace(&mut self.was_online, online);
        if online || (resumed && was_online) {
            self.defer(now);
        } else if resumed {
            self.next_attempt = now;
        }
        now >= self.next_attempt
    }

    pub(super) fn defer(&mut self, now: Instant) {
        self.next_attempt = now + SECONDARY_OFFLINE_TIMEOUT;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ports {
    pub(super) primary: u16,
    pub(super) secondary: Option<u16>,
    pub(super) mapped: Option<u16>,
}

impl Ports {
    pub(super) fn select(primary: u16, options: PortOptions) -> io::Result<Self> {
        let primary = select_port(primary, &[options.secondary, options.mapped])?;
        Self {
            primary,
            secondary: None,
            mapped: None,
        }
        .reconfigure(options)
    }

    pub(super) fn reconfigure(self, options: PortOptions) -> io::Result<Self> {
        let primary = self.primary;
        let secondary = options
            .secondary
            .map(|port| select_auxiliary(port, self.secondary, &[Some(primary), options.mapped]))
            .transpose()?;
        let mapped = options
            .mapped
            .map(|port| select_auxiliary(port, self.mapped, &[Some(primary), secondary]))
            .transpose()?;
        Ok(Self {
            primary,
            secondary,
            mapped,
        })
    }

    pub(super) fn reallocate_secondary(self) -> io::Result<Self> {
        let secondary = select_port(0, &[Some(self.primary), self.secondary, self.mapped])?;
        Ok(Self {
            secondary: Some(secondary),
            ..self
        })
    }

    pub(super) fn active(self, forced: bool) -> Self {
        if forced {
            Self {
                secondary: None,
                mapped: None,
                ..self
            }
        } else {
            self
        }
    }

    pub(super) fn all(self) -> impl Iterator<Item = u16> {
        [Some(self.primary), self.secondary, self.mapped]
            .into_iter()
            .flatten()
    }
}

fn select_auxiliary(
    configured: u16,
    current: Option<u16>,
    excluded: &[Option<u16>],
) -> io::Result<u16> {
    if configured == 0
        && let Some(port) = current
        && !excluded.contains(&Some(port))
    {
        return Ok(port);
    }
    select_port(configured, excluded)
}

fn select_port(configured: u16, excluded: &[Option<u16>]) -> io::Result<u16> {
    if configured != 0 {
        return Ok(configured);
    }
    for _ in 0..16 {
        let port = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
            .local_addr()?
            .port();
        if !excluded.contains(&Some(port)) {
            return Ok(port);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "could not allocate a distinct UDP port",
    ))
}

#[cfg(test)]
mod tests {
    use super::super::INTERFACE_POLL_INTERVAL;
    use super::*;

    #[test]
    fn secondary_retry_waits_two_minutes_after_online_or_a_replacement_attempt() {
        let start = Instant::now();
        let mut recovery = SecondaryRecovery::new(start);
        let mut elapsed = Duration::ZERO;
        while elapsed < SECONDARY_OFFLINE_TIMEOUT {
            assert!(!recovery.poll(start + elapsed, false, false));
            elapsed += INTERFACE_POLL_INTERVAL;
        }
        assert!(recovery.poll(start + elapsed, false, false));
        recovery.defer(start + elapsed);
        elapsed += INTERFACE_POLL_INTERVAL;
        assert!(!recovery.poll(start + elapsed, false, false));
        elapsed += INTERFACE_POLL_INTERVAL;
        assert!(!recovery.poll(start + elapsed, true, false));
        assert_eq!(
            recovery.next_attempt,
            start + elapsed + SECONDARY_OFFLINE_TIMEOUT
        );
    }

    #[test]
    fn offline_resume_stays_due_until_a_socket_can_be_replaced() {
        let start = Instant::now();
        let mut recovery = SecondaryRecovery::new(start);
        assert!(recovery.poll(start + INTERFACE_POLL_INTERVAL, false, true));
        let next_poll = start + INTERFACE_POLL_INTERVAL * 2;
        assert!(recovery.poll(next_poll, false, false));
        assert!(!recovery.poll(next_poll, true, false));
    }

    #[test]
    fn resume_preserves_the_secondary_port_of_a_previously_online_node() {
        let start = Instant::now();
        let mut recovery = SecondaryRecovery::new(start);
        assert!(!recovery.poll(start, true, false));

        let resume = start + INTERFACE_POLL_INTERVAL;
        assert!(!recovery.poll(resume, false, true));
        assert!(!recovery.poll(resume + INTERFACE_POLL_INTERVAL, false, false));
        assert!(recovery.poll(resume + SECONDARY_OFFLINE_TIMEOUT, false, false));
    }

    #[test]
    fn fixed_disabled_and_relay_only_ports_do_not_rotate() {
        let mut options = TransportOptions::default();
        assert!(!options.automatic_secondary());
        options.ports.secondary = Some(9994);
        assert!(!options.automatic_secondary());
        options.ports.secondary = Some(0);
        assert!(options.automatic_secondary());
        options.relay.forced = true;
        assert!(!options.automatic_secondary());
    }
}
