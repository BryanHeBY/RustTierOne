//! Decides which packets belong to a dedicated consumer or a shared port mapping.
//! Nothing here authenticates a peer or grants a TUN write.

#[cfg(feature = "private-service-ports")]
use crate::private_service_ports::ServicePortPolicy;

pub(super) enum Claim {
    // The older ingress API deliberately reserves a whole dedicated address.
    Exclusive {
        service: bool,
    },
    #[cfg(feature = "private-service-ports")]
    Shared(PortClaims),
}

impl Claim {
    pub(super) fn exact() -> Self {
        Self::Exclusive { service: false }
    }

    #[cfg(feature = "private-service-ports")]
    pub(super) fn service(policy: &ServicePortPolicy) -> Self {
        let Some(ports) = policy.shared_entrance_ports() else {
            return Self::Exclusive { service: true };
        };
        let mut result = PortClaims::default();
        for (protocol, range) in ports {
            let selected = match protocol {
                6 => &mut result.tcp,
                17 => &mut result.udp,
                _ => unreachable!("ServicePortPolicy validates the transport"),
            }
            .get_or_insert_with(|| Box::new([0; PORT_WORDS]));
            for port in range {
                let port = usize::from(port);
                selected[port / 64] |= 1 << (port % 64);
            }
        }
        Self::Shared(result)
    }

    pub(super) fn can_follow(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Exclusive { service: old }, Self::Exclusive { service: new }) => !old || *new,
            #[cfg(feature = "private-service-ports")]
            (Self::Shared(_), Self::Shared(_)) => true,
            #[cfg(feature = "private-service-ports")]
            _ => false,
        }
    }

    /// Merge the retired ownership only after checking compatibility. Never
    /// turn a shared address into an exclusive one, including at withdrawal.
    pub(super) fn extend(&mut self, next: Self) {
        match (self, next) {
            (Self::Exclusive { service }, Self::Exclusive { service: next }) => *service |= next,
            #[cfg(feature = "private-service-ports")]
            (Self::Shared(current), Self::Shared(next)) => current.extend(next),
            #[cfg(feature = "private-service-ports")]
            _ => unreachable!("incompatible ingress ownership"),
        }
    }

    pub(super) fn matches(&self, _bytes: &[u8]) -> bool {
        match self {
            Self::Exclusive { .. } => true,
            #[cfg(feature = "private-service-ports")]
            Self::Shared(ports) => ports.matches(_bytes),
        }
    }
}

#[cfg(feature = "private-service-ports")]
const PORT_WORDS: usize = 1024;

#[cfg(feature = "private-service-ports")]
#[derive(Default)]
pub(super) struct PortClaims {
    // Fixed-size per protocol, even if the user repeatedly changes the rules.
    tcp: Option<Box<[u64; PORT_WORDS]>>,
    udp: Option<Box<[u64; PORT_WORDS]>>,
}

#[cfg(feature = "private-service-ports")]
impl PortClaims {
    fn extend(&mut self, next: Self) {
        for (current, next) in [(&mut self.tcp, next.tcp), (&mut self.udp, next.udp)] {
            if let Some(next) = next {
                if let Some(current) = current {
                    for (word, other) in current.iter_mut().zip(next.iter()) {
                        *word |= other;
                    }
                } else {
                    *current = Some(next);
                }
            }
        }
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        if bytes.len() < 20 || bytes[0] >> 4 != 4 {
            return false;
        }
        let ports = match bytes[9] {
            6 => &self.tcp,
            17 => &self.udp,
            _ => return false,
        };
        let Some(ports) = ports else { return false };
        let header = usize::from(bytes[0] & 15) * 4;
        if header < 20 || u16::from_be_bytes([bytes[6], bytes[7]]) & 0x1fff != 0 {
            // A noninitial fragment has no transport header. The mapping
            // only admits unfragmented packets. During the claim, a matching
            // first fragment with a readable destination port is rejected by
            // service admission and never forwarded as ordinary ingress.
            return false;
        }
        let Some(destination) = bytes.get(header + 2..header + 4) else {
            return false;
        };
        let port = usize::from(u16::from_be_bytes([destination[0], destination[1]]));
        (ports[port / 64] & (1 << (port % 64))) != 0
    }
}

#[cfg(all(test, feature = "private-service-ports"))]
#[path = "claims_tests.rs"]
mod tests;
