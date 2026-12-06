//! Parse configured Moon endpoints and resolve their hostnames off the node thread.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use std::{fmt, io};

use rusttier_sys as ffi;

use crate::net;

/// Physical transport used to contact a Moon root.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MoonTransport {
    /// Standard ZeroTier datagram transport.
    Udp,
    /// A direct connection to a RustTier Moon listener.
    Tcp,
}

/// Numeric or DNS host in a configured Moon endpoint.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum MoonEndpointHost {
    /// A fixed IPv4 or IPv6 address.
    Ip(IpAddr),
    /// A DNS hostname, in ASCII or IDNA A-label form.
    Name(String),
}

/// An endpoint expressed as `udp://host:port` or `tcp://host:port`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MoonEndpoint {
    transport: MoonTransport,
    host: MoonEndpointHost,
    port: u16,
}

impl fmt::Display for MoonEndpoint {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.transport {
            MoonTransport::Udp => "udp",
            MoonTransport::Tcp => "tcp",
        };
        if let Some(address) = self.numeric_address() {
            write!(output, "{scheme}://{address}")
        } else if let MoonEndpointHost::Name(host) = &self.host {
            write!(output, "{scheme}://{host}:{}", self.port)
        } else {
            unreachable!()
        }
    }
}

impl FromStr for MoonEndpoint {
    type Err = io::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Moon endpoint");
        let (scheme, authority) = value.split_once("://").ok_or_else(invalid)?;
        let transport = match scheme {
            "udp" => MoonTransport::Udp,
            "tcp" => MoonTransport::Tcp,
            _ => return Err(invalid()),
        };
        let (host, port) = if let Ok(address) = authority.parse::<SocketAddr>() {
            if !Self::accepts_address(address) {
                return Err(invalid());
            }
            (MoonEndpointHost::Ip(address.ip()), address.port())
        } else {
            let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
            let name = host.strip_suffix('.').unwrap_or(host);
            let valid = name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                });
            if !valid {
                return Err(invalid());
            }
            let port = port.parse().map_err(|_| invalid())?;
            if port == 0 {
                return Err(invalid());
            }
            (MoonEndpointHost::Name(host.to_ascii_lowercase()), port)
        };
        Ok(Self {
            transport,
            host,
            port,
        })
    }
}

impl MoonEndpoint {
    /// Represent a numeric UDP endpoint from a standard Moon definition.
    pub fn udp(address: SocketAddr) -> Self {
        Self {
            transport: MoonTransport::Udp,
            host: MoonEndpointHost::Ip(address.ip()),
            port: address.port(),
        }
    }

    /// Return the explicit socket address when DNS is not needed.
    pub fn numeric_address(&self) -> Option<SocketAddr> {
        match self.host {
            MoonEndpointHost::Ip(ip) => Some(SocketAddr::new(ip, self.port)),
            MoonEndpointHost::Name(_) => None,
        }
    }

    /// Check whether the native core can use this physical address and port.
    pub fn accepts_address(address: SocketAddr) -> bool {
        // SAFETY: The converted socket address is live for the synchronous query.
        unsafe { ffi::ZT_RustTier_isMoonEndpointAddress(&net::to_native(address)) != 0 }
    }

    /// Filter and deduplicate resolved addresses for bounded Moon diagnostics.
    /// Return up to four usable addresses per IP family, in socket address order.
    pub fn diagnostic_addresses(
        addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Vec<SocketAddr> {
        let addresses: BTreeSet<_> = addresses
            .into_iter()
            .filter(|address| Self::accepts_address(*address))
            .collect();
        addresses
            .iter()
            .filter(|address| address.is_ipv4())
            .take(4)
            .chain(addresses.iter().filter(|address| address.is_ipv6()).take(4))
            .copied()
            .collect()
    }

    /// Return the configured physical transport.
    pub fn transport(&self) -> MoonTransport {
        self.transport
    }

    /// Borrow the original numeric address or DNS name.
    pub fn host(&self) -> &MoonEndpointHost {
        &self.host
    }

    /// Return the port carried by every address for this endpoint.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Look up the current usable IPv4 and IPv6 addresses through the host resolver.
    pub async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        match &self.host {
            MoonEndpointHost::Ip(ip) => Ok(vec![SocketAddr::new(*ip, self.port)]),
            MoonEndpointHost::Name(name) => {
                let addresses = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host((name.as_str(), self.port)),
                )
                .await??;
                Ok(addresses
                    .filter(|address| Self::accepts_address(*address))
                    .collect())
            }
        }
    }
}

/// A concrete path to an identity already trusted by a loaded Moon definition.
#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResolvedMoonEndpoint {
    /// World ID from the signed Moon definition.
    pub world: u64,
    /// Node ID of the particular root in that definition.
    pub root: u64,
    /// The current physical address and port.
    pub address: SocketAddr,
    pub(crate) socket: i64,
    preferred: bool,
}

#[cfg(feature = "moon-endpoints")]
impl ResolvedMoonEndpoint {
    /// Supply an extra UDP candidate to the native core.
    pub fn udp(world: u64, root: u64, address: SocketAddr) -> Self {
        Self {
            world,
            root,
            address,
            socket: -1,
            preferred: false,
        }
    }

    /// Bind a one-shot diagnostic to an exact host UDP socket identifier.
    ///
    /// This keeps queued traffic tied to the same socket after an underlay change.
    /// Use [Self::udp] to install ordinary Moon UDP candidates.
    pub fn udp_on_socket(world: u64, root: u64, address: SocketAddr, socket: i64) -> Option<Self> {
        (0..crate::moon_tcp::FIRST_STREAM_SOCKET)
            .contains(&socket)
            .then_some(Self {
                socket,
                ..Self::udp(world, root, address)
            })
    }

    /// Use a stream already opened and managed by the embedding transport.
    pub fn stream(world: u64, root: u64, address: SocketAddr, socket: i64) -> Option<Self> {
        (socket >= crate::moon_tcp::FIRST_STREAM_SOCKET).then_some(Self {
            world,
            root,
            address,
            socket,
            preferred: false,
        })
    }

    /// Return the host-assigned stream ID, or `None` for UDP.
    pub fn stream_socket(self) -> Option<i64> {
        (self.socket >= crate::moon_tcp::FIRST_STREAM_SOCKET).then_some(self.socket)
    }

    #[cfg(feature = "peer-speed-test")]
    pub(crate) fn local_socket(self) -> Option<i64> {
        (self.socket >= 0).then_some(self.socket)
    }

    /// Match an attached stream and use its actual peer socket address.
    ///
    /// IPv4-mapped addresses and IPv6 flow labels may differ between the caller
    /// and the transport. The root, world, stream ID, port, and scope must match.
    pub fn normalize_stream(self, attached: Self) -> Option<Self> {
        (self.stream_socket().is_some()
            && self.socket == attached.socket
            && self.world == attached.world
            && self.root == attached.root
            && crate::moon_diagnostic::same_moon_address(self.address, attached.address))
        .then_some(Self {
            address: attached.address,
            ..self
        })
    }

    /// Prefer this path while it receives authenticated direct traffic.
    ///
    /// Continue to install the other candidates so they can carry traffic if
    /// this one fails. The host must probe preferred candidates periodically.
    pub fn with_preference(self, preferred: bool) -> Self {
        Self { preferred, ..self }
    }

    pub(crate) fn native(self) -> ffi::ZT_RustTier_MoonEndpoint {
        ffi::ZT_RustTier_MoonEndpoint {
            world: self.world,
            root: self.root,
            address: net::to_native(self.address),
            socket: self.socket,
            preferred: u8::from(self.preferred),
        }
    }
}

#[cfg(all(test, feature = "moon-endpoints"))]
mod path_tests {
    use super::*;

    #[test]
    fn normalizes_equivalent_stream_addresses_to_the_attached_peer() {
        let socket = crate::moon_tcp::FIRST_STREAM_SOCKET;
        let attached =
            ResolvedMoonEndpoint::stream(1, 2, "192.0.2.10:9993".parse().unwrap(), socket).unwrap();
        let mapped =
            ResolvedMoonEndpoint::stream(1, 2, "[::ffff:192.0.2.10]:9993".parse().unwrap(), socket)
                .unwrap()
                .with_preference(true);
        assert_eq!(
            mapped.normalize_stream(attached),
            Some(attached.with_preference(true))
        );
        assert!(
            mapped
                .normalize_stream(ResolvedMoonEndpoint {
                    root: 3,
                    ..attached
                })
                .is_none()
        );

        let ipv6 = |flowinfo, scope| {
            let address =
                std::net::SocketAddrV6::new("fe80::9".parse().unwrap(), 9993, flowinfo, scope);
            ResolvedMoonEndpoint::stream(1, 2, address.into(), socket).unwrap()
        };
        assert_eq!(ipv6(17, 3).normalize_stream(ipv6(0, 3)), Some(ipv6(0, 3)));
        assert!(ipv6(17, 4).normalize_stream(ipv6(0, 3)).is_none());
    }
}
