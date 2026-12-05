//! Parse configured Moon endpoints and resolve their hostnames off the node thread.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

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
    /// Check whether the native core can use this physical address and port.
    pub fn accepts_address(address: SocketAddr) -> bool {
        // SAFETY: The converted socket address is live for the synchronous query.
        unsafe { ffi::ZT_RustTier_isMoonEndpointAddress(&net::to_native(address)) != 0 }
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
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResolvedMoonEndpoint {
    /// World ID from the signed Moon definition.
    pub world: u64,
    /// Node ID of the particular root in that definition.
    pub root: u64,
    /// The current physical address and port.
    pub address: SocketAddr,
    pub(crate) socket: i64,
}

impl ResolvedMoonEndpoint {
    /// Supply an extra UDP candidate to the native core.
    pub fn udp(world: u64, root: u64, address: SocketAddr) -> Self {
        Self {
            world,
            root,
            address,
            socket: -1,
        }
    }

    /// Return the host-assigned stream ID, or `None` for UDP.
    pub fn stream_socket(self) -> Option<i64> {
        (self.socket >= crate::moon_tcp::FIRST_STREAM_SOCKET).then_some(self.socket)
    }

    pub(crate) fn native(self) -> ffi::ZT_RustTier_MoonEndpoint {
        ffi::ZT_RustTier_MoonEndpoint {
            world: self.world,
            root: self.root,
            address: net::to_native(self.address),
            socket: self.socket,
        }
    }
}
