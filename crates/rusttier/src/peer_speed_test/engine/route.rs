//! Distinguish ordinary peer traffic from a single authenticated physical Moon path.

#[cfg(feature = "moon-endpoints")]
use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

#[derive(Clone, Copy)]
pub(crate) enum Route {
    Peer,
    #[cfg(feature = "moon-endpoints")]
    Moon {
        endpoint: ResolvedMoonEndpoint,
        socket: Option<i64>,
    },
    #[cfg(feature = "moon-endpoints")]
    DirectReply(DirectUserMessagePath),
}

impl Route {
    #[cfg(feature = "moon-endpoints")]
    pub(super) fn moon(endpoint: ResolvedMoonEndpoint) -> Self {
        Self::Moon {
            endpoint,
            socket: endpoint.local_socket(),
        }
    }

    pub(super) fn diagnostic_socket(self) -> Option<i64> {
        match self {
            #[cfg(feature = "moon-endpoints")]
            Self::Moon { socket, .. } => socket,
            #[cfg(feature = "moon-endpoints")]
            Self::DirectReply(path) => Some(path.socket),
            _ => None,
        }
    }

    pub(super) fn is_moon(self) -> bool {
        #[cfg(feature = "moon-endpoints")]
        {
            matches!(self, Self::Moon { .. })
        }
        #[cfg(not(feature = "moon-endpoints"))]
        {
            false
        }
    }

    pub(super) fn is_direct_udp(self) -> bool {
        #[cfg(feature = "moon-endpoints")]
        if matches!(self, Self::Moon { .. } | Self::DirectReply(_)) {
            return !self.is_moon_tcp();
        }
        false
    }

    pub(super) fn is_moon_tcp(self) -> bool {
        match self {
            #[cfg(feature = "moon-endpoints")]
            Self::Moon { endpoint, .. } => endpoint.stream_socket().is_some(),
            #[cfg(feature = "moon-endpoints")]
            Self::DirectReply(path) => path.socket >= crate::moon_tcp::FIRST_STREAM_SOCKET,
            _ => false,
        }
    }

    pub(super) fn accepts(self, source: Self) -> bool {
        match (self, source) {
            (Self::Peer, Self::Peer) => true,
            #[cfg(feature = "moon-endpoints")]
            (Self::DirectReply(expected), Self::DirectReply(received)) => expected == received,
            #[cfg(feature = "moon-endpoints")]
            (Self::Moon { endpoint, socket }, Self::DirectReply(received)) => {
                crate::moon_diagnostic::same_moon_address(endpoint.address, received.remote)
                    && socket.is_none_or(|id| id == received.socket)
                    && received.socket >= 0
                    && (received.socket >= crate::moon_tcp::FIRST_STREAM_SOCKET)
                        == endpoint.stream_socket().is_some()
            }
            #[cfg(feature = "moon-endpoints")]
            _ => false,
        }
    }

    #[cfg(feature = "moon-endpoints")]
    pub(super) fn bind(&mut self, source: Self) {
        if let (Self::Moon { socket, .. }, Self::DirectReply(path)) = (self, source) {
            *socket = Some(path.socket);
        }
    }
}
