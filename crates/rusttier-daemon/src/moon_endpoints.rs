//! Resolve locally configured Moon root endpoints and apply them to the running node.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use rusttier::{MoonEndpoint, MoonTransport, NodeHandle, ResolvedMoonEndpoint};
use tokio::sync::watch;

const DNS_REFRESH: Duration = Duration::from_secs(15);
const MAX_ENDPOINTS: usize = 32;
const ADDRESSES_PER_FAMILY: usize = 4;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Config(Vec<(u64, u64, MoonEndpoint)>);

impl Config {
    pub(super) fn parse(
        moons: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
    ) -> io::Result<Self> {
        let mut entries = BTreeSet::new();
        for (world, roots) in moons {
            let world = id(world, 16)?;
            for (root, endpoints) in roots {
                let root = id(root, 10)?;
                for endpoint in endpoints {
                    let endpoint = endpoint.parse::<MoonEndpoint>()?;
                    if endpoint.transport() != MoonTransport::Udp {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Moon TCP endpoints require direct TCP support",
                        ));
                    }
                    entries.insert((world, root, endpoint));
                }
            }
        }
        if entries.len() > MAX_ENDPOINTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many Moon endpoints",
            ));
        }
        Ok(Self(entries.into_iter().collect()))
    }

    async fn resolve_udp(&self) -> BTreeSet<ResolvedMoonEndpoint> {
        stream::iter(self.0.clone())
            .map(|(world, root, endpoint)| async move {
                let addresses = endpoint.resolve().await.unwrap_or_default();
                let ipv4 = addresses
                    .iter()
                    .copied()
                    .filter(|address| address.is_ipv4());
                let ipv6 = addresses
                    .iter()
                    .copied()
                    .filter(|address| address.is_ipv6());
                ipv4.take(ADDRESSES_PER_FAMILY)
                    .chain(ipv6.take(ADDRESSES_PER_FAMILY))
                    .map(|address| ResolvedMoonEndpoint::udp(world, root, address))
                    .collect::<Vec<_>>()
            })
            .buffered(8)
            .flat_map(stream::iter)
            .collect()
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_and_deduplicates_multiple_udp_ports_for_one_root() {
        let endpoints = [
            "udp://192.0.2.3:9993",
            "udp://192.0.2.3:19993",
            "udp://[2001:db8::3]:9993",
            "udp://192.0.2.3:9993",
        ];
        let config = Config::parse(&BTreeMap::from([(
            "0123".into(),
            BTreeMap::from([("0000000003".into(), endpoints.map(String::from).into())]),
        )]))
        .unwrap();
        let resolved = config.resolve_udp().await;
        assert_eq!(resolved.len(), 3);
        assert!(resolved.contains(&ResolvedMoonEndpoint::udp(
            0x123,
            3,
            "192.0.2.3:19993".parse().unwrap()
        )));
    }
}

fn id(value: &str, length: usize) -> io::Result<u64> {
    if value.len() <= length
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(id) = u64::from_str_radix(value, 16)
        && id != 0
    {
        return Ok(id);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Moon world or root ID",
    ))
}

pub(super) async fn run(node: NodeHandle, mut config: watch::Receiver<Config>) {
    let mut current = BTreeSet::new();
    loop {
        let desired = config.borrow_and_update().clone();
        let next = tokio::select! {
            resolved = desired.resolve_udp() => resolved,
            update = config.changed() => {
                if update.is_err() { return; }
                continue;
            }
        };
        if next != current {
            if node
                .replace_moon_endpoints(next.iter().copied().collect())
                .await
                .is_err()
            {
                return;
            }
            for endpoint in next.difference(&current).copied() {
                if node.probe_moon_endpoint(endpoint).await.is_err() {
                    return;
                }
            }
            current = next;
        }
        tokio::select! {
            _ = tokio::time::sleep(DNS_REFRESH), if !desired.0.is_empty() => {},
            update = config.changed() => {
                if update.is_err() { return; }
            }
        }
    }
}
