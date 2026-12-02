//! Linux host helpers shared by the daemon and hosts that manage their own TUN.

mod addresses;
pub mod netlink;

pub use addresses::{ManagedAddresses, interface_addresses};
pub use ipnet::IpNet;
