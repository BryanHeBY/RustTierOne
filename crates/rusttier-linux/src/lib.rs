//! Linux host helpers shared by the daemon and hosts that manage their own TUN.
//!
//! Use [`ManagedAddresses`] to synchronize an interface without deleting
//! addresses installed by the host. Use [`netlink`] for individual changes.

#![warn(missing_docs)]

mod addresses;
pub mod link;
pub mod netlink;

pub use addresses::{InterfaceAddressSnapshot, ManagedAddresses, interface_addresses};
pub use ipnet::IpNet;
