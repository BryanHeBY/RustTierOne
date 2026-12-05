//! Check node lifecycle events and validation at the native boundary.

use std::{io, ptr, sync::mpsc};

use rusttier_sys as ffi;

use super::{Callbacks, Error, Node, NodeOptions};
use crate::{
    DirectoryStateStore, EthernetFrame, Host, NetworkConfig, NodeEvent, PortOperation, WirePacket,
};

struct Events(mpsc::Sender<NodeEvent>);

impl Host for Events {
    fn send_wire(&mut self, _: WirePacket<'_>) -> io::Result<()> {
        Ok(())
    }

    fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

    fn configure_port(&mut self, _: PortOperation, _: NetworkConfig) -> io::Result<()> {
        Ok(())
    }

    fn on_event(&mut self, event: NodeEvent) {
        self.0.send(event).unwrap();
    }
}

#[test]
fn native_identity_collision_halts_the_node_and_notifies_the_host() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let (events, received) = mpsc::channel();
    let mut node = Node::with_host(store, Events(events), NodeOptions::default(), 1000).unwrap();
    let user = ptr::from_mut(node.callbacks.as_mut()).cast();

    let result = node.call(|raw| {
        // SAFETY: This is the live, boxed callback context on the node's owner thread.
        unsafe {
            (Callbacks::<DirectoryStateStore>::vtable()
                .eventCallback
                .unwrap())(
                raw,
                user,
                ptr::null_mut(),
                ffi::ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION,
                ptr::null(),
            );
        }
        ffi::ZT_RESULT_OK
    });
    assert!(matches!(result, Err(Error::IdentityCollision)));
    assert!(
        received
            .try_iter()
            .any(|event| event == NodeEvent::IdentityCollision)
    );
    assert!(matches!(node.background_tasks(1001), Err(Error::Halted)));
}

#[test]
fn invalid_local_endpoints_return_a_nonfatal_error() {
    let home = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(home.path()).unwrap();
    let mut node = Node::new(store, NodeOptions::default(), 1000).unwrap();
    let valid = "192.168.10.2:9993".parse().unwrap();
    let invalid = "127.0.0.1:9993".parse().unwrap();
    assert!(matches!(
        node.set_local_endpoints(&[valid, invalid]),
        Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER))
    ));
    node.set_local_endpoints(&[valid]).unwrap();
    node.set_local_endpoints(&[]).unwrap();
}
