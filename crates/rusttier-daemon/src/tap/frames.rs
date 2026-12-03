//! Translate Ethernet headers at the boundary between TAP bytes and guarded node frames.

use std::io;

use rusttier::{FrameSender, OwnedFrame, RuntimeError};

pub(super) const HEADER_LEN: usize = 14;

pub(super) fn decode_frame(bytes: &[u8]) -> Option<OwnedFrame> {
    let (header, payload) = bytes.split_first_chunk::<HEADER_LEN>()?;
    Some(OwnedFrame {
        destination: header[..6].try_into().unwrap(),
        source: header[6..12].try_into().unwrap(),
        ether_type: u16::from_be_bytes([header[12], header[13]]),
        vlan_id: 0,
        payload: payload.to_vec(),
    })
}

pub(super) async fn forward_frame(sender: &FrameSender, frame: OwnedFrame) -> io::Result<()> {
    match sender.send(frame).await {
        // The core can revoke authorization while a frame is being read from the TAP.
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result.map_err(io::Error::other),
    }
}

pub(super) fn ethernet_header(frame: &OwnedFrame) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..6].copy_from_slice(&frame.destination);
    header[6..12].copy_from_slice(&frame.source);
    header[12..].copy_from_slice(&frame.ether_type.to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethernet_framing_preserves_tagged_wire_bytes() {
        let packet = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0, 0, 9, 0x86, 0xdd, 0x60,
        ];
        let frame = decode_frame(&packet).unwrap();
        assert_eq!(frame.destination, [0, 1, 2, 3, 4, 5]);
        assert_eq!(frame.source, [6, 7, 8, 9, 10, 11]);
        assert_eq!(frame.ether_type, 0x8100);
        assert_eq!(frame.vlan_id, 0);
        assert_eq!(ethernet_header(&frame), packet[..HEADER_LEN]);
        assert_eq!(frame.payload, packet[HEADER_LEN..]);
        assert!(decode_frame(&packet[..HEADER_LEN - 1]).is_none());
    }
}
