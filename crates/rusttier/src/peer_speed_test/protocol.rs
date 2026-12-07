//! Encode the bounded test protocol carried by authenticated native user messages.

use std::time::Duration;

use super::{PeerSpeedTestDirection, PeerSpeedTestOptions};

pub(crate) const TYPE_ID: u64 = 0x5254_5350_4545_44d1;
const VERSION: u8 = 2;
const HEADER: usize = 18;
pub(super) const PAYLOAD_BYTES: usize = 1024;
pub(crate) const MAX_MESSAGE: usize = HEADER + 4 + PAYLOAD_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Key {
    pub session: u64,
    pub network: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct TrainReport {
    pub sent: u32,
    pub elapsed_us: u32,
}

impl TrainReport {
    pub fn valid(self, options: PeerSpeedTestOptions) -> bool {
        let Self { sent, elapsed_us } = self;
        (options.is_unpaced() || sent <= options.packet_limit())
            && (sent == 0) == (elapsed_us == 0)
            && u64::from(elapsed_us) <= u64::from(options.duration_ms) * 1_000
            && (options.is_unpaced()
                || u64::from(sent) * PAYLOAD_BYTES as u64 * 1_000_000
                    <= u64::from(options.max_bytes_per_second) * u64::from(elapsed_us))
    }

    pub fn duration(self) -> Duration {
        Duration::from_micros(u64::from(self.elapsed_us))
    }
}

// Additive tags are ignored by legacy v2 decoders. No suite/order appears on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Ping = 1,
    Download = 2,
    Upload = 3,
}

impl Operation {
    fn decode(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Ping),
            2 => Some(Self::Download),
            3 => Some(Self::Upload),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Message {
    Open(PeerSpeedTestOptions),
    Challenge(u64),
    Confirm(u64),
    Ready,
    Upload(u32),
    UploadDone(TrainReport),
    UploadReport(u32),
    StartDownload,
    Download(u32),
    DownloadDone(TrainReport),
    Complete,
    Cancel,
    CapabilityQuery,
    CapabilityReply { moon_endpoint: bool },
    // Optional v2 extension; legacy decoders ignore these tags without affecting a test.
    LatencyProbe(u64),
    LatencyReply(u64),
    OpenReversed(PeerSpeedTestOptions),
    ChallengeReversed(u64),
    StartUpload,
    ReadyUpload,
    PrepProbe(u64),
    PrepReply(u64),
    OpenOperation(Operation, PeerSpeedTestOptions),
    ChallengeOperation(Operation, u64),
    // Additive negotiation: legacy v2 peers ignore these tags.
    OpenSuiteV1(PeerSpeedTestOptions, u32),
    ChallengeSuiteV1(u64),
    // V2 explicitly negotiates bounded TCP bulk credit. ACKs are transport
    // flow control only, never the final upload measurement.
    OpenSuiteV2(PeerSpeedTestOptions, u32),
    ChallengeSuiteV2(u64),
    DownloadCredit(u32),
    UploadCredit(u32),
    // A credit-capable, independently authenticated, single-direction TCP operation.
    OpenTcpOperation(Operation, PeerSpeedTestOptions),
    ChallengeTcpOperation(Operation, u64),
}

impl Message {
    pub fn encode(self, key: Key, pattern: &[u8; PAYLOAD_BYTES]) -> Vec<u8> {
        let (tag, len) = match self {
            Self::Open(_) => (1, 12),
            Self::Challenge(_) => (2, 8),
            Self::Confirm(_) => (3, 8),
            Self::Ready => (4, 0),
            Self::Upload(_) => (5, 4 + PAYLOAD_BYTES),
            Self::UploadDone(_) => (6, 8),
            Self::UploadReport(_) => (7, 4),
            Self::StartDownload => (8, 0),
            Self::Download(_) => (9, 4 + PAYLOAD_BYTES),
            Self::DownloadDone(_) => (10, 8),
            Self::Complete => (11, 0),
            Self::Cancel => (12, 0),
            Self::CapabilityQuery => (13, 1),
            Self::CapabilityReply { .. } => (14, 1),
            Self::LatencyProbe(_) => (15, 8),
            Self::LatencyReply(_) => (16, 8),
            Self::OpenReversed(_) => (17, 12),
            Self::ChallengeReversed(_) => (18, 8),
            Self::StartUpload => (19, 0),
            Self::ReadyUpload => (20, 0),
            Self::PrepProbe(_) => (21, 8),
            Self::PrepReply(_) => (22, 8),
            Self::OpenOperation(..) => (23, 13),
            Self::ChallengeOperation(..) => (24, 9),
            Self::OpenSuiteV1(..) => (25, 16),
            Self::ChallengeSuiteV1(_) => (26, 8),
            Self::OpenSuiteV2(..) => (27, 16),
            Self::ChallengeSuiteV2(_) => (28, 8),
            Self::DownloadCredit(_) => (29, 4),
            Self::UploadCredit(_) => (30, 4),
            Self::OpenTcpOperation(..) => (31, 13),
            Self::ChallengeTcpOperation(..) => (32, 9),
        };
        let mut output = Vec::with_capacity(HEADER + len);
        output.extend([VERSION, tag]);
        output.extend(key.session.to_be_bytes());
        output.extend(key.network.to_be_bytes());
        match self {
            Self::ChallengeOperation(operation, nonce)
            | Self::ChallengeTcpOperation(operation, nonce) => {
                output.extend(nonce.to_be_bytes());
                output.push(operation as u8);
            }
            Self::Open(options)
            | Self::OpenReversed(options)
            | Self::OpenSuiteV1(options, _)
            | Self::OpenSuiteV2(options, _)
            | Self::OpenOperation(_, options)
            | Self::OpenTcpOperation(_, options) => {
                output.extend(options.duration_ms.to_be_bytes());
                output.extend(options.max_bytes_per_second.to_be_bytes());
                output.extend(options.max_bytes_per_direction.to_be_bytes());
                if let Self::OpenOperation(operation, _) | Self::OpenTcpOperation(operation, _) =
                    self
                {
                    output.push(operation as u8);
                } else if let Self::OpenSuiteV1(_, id) | Self::OpenSuiteV2(_, id) = self {
                    output.extend(id.to_be_bytes());
                }
            }
            Self::Challenge(nonce)
            | Self::Confirm(nonce)
            | Self::LatencyProbe(nonce)
            | Self::ChallengeReversed(nonce)
            | Self::ChallengeSuiteV1(nonce)
            | Self::ChallengeSuiteV2(nonce)
            | Self::PrepProbe(nonce)
            | Self::PrepReply(nonce)
            | Self::LatencyReply(nonce) => output.extend(nonce.to_be_bytes()),
            Self::Upload(sequence) | Self::Download(sequence) => {
                output.extend(sequence.to_be_bytes());
                output.extend(pattern);
            }
            Self::UploadDone(report) | Self::DownloadDone(report) => {
                output.extend(report.sent.to_be_bytes());
                output.extend(report.elapsed_us.to_be_bytes());
            }
            Self::UploadReport(count) | Self::UploadCredit(count) | Self::DownloadCredit(count) => {
                output.extend(count.to_be_bytes())
            }
            Self::CapabilityQuery => output.push(0),
            Self::CapabilityReply { moon_endpoint } => output.push(u8::from(moon_endpoint)),
            Self::Ready
            | Self::StartDownload
            | Self::StartUpload
            | Self::ReadyUpload
            | Self::Complete
            | Self::Cancel => {}
        }
        output
    }

    pub fn decode(payload: &[u8]) -> Option<(Key, Self)> {
        if payload.len() < HEADER || payload[0] != VERSION {
            return None;
        }
        let session = u64::from_be_bytes(payload[2..10].try_into().ok()?);
        let network = u64::from_be_bytes(payload[10..18].try_into().ok()?);
        if session == 0 || network == 0 {
            return None;
        }
        let key = Key { session, network };
        let tail = &payload[HEADER..];
        let read_count = || Some(u32::from_be_bytes(tail.get(..4)?.try_into().ok()?));
        let read_report = || {
            Some(TrainReport {
                sent: read_count()?,
                elapsed_us: u32::from_be_bytes(tail.get(4..8)?.try_into().ok()?),
            })
        };
        let message = match (payload[1], tail.len()) {
            (1 | 17, 12) | (23 | 31, 13) | (25 | 27, 16) => {
                let options = PeerSpeedTestOptions {
                    duration_ms: read_count()?,
                    max_bytes_per_second: u32::from_be_bytes(tail[4..8].try_into().ok()?),
                    max_bytes_per_direction: u32::from_be_bytes(tail[8..12].try_into().ok()?),
                };
                let options = if matches!(payload[1], 23 | 25 | 27 | 31) {
                    options.validate_measurement()
                } else {
                    options.validate()
                }
                .ok()?;
                match payload[1] {
                    17 => Self::OpenReversed(options),
                    23 => Self::OpenOperation(Operation::decode(tail[12])?, options),
                    31 => Self::OpenTcpOperation(Operation::decode(tail[12])?, options),
                    25 | 27 => {
                        let id = u32::from_be_bytes(tail[12..].try_into().ok()?);
                        if id == 0 {
                            return None;
                        }
                        if payload[1] == 27 {
                            Self::OpenSuiteV2(options, id)
                        } else {
                            Self::OpenSuiteV1(options, id)
                        }
                    }
                    _ => Self::Open(options),
                }
            }
            (2, 8) => Self::Challenge(u64::from_be_bytes(tail.try_into().ok()?)),
            (3, 8) => Self::Confirm(u64::from_be_bytes(tail.try_into().ok()?)),
            (4, 0) => Self::Ready,
            (5, len) if len == 4 + PAYLOAD_BYTES => Self::Upload(read_count()?),
            (6, 8) => Self::UploadDone(read_report()?),
            (7, 4) => Self::UploadReport(read_count()?),
            (8, 0) => Self::StartDownload,
            (9, len) if len == 4 + PAYLOAD_BYTES => Self::Download(read_count()?),
            (10, 8) => Self::DownloadDone(read_report()?),
            (11, 0) => Self::Complete,
            (12, 0) => Self::Cancel,
            (13, 1) if tail[0] == 0 => Self::CapabilityQuery,
            (14, 1) => Self::CapabilityReply {
                moon_endpoint: tail[0] & 1 == 1,
            },
            (18, 8) => Self::ChallengeReversed(u64::from_be_bytes(tail.try_into().ok()?)),
            (24, 9) => Self::ChallengeOperation(
                Operation::decode(tail[8])?,
                u64::from_be_bytes(tail[..8].try_into().ok()?),
            ),
            (32, 9) => Self::ChallengeTcpOperation(
                Operation::decode(tail[8])?,
                u64::from_be_bytes(tail[..8].try_into().ok()?),
            ),
            (26, 8) => Self::ChallengeSuiteV1(u64::from_be_bytes(tail.try_into().ok()?)),
            (28, 8) => Self::ChallengeSuiteV2(u64::from_be_bytes(tail.try_into().ok()?)),
            (29, 4) => Self::DownloadCredit(read_count()?),
            (30, 4) => Self::UploadCredit(read_count()?),
            (19, 0) => Self::StartUpload,
            (20, 0) => Self::ReadyUpload,
            (15 | 16 | 21 | 22, 8) => {
                let nonce = u64::from_be_bytes(tail.try_into().ok()?);
                if nonce == 0 {
                    return None;
                }
                match payload[1] {
                    15 => Self::LatencyProbe(nonce),
                    16 => Self::LatencyReply(nonce),
                    21 => Self::PrepProbe(nonce),
                    _ => Self::PrepReply(nonce),
                }
            }
            _ => return None,
        };
        Some((key, message))
    }
}

pub(super) fn direction(report: TrainReport, received: u32) -> PeerSpeedTestDirection {
    let bytes = |count: u32| u64::from(count) * PAYLOAD_BYTES as u64;
    PeerSpeedTestDirection {
        bytes_sent: bytes(report.sent),
        bytes_received: bytes(received),
        duration: report.duration(),
    }
}
