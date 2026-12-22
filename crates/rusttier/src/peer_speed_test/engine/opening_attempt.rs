//! Test-only observation from the serialized protocol state, never a retry API.

use tokio::sync::{broadcast, oneshot};

use super::{Outcome, PeerSpeedTestError, Reply, Route, Session, Stage};

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Terminal {
    FirstOpeningDetach(OpeningDetachWitness),
    NoExactDetach,
    ObservationLost,
    ConfirmingOrLater,
    ApplicationTraffic,
    CallerDropped,
    OtherResult,
}

/// Evidence about the *old* attempt. It authorizes nothing and cannot redial.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct OpeningDetachWitness {
    pub(crate) socket: i64,
    pub(crate) first_nonce: u64,
}

pub(super) struct DeferredTerminal {
    result: Terminal,
    tx: oneshot::Sender<Terminal>,
}

impl DeferredTerminal {
    pub(super) fn report(self, delivered: bool) {
        let result = if !delivered && matches!(&self.result, Terminal::FirstOpeningDetach(_)) {
            Terminal::CallerDropped
        } else {
            self.result
        };
        let _ = self.tx.send(result);
    }
}

pub(crate) struct Attempt {
    socket: i64,
    closed: broadcast::Receiver<i64>,
    terminal: oneshot::Sender<Terminal>,
    first_nonce: u64,
    left_first_opening: bool,
    application_traffic: bool,
    detach: Detach,
}

#[derive(PartialEq)]
enum Detach {
    Pending,
    Exact,
    Lost,
}

impl Attempt {
    pub(crate) fn new(
        socket: i64,
        closed: broadcast::Receiver<i64>,
        terminal: oneshot::Sender<Terminal>,
    ) -> Self {
        Self {
            socket,
            closed,
            terminal,
            first_nonce: 0,
            left_first_opening: false,
            application_traffic: false,
            detach: Detach::Pending,
        }
    }

    pub(super) fn bind(mut self, session: &Session) -> Self {
        self.first_nonce = session.key.session;
        if !matches!(session.route, Route::Moon { endpoint, socket: Some(id) }
            if id == self.socket && endpoint.stream_socket() == Some(id))
        {
            self.detach = Detach::Lost;
        }
        self
    }

    pub(super) fn enter(&mut self, stage: &Stage) {
        // Never reset this on a later Operation's Opening (Both mode).
        self.left_first_opening |= !matches!(stage, Stage::Opening);
    }

    pub(super) fn application_traffic(&mut self) {
        self.application_traffic = true;
    }

    pub(super) fn poll_detach(&mut self) {
        if self.detach != Detach::Pending || self.left_first_opening {
            return;
        }
        for _ in 0..32 {
            match self.closed.try_recv() {
                Ok(socket) if socket == self.socket => {
                    self.detach = Detach::Exact;
                    break;
                }
                Ok(_) => {}
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(_) => {
                    self.detach = Detach::Lost;
                    break;
                }
            }
        }
    }

    pub(super) fn classify(
        self,
        session: &Session,
        outcome: &Result<Outcome, PeerSpeedTestError>,
    ) -> DeferredTerminal {
        // Only a detach observed by the live Opening before expiry counts.
        // This says nothing about the caller's remaining budget or re-dial.
        let terminal = if matches!(outcome, Ok(Outcome::Dropped))
            || session.reply.as_ref().is_none_or(Reply::is_closed)
        {
            Terminal::CallerDropped
        } else if self.application_traffic {
            Terminal::ApplicationTraffic
        } else if self.left_first_opening
            || !matches!(session.stage, Stage::Opening)
            || self.first_nonce != session.key.session
        {
            Terminal::ConfirmingOrLater
        } else if !matches!(outcome, Err(PeerSpeedTestError::MeasurementUnconfirmed)) {
            Terminal::OtherResult
        } else {
            match self.detach {
                Detach::Lost => Terminal::ObservationLost,
                Detach::Pending => Terminal::NoExactDetach,
                Detach::Exact => Terminal::FirstOpeningDetach(OpeningDetachWitness {
                    socket: self.socket,
                    first_nonce: self.first_nonce,
                }),
            }
        };
        DeferredTerminal {
            result: terminal,
            tx: self.terminal,
        }
    }
}

#[cfg(test)]
mod tests;
