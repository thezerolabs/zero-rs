//! Deadlines. The carrier reads no clock: every call that drives it says
//! what time it is, and `next_timeout` says when it wants the next one.

use zr_gateway::{Connection, Dispatch};
use zr_http::HttpHandler;

use super::{H2Carrier, Phase, Recv, Turn};
use crate::frame::error;

impl<H: HttpHandler> H2Carrier<H> {
    /// Lets the handler act on its own timer, if that is due.
    pub(super) fn tick(&mut self, gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Done {
            return;
        }
        if self.handler.next_timeout().is_some_and(|at| at <= self.now) {
            let mut outs = std::mem::take(&mut self.scratch);
            self.handler.tick(self.now, gateway, &mut outs);
            self.apply(&mut outs, gateway);
            self.scratch = outs;
        }
    }

    /// Acts on every deadline of the carrier's own that has passed.
    pub(super) fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Done {
            return;
        }
        let now = self.now;
        if self.stall.is_some_and(|at| at <= now) {
            // The connection has taken nothing for too long. What is queued
            // will not reach the client, a GOAWAY included.
            self.give_up(conn, gateway, b"write timed out");
            return;
        }
        if !self.reading() {
            return;
        }
        if self.handshake_deadline.is_some_and(|at| at <= now) {
            self.connection_error(error::SETTINGS_TIMEOUT, "handshake timed out", gateway);
            return;
        }
        if self
            .block
            .as_ref()
            .is_some_and(|block| block.deadline <= now)
        {
            // Nothing else can be read until the block is whole, so this is
            // not something one stream can be reset for.
            self.connection_error(error::ENHANCE_YOUR_CALM, "header block timed out", gateway);
            return;
        }
        if self.idle_deadline.is_some_and(|at| at <= now) {
            self.idle_deadline = None;
            if self.streams.is_empty() {
                self.begin_shutdown();
            }
        }
        if self.scan_at.is_some_and(|at| at <= now) {
            self.scan(gateway);
        }
    }

    /// Looks at every stream for a deadline that has passed.
    fn scan(&mut self, gateway: &mut dyn Dispatch) {
        let now = self.now;
        let due: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.deadline.is_some_and(|at| at <= now))
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            self.timed_out(id, gateway);
        }
        self.scan_at = self
            .streams
            .values()
            .filter_map(|stream| stream.deadline)
            .min();
    }

    /// A stream has waited for the client for as long as it may.
    fn timed_out(&mut self, id: u32, gateway: &mut dyn Dispatch) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.recv == Recv::Body {
            // The rest of the request did not come. The answer says so, and
            // gets a wait of its own.
            stream.deadline = None;
            self.reject(id, 408, "request timed out", gateway);
        } else if stream.turn == Turn::Ready {
            // It waits for a turn to send, behind output that the
            // connection has not taken. That wait has its own limit.
            self.progress(id);
        } else {
            // The client has left no room for the response for too long.
            self.reset_stream(id, error::CANCEL, gateway);
        }
    }

    /// Starts the wait for the client on a stream afresh, because the stream
    /// has just moved, or ends the wait if the stream is not waiting for the
    /// client any more.
    pub(super) fn progress(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.waiting() {
            let deadline = self.now.saturating_add(self.config.stream_timeout);
            stream.deadline = Some(deadline);
            self.scan_at = Some(self.scan_at.map_or(deadline, |at| at.min(deadline)));
        } else {
            stream.deadline = None;
        }
    }

    /// Starts the wait for the client on a stream if the stream has begun to
    /// wait, and leaves a wait that is already running as it is.
    pub(super) fn watch(&mut self, id: u32) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if stream.deadline.is_none() || !stream.waiting() {
            self.progress(id);
        }
    }
}
