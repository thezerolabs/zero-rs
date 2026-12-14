//! Sending: what the handler asks for is queued on its stream, and the
//! queues are turned into frames as flow control and the connection allow
//! (RFC 9113 sections 6.9 and 8.1).

use bytes::Bytes;
use zr_gateway::{Budget, Connection, Dispatch, Pace, StreamId};
use zr_hcodec::date::http_date;
use zr_http::{Headers, HttpHandler, HttpOut, HttpResponse};

use super::{Closed, H2Carrier, OUT_HIGH_WATER, PendingHead, Recv, Sending, Turn};
use crate::frame::{self, MAX_FRAME_SIZE, error};
use crate::request::{self, Kind};

/// How much written output may sit at the front of the output buffer before
/// the rest is moved down over it.
const COMPACT_AT: usize = 32 * 1024;

/// The largest output buffer kept when there is nothing in it.
const OUT_KEPT: usize = 128 * 1024;

/// What a response head says about the length of its content.
enum Length {
    /// Nothing: the response has no content, or the content has no end
    /// that is known.
    Omit,
    /// What the handler said, if it said anything that is a number.
    Keep,
    /// This many bytes.
    Set(usize),
}

/// Whether a response with this status never has content (RFC 9110
/// section 6.4.1).
fn never_has_content(status: u16) -> bool {
    (100..200).contains(&status) || status == 204 || status == 304
}

/// The status to send for the one a handler gave. A final response needs a
/// status of three digits that is not an interim one, and anything else
/// from a handler is its mistake.
fn final_status(status: u16) -> u16 {
    if (200..=999).contains(&status) {
        status
    } else {
        500
    }
}

/// Whether `budget` has no room of its own for `more` bytes, whatever a
/// budget it is a share of has. A carrier is given its connection's share
/// of the server's budget, and what is charged to a share is what its own
/// connection holds: where this is true, the connection is over its share
/// by what it holds itself, and where a charge was refused and this is
/// false, the room was short in the server's budget as a whole (DX11862).
/// The same rule decides for output and for the bytes a client sends on a
/// tunnel before the handler accepts it.
///
/// It looks at what a stream would hold, not at how fast its client takes
/// it. A response the handler gives whole is charged whole before any of it
/// can be sent, so one larger than the connection's share has no room
/// however fast the client reads, and its reset counts against the client.
/// That limit is kept: the share is the most one connection may hold, and a
/// larger response is for a handler to stream.
fn full_by_itself(budget: &Budget, more: usize) -> bool {
    budget
        .limit()
        .is_some_and(|limit| budget.used().saturating_add(more) > limit)
}

/// A number as the text of a field value.
fn decimal(number: usize) -> Bytes {
    Bytes::from(number.to_string())
}

impl<H: HttpHandler> H2Carrier<H> {
    /// How many bytes of frames wait for the connection to take them.
    pub(super) fn backlog(&self) -> usize {
        self.out.len() - self.out_pos
    }

    /// Does everything a handler asked for.
    pub(super) fn apply(&mut self, outs: &mut Vec<HttpOut>, gateway: &mut dyn Dispatch) {
        loop {
            for out in outs.drain(..) {
                self.apply_one(out, gateway);
            }
            // A tunnel that has just been accepted is given what the client
            // sent before it was, and may answer with more to do.
            let Some(id) = self.held.pop() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            if stream.sending != Sending::Tunnel || stream.held.is_empty() {
                continue;
            }
            let held = std::mem::take(&mut stream.held);
            stream.charge.shrink(stream.holds());
            self.credit_stream(id, held.len() as u32);
            self.handler
                .tunnel_data(u64::from(id), &held, gateway, outs);
        }
    }

    /// Does one thing a handler asked for.
    fn apply_one(&mut self, out: HttpOut, gateway: &mut dyn Dispatch) {
        let (HttpOut::Response { stream, .. }
        | HttpOut::Head { stream, .. }
        | HttpOut::Tunnel { stream, .. }
        | HttpOut::Data { stream, .. }
        | HttpOut::End { stream }
        | HttpOut::Reset { stream }) = &out;
        // What is said about an exchange the handler does not hold is
        // ignored: the exchange is over, or was never handed out.
        let Ok(id) = u32::try_from(*stream) else {
            return;
        };
        let Some(stream) = self.streams.get(&id).filter(|stream| stream.active) else {
            return;
        };
        let sending = stream.sending;
        let tunnel = stream.kind == Kind::Tunnel;
        match out {
            HttpOut::Response { response, .. } => {
                if sending == Sending::Nothing {
                    self.queue_response(id, response, gateway);
                } else {
                    self.handler_fault(id, false, gateway);
                }
            }
            HttpOut::Head { response, .. } => {
                if sending == Sending::Nothing {
                    self.queue_head(id, response, gateway);
                } else {
                    self.handler_fault(id, true, gateway);
                }
            }
            HttpOut::Tunnel { response, .. } => {
                // Only an extended CONNECT leaves its stream open for a
                // tunnel, and only a 2xx response opens one (RFC 9113
                // section 8.5).
                if tunnel && sending == Sending::Nothing && (200..300).contains(&response.status) {
                    self.queue_tunnel(id, response, gateway);
                } else {
                    self.handler_fault(id, true, gateway);
                }
            }
            HttpOut::Data { data, .. } => {
                if matches!(sending, Sending::Body | Sending::Tunnel) {
                    self.queue_data(id, data);
                } else {
                    self.handler_fault(id, true, gateway);
                }
            }
            HttpOut::End { .. } => {
                if matches!(sending, Sending::Body | Sending::Tunnel) {
                    self.queue_end(id);
                } else {
                    self.handler_fault(id, false, gateway);
                }
            }
            HttpOut::Reset { .. } => {
                // A stream reset before any of its response was queued
                // failed; one reset later was cut short.
                let code = if sending == Sending::Nothing {
                    error::INTERNAL_ERROR
                } else {
                    error::CANCEL
                };
                self.let_go(id);
                self.reset_stream(id, code, gateway);
            }
        }
    }

    /// Notes that the handler has ended an exchange itself, so that it is
    /// not told again that it is over.
    fn let_go(&mut self, id: u32) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.active = false;
        }
    }

    /// The handler asked for something that the state of the exchange does
    /// not allow, such as a second response. The stream is reset. If what
    /// it asked for does not end the exchange as the handler sees it
    /// (`held`), the handler is told that the exchange is over.
    fn handler_fault(&mut self, id: u32, held: bool, gateway: &mut dyn Dispatch) {
        if !held {
            self.let_go(id);
        }
        self.reset_stream(id, error::INTERNAL_ERROR, gateway);
    }

    /// The `date` field value for now.
    fn date(&mut self, gateway: &dyn Dispatch) -> Bytes {
        let second = gateway.wall().0 / 1_000_000_000;
        match &self.date {
            Some((at, value)) if *at == second => value.clone(),
            _ => {
                let value = Bytes::copy_from_slice(&http_date(second));
                self.date = Some((second, value.clone()));
                value
            }
        }
    }

    /// The fields of a response head: `:status`, the handler's fields that
    /// may be sent over HTTP/2, `content-length` as `length` says, and
    /// `date` and `alt-svc` unless the handler gave them.
    fn head_fields(
        &mut self,
        status: u16,
        headers: &Headers,
        length: Length,
        gateway: &dyn Dispatch,
    ) -> Vec<(Bytes, Bytes)> {
        let mut fields = Vec::with_capacity(headers.len() + 4);
        let digits = [
            b'0' + (status / 100 % 10) as u8,
            b'0' + (status / 10 % 10) as u8,
            b'0' + (status % 10) as u8,
        ];
        fields.push((
            Bytes::from_static(b":status"),
            Bytes::copy_from_slice(&digits),
        ));
        let mut has_date = false;
        let mut has_alt_svc = false;
        for (name, value) in headers.iter() {
            // A field that would make the response malformed is left out
            // rather than sent (section 8.2).
            if !request::sendable(name, value) {
                continue;
            }
            if &name[..] == b"content-length" {
                let kept = matches!(length, Length::Keep)
                    && !value.is_empty()
                    && value.iter().all(u8::is_ascii_digit);
                if !kept {
                    continue;
                }
            }
            has_date |= &name[..] == b"date";
            has_alt_svc |= &name[..] == b"alt-svc";
            fields.push((name.clone(), value.clone()));
        }
        if let Length::Set(length) = length {
            fields.push((Bytes::from_static(b"content-length"), decimal(length)));
        }
        if !has_date {
            fields.push((Bytes::from_static(b"date"), self.date(gateway)));
        }
        if !has_alt_svc && let Some(alt_svc) = &self.config.alt_svc {
            let value = Bytes::copy_from_slice(alt_svc.as_bytes());
            if request::sendable(b"alt-svc", &value) {
                fields.push((Bytes::from_static(b"alt-svc"), value));
            }
        }
        fields
    }

    /// Queues a whole response on a stream, which ends after it.
    pub(super) fn queue_response(
        &mut self,
        id: u32,
        response: HttpResponse,
        gateway: &dyn Dispatch,
    ) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        let status = final_status(status);
        let head_only = stream.kind == Kind::HeadOnly;
        let connected =
            matches!(stream.kind, Kind::Tunnel | Kind::Proxy) && (200..300).contains(&status);
        let length = if status == 204 || connected {
            Length::Omit
        } else if status == 304 || (head_only && body.is_empty()) {
            // What a GET would have sent is for the handler to say.
            Length::Keep
        } else {
            Length::Set(body.len())
        };
        let fields = self.head_fields(status, &headers, length, gateway);
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.head = Some(PendingHead {
            fields,
            interim: false,
        });
        if !body.is_empty() && !head_only && !never_has_content(status) {
            stream.queued += body.len();
            stream.queue.push_back(body);
        }
        stream.sending = Sending::Ended;
        stream.end = true;
        stream.active = false;
        stream.discard_input();
        self.settle(id);
        self.wake(id);
        self.watch(id);
    }

    /// Queues the head of a response whose body follows in pieces, and the
    /// first piece.
    fn queue_head(&mut self, id: u32, response: HttpResponse, gateway: &dyn Dispatch) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        let status = final_status(status);
        let bodiless = stream.kind == Kind::HeadOnly || never_has_content(status);
        let connected =
            matches!(stream.kind, Kind::Tunnel | Kind::Proxy) && (200..300).contains(&status);
        let length = if status == 204 || connected {
            Length::Omit
        } else {
            Length::Keep
        };
        let fields = self.head_fields(status, &headers, length, gateway);
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.head = Some(PendingHead {
            fields,
            interim: false,
        });
        stream.sending = Sending::Body;
        stream.bodiless = bodiless;
        stream.discard_input();
        self.settle(id);
        self.wake(id);
        self.watch(id);
        self.queue_data(id, body);
    }

    /// Queues the response that opens a tunnel. Its body, if it has one,
    /// is the first of the tunnel's bytes.
    fn queue_tunnel(&mut self, id: u32, response: HttpResponse, gateway: &dyn Dispatch) {
        let fields = self.head_fields(response.status, &response.headers, Length::Omit, gateway);
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.head = Some(PendingHead {
            fields,
            interim: false,
        });
        stream.sending = Sending::Tunnel;
        if !stream.held.is_empty() {
            self.held.push(id);
        }
        self.wake(id);
        self.watch(id);
        self.queue_data(id, response.body);
    }

    /// Queues a piece of a body or of a tunnel.
    fn queue_data(&mut self, id: u32, data: Bytes) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        // A frame without data would say nothing, and a response that may
        // not have content has none.
        if data.is_empty() || stream.bodiless {
            return;
        }
        stream.queued += data.len();
        stream.queue.push_back(data);
        if stream.queued > self.config.max_pending_output {
            self.over.push(id);
        }
        if stream.holds() > stream.charge.bytes() {
            self.uncharged.push(id);
        }
        self.wake(id);
        self.watch(id);
    }

    /// Queues the end of a body or of a tunnel.
    fn queue_end(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.sending = Sending::Ended;
        stream.end = true;
        stream.active = false;
        stream.discard_input();
        self.settle(id);
        self.wake(id);
        self.watch(id);
    }

    /// Gives back what a stream's charge covers beyond what the stream
    /// holds now. A stream that holds more than its charge covers is charged
    /// after the next attempt to send.
    fn settle(&mut self, id: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let holds = stream.holds();
        stream.charge.shrink(holds);
        if holds > stream.charge.bytes() {
            self.uncharged.push(id);
        }
    }

    /// Gives a stream a turn to send, if it has something to send and is
    /// not waiting for one already.
    pub(super) fn wake(&mut self, id: u32) {
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.turn == Turn::None
            && stream.has_output()
        {
            stream.turn = Turn::Ready;
            self.ready.push_back(id);
        }
    }

    /// Makes frames of what the streams have to send, and writes what the
    /// connection takes. Returns false if the connection failed.
    pub(super) fn send(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) -> bool {
        // The more the connection holds, the faster its client has to take
        // it: what it holds must be able to drain within the drain time.
        self.out_rate = Pace::rate_to_drain(
            self.config.min_rate,
            gateway.budget().used(),
            self.config.drain_time,
        );
        loop {
            // The streams take turns, one frame each, so that none waits
            // behind the whole of another's response.
            while self.backlog() < OUT_HIGH_WATER {
                let Some(id) = self.ready.pop_front() else {
                    break;
                };
                self.send_frame(id);
            }
            if self.backlog() == 0 || self.write_blocked {
                break;
            }
            let offered = &self.out[self.out_pos..];
            let Ok(taken) = conn.write(StreamId::SINGLE, offered) else {
                return false;
            };
            let taken = taken.min(offered.len());
            self.out_pos += taken;
            self.written += taken as u64;
            while let Some(&(end, ping)) = self.acks.front() {
                if end > self.written {
                    break;
                }
                self.acks.pop_front();
                if ping {
                    self.ping_acks -= 1;
                } else {
                    self.settings_acks -= 1;
                }
            }
            while let Some(&(end, started)) = self.done_frames.front() {
                if end > self.written {
                    break;
                }
                self.done_frames.pop_front();
                gateway.request_finished(started);
            }
            if let Some(pace) = &mut self.stall
                && !pace.expired(self.now)
            {
                // What the connection took buys the time it is worth at the
                // rate output is owed at, and nothing once the time has run
                // out.
                let grace = self.config.write_timeout;
                pace.moved(self.now, taken, self.out_rate, grace);
            }
            if self.out_pos == self.out.len() {
                self.out.clear();
                self.out_pos = 0;
            } else {
                // The connection took less than it was offered. A
                // `Writable` event says when to go on.
                self.write_blocked = true;
                if self.out_pos >= COMPACT_AT {
                    self.out.drain(..self.out_pos);
                    self.out_pos = 0;
                }
            }
        }
        if self.backlog() > 0 {
            if self.stall.is_none() {
                self.stall = Some(Pace::start(self.now, self.config.write_timeout));
            }
        } else {
            self.stall = None;
            if self.out.capacity() > OUT_KEPT {
                self.out = Vec::new();
            }
        }
        true
    }

    /// Notes that an acknowledgement has just been put in the output, so
    /// that it can be counted until the connection has taken it.
    pub(super) fn note_ack(&mut self, ping: bool) {
        self.acks
            .push_back((self.written + self.backlog() as u64, ping));
        if ping {
            self.ping_acks += 1;
        } else {
            self.settings_acks += 1;
        }
    }

    /// Looks at what is still waiting after an attempt to send it. A stream
    /// with more streamed output pending than is allowed, or that holds more
    /// than the server's budget has room for, is reset, and a client that
    /// leaves too many acknowledgements unread loses the connection. Returns
    /// true if that put anything in the output.
    ///
    /// The resets count against the limit on resets where it is the client
    /// that left the output waiting: always for output past what may wait
    /// on a stream, and for want of room when the room that is short is the
    /// connection's own (DX11861, DX11862).
    pub(super) fn enforce_output_limits(&mut self, gateway: &mut dyn Dispatch) -> bool {
        let before = self.out.len();
        while let Some(id) = self.over.pop() {
            let limit = self.config.max_pending_output;
            if self
                .streams
                .get(&id)
                .is_some_and(|stream| stream.queued > limit)
            {
                self.reset_for_client(id, error::CANCEL, gateway);
            }
        }
        while let Some(id) = self.uncharged.pop() {
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            let holds = stream.holds();
            if !stream.charge.hold(gateway.budget(), holds) {
                let more = holds.saturating_sub(stream.charge.bytes());
                self.reset_for_want_of_room(id, more, gateway);
            }
        }
        if self.ping_acks > self.config.max_queued_ping_acks
            || self.settings_acks > self.config.max_queued_settings_acks
        {
            self.connection_error(
                error::ENHANCE_YOUR_CALM,
                "too many acknowledgements left unread",
                gateway,
            );
        }
        self.out.len() != before
    }

    /// Resets a stream whose charge the budget would not grow by `more`
    /// bytes; the charge is as it was. The reset counts against the client
    /// where `more` is past what the budget the carrier was given has left
    /// of its own, and not where a budget above that one was full
    /// (DX11862).
    pub(super) fn reset_for_want_of_room(
        &mut self,
        id: u32,
        more: usize,
        gateway: &mut dyn Dispatch,
    ) {
        if full_by_itself(gateway.budget(), more) {
            self.reset_for_client(id, error::CANCEL, gateway);
        } else {
            self.reset_stream(id, error::CANCEL, gateway);
        }
    }

    /// Makes a frame of the next thing a stream has to send, and gives the
    /// stream another turn if it has more.
    fn send_frame(&mut self, id: u32) {
        let now = self.now;
        let grace = self.config.stream_timeout;
        let min_rate = self.out_rate;
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.turn = Turn::None;
        let ended;
        if let Some(head) = stream.head.take() {
            // The block is compressed only now, because blocks have to
            // reach the client in the order they were compressed in.
            ended = !head.interim && stream.end && stream.queue.is_empty();
            self.block_out.clear();
            self.encoder.encode(
                head.fields
                    .iter()
                    .map(|(name, value)| (&name[..], &value[..])),
                &mut self.block_out,
            );
            frame::put_header_block(&mut self.out, id, &self.block_out, ended, MAX_FRAME_SIZE);
        } else if let Some(front) = stream.queue.front_mut() {
            if stream.send_window <= 0 {
                // It waits for its own window. A WINDOW_UPDATE for the
                // stream, or a larger SETTINGS_INITIAL_WINDOW_SIZE, gives
                // it its next turn. What other streams send meanwhile does
                // not count for it.
                return;
            }
            if self.send_window <= 0 {
                // It waits for the window of the connection, as every
                // stream with data does now, and what the connection has
                // sent since its last turn was its share of that window.
                stream.credit(self.data_sent, self.data_at, now, min_rate, grace);
                stream.turn = Turn::Stalled;
                self.stalled.push(id);
                return;
            }
            let room = stream
                .send_window
                .min(self.send_window)
                .min(MAX_FRAME_SIZE as i64) as usize;
            let chunk = front.split_to(front.len().min(room));
            if front.is_empty() {
                stream.queue.pop_front();
            }
            stream.queued -= chunk.len();
            stream.charge.shrink(stream.holds());
            stream.send_window -= chunk.len() as i64;
            self.send_window -= chunk.len() as i64;
            self.data_sent += chunk.len() as u64;
            self.data_at = now;
            ended = stream.end && stream.queue.is_empty();
            frame::put_data(&mut self.out, id, &chunk, ended);
        } else if stream.end {
            // A frame without data ends the stream. It needs no window.
            ended = true;
            frame::put_data(&mut self.out, id, &[], true);
        } else {
            return;
        }
        if ended {
            let started = stream.started;
            self.done_frames
                .push_back((self.written + self.backlog() as u64, started));
            self.finish_stream(id);
            return;
        }
        if stream.has_output() {
            stream.turn = Turn::Ready;
            self.ready.push_back(id);
        }
        if stream.recv == Recv::Body {
            // The only frame sent while a body is arriving is the one that
            // tells the client the body is wanted, so the wait for it
            // starts here, once. After that only the body moves it.
            let pace = Pace::start(now, grace);
            stream.pace = Some(pace);
            let deadline = pace.deadline();
            self.scan_at = Some(self.scan_at.map_or(deadline, |at| at.min(deadline)));
        } else if stream.has_output() {
            // The wait for the client to take the rest goes on, moved by
            // the data that has gone since the stream's last turn: its own,
            // and what other streams sent while it waited for the
            // connection. A response head moves nothing.
            stream.credit(self.data_sent, self.data_at, now, min_rate, grace);
        } else {
            stream.pace = None;
        }
    }

    /// Closes a stream whose last frame has just been made.
    fn finish_stream(&mut self, id: u32) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if stream.recv == Recv::Ended {
            self.forget(id, Closed::Ended);
        } else {
            // The response is complete and the request is not. The client
            // is asked to stop sending it, which is not an error
            // (section 8.1).
            frame::put_rst_stream(&mut self.out, id, error::NO_ERROR);
            self.forget(id, Closed::ByUs);
        }
    }
}
