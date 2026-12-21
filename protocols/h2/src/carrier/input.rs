//! Reading: the connection preface, where frames begin and end, and what
//! each kind of frame means for the connection (RFC 9113 sections 3.4, 4
//! and 6).

use zr_gateway::Dispatch;
use zr_http::HttpHandler;

use super::{Action, Block, CLOSED_MEMORY, Closed, DRAIN_PING, H2Carrier, Phase, Recv, Turn};
use crate::frame::{
    self, FrameHeader, HEADER_LEN, MAX_FRAME_SIZE, MAX_WINDOW, PREFACE, error, flag, kind, setting,
};

/// The largest buffer kept between header blocks that arrive in pieces.
const SPARE_KEPT: usize = 16 * 1024;

/// The stream a priority field says its own stream depends on.
fn dependency(priority: &[u8; 5]) -> u32 {
    u32::from_be_bytes([priority[0], priority[1], priority[2], priority[3]]) & 0x7fff_ffff
}

impl<H: HttpHandler> H2Carrier<H> {
    /// Takes bytes that were read from the connection.
    pub(super) fn receive(&mut self, mut bytes: &[u8], gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Preface {
            let wanted = &PREFACE[self.preface_seen..];
            let n = wanted.len().min(bytes.len());
            if bytes[..n] != wanted[..n] {
                self.connection_error(
                    error::PROTOCOL_ERROR,
                    "not an HTTP/2 connection preface",
                    gateway,
                );
                return;
            }
            self.preface_seen += n;
            bytes = &bytes[n..];
            if self.preface_seen < PREFACE.len() {
                return;
            }
            self.phase = Phase::Settings;
        }
        if !self.reading() {
            return;
        }
        // At most one frame that is not whole yet is kept, and no frame may
        // be longer than MAX_FRAME_SIZE, so the buffer stays small.
        if self.inbuf.is_empty() {
            let used = self.frames(bytes, gateway);
            if self.reading() && used < bytes.len() {
                self.inbuf.extend_from_slice(&bytes[used..]);
                self.inbuf_at = Some(self.now);
            }
        } else {
            let mut buffer = std::mem::take(&mut self.inbuf);
            buffer.extend_from_slice(bytes);
            let used = self.frames(&buffer, gateway);
            if self.reading() && used < buffer.len() {
                buffer.drain(..used);
                self.inbuf = buffer;
                if used > 0 {
                    self.inbuf_at = Some(self.now);
                }
            } else {
                self.inbuf_at = None;
            }
        }
    }

    /// Acts on every whole frame at the start of `bytes`, and returns how
    /// many bytes those frames took.
    fn frames(&mut self, bytes: &[u8], gateway: &mut dyn Dispatch) -> usize {
        let mut used = 0;
        while self.reading() {
            let Some(header) = FrameHeader::parse(&bytes[used..]) else {
                break;
            };
            if header.length > MAX_FRAME_SIZE {
                self.connection_error(
                    error::FRAME_SIZE_ERROR,
                    "frame larger than SETTINGS_MAX_FRAME_SIZE",
                    gateway,
                );
                break;
            }
            let end = used + HEADER_LEN + header.length;
            let Some(payload) = bytes.get(used + HEADER_LEN..end) else {
                break;
            };
            self.frame_at = if used == 0 {
                self.inbuf_at.take().unwrap_or(self.now)
            } else {
                self.now
            };
            self.frame(header, payload, gateway);
            used = end;
        }
        used
    }

    /// Acts on one frame.
    fn frame(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Settings && (header.kind != kind::SETTINGS || header.has(flag::ACK))
        {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "the first frame was not SETTINGS",
                gateway,
            );
            return;
        }
        // Nothing may come between the frames of a header block
        // (section 6.10).
        if let Some(block) = &self.block
            && (header.kind != kind::CONTINUATION || header.stream != block.stream)
        {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "a header block was interrupted",
                gateway,
            );
            return;
        }
        match header.kind {
            kind::DATA => self.on_data(header, payload, gateway),
            kind::HEADERS => self.on_headers(header, payload, gateway),
            kind::PRIORITY => self.on_priority(header, payload, gateway),
            kind::RST_STREAM => self.on_rst_stream(header, payload, gateway),
            kind::SETTINGS => self.on_settings(header, payload, gateway),
            kind::PUSH_PROMISE => {
                self.connection_error(error::PROTOCOL_ERROR, "PUSH_PROMISE from a client", gateway);
            }
            kind::PING => self.on_ping(header, payload, gateway),
            kind::GOAWAY => self.on_goaway(header, payload, gateway),
            kind::WINDOW_UPDATE => self.on_window_update(header, payload, gateway),
            kind::CONTINUATION => self.on_continuation(header, payload, gateway),
            // A frame of a type that is not known is ignored (section 4.1).
            _ => {}
        }
    }

    /// Counts a frame with nothing in it. Returns false, having ended the
    /// connection, if that is one too many in a row.
    fn count_empty(&mut self, gateway: &mut dyn Dispatch) -> bool {
        self.empty_frames = self.empty_frames.saturating_add(1);
        if self.empty_frames > self.config.max_empty_frames {
            self.connection_error(error::ENHANCE_YOUR_CALM, "too many empty frames", gateway);
            return false;
        }
        true
    }

    /// Whether frames for a stream that is not open are dropped without a
    /// word: the carrier closed it, and the client may not have known when
    /// it sent them.
    pub(super) fn discarding(&self, id: u32) -> bool {
        self.after_goaway(id) || self.closed_how(id) == Some(Closed::ByUs)
    }

    /// DATA (section 6.1).
    fn on_data(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        let id = header.stream;
        if id == 0 {
            self.connection_error(error::PROTOCOL_ERROR, "DATA on stream 0", gateway);
            return;
        }
        let data = if header.has(flag::PADDED) {
            let Some((&padding, rest)) = payload.split_first() else {
                self.connection_error(
                    error::FRAME_SIZE_ERROR,
                    "DATA frame too short for its padding",
                    gateway,
                );
                return;
            };
            let Some(length) = rest.len().checked_sub(usize::from(padding)) else {
                self.connection_error(
                    error::PROTOCOL_ERROR,
                    "padding longer than the frame",
                    gateway,
                );
                return;
            };
            &rest[..length]
        } else {
            payload
        };
        if self.is_idle(id) {
            self.connection_error(error::PROTOCOL_ERROR, "DATA on an idle stream", gateway);
            return;
        }
        let end_stream = header.has(flag::END_STREAM);
        if !data.is_empty() {
            self.empty_frames = 0;
        } else if !end_stream && !self.count_empty(gateway) {
            return;
        }
        // The whole payload counts against flow control, padding included
        // (section 6.9.1), and against the connection whatever has become
        // of the stream.
        let length = payload.len() as u32;
        if i64::from(length) > self.recv_window {
            self.connection_error(
                error::FLOW_CONTROL_ERROR,
                "connection flow-control window exceeded",
                gateway,
            );
            return;
        }
        self.recv_window -= i64::from(length);
        // Nothing is held at the level of the connection, so its room is
        // given back as soon as it is used.
        self.recv_credit += length;
        if self.recv_credit >= self.config.connection_window_size / 2 {
            frame::put_window_update(&mut self.out, 0, self.recv_credit);
            self.recv_window += i64::from(self.recv_credit);
            self.recv_credit = 0;
        }
        self.stream_data(id, data, length, end_stream, gateway);
    }

    /// HEADERS (section 6.2).
    fn on_headers(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        let id = header.stream;
        if id == 0 {
            self.connection_error(error::PROTOCOL_ERROR, "HEADERS on stream 0", gateway);
            return;
        }
        let mut rest = payload;
        let mut padding = 0;
        if header.has(flag::PADDED) {
            let Some((&length, after)) = rest.split_first() else {
                self.connection_error(
                    error::FRAME_SIZE_ERROR,
                    "HEADERS frame too short for its padding",
                    gateway,
                );
                return;
            };
            padding = usize::from(length);
            rest = after;
        }
        let mut self_dependent = false;
        if header.has(flag::PRIORITY) {
            let Some((priority, after)) = rest.split_first_chunk::<5>() else {
                self.connection_error(
                    error::FRAME_SIZE_ERROR,
                    "HEADERS frame too short for its priority",
                    gateway,
                );
                return;
            };
            self_dependent = dependency(priority) == id;
            rest = after;
        }
        let Some(length) = rest.len().checked_sub(padding) else {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "padding longer than the frame",
                gateway,
            );
            return;
        };
        let fragment = &rest[..length];
        let end_stream = header.has(flag::END_STREAM);
        let Some(action) = self.headers_action(id, end_stream, self_dependent, gateway) else {
            return;
        };
        if fragment.len() > self.config.max_header_block_size {
            self.connection_error(error::ENHANCE_YOUR_CALM, "header block too large", gateway);
            return;
        }
        if header.has(flag::END_HEADERS) {
            if !fragment.is_empty() {
                self.empty_frames = 0;
            }
            self.finish_block(id, end_stream, action, self.frame_at, fragment, gateway);
            return;
        }
        if !fragment.is_empty() {
            self.empty_frames = 0;
        } else if !self.count_empty(gateway) {
            return;
        }
        let mut buffer = std::mem::take(&mut self.spare);
        buffer.clear();
        buffer.extend_from_slice(fragment);
        self.block = Some(Block {
            stream: id,
            end_stream,
            action,
            fragment: buffer,
            deadline: self.now.saturating_add(self.config.stream_timeout),
            started: self.frame_at,
        });
    }

    /// Decides what a header block on stream `id` is, from the state of the
    /// stream when its HEADERS frame arrives (section 5.1). Returns nothing,
    /// having ended the connection, if no stream could carry it.
    fn headers_action(
        &mut self,
        id: u32,
        end_stream: bool,
        self_dependent: bool,
        gateway: &mut dyn Dispatch,
    ) -> Option<Action> {
        if let Some(stream) = self.streams.get(&id) {
            // The stream is open, so this can only be a trailer section.
            return Some(if self_dependent {
                Action::Reset(error::PROTOCOL_ERROR)
            } else {
                match stream.recv {
                    Recv::Ended => Action::Reset(error::STREAM_CLOSED),
                    Recv::Discard => Action::Discard,
                    Recv::Body if end_stream => Action::Trailers,
                    // Trailers have to end the stream, and a tunnel has
                    // none.
                    Recv::Body | Recv::Tunnel => Action::Reset(error::PROTOCOL_ERROR),
                }
            });
        }
        if id.is_multiple_of(2) {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "HEADERS on a stream a client cannot open",
                gateway,
            );
            return None;
        }
        if id > self.highest_seen {
            // A new stream. Opening it closes every lower one that was
            // never used (section 5.1.1).
            let expected = if self.highest_seen == 0 {
                1
            } else {
                self.highest_seen + 2
            };
            if id > expected {
                if self.skipped.len() == CLOSED_MEMORY {
                    self.skipped.pop_front();
                }
                self.skipped.push_back((expected, id - 2));
            }
            self.highest_seen = id;
            return Some(if self_dependent {
                // A stream cannot depend on itself (RFC 7540 section 5.3.1).
                Action::Reset(error::PROTOCOL_ERROR)
            } else if self.goaway.is_some() {
                Action::Discard
            } else if self.streams.len() >= self.config.max_concurrent_streams as usize {
                Action::Refuse
            } else {
                Action::Request
            });
        }
        if self.after_goaway(id) {
            return Some(Action::Discard);
        }
        match self.closed_how(id) {
            Some(Closed::ByUs) => Some(Action::Discard),
            Some(Closed::ByPeer) => Some(Action::Reset(error::STREAM_CLOSED)),
            Some(Closed::Ended) => {
                self.connection_error(error::STREAM_CLOSED, "HEADERS on a closed stream", gateway);
                None
            }
            None => {
                if self.was_skipped(id) {
                    self.connection_error(
                        error::PROTOCOL_ERROR,
                        "HEADERS on a closed stream",
                        gateway,
                    );
                    None
                } else {
                    Some(Action::Reset(error::STREAM_CLOSED))
                }
            }
        }
    }

    /// CONTINUATION (section 6.10).
    fn on_continuation(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        // If a block is open, `frame` has checked that it is this stream's.
        let Some(mut block) = self.block.take() else {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "CONTINUATION without a header block to continue",
                gateway,
            );
            return;
        };
        let end_headers = header.has(flag::END_HEADERS);
        if !payload.is_empty() {
            self.empty_frames = 0;
        } else if !end_headers && !self.count_empty(gateway) {
            return;
        }
        if block.fragment.len() + payload.len() > self.config.max_header_block_size {
            self.connection_error(error::ENHANCE_YOUR_CALM, "header block too large", gateway);
            return;
        }
        block.fragment.extend_from_slice(payload);
        if !end_headers {
            self.block = Some(block);
            return;
        }
        self.finish_block(
            block.stream,
            block.end_stream,
            block.action,
            block.started,
            &block.fragment,
            gateway,
        );
        if block.fragment.capacity() <= SPARE_KEPT {
            block.fragment.clear();
            self.spare = block.fragment;
        }
    }

    /// PRIORITY (section 6.3). Priorities are not acted on (section 5.3.2),
    /// so only a frame that is itself wrong has any effect.
    fn on_priority(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        let id = header.stream;
        if id == 0 {
            self.connection_error(error::PROTOCOL_ERROR, "PRIORITY on stream 0", gateway);
            return;
        }
        let fault = match <&[u8; 5]>::try_from(payload) {
            Ok(priority) if dependency(priority) == id => error::PROTOCOL_ERROR,
            Ok(_) => return,
            Err(_) => error::FRAME_SIZE_ERROR,
        };
        if self.is_idle(id) {
            // Both faults are stream errors, but a stream that was never
            // opened cannot be reset.
            self.connection_error(fault, "invalid PRIORITY frame", gateway);
        } else if self.streams.contains_key(&id) || !self.discarding(id) {
            self.stream_error(id, fault, gateway);
        }
    }

    /// RST_STREAM (section 6.4).
    fn on_rst_stream(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        let id = header.stream;
        if id == 0 {
            self.connection_error(error::PROTOCOL_ERROR, "RST_STREAM on stream 0", gateway);
            return;
        }
        if payload.len() != 4 {
            self.connection_error(
                error::FRAME_SIZE_ERROR,
                "RST_STREAM frame of the wrong size",
                gateway,
            );
            return;
        }
        if self.is_idle(id) {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "RST_STREAM on an idle stream",
                gateway,
            );
            return;
        }
        // A reset of a stream that is already closed changes nothing.
        if self.streams.contains_key(&id) && self.count_reset(gateway) {
            self.close_stream(id, Closed::ByPeer, gateway);
        }
    }

    /// SETTINGS (section 6.5).
    fn on_settings(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        if header.stream != 0 {
            self.connection_error(error::PROTOCOL_ERROR, "SETTINGS on a stream", gateway);
            return;
        }
        if header.has(flag::ACK) {
            if !payload.is_empty() {
                self.connection_error(
                    error::FRAME_SIZE_ERROR,
                    "SETTINGS acknowledgement with a payload",
                    gateway,
                );
            } else if self.settings_acked {
                // Only one SETTINGS frame is ever sent, so this answers
                // nothing. It is counted, as a SETTINGS frame that nothing
                // asked for.
                self.count_settings(gateway);
            } else {
                self.settings_took_effect();
            }
            return;
        }
        if !payload.len().is_multiple_of(6) {
            self.connection_error(
                error::FRAME_SIZE_ERROR,
                "SETTINGS frame of the wrong size",
                gateway,
            );
            return;
        }
        // The first SETTINGS frame is the one the protocol asks of every
        // client. Each one after it is counted.
        if self.phase != Phase::Settings && !self.count_settings(gateway) {
            return;
        }
        let entries = payload.as_chunks::<6>().0;
        // The values of a frame are taken in order with nothing between them
        // (section 6.5.3), so of the SETTINGS_INITIAL_WINDOW_SIZE in it the
        // last is the one left in force. The stream windows are moved to it
        // once, however many the frame holds: by the walk that an earlier
        // value needs for its check, if one does, and otherwise at the end.
        let in_force = self.peer_window;
        let last = entries
            .iter()
            .rev()
            .find(|entry| u16::from_be_bytes([entry[0], entry[1]]) == setting::INITIAL_WINDOW_SIZE)
            .map(|entry| u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]));
        let delta = match last {
            Some(value) if i64::from(value) <= MAX_WINDOW => i64::from(value) - i64::from(in_force),
            // No such value, or one that is refused when its turn comes.
            _ => 0,
        };
        // The largest stream window as it was before the frame, once the
        // walk has been made.
        let mut top = None;
        for entry in entries {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            match id {
                setting::HEADER_TABLE_SIZE => self.encoder.set_max_table_size(value as usize),
                setting::ENABLE_PUSH if value > 1 => {
                    self.connection_error(
                        error::PROTOCOL_ERROR,
                        "SETTINGS_ENABLE_PUSH is neither 0 nor 1",
                        gateway,
                    );
                    return;
                }
                setting::INITIAL_WINDOW_SIZE => {
                    if i64::from(value) > MAX_WINDOW {
                        self.connection_error(
                            error::FLOW_CONTROL_ERROR,
                            "SETTINGS_INITIAL_WINDOW_SIZE too large",
                            gateway,
                        );
                        return;
                    }
                    // Every stream window moves by the difference from the
                    // value in force (section 6.9.2), all by the same, so
                    // the largest of them is the one that would pass the
                    // maximum, and only a value above the one in force can
                    // take it there. Each such value is held against the
                    // largest window in its place in the frame, whatever
                    // comes after it.
                    if value > in_force {
                        let largest = *top.get_or_insert_with(|| self.move_send_windows(delta));
                        if largest + (i64::from(value) - i64::from(in_force)) > MAX_WINDOW {
                            self.connection_error(
                                error::FLOW_CONTROL_ERROR,
                                "SETTINGS_INITIAL_WINDOW_SIZE overflows a stream window",
                                gateway,
                            );
                            return;
                        }
                    }
                }
                setting::MAX_FRAME_SIZE if !(16_384..=16_777_215).contains(&value) => {
                    self.connection_error(
                        error::PROTOCOL_ERROR,
                        "SETTINGS_MAX_FRAME_SIZE out of range",
                        gateway,
                    );
                    return;
                }
                // The rest change nothing here. No frame sent is larger than
                // the smallest SETTINGS_MAX_FRAME_SIZE there is, no stream
                // is opened or pushed from this side, the size of a response
                // head is the handler's business, and a setting that is not
                // known is ignored (section 6.5.2).
                _ => {}
            }
        }
        if let Some(value) = last {
            if top.is_none() && delta != 0 {
                self.move_send_windows(delta);
            }
            self.peer_window = value;
        }
        frame::put_settings_ack(&mut self.out);
        self.note_ack(false);
        if self.phase == Phase::Settings {
            self.phase = Phase::Open;
            self.handshake_deadline = None;
            self.idle_deadline = Some(self.now.saturating_add(self.config.idle_timeout));
        }
    }

    /// The client has acknowledged the SETTINGS frame sent at the start, so
    /// from here on it works to the values in it.
    fn settings_took_effect(&mut self) {
        self.settings_acked = true;
        self.decoder
            .set_max_table_size(self.config.header_table_size as usize);
        // The client has changed the window of every stream it has open by
        // the difference (section 6.9.2).
        let delta = i64::from(self.config.initial_window_size) - i64::from(self.local_window);
        self.local_window = self.config.initial_window_size;
        for (&id, stream) in self.streams.iter_mut() {
            stream.recv_window += delta;
            // Room that was being saved up for one update may be worth an
            // update by the new measure, and a client whose window has just
            // shrunk under it may be waiting for exactly that.
            if matches!(stream.recv, Recv::Body | Recv::Tunnel)
                && stream.recv_credit > 0
                && stream.recv_credit >= self.local_window / 2
            {
                frame::put_window_update(&mut self.out, id, stream.recv_credit);
                stream.recv_window += i64::from(stream.recv_credit);
                stream.recv_credit = 0;
            }
        }
    }

    /// Moves the send window of every open stream by `delta`, which is what
    /// a new SETTINGS_INITIAL_WINDOW_SIZE from the client asks for (section
    /// 6.9.2), and returns the largest of those windows as it was before.
    /// This is the one walk over the streams that a SETTINGS frame can cost.
    fn move_send_windows(&mut self, delta: i64) -> i64 {
        let sent = self.data_sent;
        let mut largest = i64::MIN;
        for (&id, stream) in self.streams.iter_mut() {
            #[cfg(test)]
            {
                self.walked += 1;
            }
            largest = largest.max(stream.send_window);
            let shut = stream.send_window <= 0;
            stream.send_window += delta;
            if shut && stream.send_window > 0 {
                // As for a WINDOW_UPDATE on the stream: what went while its
                // own window was shut does not count for it.
                stream.mark = sent;
            }
            if stream.send_window > 0 && stream.turn == Turn::None && stream.has_output() {
                stream.turn = Turn::Ready;
                self.ready.push_back(id);
            }
        }
        largest
    }

    /// PING (section 6.7).
    fn on_ping(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        if header.stream != 0 {
            self.connection_error(error::PROTOCOL_ERROR, "PING on a stream", gateway);
            return;
        }
        let Ok(payload) = <&[u8; 8]>::try_from(payload) else {
            self.connection_error(
                error::FRAME_SIZE_ERROR,
                "PING frame of the wrong size",
                gateway,
            );
            return;
        };
        if header.has(flag::ACK) {
            // The one PING sent from this side follows the first GOAWAY of a
            // shutdown. Its answer says that the client has seen the GOAWAY,
            // so every stream it opened before then has arrived, and the
            // GOAWAY that names the last of them can go. Any other answer
            // answers nothing and is ignored.
            if self.phase == Phase::Announced && *payload == DRAIN_PING {
                self.begin_shutdown();
            }
        } else {
            frame::put_ping_ack(&mut self.out, payload);
            self.note_ack(true);
        }
    }

    /// GOAWAY (section 6.8).
    fn on_goaway(&mut self, header: FrameHeader, payload: &[u8], gateway: &mut dyn Dispatch) {
        if header.stream != 0 {
            self.connection_error(error::PROTOCOL_ERROR, "GOAWAY on a stream", gateway);
            return;
        }
        if payload.len() < 8 {
            self.connection_error(error::FRAME_SIZE_ERROR, "GOAWAY frame too short", gateway);
            return;
        }
        // The client is leaving. What is open is finished and nothing new
        // is started. In a shutdown that was announced, the client opens
        // nothing more, so the GOAWAY that names the last stream goes now.
        self.begin_shutdown();
    }

    /// WINDOW_UPDATE (section 6.9).
    fn on_window_update(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        gateway: &mut dyn Dispatch,
    ) {
        let Ok(bytes) = <[u8; 4]>::try_from(payload) else {
            self.connection_error(
                error::FRAME_SIZE_ERROR,
                "WINDOW_UPDATE frame of the wrong size",
                gateway,
            );
            return;
        };
        let increment = i64::from(u32::from_be_bytes(bytes) & 0x7fff_ffff);
        let id = header.stream;
        if id == 0 {
            if increment == 0 {
                self.connection_error(error::PROTOCOL_ERROR, "WINDOW_UPDATE of zero", gateway);
                return;
            }
            if self.send_window + increment > MAX_WINDOW {
                self.connection_error(
                    error::FLOW_CONTROL_ERROR,
                    "connection flow-control window too large",
                    gateway,
                );
                return;
            }
            self.send_window += increment;
            if self.send_window > 0 {
                // Every stream that waited for this gets a turn. Its wait
                // for the client is not started again: the frame carries
                // none of a response, and only the data it lets through
                // moves the wait, when a stream's turn comes.
                for id in self.stalled.drain(..) {
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.turn = Turn::Ready;
                        self.ready.push_back(id);
                    }
                }
            }
            return;
        }
        if self.is_idle(id) {
            self.connection_error(
                error::PROTOCOL_ERROR,
                "WINDOW_UPDATE on an idle stream",
                gateway,
            );
            return;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            // The stream is closed. The frame may have been sent before the
            // client knew, and means nothing now (section 6.9), unless it is
            // wrong in itself.
            if increment == 0 && !self.discarding(id) {
                self.stream_error(id, error::PROTOCOL_ERROR, gateway);
            }
            return;
        };
        if increment == 0 {
            self.stream_error(id, error::PROTOCOL_ERROR, gateway);
            return;
        }
        if stream.send_window + increment > MAX_WINDOW {
            self.stream_error(id, error::FLOW_CONTROL_ERROR, gateway);
            return;
        }
        let shut = stream.send_window <= 0;
        stream.send_window += increment;
        if shut && stream.send_window > 0 {
            // What the connection sent while the stream's own window was
            // shut was not held back by the stream, and does not count for
            // it.
            stream.mark = self.data_sent;
        }
        if stream.send_window > 0 && stream.turn == Turn::None && stream.has_output() {
            stream.turn = Turn::Ready;
            self.ready.push_back(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use zr_core::Nanos;
    use zr_gateway::testing::{MemConn, Recorder};
    use zr_gateway::{Carrier as _, Dispatch, Outbound, StreamId};
    use zr_http::{HttpHandler, HttpOut, HttpRequest};

    use crate::frame::{self, PREFACE, flag, kind, setting};
    use crate::{H2Carrier, H2Config, hpack};

    /// A handler that is never asked for anything: every request of the
    /// test keeps its body back.
    struct Waits;

    impl HttpHandler for Waits {
        fn body_limit(&self, _stream: u64, _head: &HttpRequest) -> usize {
            1 << 20
        }

        fn request(
            &mut self,
            _stream: u64,
            _request: HttpRequest,
            _gateway: &mut dyn Dispatch,
            _out: &mut Vec<HttpOut>,
        ) {
        }

        fn tunnel_data(
            &mut self,
            _stream: u64,
            _data: &[u8],
            _gateway: &mut dyn Dispatch,
            _out: &mut Vec<HttpOut>,
        ) {
        }

        fn stream_closed(&mut self, _stream: u64, _gateway: &mut dyn Dispatch) {}

        fn outbound(
            &mut self,
            _outbound: Outbound,
            _gateway: &mut dyn Dispatch,
            _out: &mut Vec<HttpOut>,
        ) {
        }

        fn tick(&mut self, _now: Nanos, _gateway: &mut dyn Dispatch, _out: &mut Vec<HttpOut>) {}

        fn next_timeout(&self) -> Option<Nanos> {
            None
        }
    }

    /// The time of the test, which stands still.
    const NOW: Nanos = 1_000_000_000;

    /// As many SETTINGS_INITIAL_WINDOW_SIZE as one frame can hold.
    const ENTRIES: u32 = 2_730;

    /// Gives the carrier `bytes` from the client and lets it work.
    fn feed<H: HttpHandler>(
        carrier: &mut H2Carrier<H>,
        client: &mut MemConn,
        server: &mut MemConn,
        gateway: &mut Recorder,
        bytes: &[u8],
    ) {
        client.write_all(StreamId::SINGLE, bytes);
        for _ in 0..8 {
            carrier.drive(server, gateway, NOW);
        }
    }

    /// A SETTINGS frame of `ENTRIES` window sizes, made by `value` from the
    /// place of each.
    fn window_sizes(value: impl Fn(u32) -> u32) -> Vec<u8> {
        let values: Vec<(u16, u32)> = (0..ENTRIES)
            .map(|n| (setting::INITIAL_WINDOW_SIZE, value(n)))
            .collect();
        let mut bytes = Vec::new();
        frame::put_settings(&mut bytes, &values);
        assert_eq!(bytes.len(), 9 + 6 * ENTRIES as usize);
        bytes
    }

    #[test]
    fn a_settings_frame_walks_the_streams_once_at_most_and_not_at_all_for_the_value_in_force() {
        let (mut client, mut server) = MemConn::pair_single();
        let mut gateway = Recorder::new();
        let mut carrier = H2Carrier::new(Waits, H2Config::default());

        // The start of a connection, and as many streams as may be open at
        // once: 128 requests whose bodies are still to come.
        let mut bytes = PREFACE.to_vec();
        frame::put_settings(&mut bytes, &[]);
        let mut encoder = hpack::Encoder::new();
        for n in 0..128u32 {
            let mut block = Vec::new();
            encoder.encode(
                [
                    (&b":method"[..], &b"POST"[..]),
                    (&b":scheme"[..], &b"https"[..]),
                    (&b":authority"[..], &b"example.com"[..]),
                    (&b":path"[..], &b"/"[..]),
                ],
                &mut block,
            );
            bytes.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
            bytes.push(kind::HEADERS);
            bytes.push(flag::END_HEADERS);
            bytes.extend_from_slice(&(1 + 2 * n).to_be_bytes());
            bytes.extend_from_slice(&block);
        }
        feed(&mut carrier, &mut client, &mut server, &mut gateway, &bytes);
        assert_eq!(carrier.streams.len(), 128);
        assert_eq!(carrier.walked, 0);

        // One frame full of window sizes, each different from the one before
        // it and from the one in force. The last of them is 80,000.
        let frame = window_sizes(|n| 70_000 + n % 2 * 10_000);
        feed(&mut carrier, &mut client, &mut server, &mut gateway, &frame);
        assert_eq!(carrier.peer_window, 80_000);
        assert!(
            carrier
                .streams
                .values()
                .all(|stream| stream.send_window == 80_000)
        );
        assert!(
            carrier.walked <= 128,
            "{} visits of a stream for one SETTINGS frame with 128 streams open",
            carrier.walked
        );

        // A frame that says what is in force already, as many times over.
        let before = carrier.walked;
        let frame = window_sizes(|_| 80_000);
        feed(&mut carrier, &mut client, &mut server, &mut gateway, &frame);
        assert_eq!(carrier.peer_window, 80_000);
        assert_eq!(
            carrier.walked - before,
            0,
            "visits of a stream for a SETTINGS frame that changes nothing"
        );
        assert_eq!(carrier.streams.len(), 128);
    }
}
