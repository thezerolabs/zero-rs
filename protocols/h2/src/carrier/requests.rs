//! From header blocks and DATA frames to requests (RFC 9113 section 8): the
//! start of a request, its body, its trailers, and the client's side of a
//! tunnel.

use bytes::{Bytes, BytesMut};
use zr_core::Nanos;
use zr_gateway::{Charge, Dispatch};
use zr_http::{HttpHandler, HttpResponse, body_limit_within, count_too_large};

use super::{Action, H2Carrier, Incoming, PendingHead, Recv, SHORT_OF_MEMORY, Sending, Stream};
use crate::frame::{self, error};
use crate::request::{self, Head, Kind};

/// How many decoded fields the list kept between header blocks may have
/// room for.
const FIELDS_KEPT: usize = 64;

impl<H: HttpHandler> H2Carrier<H> {
    /// Decodes a header block that has arrived in full and does with it
    /// what was decided when it began.
    ///
    /// The block is decoded whatever is to become of it, because every block
    /// changes the state that later blocks are decoded with.
    pub(super) fn finish_block(
        &mut self,
        id: u32,
        end_stream: bool,
        action: Action,
        started: Nanos,
        block: &[u8],
        gateway: &mut dyn Dispatch,
    ) {
        let mut fields = std::mem::take(&mut self.fields);
        fields.clear();
        let outcome = self.decoder.decode(block, &mut fields);
        // One error leaves the decoder in step with the client: a header
        // list that is too large.
        let too_large = outcome.is_err();
        if outcome.is_err_and(|fault| fault.is_fatal()) {
            self.connection_error(
                error::COMPRESSION_ERROR,
                "header block could not be decoded",
                gateway,
            );
        } else {
            match action {
                Action::Request => {
                    self.on_request(id, end_stream, too_large, started, &mut fields, gateway)
                }
                Action::Trailers => self.on_trailers(id, too_large, &mut fields, gateway),
                Action::Discard => {
                    if end_stream {
                        self.client_ended(id);
                    }
                }
                Action::Refuse => self.stream_error(id, error::REFUSED_STREAM, gateway),
                Action::Reset(code) => self.stream_error(id, code, gateway),
            }
        }
        fields.clear();
        if fields.capacity() <= FIELDS_KEPT {
            self.fields = fields;
        }
    }

    /// Notes that the client has ended its side of a stream whose input is
    /// being thrown away.
    fn client_ended(&mut self, id: u32) {
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.recv == Recv::Discard
        {
            stream.recv = Recv::Ended;
        }
    }

    /// Puts a new stream in the table.
    fn open_stream(&mut self, id: u32, stream: Stream) {
        self.streams.insert(id, stream);
        self.last_handled = id;
        self.idle_deadline = None;
    }

    /// The start of a request: the header block that opens a stream.
    fn on_request(
        &mut self,
        id: u32,
        end_stream: bool,
        too_large: bool,
        started: Nanos,
        fields: &mut Vec<(Bytes, Bytes)>,
        gateway: &mut dyn Dispatch,
    ) {
        if self.after_goaway(id) {
            // A shutdown began while the block was arriving.
            return;
        }
        let mut stream = Stream::new(
            i64::from(self.peer_window),
            i64::from(self.local_window),
            started,
        );
        if end_stream {
            stream.recv = Recv::Ended;
        }
        if too_large {
            // Only the fields that fit were kept. The method comes before
            // them all, so it is very likely among them, and it decides
            // whether the answer may have content.
            if fields
                .iter()
                .any(|(name, value)| &name[..] == b":method" && &value[..] == b"HEAD")
            {
                stream.kind = Kind::HeadOnly;
            }
            self.open_stream(id, stream);
            self.reject(id, 431, "request header fields too large", gateway);
            return;
        }
        let Ok(head) = request::request_head(fields) else {
            // A malformed request is a stream error (section 8.1.1).
            self.stream_error(id, error::PROTOCOL_ERROR, gateway);
            return;
        };
        let Head {
            mut request,
            content_length,
            kind,
            expect_continue,
        } = head;
        stream.kind = kind;
        match kind {
            Kind::Proxy => {
                self.open_stream(id, stream);
                self.reject(id, 501, "CONNECT to a host is not implemented", gateway);
            }
            Kind::Tunnel => {
                // An extended CONNECT is complete as it stands, and what
                // follows on the stream is the tunnel (RFC 8441).
                stream.recv = Recv::Tunnel;
                stream.active = true;
                self.open_stream(id, stream);
                request.early = self.early;
                self.dispatch(id, request, Charge::new(), gateway);
                if end_stream {
                    self.tunnel_ended(id, gateway);
                }
            }
            Kind::Ordinary | Kind::HeadOnly => {
                if end_stream && content_length.is_some_and(|length| length != 0) {
                    // It promised a body and sent none (section 8.1.1).
                    self.stream_error(id, error::PROTOCOL_ERROR, gateway);
                    return;
                }
                // The handler may turn the request down at its head. Its
                // answer is sent, and a stream whose request has not ended
                // is then reset with NO_ERROR, which asks the client to send
                // no more of it; none of what does come is kept.
                request.early = self.early;
                if let Some(response) = self.handler.head(u64::from(id), &request, gateway) {
                    self.open_stream(id, stream);
                    self.answer_at_once(id, response, gateway);
                    return;
                }
                let limit = body_limit_within(
                    self.handler.body_limit(u64::from(id), &request),
                    gateway.budget(),
                );
                if let Some(length) = content_length.filter(|&length| length > limit as u64) {
                    self.open_stream(id, stream);
                    match self
                        .handler
                        .too_large(u64::from(id), &request, length, gateway)
                    {
                        Some(response) => self.answer_at_once(id, response, gateway),
                        None => {
                            count_too_large(gateway.budget(), length);
                            self.reject(id, 413, "request body too large", gateway);
                        }
                    }
                    return;
                }
                if end_stream {
                    stream.active = true;
                    self.open_stream(id, stream);
                    self.dispatch(id, request, Charge::new(), gateway);
                    return;
                }
                // Defer head-caller judgment, budget charging, and `100 Continue`
                // until either a non-final DATA frame arrives or reading stops
                // for this turn, so a single-turn POST whose DATA(END_STREAM)
                // arrives with HEADERS is judged once at dispatch.
                let continues = expect_continue && limit > 0;
                stream.incoming = Some(Box::new(Incoming {
                    request,
                    body: BytesMut::new(),
                    limit,
                    expected: content_length,
                    received: 0,
                    judged: false,
                    expect_continue: continues,
                }));
                self.open_stream(id, stream);
                self.unjudged.push(id);
                self.progress(id);
            }
        }
    }

    /// Judges streams that arrived with `!end_stream` and received no
    /// `DATA(END_STREAM)` before reading paused, charging head bytes and
    /// queueing `100 Continue` only after `holding_body` lets them through.
    /// Returns `true` if any response or interim `100 Continue` was queued.
    pub(super) fn settle_unjudged(&mut self, gateway: &mut dyn Dispatch) -> bool {
        if self.unjudged.is_empty() {
            return false;
        }
        let mut unjudged = std::mem::take(&mut self.unjudged);
        let mut queued = false;
        for id in unjudged.drain(..) {
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            if stream.recv != Recv::Body {
                continue;
            }
            let Some(incoming) = stream.incoming.as_mut() else {
                continue;
            };
            if incoming.judged {
                continue;
            }
            incoming.judged = true;
            if let Some(response) =
                self.handler
                    .holding_body(u64::from(id), &incoming.request, gateway)
            {
                self.answer_at_once(id, response, gateway);
                queued = true;
                continue;
            }
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            if stream.recv != Recv::Body {
                continue;
            }
            let holds = stream.holds();
            if !stream.charge.hold_input(gateway.budget(), holds) {
                self.reject_for_now(id, gateway);
                queued = true;
                continue;
            }
            let send_continue = stream
                .incoming
                .as_ref()
                .is_some_and(|incoming| incoming.expect_continue && incoming.received == 0);
            if send_continue {
                if let Some(incoming) = stream.incoming.as_mut() {
                    incoming.expect_continue = false;
                }
                stream.head = Some(PendingHead {
                    fields: vec![(Bytes::from_static(b":status"), Bytes::from_static(b"100"))],
                    interim: true,
                });
                self.wake(id);
                queued = true;
            }
        }
        if unjudged.capacity() <= 64 {
            self.unjudged = unjudged;
        }
        queued
    }

    /// A header block that ends a request: its trailer section. The fields
    /// are checked and not kept.
    fn on_trailers(
        &mut self,
        id: u32,
        too_large: bool,
        fields: &mut Vec<(Bytes, Bytes)>,
        gateway: &mut dyn Dispatch,
    ) {
        let Some(stream) = self.streams.get(&id) else {
            // The stream was closed while the block was arriving.
            return;
        };
        if stream.recv != Recv::Body {
            // The request was answered while the block was arriving.
            self.client_ended(id);
            return;
        }
        if too_large {
            self.reject(id, 431, "request header fields too large", gateway);
            self.client_ended(id);
            return;
        }
        let short = stream.incoming.as_ref().is_some_and(|incoming| {
            incoming
                .expected
                .is_some_and(|expected| expected != incoming.received)
        });
        if short || request::check_trailers(fields).is_err() {
            self.stream_error(id, error::PROTOCOL_ERROR, gateway);
            return;
        }
        self.complete(id, gateway);
    }

    /// The content of a DATA frame, for a stream that is not idle. `length`
    /// is what the frame counts for in flow control, which is more than
    /// `data` if the frame was padded.
    pub(super) fn stream_data(
        &mut self,
        id: u32,
        data: &[u8],
        length: u32,
        end_stream: bool,
        gateway: &mut dyn Dispatch,
    ) {
        let Some(stream) = self.streams.get_mut(&id) else {
            // The stream is closed (section 5.1).
            if !self.discarding(id) {
                self.stream_error(id, error::STREAM_CLOSED, gateway);
            }
            return;
        };
        if stream.recv == Recv::Ended {
            self.stream_error(id, error::STREAM_CLOSED, gateway);
            return;
        }
        // A frame of no length fits in any window, even one that a change
        // of settings has made negative.
        if length > 0 && i64::from(length) > stream.recv_window {
            self.stream_error(id, error::FLOW_CONTROL_ERROR, gateway);
            return;
        }
        stream.recv_window -= i64::from(length);
        match stream.recv {
            Recv::Body => {
                let Some(incoming) = stream.incoming.as_mut() else {
                    return;
                };
                let received = incoming.received + data.len() as u64;
                let expected = incoming.expected;
                if expected.is_some_and(|expected| received > expected) {
                    // More than content-length said (section 8.1.1).
                    self.stream_error(id, error::PROTOCOL_ERROR, gateway);
                    return;
                }
                if received > incoming.limit as u64 {
                    let head = &incoming.request;
                    match self
                        .handler
                        .too_large(u64::from(id), head, received, gateway)
                    {
                        Some(response) => self.answer_at_once(id, response, gateway),
                        None => {
                            count_too_large(gateway.budget(), received);
                            self.reject(id, 413, "request body too large", gateway);
                        }
                    }
                    if end_stream {
                        self.client_ended(id);
                    }
                    return;
                }
                if !end_stream && !incoming.judged {
                    // The body is to be kept while the rest of it arrives:
                    // the handler is asked first whether it may be. One it
                    // turns down is answered, and none of it is kept.
                    incoming.judged = true;
                    incoming.expect_continue = false;
                    if let Some(response) =
                        self.handler
                            .holding_body(u64::from(id), &incoming.request, gateway)
                    {
                        self.answer_at_once(id, response, gateway);
                        return;
                    }
                }
                let Some(stream) = self.streams.get_mut(&id) else {
                    return;
                };
                if !end_stream {
                    // The part that has arrived is held until the rest
                    // does, and it has to fit in the server's budget as
                    // input, which leaves the budget's reserve free. It is
                    // within the budget's limit, which caps the limit on
                    // bodies, so a wait may make room for it.
                    let holds = stream.holds().saturating_add(data.len());
                    if !stream.charge.hold_input(gateway.budget(), holds) {
                        self.reject_for_now(id, gateway);
                        return;
                    }
                }
                let Some(incoming) = stream.incoming.as_mut() else {
                    return;
                };
                incoming.received = received;
                incoming.body.extend_from_slice(data);
                if !end_stream {
                    self.credit_stream(id, length);
                    // Only what the frame carries of the body counts: its
                    // padding buys no time.
                    self.body_moved(id, data.len());
                } else if expected.is_some_and(|expected| received != expected) {
                    // Less than content-length said.
                    self.stream_error(id, error::PROTOCOL_ERROR, gateway);
                } else {
                    self.complete(id, gateway);
                }
            }
            Recv::Tunnel => {
                if stream.sending == Sending::Tunnel {
                    self.credit_stream(id, length);
                    if !data.is_empty() {
                        let mut outs = std::mem::take(&mut self.scratch);
                        self.handler
                            .tunnel_data(u64::from(id), data, gateway, &mut outs);
                        self.apply(&mut outs, gateway);
                        self.scratch = outs;
                    }
                } else {
                    // The handler has not said yet whether it takes the
                    // tunnel. The bytes are kept until it does, and their
                    // room is not given back before then, so the client can
                    // send no more than one window of them. They have to fit
                    // in the server's budget too, as input. Where they do not fit in
                    // the connection's own share, the client has had an
                    // exchange dropped that the handler still works on, by
                    // sending ahead of the answer, and the reset counts as
                    // one of its own does; where the share has room and the
                    // server's budget as a whole is full, it does not.
                    stream.held.extend_from_slice(data);
                    let holds = stream.holds();
                    if !stream.charge.hold_input(gateway.budget(), holds) {
                        let more = holds.saturating_sub(stream.charge.bytes());
                        self.reset_for_want_of_room(id, more, gateway);
                        return;
                    }
                    self.credit_stream(id, length - data.len() as u32);
                }
                if end_stream {
                    self.tunnel_ended(id, gateway);
                }
            }
            Recv::Discard => {
                if end_stream {
                    stream.recv = Recv::Ended;
                }
            }
            Recv::Ended => {}
        }
    }

    /// Gives a stream back room for `amount` bytes that have been taken off
    /// it. Updates are saved up until they are worth a frame.
    pub(super) fn credit_stream(&mut self, id: u32, amount: u32) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.recv_credit = stream.recv_credit.saturating_add(amount);
        if stream.recv_credit > 0 && stream.recv_credit >= self.local_window / 2 {
            frame::put_window_update(&mut self.out, id, stream.recv_credit);
            stream.recv_window += i64::from(stream.recv_credit);
            stream.recv_credit = 0;
        }
    }

    /// Hands a request whose body has arrived in full to the handler.
    fn complete(&mut self, id: u32, gateway: &mut dyn Dispatch) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(incoming) = stream.incoming.take() else {
            return;
        };
        // The body goes to the handler now, so the stream holds it no more:
        // its charge goes with the body, unless the stream keeps charging
        // output of its own.
        let charge = if stream.holds() == 0 {
            std::mem::take(&mut stream.charge)
        } else {
            stream.charge.shrink(stream.holds());
            Charge::new()
        };
        stream.recv = Recv::Ended;
        stream.active = true;
        let Incoming {
            mut request, body, ..
        } = *incoming;
        // The head was charged while the body arrived; what goes with the
        // body is the charge for the body alone.
        let mut charge = charge;
        charge.shrink(body.len());
        request.body = body.freeze();
        request.early = self.early;
        self.progress(id);
        self.dispatch(id, request, charge, gateway);
    }

    /// The client ended its side of a tunnel. The handler is told that the
    /// exchange is over, and this side is ended too: cleanly if the tunnel
    /// was open, with a reset if the handler had not answered yet. That
    /// reset is the client's doing, a request taken back before its answer,
    /// and counts against the limit on resets.
    fn tunnel_ended(&mut self, id: u32, gateway: &mut dyn Dispatch) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.recv != Recv::Tunnel {
            // The handler ended the exchange first.
            self.client_ended(id);
            return;
        }
        stream.recv = Recv::Ended;
        stream.held = BytesMut::new();
        let open = stream.sending == Sending::Tunnel;
        if open {
            stream.sending = Sending::Ended;
            stream.end = true;
        }
        if std::mem::replace(&mut stream.active, false) {
            self.handler.stream_closed(u64::from(id), gateway);
        }
        if open {
            self.wake(id);
            self.watch(id);
        } else {
            self.reset_for_client(id, error::CANCEL, gateway);
        }
    }

    /// Answers a request with a response of the carrier's own. What is left
    /// of the request is thrown away.
    pub(super) fn reject(&mut self, id: u32, status: u16, detail: &str, gateway: &dyn Dispatch) {
        let response = HttpResponse::text(status, plain(detail));
        self.answer_at_once(id, response, gateway);
    }

    /// Answers a request whose body has no room in the server's budget now
    /// with 503, and a second to wait before it is sent again.
    fn reject_for_now(&mut self, id: u32, gateway: &dyn Dispatch) {
        let response = HttpResponse::text(503, plain(SHORT_OF_MEMORY))
            .header("retry-after", "1")
            .header("zr-retry-after-ms", "1000");
        self.answer_at_once(id, response, gateway);
    }

    /// Queues an answer to a request that is not handed to the handler: the
    /// carrier's own, or the handler's at the request's head.
    fn answer_at_once(&mut self, id: u32, response: HttpResponse, gateway: &dyn Dispatch) {
        if let Some(stream) = self.streams.get_mut(&id) {
            // The wait for the request is over. The answer gets a wait of
            // its own, which starts when it is queued.
            stream.pace = None;
        }
        self.queue_response(id, response, gateway);
    }
}

/// A short explanation as the body of an answer: the text and a newline.
fn plain(detail: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(detail.len() + 1);
    body.extend_from_slice(detail.as_bytes());
    body.push(b'\n');
    body
}
