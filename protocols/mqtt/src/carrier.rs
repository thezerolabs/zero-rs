//! The connection state machine.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use zr_core::{IdemDomain, Nanos, Position, Refusal, RefusalCode};
use zr_gateway::carrier::Judged;
use zr_gateway::{
    Carrier, Charge, ConnEvent, Connection, Dispatch, Message, Outbound, Pace, Read, Reply,
    RequestId, StreamId, StreamKind,
};

use crate::binding::{self, Target};
use crate::codec::{
    self, Connack, Connect, DecodeError, Decoder, Packet, Publish, ReturnCode, SUBACK_FAILURE,
    Suback, Subscribe, Unsubscribe,
};
use crate::config::MqttConfig;
use crate::session::{Claim, Claimed, Judgement, Kept, SUBSCRIPTION_BYTES, Unclaimed};

const SECOND: Nanos = 1_000_000_000;

/// What each QoS 1 push held for its PUBACK is counted as holding.
const PUSH_BYTES: usize = 64;

/// Why a connection is given up when a newer one has claimed its client's
/// session.
const TAKEN_OVER: &[u8] = b"taken over by a newer connection";

/// How much is read from the connection at a time.
const READ_CHUNK: usize = 8 * 1024;

/// Buffers that grew past this are given back once they are empty.
const KEEP_CAPACITY: usize = 64 * 1024;

/// The code given to `Connection::close` when the connection is given up
/// rather than ended cleanly.
const ABANDONED: u64 = 1;

/// Why a connection is given up when the server's memory budget has no
/// room for what it holds.
const SHORT_OF_MEMORY: &[u8] = b"the server is short of memory";

/// Why a connection is given up when a packet of the client's has begun
/// and does not go on arriving fast enough.
const TOO_SLOW: &[u8] = b"packet is arriving too slowly";

/// Why a connection is given up when its client starts with anything but
/// a CONNECT.
const NOT_CONNECT: &[u8] = b"first packet is not CONNECT";

/// The name of the message a CONNECT is judged as, on a listener that
/// requires a credential and wherever the CONNECT would keep, end or take
/// over a session: a query with no key and no payload, whose
/// credential is the client's password. The gateway's checks see it under
/// this name; it is judged and never sent on (DX11606).
pub const CONNECT_NAME: &str = "zr.mqtt.connect";

/// The low bits of a request id say what kind of request it is, so a reply
/// finds its handling without a lookup.
const KIND_BITS: u32 = 2;
const KIND_MASK: u64 = (1 << KIND_BITS) - 1;
/// A QoS 0 publish: nothing is kept for it.
const KIND_QOS0: u64 = 0;
/// A QoS 1 publish, waiting to be acknowledged.
const KIND_QOS1: u64 = 1;
/// A subscription.
const KIND_SUBSCRIPTION: u64 = 2;

/// The length of the `t/` that starts a subscription topic.
const TOPIC_PREFIX: usize = 2;

/// What the carrier is doing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for CONNECT.
    Connecting,
    /// CONNECT was accepted.
    Connected,
    /// A QoS 1 publish was refused for a reason that may pass. Nothing more
    /// is read; once the publishes before it are answered, or the time for
    /// that has run out, the connection ends.
    Draining,
    /// Everything to send is queued. The connection ends once it is written.
    Closing,
    /// Finished.
    Done,
}

/// Why output could not be sent.
enum SendError {
    /// The connection failed.
    Failed,
    /// More would have to wait than is allowed.
    Full,
}

/// Output the connection has not taken yet.
#[derive(Default)]
struct Outbox {
    buf: Vec<u8>,
    /// How much of `buf` the connection has taken.
    written: usize,
    /// A write was cut short and no `Writable` has followed yet.
    blocked: bool,
}

impl Outbox {
    /// The number of bytes waiting.
    fn pending(&self) -> usize {
        self.buf.len() - self.written
    }

    /// Sends `parts` in order: straight to the connection for as long as it
    /// takes them, into the buffer after that. Nothing is buffered if that
    /// would leave more than `limit` bytes waiting. Returns how many bytes
    /// the connection took.
    fn send(
        &mut self,
        conn: &mut dyn Connection,
        parts: &[&[u8]],
        limit: usize,
    ) -> Result<usize, SendError> {
        let mut moved = 0;
        let mut index = 0;
        let mut offset = 0;
        if self.pending() == 0 {
            while !self.blocked && index < parts.len() {
                let part = &parts[index][offset..];
                if part.is_empty() {
                    index += 1;
                    offset = 0;
                    continue;
                }
                let taken = conn
                    .write(StreamId::SINGLE, part)
                    .map_err(|_| SendError::Failed)?;
                let taken = taken.min(part.len());
                moved += taken;
                offset += taken;
                self.blocked = taken < part.len();
            }
        }
        let rest = &parts[index.min(parts.len())..];
        let waiting = rest.iter().map(|part| part.len()).sum::<usize>() - offset;
        if waiting == 0 {
            return Ok(moved);
        }
        if self.pending() + waiting > limit {
            return Err(SendError::Full);
        }
        if self.written > 0 {
            self.buf.drain(..self.written);
            self.written = 0;
        }
        for (i, part) in rest.iter().enumerate() {
            self.buf
                .extend_from_slice(if i == 0 { &part[offset..] } else { part });
        }
        Ok(moved)
    }

    /// Writes as much of the buffer as the connection takes. Returns how
    /// many bytes it took.
    fn flush(&mut self, conn: &mut dyn Connection) -> Result<usize, SendError> {
        let mut moved = 0;
        while !self.blocked && self.written < self.buf.len() {
            let waiting = &self.buf[self.written..];
            let taken = conn
                .write(StreamId::SINGLE, waiting)
                .map_err(|_| SendError::Failed)?;
            let taken = taken.min(waiting.len());
            moved += taken;
            self.written += taken;
            self.blocked = self.written < self.buf.len();
        }
        if self.written == self.buf.len() {
            self.written = 0;
            if self.buf.capacity() > KEEP_CAPACITY {
                self.buf = Vec::new();
            } else {
                self.buf.clear();
            }
        }
        Ok(moved)
    }
}

/// One slot of a SUBACK that waits for a subscription's outcome.
struct Waiter {
    /// Which unanswered SUBSCRIBE it belongs to.
    suback: u64,
    /// Its place among that packet's return codes.
    slot: usize,
    /// The QoS to grant if the subscription is made.
    granted: u8,
}

/// Where a subscription stands.
enum SubState {
    /// The gateway has the subscribe and has not answered it.
    Pending {
        /// The SUBACK slots waiting for the answer.
        waiters: Vec<Waiter>,
        /// The client has unsubscribed in the meantime.
        cancelled: bool,
    },
    /// In place. Pushes are sent on to the client.
    Active,
    /// The client has unsubscribed. Pushes are dropped, and the entry stays
    /// until the gateway says the subscription is over.
    Ending,
}

/// A subscription the gateway knows about.
struct Subscription {
    /// The topic its pushes are published to: the filter the client
    /// subscribed with. The routing key is what follows `t/`.
    topic: Bytes,
    state: SubState,
    /// The QoS its pushes go out at.
    granted: u8,
    /// Made again for a session the client came back to, rather than
    /// asked for on this connection.
    resumed: bool,
    /// Made again from a position for a session, with nothing pushed for
    /// it yet on this connection.
    catching_up: bool,
    /// Where a session resumes: after this position, the last up to which
    /// the client has had everything. It is the position the subscription
    /// was made at, or made again after, until a record whose items have
    /// all passed is known to be whole.
    after: Option<Position>,
    /// The position of the last push that has passed: sent at QoS 0, or
    /// acknowledged at QoS 1 along with every push before it. The items of
    /// one record share its position, and more of them may be still to
    /// come, so the session resumes after it only once a push from a later
    /// record has been sent.
    passed: Option<Position>,
    /// The QoS 1 pushes sent and not yet passed, oldest first: the packet
    /// identifier, the position, and whether its PUBACK has come.
    unacked: VecDeque<(u16, Position, bool)>,
}

impl Subscription {
    /// A subscription the gateway has been asked for and has not answered.
    fn pending(topic: Bytes, waiters: Vec<Waiter>, granted: u8) -> Subscription {
        Subscription {
            topic,
            state: SubState::Pending {
                waiters,
                cancelled: false,
            },
            granted,
            resumed: false,
            catching_up: false,
            after: None,
            passed: None,
            unacked: VecDeque::new(),
        }
    }

    /// Lets the pushes at the front of `unacked` that have their PUBACK
    /// pass, and moves `after` on as far as that allows. Returns how many
    /// passed, and whether `after` moved.
    fn settle(&mut self) -> (usize, bool) {
        let before = self.after;
        let mut passed = 0;
        while let Some(&(_, position, true)) = self.unacked.front() {
            self.unacked.pop_front();
            self.pass(position);
            passed += 1;
        }
        // A push from a later record shows that the last one passed was
        // whole.
        if let (Some(last), Some(&(_, next, _))) = (self.passed, self.unacked.front())
            && next.lsn > last.lsn
        {
            self.reach(last);
        }
        (passed, self.after != before)
    }

    /// Notes that a push from the record at `position` has passed. The
    /// record passed before it, if it was an earlier one, was whole.
    fn pass(&mut self, position: Position) {
        match self.passed {
            Some(last) if position.lsn > last.lsn => {
                self.reach(last);
                self.passed = Some(position);
            }
            Some(_) => {}
            None => self.passed = Some(position),
        }
    }

    /// Moves `after` on to `position`, if that is further.
    fn reach(&mut self, position: Position) {
        if self.after.is_none_or(|after| position.lsn > after.lsn) {
            self.after = Some(position);
        }
    }

    /// The routing key subscribed to.
    fn key(&self) -> Bytes {
        self.topic.slice(TOPIC_PREFIX..)
    }

    /// What a session keeps of it.
    fn kept(&self) -> Kept {
        Kept {
            granted: self.granted,
            after: if self.granted == 0 { None } else { self.after },
        }
    }
}

/// A SUBSCRIBE whose SUBACK cannot be sent yet.
struct PendingSuback {
    packet_id: u16,
    /// One return code for each request. A slot that is still waiting holds
    /// the failure code.
    codes: Vec<u8>,
    /// How many slots are waiting.
    waiting: usize,
    /// When the first byte of the SUBSCRIBE packet was read.
    started: Nanos,
}

/// MQTT 3.1.1 on one connection, as a server.
///
/// It reads packets off a single-stream [`Connection`], turns publishes and
/// subscriptions into gateway messages by the plain binding, and sends the
/// acknowledgements and pushes the replies call for. See the
/// [crate documentation](crate) for its rules.
pub struct MqttCarrier {
    config: MqttConfig,
    phase: Phase,
    /// `drive` has been called at least once.
    started: bool,
    decoder: Decoder,
    /// When the first byte of the packet currently in `decoder` was read.
    packet_at: Option<Nanos>,
    /// Bytes read and not yet decoded, kept while reading is held back.
    carry: Vec<u8>,
    /// When the bytes currently in `carry` were read from the connection.
    carry_at: Option<Nanos>,
    /// The stream may have bytes: it has not said `Blocked` since the last
    /// `Readable`.
    readable: bool,
    out: Outbox,
    /// Bytes taken by the connection since `out` was last empty.
    written: u64,
    /// Output byte watermarks (`written` offset after the ack's last byte)
    /// and request start times for answers waiting in `out`.
    out_done: VecDeque<(u64, Nanos)>,
    /// Where packets are encoded before they are sent.
    scratch: Vec<u8>,
    /// The password of the CONNECT, stamped on every message.
    credential: Bytes,
    /// One and a half times the client's keep-alive interval. Zero if the
    /// client asked for none.
    keep_alive: Nanos,
    /// When bytes last arrived, or reading was last taken up again.
    last_heard: Nanos,
    /// When CONNECT must have arrived.
    connect_by: Nanos,
    /// The pace of output the client has not taken, while there is any.
    /// Only bytes it takes move it on, and only at the minimum rate
    /// (DX11600).
    stall: Option<Pace>,
    /// The pace of a packet that has begun to arrive and has not ended,
    /// held to the same rate. It runs beside the keep-alive, which any
    /// byte satisfies (DX11602).
    arriving: Option<Pace>,
    /// How many request ids have been handed out.
    requests: u64,
    /// QoS 1 publishes the gateway has not answered, with their packet
    /// identifiers and first-byte arrival times.
    inflight: BTreeMap<RequestId, (u16, Nanos)>,
    /// Every subscription the gateway may still know about.
    subscriptions: BTreeMap<RequestId, Subscription>,
    /// The subscriptions the client counts as its own, by routing key.
    by_key: BTreeMap<Bytes, RequestId>,
    /// SUBSCRIBE packets waiting for outcomes.
    subacks: BTreeMap<u64, PendingSuback>,
    next_suback: u64,
    /// What the carrier holds for the client between calls, charged to the
    /// server's memory budget (D213, D242): all but what the client sent.
    charge: Charge,
    /// What it holds of what the client sent, charged as input, which
    /// leaves the budget's reserve free.
    input: Charge,
    /// The connection's hold on its client's session, for a client that
    /// gave an identifier.
    claim: Option<Claim>,
    /// When a connection that is draining ends whatever is still in flight.
    drain_by: Nanos,
    /// The QoS 1 pushes waiting for their PUBACK, by packet identifier,
    /// with the subscription each belongs to.
    pushes: BTreeMap<u16, RequestId>,
    /// The QoS 1 pushes held: those waiting for their PUBACK, and those
    /// acknowledged behind one sent before them for the same subscription
    /// that is still waiting.
    held_pushes: usize,
    /// The packet identifier the last QoS 1 push was given.
    last_push_id: u16,
}

impl MqttCarrier {
    /// A carrier for a new connection.
    pub fn new(config: MqttConfig) -> MqttCarrier {
        let mut config = config;
        // With a limit of zero the connection could never be read.
        config.max_inflight = config.max_inflight.max(1);
        config.max_pending_subscribes = config.max_pending_subscribes.max(1);
        config.max_unacknowledged = config.max_unacknowledged.clamp(1, usize::from(u16::MAX));
        MqttCarrier {
            // No packet names more filters than the connection may hold
            // subscriptions: one that does is not parsed to its end
            // (DX11609).
            decoder: Decoder::new(config.max_packet).with_max_filters(config.max_subscriptions),
            config,
            phase: Phase::Connecting,
            started: false,
            packet_at: None,
            carry: Vec::new(),
            carry_at: None,
            readable: true,
            out: Outbox::default(),
            written: 0,
            out_done: VecDeque::new(),
            scratch: Vec::new(),
            credential: Bytes::new(),
            keep_alive: 0,
            last_heard: 0,
            connect_by: 0,
            stall: None,
            arriving: None,
            requests: 0,
            inflight: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            by_key: BTreeMap::new(),
            subacks: BTreeMap::new(),
            next_suback: 0,
            charge: Charge::new(),
            input: Charge::new(),
            claim: None,
            drain_by: 0,
            pushes: BTreeMap::new(),
            held_pushes: 0,
            last_push_id: 0,
        }
    }

    /// Whether packets are still being taken from the client.
    fn reading(&self) -> bool {
        matches!(self.phase, Phase::Connecting | Phase::Connected)
    }

    /// Whether reading is held back until the gateway answers something.
    fn paused(&self) -> bool {
        self.inflight.len() >= self.config.max_inflight
            || self.subacks.len() >= self.config.max_pending_subscribes
    }

    /// How long the client may say nothing: one and a half times the
    /// keep-alive it asked for, or the server's own bound if it asked for
    /// none (DX11603). Zero if there is no bound.
    fn silence(&self) -> Nanos {
        if self.keep_alive > 0 {
            self.keep_alive
        } else {
            self.config.idle_timeout
        }
    }

    /// When the client has been silent for too long, if that is being
    /// counted. It is not while reading is held back: the client may well be
    /// sending.
    fn keep_alive_deadline(&self) -> Option<Nanos> {
        let silence = self.silence();
        let counting = self.phase == Phase::Connected && silence > 0 && !self.paused();
        counting.then(|| self.last_heard.saturating_add(silence))
    }

    /// When the packet that is arriving has run out of time, if one is
    /// arriving.
    fn arriving_deadline(&self) -> Option<Nanos> {
        self.arriving
            .filter(|_| self.reading())
            .map(|pace| pace.deadline())
    }

    /// Does everything that can be done now: writes, reads, packets.
    fn pump(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        // The reads of one turn share a buffer, made at the first of them,
        // so it is zeroed once a turn rather than once a read: the last read
        // of a turn mostly finds nothing (D214).
        let mut buf = None;
        loop {
            if self.phase == Phase::Done || !self.flush(conn, gateway, now) {
                return;
            }
            if self.phase == Phase::Closing {
                if self.out.pending() == 0 {
                    // An error here means the connection is already gone.
                    let _ = conn.finish(StreamId::SINGLE);
                    self.finished();
                }
                return;
            }
            if self.phase == Phase::Draining {
                return;
            }
            if !self.advance(conn, gateway, now, &mut buf) && self.reading() {
                return;
            }
        }
    }

    /// Decodes what has been read, or reads more into `buf`, which is made
    /// if it is not there yet. Returns whether to go round again.
    fn advance(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
        buf: &mut Option<[u8; READ_CHUNK]>,
    ) -> bool {
        if self.paused() {
            return false;
        }
        // Looked at before anything more is read: bytes that come once the
        // packet's time has run out buy it no more.
        if self.arriving_deadline().is_some_and(|at| at <= now) {
            self.abandon(conn, TOO_SLOW);
            return false;
        }
        if !self.carry.is_empty() {
            let mut data = std::mem::take(&mut self.carry);
            let read_at = self.carry_at.unwrap_or(now);
            let used = self.consume(&data, read_at, conn, gateway, now);
            if used < data.len() && self.reading() {
                data.drain(..used);
                self.carry = data;
                self.carry_at = Some(read_at);
            } else {
                self.carry_at = None;
            }
            return true;
        }
        if !self.readable {
            return false;
        }
        let buf = buf.get_or_insert_with(|| [0; READ_CHUNK]);
        match conn.read(StreamId::SINGLE, buf) {
            Ok(Read::Data(n)) if n > 0 => {
                let n = n.min(buf.len());
                self.last_heard = now;
                let used = self.consume(&buf[..n], now, conn, gateway, now);
                if used < n && self.reading() {
                    self.carry.extend_from_slice(&buf[used..n]);
                    self.carry_at = Some(now);
                }
                true
            }
            // A read of no bytes is taken for nothing to read, so that a
            // connection that keeps giving one cannot hold the carrier up.
            Ok(Read::Data(_) | Read::Blocked) => {
                self.readable = false;
                false
            }
            Ok(Read::End) => {
                self.readable = false;
                self.arriving = None;
                self.phase = Phase::Closing;
                true
            }
            Err(_) => {
                self.abandon(conn, b"read failed");
                false
            }
        }
    }

    /// Decodes packets out of `data` and handles each, until the data runs
    /// out or reading has to stop. Returns how much of `data` was used.
    fn consume(
        &mut self,
        data: &[u8],
        read_at: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> usize {
        let mut used = 0;
        // How much of `data` belongs to a packet that has not ended.
        let mut unfinished = 0;
        while used < data.len() && self.reading() && !self.paused() {
            // A client's first packet is CONNECT. One that starts with
            // anything else is turned away at that packet's first byte,
            // before any of it is kept (DX11605).
            if self.phase == Phase::Connecting
                && self.decoder.is_idle()
                && data[used] >> 4 != codec::CONNECT
            {
                match self.decoder.decode(&data[used..=used]) {
                    // A byte that starts no packet at all is refused as
                    // that.
                    Err(e) => self.abandon(conn, e.to_string().as_bytes()),
                    Ok(_) => self.abandon(conn, NOT_CONNECT),
                }
                break;
            }
            match self.decoder.decode(&data[used..]) {
                Ok((n, packet)) => {
                    used += n;
                    unfinished += n;
                    if n > 0 && self.packet_at.is_none() {
                        self.packet_at = Some(read_at);
                    }
                    if let Some(packet) = packet {
                        let started = self.packet_at.take().unwrap_or(read_at);
                        // The next packet starts with a time of its own.
                        unfinished = 0;
                        self.arriving = None;
                        self.on_packet(packet, started, conn, gateway, now);
                    }
                }
                Err(DecodeError::UnsupportedLevel) if self.phase == Phase::Connecting => {
                    self.packet_at = None;
                    self.refuse(ReturnCode::UnacceptableProtocolVersion, conn, gateway, now);
                }
                Err(e) => {
                    self.packet_at = None;
                    self.abandon(conn, e.to_string().as_bytes());
                }
            }
        }
        self.note_input(unfinished, now);
        used
    }

    /// Keeps the pace of the packet that is arriving in step with the
    /// decoder, after `moved` bytes of it have come.
    fn note_input(&mut self, moved: usize, now: Nanos) {
        if !self.reading() || self.decoder.is_idle() {
            self.arriving = None;
            return;
        }
        let grace = self.config.write_timeout;
        match &mut self.arriving {
            Some(pace) => pace.moved(now, moved, self.config.min_rate, grace),
            None => self.arriving = Some(Pace::start(now, grace)),
        }
    }

    fn on_packet(
        &mut self,
        packet: Packet,
        started: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        match (self.phase, packet) {
            (Phase::Connecting, Packet::Connect(connect)) => {
                self.on_connect(connect, conn, gateway, now)
            }
            (Phase::Connecting, _) => self.abandon(conn, NOT_CONNECT),
            (_, Packet::Connect(_)) => self.abandon(conn, b"second CONNECT"),
            (_, Packet::Publish(publish)) => self.on_publish(publish, started, conn, gateway, now),
            (_, Packet::Subscribe(subscribe)) => {
                self.on_subscribe(subscribe, started, conn, gateway, now)
            }
            (_, Packet::Unsubscribe(unsubscribe)) => {
                self.on_unsubscribe(unsubscribe, started, conn, gateway, now)
            }
            (_, Packet::Pingreq) => self.send(&Packet::Pingresp, conn, gateway, now),
            (_, Packet::Disconnect) => self.phase = Phase::Closing,
            (_, Packet::Puback { packet_id }) => self.on_puback(packet_id),
            (
                _,
                Packet::Connack(_) | Packet::Suback(_) | Packet::Unsuback { .. } | Packet::Pingresp,
            ) => self.abandon(conn, b"packet a client may not send"),
        }
    }

    fn on_connect(
        &mut self,
        connect: Connect,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        if connect.will.is_some() {
            return self.refuse(ReturnCode::NotAuthorized, conn, gateway, now);
        }
        // A client that wants its session kept must say who it is.
        if connect.client_id.is_empty() && !connect.clean_session {
            return self.refuse(ReturnCode::IdentifierRejected, conn, gateway, now);
        }
        let password = connect.password.unwrap_or_default();
        // The password is kept for as long as the connection lives, to be
        // the credential of every message, so it is counted with what the
        // carrier holds. With no room for it the client is told so, and
        // may come back (DX11608).
        let held = self.holds().saturating_add(password.len());
        if !self.charge.hold(gateway.budget(), held) {
            return self.refuse(ReturnCode::ServerUnavailable, conn, gateway, now);
        }
        // Who the gateway's checks found the client to be, once they have
        // been asked.
        let mut judged: Option<Option<Judged>> = None;
        if self.config.require_credential {
            // A client with no password has presented nothing to judge.
            if password.is_empty() {
                return self.refuse(ReturnCode::BadUserNameOrPassword, conn, gateway, now);
            }
            // Judged before any copy of it is made: one the gateway finds
            // too long is never kept. The checks see it as they will see
            // it on every message that follows (DX11606).
            match judge_connect(&password, conn, gateway) {
                Ok(caller) => judged = Some(caller),
                Err(refusal) => return self.refuse(connack_for(refusal.code), conn, gateway, now),
            }
        }
        let requested = Nanos::from(connect.keep_alive) * SECOND;
        let effective = if self.config.max_keep_alive > 0 && requested > self.config.max_keep_alive
        {
            self.config.max_keep_alive
        } else {
            requested
        };
        self.keep_alive = effective.saturating_add(effective / 2);
        self.last_heard = now;
        // A client that gave an identifier claims its session, and a
        // connection that holds it goes. A claim that would keep a session,
        // or end or take over one, is made only for a client whose
        // password the gateway has judged and accepted, as one that must
        // sign in has had it judged already. A session is its caller's:
        // the principal the checks established, or the password where they
        // established none, so the same identifier under another caller is
        // another session. One that asks for its session to be kept when
        // there is no room is told the server is unavailable, as it is when
        // the subscriptions of its session cannot be made again for now.
        let mut session_present = false;
        if !connect.client_id.is_empty() {
            let keep = !connect.clean_session;
            let claimed = loop {
                let sessions = &self.config.sessions;
                let budget = gateway.budget();
                let judgement = match &judged {
                    None => Judgement::Unjudged,
                    Some(caller) => Judgement::Accepted(caller.as_ref()),
                };
                let id = &connect.client_id;
                match sessions.claim(&password, judgement, id, keep, budget, now) {
                    Ok(claimed) => break claimed,
                    Err(Unclaimed::Unjudged) if judged.is_none() => {
                        match judge_connect(&password, conn, gateway) {
                            Ok(caller) => judged = Some(caller),
                            Err(refusal) => {
                                return self.refuse(connack_for(refusal.code), conn, gateway, now);
                            }
                        }
                    }
                    Err(Unclaimed::LongIdentifier) => {
                        return self.refuse(ReturnCode::IdentifierRejected, conn, gateway, now);
                    }
                    Err(_) => {
                        return self.refuse(ReturnCode::ServerUnavailable, conn, gateway, now);
                    }
                }
            };
            let Claimed {
                claim,
                present,
                resume,
            } = claimed;
            self.claim = Some(claim);
            // Copied, so that it does not keep the whole CONNECT packet
            // alive.
            self.credential = Bytes::copy_from_slice(&password);
            // The name of a session that is not kept lives as long as the
            // connection, and is counted with what the carrier holds.
            if !self.charge.hold(gateway.budget(), self.holds()) {
                self.claim = None;
                return self.refuse(ReturnCode::ServerUnavailable, conn, gateway, now);
            }
            if let Err(code) = self.resume(resume, conn, gateway) {
                // A subscription that would be refused again at every try
                // ends the session, so that the client is told none is
                // present when it comes back, and subscribes afresh.
                if never_succeeds(code)
                    && let Some(claim) = &self.claim
                {
                    claim.lose();
                }
                return self.refuse(ReturnCode::ServerUnavailable, conn, gateway, now);
            }
            session_present = present;
        } else {
            self.credential = Bytes::copy_from_slice(&password);
        }
        self.phase = Phase::Connected;
        let connack = Connack {
            session_present,
            code: ReturnCode::Accepted,
        };
        self.send(&Packet::Connack(connack), conn, gateway, now);
    }

    /// Makes the subscriptions of a kept session again, each to push what
    /// was published after the position the client got to. If the gateway
    /// refuses one, lets go of those it made and returns the refusal's
    /// code.
    fn resume(
        &mut self,
        resume: Vec<(Bytes, Kept)>,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
    ) -> Result<(), RefusalCode> {
        for (key, kept) in resume {
            let request = self.next_request(KIND_SUBSCRIPTION);
            let mut message = Message::subscribe(request, key.clone());
            if let Some(after) = kept.after {
                message = message.with_after(after);
            }
            if let Err(refusal) = gateway.submit(self.stamp(message, conn.in_early_data())) {
                for &request in self.subscriptions.keys() {
                    gateway.drop_subscription(request);
                }
                self.subscriptions.clear();
                self.by_key.clear();
                return Err(refusal.code);
            }
            let topic = Bytes::from([&b"t/"[..], &key[..]].concat());
            let mut subscription = Subscription::pending(topic, Vec::new(), kept.granted);
            subscription.resumed = true;
            subscription.catching_up = kept.after.is_some();
            subscription.after = kept.after;
            self.by_key.insert(key, request);
            self.subscriptions.insert(request, subscription);
        }
        Ok(())
    }

    /// Answers CONNECT with a refusal and ends the connection.
    fn refuse(
        &mut self,
        code: ReturnCode,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        self.send(
            &Packet::Connack(Connack {
                session_present: false,
                code,
            }),
            conn,
            gateway,
            now,
        );
        if self.phase != Phase::Done {
            self.phase = Phase::Closing;
        }
    }

    fn on_publish(
        &mut self,
        publish: Publish,
        started: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let Some(target) = binding::publish_target(&publish.topic) else {
            return self.abandon(conn, b"unknown topic");
        };
        if let Some(id) = publish.packet_id {
            // A repeat of a publish that is still being handled. The PUBACK
            // of the first answers both.
            if self.inflight.values().any(|&(waiting, _)| waiting == id) {
                return;
            }
        }
        let kind = if publish.packet_id.is_some() {
            KIND_QOS1
        } else {
            KIND_QOS0
        };
        let request = self.next_request(kind);
        let message = match target {
            Target::Command { name, key, idem } => {
                let message = Message::command(request, name, key, publish.payload);
                match idem {
                    Some(level) => message.with_idem_text(IdemDomain::Mqtt, level),
                    None => message,
                }
            }
            Target::Signal { name, key } => Message::signal(request, name, key, publish.payload),
        };
        match gateway.submit(self.stamp(message, conn.in_early_data())) {
            Ok(()) => {
                if let Some(id) = publish.packet_id {
                    self.inflight.insert(request, (id, started));
                }
            }
            Err(refusal) if never_succeeds(refusal.code) => self.abandon(conn, b"message refused"),
            // At QoS 1 it gets no PUBACK, and the connection ends so that
            // the client sends it again.
            Err(_) if publish.packet_id.is_some() => self.refused_for_now(now),
            // At QoS 0 it is lost, as QoS 0 allows.
            Err(_) => {}
        }
    }

    /// A QoS 1 publish was refused for a reason that may pass. MQTT 3.1.1
    /// has no packet that says so, and a client sends a publish again only
    /// when it connects again: so nothing more is read, the publishes
    /// already in flight are answered, and then the connection ends
    /// cleanly. What was read and not yet handled is dropped; the client
    /// sends that again too.
    fn refused_for_now(&mut self, now: Nanos) {
        match self.phase {
            Phase::Connected => self.drain_by = now.saturating_add(self.config.write_timeout),
            Phase::Draining => {}
            _ => return,
        }
        self.phase = Phase::Draining;
        self.carry = Vec::new();
        self.carry_at = None;
        self.packet_at = None;
        self.arriving = None;
        self.drained();
    }

    /// Ends a connection that is draining once nothing is in flight.
    fn drained(&mut self) {
        if self.phase == Phase::Draining && self.inflight.is_empty() {
            self.phase = Phase::Closing;
        }
    }

    fn on_subscribe(
        &mut self,
        subscribe: Subscribe,
        started: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let suback = self.next_suback;
        self.next_suback += 1;
        // The decoder lets through no packet with more requests than a
        // connection may hold subscriptions, so this is never longer than
        // that (DX11609).
        let mut codes = vec![SUBACK_FAILURE; subscribe.requests.len()];
        let mut waiting = 0;
        for (slot, wanted) in subscribe.requests.iter().enumerate() {
            let Some(key) = binding::subscription_key(&wanted.filter) else {
                continue;
            };
            let waiter = Waiter {
                suback,
                slot,
                granted: wanted.qos.min(1),
            };
            if let Some(&request) = self.by_key.get(key) {
                match self.subscriptions.get_mut(&request).map(|s| &mut s.state) {
                    // Subscribing again to what is already subscribed
                    // changes only its QoS (MQTT 3.1.1 section 3.8.4).
                    Some(SubState::Active) => {
                        codes[slot] = waiter.granted;
                        self.regrant(request, waiter.granted);
                    }
                    Some(SubState::Pending { waiters, .. }) => {
                        waiters.push(waiter);
                        waiting += 1;
                    }
                    _ => {}
                }
                continue;
            }
            if self.subscriptions.len() >= self.config.max_subscriptions {
                continue;
            }
            let request = self.next_request(KIND_SUBSCRIPTION);
            // Copied, so that it does not keep the whole SUBSCRIBE packet
            // alive.
            let topic = Bytes::copy_from_slice(&wanted.filter);
            let key = topic.slice(TOPIC_PREFIX..);
            let message = self.stamp(
                Message::subscribe(request, key.clone()),
                conn.in_early_data(),
            );
            if gateway.submit(message).is_err() {
                continue;
            }
            self.by_key.insert(key, request);
            let granted = waiter.granted;
            let subscription = Subscription::pending(topic, vec![waiter], granted);
            self.subscriptions.insert(request, subscription);
            waiting += 1;
        }
        let packet_id = subscribe.packet_id;
        if waiting == 0 {
            self.send_answer(
                &Packet::Suback(Suback { packet_id, codes }),
                started,
                conn,
                gateway,
                now,
            );
        } else {
            self.subacks.insert(
                suback,
                PendingSuback {
                    packet_id,
                    codes,
                    waiting,
                    started,
                },
            );
        }
    }

    fn on_unsubscribe(
        &mut self,
        unsubscribe: Unsubscribe,
        started: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        for filter in &unsubscribe.filters {
            let Some(request) =
                binding::subscription_key(filter).and_then(|key| self.by_key.remove(key))
            else {
                continue;
            };
            let Some(subscription) = self.subscriptions.get_mut(&request) else {
                continue;
            };
            let key = subscription.key();
            let unacked = std::mem::take(&mut subscription.unacked);
            match &mut subscription.state {
                // The gateway is told once it has made the subscription.
                SubState::Pending { cancelled, .. } => *cancelled = true,
                SubState::Active => {
                    subscription.state = SubState::Ending;
                    self.end_subscription(request, key.clone(), conn, gateway);
                }
                SubState::Ending => {}
            }
            self.forget_pushes(unacked);
            if let Some(claim) = &self.claim {
                claim.unsubscribed(&key);
            }
        }
        self.send_answer(
            &Packet::Unsuback {
                packet_id: unsubscribe.packet_id,
            },
            started,
            conn,
            gateway,
            now,
        );
    }

    /// Asks the gateway to end a subscription.
    ///
    /// If the gateway refuses, as when the partition's queue is full, the
    /// subscription is let go of without an answer instead, and its entry
    /// goes at once: the client has been told it is over, and no answer will
    /// come to end it.
    fn end_subscription(
        &mut self,
        request: RequestId,
        key: Bytes,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
    ) {
        let message = self.stamp(Message::unsubscribe(request, key), conn.in_early_data());
        if gateway.submit(message).is_err() {
            gateway.drop_subscription(request);
            self.subscriptions.remove(&request);
        }
    }

    /// Handles a reply to a QoS 0 publish. Only a refusal matters.
    fn on_qos0_reply(&mut self, reply: Reply, conn: &mut dyn Connection) {
        if let Reply::Refused(refusal) = reply
            && never_succeeds(refusal.code)
        {
            self.abandon(conn, b"message refused");
        }
    }

    /// Handles a reply to a QoS 1 publish.
    fn on_qos1_reply(
        &mut self,
        request: RequestId,
        reply: Reply,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let Some(&(packet_id, started)) = self.inflight.get(&request) else {
            return;
        };
        if !reply.is_final() {
            return;
        }
        self.inflight.remove(&request);
        match reply {
            // The message was handled. MQTT 3.1.1 cannot say that a command
            // was rejected, so a rejection is acknowledged like a success.
            Reply::Accepted { .. } | Reply::Rejected { .. } | Reply::Signalled => {
                self.send_answer(&Packet::Puback { packet_id }, started, conn, gateway, now);
            }
            Reply::Refused(refusal) if never_succeeds(refusal.code) => {
                self.abandon(conn, b"message refused");
            }
            // Not acknowledged, and the connection ends, so that the client
            // sends it again.
            _ => self.refused_for_now(now),
        }
        self.drained();
    }

    /// Handles a reply or a push for a subscription.
    fn on_subscription_reply(
        &mut self,
        request: RequestId,
        reply: Reply,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        // A connection that is draining reads no PUBACKs, and sends nothing
        // more for its subscriptions.
        if self.phase == Phase::Draining {
            return;
        }
        let Some(subscription) = self.subscriptions.get_mut(&request) else {
            return;
        };
        match reply {
            Reply::Subscribed { mark } => {
                let position = mark.position();
                let SubState::Pending { waiters, cancelled } = &mut subscription.state else {
                    return;
                };
                let (waiters, cancelled) = (std::mem::take(waiters), *cancelled);
                // The QoS last asked for is the one granted.
                if let Some(last) = waiters.last() {
                    subscription.granted = last.granted;
                }
                // One made again for a session resumes where the client got
                // to; any other starts where it was made.
                if subscription.after.is_none() {
                    subscription.after = Some(position);
                }
                let key = subscription.key();
                let kept = subscription.kept();
                let resumed = subscription.resumed;
                // A session with no room for one more subscription fails it.
                let made = cancelled
                    || match &self.claim {
                        Some(claim) if resumed => {
                            claim.update(&key, kept);
                            true
                        }
                        Some(claim) => claim.subscribed(&key, kept, gateway.budget()),
                        None => true,
                    };
                if let Some(subscription) = self.subscriptions.get_mut(&request) {
                    subscription.state = if cancelled || !made {
                        SubState::Ending
                    } else {
                        SubState::Active
                    };
                }
                if !made {
                    self.forget_key(&key, request);
                }
                if cancelled || !made {
                    self.end_subscription(request, key, conn, gateway);
                }
                self.resolve(waiters, made, conn, gateway, now);
            }
            Reply::Push { place, body, .. } => {
                let position = place.position();
                if matches!(subscription.state, SubState::Active) {
                    self.push(request, position, &body, conn, gateway, now);
                }
            }
            // Anything else ends the subscription.
            reply => {
                let Some(mut subscription) = self.subscriptions.remove(&request) else {
                    return;
                };
                self.forget_pushes(std::mem::take(&mut subscription.unacked));
                let key = subscription.key();
                let lagged = matches!(reply, Reply::Lagged { .. });
                let resumed = subscription.resumed;
                // One made again from a position that lags before anything
                // is pushed for it: the log no longer holds what the session
                // missed. The engine says so by making the subscription and
                // at once saying it lags, at the first position it holds.
                let lost = lagged && subscription.catching_up;
                // One made again that is refused for good would be refused
                // again at every reconnect.
                let lasting = resumed
                    && matches!(&reply, Reply::Refused(refusal) if never_succeeds(refusal.code));
                match subscription.state {
                    // The session is ended, so that when the client comes
                    // back it is told none is present, and starts afresh.
                    SubState::Pending {
                        cancelled: false, ..
                    }
                    | SubState::Active
                        if lost =>
                    {
                        if let Some(claim) = &self.claim {
                            claim.lose();
                        }
                        self.abandon(conn, b"session cannot catch up");
                    }
                    SubState::Pending {
                        cancelled: false, ..
                    } if lasting => {
                        if let Some(claim) = &self.claim {
                            claim.lose();
                        }
                        self.abandon(conn, b"session cannot be made again");
                    }
                    // Not made again for now: the session is kept for the
                    // client's next try. One the client has unsubscribed
                    // from in the meantime is nothing to it.
                    SubState::Pending {
                        cancelled: false, ..
                    } if resumed => {
                        self.abandon(conn, b"subscription ended");
                    }
                    SubState::Pending { waiters, .. } => {
                        self.forget_key(&key, request);
                        self.resolve(waiters, false, conn, gateway, now);
                    }
                    // The client thinks it is subscribed and no longer is.
                    // MQTT 3.1.1 cannot tell it, so the connection ends. A
                    // client whose session is kept resumes after the last
                    // push it acknowledged; any other starts over.
                    SubState::Active => {
                        let why: &[u8] = if lagged {
                            b"subscription lagged"
                        } else {
                            b"subscription ended"
                        };
                        self.abandon(conn, why);
                    }
                    SubState::Ending => {}
                }
            }
        }
    }

    /// Changes the QoS a subscription's pushes go out at, as a SUBSCRIBE
    /// for a filter already subscribed to asks.
    fn regrant(&mut self, request: RequestId, granted: u8) {
        let Some(subscription) = self.subscriptions.get_mut(&request) else {
            return;
        };
        if subscription.granted == granted {
            return;
        }
        subscription.granted = granted;
        if let Some(claim) = &self.claim {
            claim.update(&subscription.key(), subscription.kept());
        }
    }

    /// Takes a PUBACK for a push. The pushes acknowledged with every push
    /// before them have passed, and the session moves on past each record
    /// of them known to be whole. A PUBACK for nothing that waits is let
    /// pass.
    fn on_puback(&mut self, packet_id: u16) {
        let Some(request) = self.pushes.remove(&packet_id) else {
            return;
        };
        let Some(subscription) = self.subscriptions.get_mut(&request) else {
            return;
        };
        // An identifier may be given again once its PUBACK has come, so an
        // entry that has its PUBACK may have it too.
        if let Some(entry) = subscription
            .unacked
            .iter_mut()
            .find(|(id, _, acked)| *id == packet_id && !*acked)
        {
            entry.2 = true;
        }
        let (passed, moved) = subscription.settle();
        self.held_pushes = self.held_pushes.saturating_sub(passed);
        if moved
            && subscription.granted > 0
            && let Some(claim) = &self.claim
        {
            claim.update(&subscription.key(), subscription.kept());
        }
    }

    /// Lets go of the pushes of a subscription that has ended: their PUBACKs
    /// no longer matter.
    fn forget_pushes(&mut self, unacked: VecDeque<(u16, Position, bool)>) {
        self.held_pushes = self.held_pushes.saturating_sub(unacked.len());
        for (packet_id, _, acked) in unacked {
            // The identifier of one acknowledged may be another's by now.
            if !acked {
                self.pushes.remove(&packet_id);
            }
        }
    }

    /// Removes a routing key from the client's subscriptions, unless a newer
    /// subscription has taken it over.
    fn forget_key(&mut self, key: &[u8], request: RequestId) {
        if self.by_key.get(key) == Some(&request) {
            self.by_key.remove(key);
        }
    }

    /// Gives SUBACK slots their outcome, and sends each SUBACK that is
    /// complete with it.
    fn resolve(
        &mut self,
        waiters: Vec<Waiter>,
        made: bool,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        for waiter in waiters {
            let Some(pending) = self.subacks.get_mut(&waiter.suback) else {
                continue;
            };
            if made && let Some(code) = pending.codes.get_mut(waiter.slot) {
                *code = waiter.granted;
            }
            pending.waiting = pending.waiting.saturating_sub(1);
            if pending.waiting > 0 {
                continue;
            }
            if let Some(PendingSuback {
                packet_id,
                codes,
                started,
                ..
            }) = self.subacks.remove(&waiter.suback)
            {
                self.send_answer(
                    &Packet::Suback(Suback { packet_id, codes }),
                    started,
                    conn,
                    gateway,
                    now,
                );
            }
        }
    }

    /// Sends a push to the client, at the QoS granted for its
    /// subscription. A client that leaves more QoS 1 pushes unacknowledged
    /// than it may is disconnected: a push counts until it and every push
    /// sent before it for its subscription have their PUBACK.
    fn push(
        &mut self,
        request: RequestId,
        position: Position,
        body: &[u8],
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let qos1 = self
            .subscriptions
            .get(&request)
            .is_some_and(|subscription| subscription.granted > 0);
        if qos1 && self.held_pushes >= self.config.max_unacknowledged {
            return self.abandon(conn, b"too many pushes unacknowledged");
        }
        let packet_id = qos1.then(|| self.next_push_id());
        let Some(subscription) = self.subscriptions.get_mut(&request) else {
            return;
        };
        subscription.catching_up = false;
        let moved = match packet_id {
            Some(id) => {
                subscription.unacked.push_back((id, position, false));
                self.pushes.insert(id, request);
                self.held_pushes += 1;
                subscription.settle().1
            }
            // Passed as it is sent, unless pushes sent before it at QoS 1
            // have not.
            None if subscription.unacked.is_empty() => {
                let before = subscription.after;
                subscription.pass(position);
                subscription.after != before
            }
            None => false,
        };
        if moved
            && qos1
            && let Some(claim) = &self.claim
        {
            claim.update(&subscription.key(), subscription.kept());
        }
        let topic = subscription.topic.clone();
        let mut head = std::mem::take(&mut self.scratch);
        head.clear();
        match codec::encode_publish_head(&topic, packet_id, false, false, body.len(), &mut head) {
            Ok(()) => self.write(conn, gateway, &[&head[..], body], None, now),
            // Too long for any MQTT packet. Closing shows the client that it
            // missed something; dropping the push would hide it.
            Err(_) => self.abandon(conn, b"push cannot be sent"),
        }
        self.scratch = head;
    }

    /// A packet identifier for a QoS 1 push: the one after the last, passing
    /// over zero and any still waiting for a PUBACK. There is always one,
    /// since fewer than 65,535 are held.
    fn next_push_id(&mut self) -> u16 {
        loop {
            self.last_push_id = self.last_push_id.wrapping_add(1);
            if self.last_push_id != 0 && !self.pushes.contains_key(&self.last_push_id) {
                return self.last_push_id;
            }
        }
    }

    /// Sends a packet to the client.
    fn send(
        &mut self,
        packet: &Packet,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        self.send_packet(packet, None, conn, gateway, now);
    }

    /// Sends an acknowledgement for a request whose first byte was read at `started`.
    fn send_answer(
        &mut self,
        packet: &Packet,
        started: Nanos,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        self.send_packet(packet, Some(started), conn, gateway, now);
    }

    fn send_packet(
        &mut self,
        packet: &Packet,
        answer: Option<Nanos>,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) {
        let mut bytes = std::mem::take(&mut self.scratch);
        bytes.clear();
        match codec::encode(packet, &mut bytes) {
            Ok(()) => self.write(conn, gateway, &[&bytes[..]], answer, now),
            Err(_) => self.abandon(conn, b"packet cannot be sent"),
        }
        if bytes.capacity() <= KEEP_CAPACITY {
            self.scratch = bytes;
        }
    }

    /// Hands bytes to the connection, or queues what it does not take.
    fn write(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        parts: &[&[u8]],
        answer: Option<Nanos>,
        now: Nanos,
    ) {
        if self.phase == Phase::Done {
            return;
        }
        let end = answer.map(|_| {
            let total: usize = parts.iter().map(|part| part.len()).sum();
            self.written
                .saturating_add(self.out.pending() as u64)
                .saturating_add(total as u64)
        });
        match self.out.send(conn, parts, self.config.max_pending_output) {
            Ok(moved) => {
                self.written = self.written.saturating_add(moved as u64);
                self.drain_finished(gateway);
                if let (Some(started), Some(end)) = (answer, end) {
                    if self.out.pending() == 0 || end <= self.written {
                        gateway.request_finished(started);
                    } else {
                        self.out_done.push_back((end, started));
                    }
                }
                if self.out.pending() == 0 {
                    self.written = 0;
                }
                self.note_output(moved, gateway, now);
            }
            Err(SendError::Full) => self.abandon(conn, b"client is not reading"),
            Err(SendError::Failed) => self.abandon(conn, b"write failed"),
        }
    }

    /// Writes queued output. Returns false if the connection failed, in
    /// which case the carrier is finished.
    fn flush(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) -> bool {
        match self.out.flush(conn) {
            Ok(moved) => {
                self.written = self.written.saturating_add(moved as u64);
                self.drain_finished(gateway);
                if self.out.pending() == 0 {
                    self.written = 0;
                }
                self.note_output(moved, gateway, now);
                true
            }
            Err(_) => {
                self.abandon(conn, b"write failed");
                false
            }
        }
    }

    fn drain_finished(&mut self, gateway: &mut dyn Dispatch) {
        let empty = self.out.pending() == 0;
        while let Some(&(end, started)) = self.out_done.front() {
            if !empty && end > self.written {
                break;
            }
            self.out_done.pop_front();
            gateway.request_finished(started);
        }
        if self.out_done.is_empty() && self.out_done.capacity() > 64 {
            self.out_done = VecDeque::new();
        }
    }

    /// Keeps the pace of waiting output in step with the queue, after the
    /// connection took `moved` bytes. The more the connection holds, the
    /// faster its client has to take it: what it holds must be able to
    /// drain within the drain time.
    fn note_output(&mut self, moved: usize, gateway: &dyn Dispatch, now: Nanos) {
        if self.out.pending() == 0 {
            self.stall = None;
            return;
        }
        let grace = self.config.write_timeout;
        let rate = Pace::rate_to_drain(
            self.config.min_rate,
            gateway.budget().used(),
            self.config.drain_time,
        );
        match &mut self.stall {
            // Bytes taken once the time has run out buy no more of it.
            Some(pace) if pace.expired(now) => {}
            Some(pace) => pace.moved(now, moved, rate, grace),
            None => self.stall = Some(Pace::start(now, grace)),
        }
    }

    /// Acts on the deadlines that have passed.
    fn expire(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        if self.phase == Phase::Done || !self.flush(conn, gateway, now) {
            return;
        }
        if self.stall.is_some_and(|pace| pace.expired(now)) {
            self.abandon(conn, b"client is not reading");
        } else if self.phase == Phase::Connecting && self.connect_by <= now {
            self.abandon(conn, b"no CONNECT in time");
        } else if self.arriving_deadline().is_some_and(|at| at <= now) {
            self.abandon(conn, TOO_SLOW);
        } else if self.phase == Phase::Draining && self.drain_by <= now {
            // What is still in flight is not waited for any longer. Its
            // client sends it again, as it does the publish refused.
            self.phase = Phase::Closing;
        } else if self.keep_alive_deadline().is_some_and(|at| at <= now) {
            let why: &[u8] = if self.keep_alive > 0 {
                b"keep-alive timeout"
            } else {
                b"idle timeout"
            };
            self.abandon(conn, why);
        }
    }

    /// A fresh request id of the given kind.
    fn next_request(&mut self, kind: u64) -> RequestId {
        self.requests = self.requests.wrapping_add(1);
        (self.requests << KIND_BITS) | kind
    }

    /// Marks a message with what every message from this connection
    /// carries.
    fn stamp(&self, mut message: Message, early: bool) -> Message {
        message.credential = self.credential.clone();
        message.early = early;
        message
    }

    /// The bytes the carrier holds of what the client sent: the part of a
    /// packet that has arrived, and input kept while reading is held back.
    fn input(&self) -> usize {
        self.decoder.held() + self.carry.len()
    }

    /// The other bytes the carrier holds for the client: output the
    /// connection has not taken, the password it connected with, the QoS 1
    /// pushes held, and, for a session that is not kept, its name and the
    /// filters of its subscriptions. A kept session charges its name and
    /// filters itself.
    fn holds(&self) -> usize {
        let pushes = self.held_pushes * PUSH_BYTES;
        let session = match &self.claim {
            Some(claim) if claim.kept() => 0,
            claim => {
                let filters: usize = self
                    .subscriptions
                    .values()
                    .map(|subscription| subscription.topic.len() + SUBSCRIPTION_BYTES)
                    .sum();
                claim.as_ref().map_or(0, Claim::held) + filters
            }
        };
        self.out.pending() + self.credential.len() + pushes + session
    }

    /// Charges what the carrier holds to the server's memory budget, at the
    /// end of each call, what the client sent as input. If the budget has
    /// no room, the connection is given up: MQTT 3.1.1 has no way to tell a
    /// client to slow down.
    fn charge_held(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch) {
        if self.phase == Phase::Done {
            return;
        }
        let (held, input) = (self.holds(), self.input());
        // What either has let go of goes back first, for the other to take.
        self.charge.shrink(held);
        self.input.shrink(input);
        let budget = gateway.budget();
        if !(self.charge.hold(budget, held) && self.input.hold_input(budget, input)) {
            self.abandon(conn, SHORT_OF_MEMORY);
        }
    }

    /// Gives the connection up, without sending what is queued.
    fn abandon(&mut self, conn: &mut dyn Connection, why: &[u8]) {
        if self.phase != Phase::Done {
            conn.close(ABANDONED, why);
            self.finished();
        }
    }

    /// Enters the final state and lets go of everything held.
    fn finished(&mut self) {
        self.phase = Phase::Done;
        self.decoder = Decoder::new(0);
        self.packet_at = None;
        self.out = Outbox::default();
        self.written = 0;
        self.out_done = VecDeque::new();
        self.carry = Vec::new();
        self.carry_at = None;
        self.scratch = Vec::new();
        self.credential = Bytes::new();
        self.stall = None;
        self.arriving = None;
        self.inflight.clear();
        self.subscriptions.clear();
        self.by_key.clear();
        self.subacks.clear();
        self.pushes.clear();
        self.held_pushes = 0;
        self.charge.shrink(0);
        self.input.shrink(0);
        // A kept session waits for its client to come back; any other ends.
        self.claim = None;
    }

    /// Gives the connection up if a newer one has claimed its client's
    /// session. Returns whether it did.
    fn taken_over(&mut self, conn: &mut dyn Connection) -> bool {
        if self.claim.as_ref().is_some_and(Claim::taken) {
            self.abandon(conn, TAKEN_OVER);
            return true;
        }
        false
    }
}

impl Carrier for MqttCarrier {
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos) {
        // Kept sessions idle past their bound are ended by whichever
        // connection is driven, a few at a time. When none is due, this
        // costs one load of an atomic.
        self.config.sessions.sweep(now);
        if self.phase == Phase::Done || self.taken_over(conn) {
            return;
        }
        if let Some(claim) = &mut self.claim {
            claim.seen(now);
        }
        if !self.started {
            self.started = true;
            self.connect_by = now.saturating_add(self.config.connect_timeout);
            // On a transport with many streams, the client has to open the
            // stream before it can be read.
            self.readable = !conn.is_multi_stream();
        }
        while let Some(event) = conn.poll_event() {
            match event {
                // Read at once, so that what the client sent before it went
                // away is handled before its going away is.
                ConnEvent::Readable { stream } if stream == StreamId::SINGLE => {
                    self.readable = true;
                    self.pump(conn, gateway, now);
                }
                ConnEvent::Writable { stream } if stream == StreamId::SINGLE => {
                    self.out.blocked = false;
                }
                ConnEvent::Opened { stream, .. } if stream == StreamId::SINGLE => {
                    self.readable = true;
                }
                // MQTT runs on one stream. Others are turned away.
                ConnEvent::Opened { stream, kind } => {
                    conn.stop(stream, ABANDONED);
                    if kind == StreamKind::Bi {
                        conn.reset(stream, ABANDONED);
                    }
                }
                ConnEvent::Reset { stream, .. } | ConnEvent::Stopped { stream, .. }
                    if stream == StreamId::SINGLE =>
                {
                    self.abandon(conn, b"stream abandoned by the client");
                }
                ConnEvent::Closed { .. } => self.finished(),
                _ => {}
            }
            if self.phase == Phase::Done {
                return;
            }
        }
        self.expire(conn, gateway, now);
        self.pump(conn, gateway, now);
        self.charge_held(conn, gateway);
    }

    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    ) {
        // Once the connection is ending, nothing more is sent on it, but
        // the answers to publishes in flight while it drains.
        if !self.reading() && self.phase != Phase::Draining || self.taken_over(conn) {
            return;
        }
        if let Some(claim) = &mut self.claim {
            claim.seen(now);
        }
        let was_paused = self.paused();
        match out.request & KIND_MASK {
            KIND_QOS0 => self.on_qos0_reply(out.reply, conn),
            KIND_QOS1 => self.on_qos1_reply(out.request, out.reply, conn, gateway, now),
            KIND_SUBSCRIPTION => {
                self.on_subscription_reply(out.request, out.reply, conn, gateway, now)
            }
            _ => {}
        }
        if was_paused && !self.paused() {
            // The silence while nothing was read does not count.
            self.last_heard = now;
        }
        self.pump(conn, gateway, now);
        self.charge_held(conn, gateway);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        if self.phase == Phase::Done {
            return None;
        }
        if !self.started {
            // Ask to be driven at once, to learn the time.
            return Some(0);
        }
        let silent = match self.phase {
            Phase::Connecting => Some(self.connect_by),
            Phase::Draining => Some(self.drain_by),
            _ => self.keep_alive_deadline(),
        };
        let stall = self.stall.map(|pace| pace.deadline());
        [silent, self.arriving_deadline(), stall]
            .into_iter()
            .flatten()
            .min()
    }

    fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Stops reading new packets, finishes `PUBACK` replies for QoS 1
    /// publishes already in flight, and closes cleanly. MQTT 3.1.1 has no
    /// server-to-client disconnect packet; unread publishes go unacknowledged
    /// so the client replays them after reconnecting.
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        if self.phase == Phase::Done || self.taken_over(conn) {
            return true;
        }
        match self.phase {
            Phase::Closing | Phase::Draining | Phase::Done => return true,
            Phase::Connecting => {
                self.started = true;
                self.phase = Phase::Closing;
                self.carry = Vec::new();
                self.arriving = None;
            }
            Phase::Connected => {
                self.started = true;
                self.refused_for_now(now);
            }
        }
        self.pump(conn, gateway, now);
        self.charge_held(conn, gateway);
        true
    }
}

/// Hands the gateway a CONNECT to judge, under the carrier's reserved name,
/// with `password` as its credential. Returns who the checks found the
/// client to be, if the gateway says.
fn judge_connect(
    password: &Bytes,
    conn: &mut dyn Connection,
    gateway: &mut dyn Dispatch,
) -> Result<Option<Judged>, Refusal> {
    let mut ask = Message::query(0, CONNECT_NAME, Bytes::new(), Bytes::new())
        .with_credential(password.clone());
    ask.early = conn.in_early_data();
    gateway.judge_caller(ask)
}

/// The CONNACK return code for a CONNECT the gateway refused with `code`.
///
/// MQTT 3.1.1 has three to choose from. A credential that was not accepted
/// as it stands is a bad user name or password; a client that may not
/// connect whatever it presents is not authorized; and any refusal that
/// may pass, a rate limit or a server that is stopping among them, is the
/// server being unavailable, which a client takes as leave to try again
/// (DX11607).
fn connack_for(code: RefusalCode) -> ReturnCode {
    match code {
        RefusalCode::Unauthorized | RefusalCode::TooLarge | RefusalCode::BadMessage => {
            ReturnCode::BadUserNameOrPassword
        }
        code if never_succeeds(code) => ReturnCode::NotAuthorized,
        _ => ReturnCode::ServerUnavailable,
    }
}

/// Whether a refusal with this code would be given again however often the
/// message were repeated.
fn never_succeeds(code: RefusalCode) -> bool {
    matches!(
        code,
        RefusalCode::Unauthorized
            | RefusalCode::Forbidden
            | RefusalCode::TooLarge
            | RefusalCode::BadMessage
            | RefusalCode::Unsupported
            | RefusalCode::NotFound
    )
}

#[cfg(test)]
mod tests {
    use zr_gateway::Budget;
    use zr_gateway::testing::{MemConn, Recorder};

    use super::*;
    use crate::session::SWEEP_MOST;
    use crate::{SessionLimits, Sessions};

    /// Settings whose table ends a kept session `max_idle` after its
    /// connection let go of it.
    fn idle_for(max_idle: Nanos) -> MqttConfig {
        MqttConfig {
            sessions: Sessions::with_limits(SessionLimits {
                max_idle,
                ..SessionLimits::default()
            }),
            ..MqttConfig::default()
        }
    }

    /// Keeps `count` sessions in `sessions`, charged to `budget`, each let
    /// go of at time zero.
    fn let_go(sessions: &Sessions, count: usize, budget: &Budget) {
        for n in 0..count {
            let id = format!("client-{n}");
            let judged = Judgement::Accepted(None);
            let claimed = sessions.claim(b"pw", judged, id.as_bytes(), true, budget, 0);
            drop(claimed.map(|claimed| claimed.claim).expect("room"));
        }
    }

    /// A connection on which nothing arrives, and its carrier.
    struct Quiet {
        carrier: MqttCarrier,
        conn: MemConn,
        gateway: Recorder,
        _client: MemConn,
    }

    impl Quiet {
        fn new(config: MqttConfig) -> Quiet {
            let (client, conn) = MemConn::pair_single();
            Quiet {
                carrier: MqttCarrier::new(config),
                conn,
                gateway: Recorder::default(),
                _client: client,
            }
        }

        fn drive(&mut self, now: Nanos) {
            self.carrier.drive(&mut self.conn, &mut self.gateway, now);
            assert!(!self.carrier.is_done());
        }
    }

    #[test]
    fn a_drive_takes_the_table_lock_only_when_a_sweep_is_due() {
        let config = idle_for(1_000);
        let sessions = config.sessions.clone();
        let budget = Budget::new(1 << 20);
        let_go(&sessions, 1, &budget);
        let mut quiet = Quiet::new(config);
        let locks = sessions.locks();
        for now in [0, 500, 999] {
            quiet.drive(now);
        }
        assert_eq!(sessions.locks(), locks, "no sweep is due");
        quiet.drive(1_000);
        assert_eq!(sessions.locks(), locks + 1, "one sweep is due");
        assert_eq!(sessions.kept(), 0);
        assert_eq!(budget.used(), 0);
        let locks = sessions.locks();
        for now in [1_000, 1_001, 2_000, SECOND] {
            quiet.drive(now);
        }
        assert_eq!(sessions.locks(), locks, "nothing is left to sweep");
    }

    #[test]
    fn a_sweep_ends_at_most_its_bound_and_is_due_again_while_more_are() {
        let config = idle_for(1_000);
        let sessions = config.sessions.clone();
        let budget = Budget::new(1 << 20);
        let_go(&sessions, SWEEP_MOST + 8, &budget);
        let mut quiet = Quiet::new(config);
        quiet.drive(1_000);
        assert_eq!(sessions.kept(), 8);
        assert!(budget.used() > 0);
        quiet.drive(1_000);
        assert_eq!(sessions.kept(), 0);
        assert_eq!(budget.used(), 0);
        let locks = sessions.locks();
        quiet.drive(1_001);
        assert_eq!(sessions.locks(), locks);
    }

    #[test]
    fn a_table_that_sets_no_bound_on_idleness_is_never_swept() {
        let config = idle_for(0);
        let sessions = config.sessions.clone();
        let budget = Budget::new(1 << 20);
        let_go(&sessions, 1, &budget);
        let mut quiet = Quiet::new(config);
        let locks = sessions.locks();
        for now in [0, 1_000, 9 * SECOND] {
            quiet.drive(now);
        }
        assert_eq!(sessions.locks(), locks);
        assert_eq!(sessions.kept(), 1);
    }

    #[test]
    fn a_session_let_go_of_while_another_waits_is_swept_in_its_turn() {
        let config = idle_for(1_000);
        let sessions = config.sessions.clone();
        let budget = Budget::new(1 << 20);
        let_go(&sessions, 1, &budget);
        let judged = Judgement::Accepted(None);
        let later = sessions.claim(b"pw", judged, b"later", true, &budget, 0);
        let mut later = later.map(|claimed| claimed.claim).expect("room");
        later.seen(600);
        drop(later);
        let mut quiet = Quiet::new(config);
        quiet.drive(1_000);
        assert_eq!(sessions.kept(), 1);
        let locks = sessions.locks();
        quiet.drive(1_599);
        assert_eq!(sessions.locks(), locks, "the next is due at 1,600");
        quiet.drive(1_600);
        assert_eq!(sessions.kept(), 0);
        assert_eq!(budget.used(), 0);
    }
}
