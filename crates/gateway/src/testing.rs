//! In-memory stand-ins for testing carriers without a network.
//!
//! [`MemConn`] is a connection whose other end is another `MemConn` in the
//! same process. It keeps the contract of [`Connection`] exactly, including
//! flow control and the once-only `Readable` and `Writable` events, so a
//! carrier that works against it works against a real transport.
//!
//! [`Recorder`] is a gateway that records what carriers hand it.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_core::{BlobRef, Refusal, Timestamp};

use crate::budget::Budget;
use crate::carrier::Dispatch;
use crate::conn::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport,
};
use crate::message::{Message, RequestId};

/// One direction of one stream.
#[derive(Default)]
struct Pipe {
    buf: VecDeque<u8>,
    fin: bool,
    reset: Option<u64>,
    stopped: Option<u64>,
    /// The reader has seen `Blocked` (or nothing yet) and wants an event.
    reader_armed: bool,
    /// A write was cut short and the writer wants an event.
    writer_waiting: bool,
    /// The reader read the end or an error; nothing more will be reported.
    reader_done: bool,
}

struct Stream {
    /// `pipes[s]` holds bytes travelling towards side `s`. A one-way stream
    /// has only the pipe towards the side that did not open it.
    pipes: [Option<Pipe>; 2],
}

struct Shared {
    multi: bool,
    window: usize,
    max_streams: u64,
    streams: BTreeMap<u64, Stream>,
    events: [VecDeque<ConnEvent>; 2],
    opened: [[u64; 2]; 2],
    closed: [bool; 2],
    early: bool,
    /// Side `s` has started TLS and its handshake has not finished. Bytes
    /// sent to it are dropped, as the handshake would take them.
    starting_tls: [bool; 2],
}

/// One end of an in-memory connection.
///
/// Side 0 is the client and side 1 the server, which matters only for stream
/// numbering.
pub struct MemConn {
    side: usize,
    info: ConnInfo,
    /// This end can start TLS, and has not.
    tls_offered: bool,
    shared: Arc<Mutex<Shared>>,
}

impl MemConn {
    fn make(multi: bool, window: usize) -> (MemConn, MemConn) {
        let mut streams = BTreeMap::new();
        if !multi {
            let pipe = || {
                Some(Pipe {
                    reader_armed: true,
                    ..Pipe::default()
                })
            };
            streams.insert(
                0,
                Stream {
                    pipes: [pipe(), pipe()],
                },
            );
        }
        let shared = Arc::new(Mutex::new(Shared {
            multi,
            window,
            max_streams: 1 << 20,
            streams,
            events: [VecDeque::new(), VecDeque::new()],
            opened: [[0; 2]; 2],
            closed: [false; 2],
            early: false,
            starting_tls: [false; 2],
        }));
        let client = MemConn {
            side: 0,
            info: ConnInfo::memory(1),
            tls_offered: false,
            shared: shared.clone(),
        };
        let server = MemConn {
            side: 1,
            info: ConnInfo::memory(1),
            tls_offered: false,
            shared,
        };
        (client, server)
    }

    /// A connected pair with one two-way stream, like TCP. Returns the client
    /// end and the server end.
    pub fn pair_single() -> (MemConn, MemConn) {
        MemConn::make(false, 64 * 1024)
    }

    /// A connected pair that carries many streams, like QUIC. Returns the
    /// client end and the server end.
    pub fn pair_multi() -> (MemConn, MemConn) {
        MemConn::make(true, 64 * 1024)
    }

    /// Sets how many unread bytes each direction of each stream may hold.
    /// A write beyond that is cut short.
    pub fn set_window(&self, bytes: usize) {
        self.shared.lock().unwrap().window = bytes.max(1);
    }

    /// Sets how many streams of each direction each side may open.
    pub fn set_max_streams(&self, n: u64) {
        self.shared.lock().unwrap().max_streams = n;
    }

    /// Makes both ends report, or stop reporting, that they are reading early
    /// data. Turning it off queues [`ConnEvent::Connected`] for both ends.
    pub fn set_early(&self, early: bool) {
        let mut s = self.shared.lock().unwrap();
        if s.early && !early {
            s.events[0].push_back(ConnEvent::Connected);
            s.events[1].push_back(ConnEvent::Connected);
        }
        s.early = early;
    }

    /// The connection details, to change for a test.
    pub fn info_mut(&mut self) -> &mut ConnInfo {
        &mut self.info
    }

    /// Lets this end start TLS with [`Connection::start_tls`], as the
    /// server of a plain TCP connection whose listener has a certificate
    /// can.
    pub fn offer_tls(&mut self) {
        self.tls_offered = true;
    }

    /// Whether this end has started TLS and its handshake has not finished.
    pub fn is_starting_tls(&self) -> bool {
        self.shared.lock().unwrap().starting_tls[self.side]
    }

    /// Finishes the handshake that [`Connection::start_tls`] began: the
    /// transport is now TLS, what is sent to this end reaches it again, and
    /// [`ConnEvent::Connected`] is queued for it. Panics if no handshake was
    /// begun.
    pub fn finish_tls(&mut self) {
        let mut s = self.shared.lock().unwrap();
        assert!(s.starting_tls[self.side], "TLS was not started");
        s.starting_tls[self.side] = false;
        s.events[self.side].push_back(ConnEvent::Connected);
        drop(s);
        self.info.transport = Transport::Tls;
    }

    /// Takes every queued event.
    pub fn events(&mut self) -> Vec<ConnEvent> {
        let mut v = Vec::new();
        while let Some(e) = self.poll_event() {
            v.push(e);
        }
        v
    }

    /// Writes all of `data`, panicking if the stream cannot take it all.
    pub fn write_all(&mut self, stream: StreamId, data: &[u8]) {
        let n = self.write(stream, data).expect("write failed");
        assert_eq!(
            n,
            data.len(),
            "stream {stream} took {n} of {} bytes",
            data.len()
        );
    }

    /// Reads everything available on a stream. The second value is true if
    /// the end of the stream was reached.
    pub fn read_available(&mut self, stream: StreamId) -> Result<(Vec<u8>, bool), StreamError> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.read(stream, &mut buf)? {
                Read::Data(n) => out.extend_from_slice(&buf[..n]),
                Read::End => return Ok((out, true)),
                Read::Blocked => return Ok((out, false)),
            }
        }
    }

    fn peer(&self) -> usize {
        1 - self.side
    }
}

impl Connection for MemConn {
    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn is_multi_stream(&self) -> bool {
        self.shared.lock().unwrap().multi
    }

    fn in_early_data(&self) -> bool {
        self.shared.lock().unwrap().early
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.shared.lock().unwrap().events[self.side].pop_front()
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        let (me, peer) = (self.side, self.peer());
        let mut s = self.shared.lock().unwrap();
        if s.closed[0] || s.closed[1] {
            return Err(StreamError::Closed);
        }
        if !s.multi {
            return Err(StreamError::Unsupported);
        }
        let k = if kind == StreamKind::Bi { 0 } else { 1 };
        if s.opened[me][k] >= s.max_streams {
            return Err(StreamError::Limit);
        }
        let id = (s.opened[me][k] << 2) | ((k as u64) << 1) | me as u64;
        s.opened[me][k] += 1;
        let pipe = || {
            Some(Pipe {
                reader_armed: true,
                ..Pipe::default()
            })
        };
        let mut pipes = [None, None];
        pipes[peer] = pipe();
        if kind == StreamKind::Bi {
            pipes[me] = pipe();
        }
        s.streams.insert(id, Stream { pipes });
        s.events[peer].push_back(ConnEvent::Opened {
            stream: StreamId(id),
            kind,
        });
        Ok(StreamId(id))
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        let (me, peer) = (self.side, self.peer());
        let mut s = self.shared.lock().unwrap();
        let closed = s.closed[0] || s.closed[1];
        let st = s.streams.get_mut(&stream.0).ok_or(StreamError::Unknown)?;
        let pipe = st.pipes[me].as_mut().ok_or(StreamError::Unknown)?;
        if let Some(code) = pipe.reset {
            pipe.reader_done = true;
            return Err(StreamError::Reset(code));
        }
        if pipe.stopped.is_some() {
            return Err(StreamError::Unknown);
        }
        if !pipe.buf.is_empty() && !buf.is_empty() {
            let n = buf.len().min(pipe.buf.len());
            for (i, b) in pipe.buf.drain(..n).enumerate() {
                buf[i] = b;
            }
            let wake = pipe.writer_waiting;
            pipe.writer_waiting = false;
            if wake {
                s.events[peer].push_back(ConnEvent::Writable { stream });
            }
            return Ok(Read::Data(n));
        }
        if pipe.buf.is_empty() && pipe.fin {
            pipe.reader_done = true;
            return Ok(Read::End);
        }
        if closed {
            return Err(StreamError::Closed);
        }
        pipe.reader_armed = true;
        Ok(Read::Blocked)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        let peer = self.peer();
        let mut s = self.shared.lock().unwrap();
        if s.closed[0] || s.closed[1] {
            return Err(StreamError::Closed);
        }
        let window = s.window;
        let handshake = s.starting_tls[peer];
        let st = s.streams.get_mut(&stream.0).ok_or(StreamError::Unknown)?;
        let pipe = st.pipes[peer].as_mut().ok_or(StreamError::Unknown)?;
        if let Some(code) = pipe.stopped {
            return Err(StreamError::Stopped(code));
        }
        if pipe.fin || pipe.reset.is_some() {
            return Err(StreamError::Finished);
        }
        if handshake {
            return Ok(data.len());
        }
        let room = window.saturating_sub(pipe.buf.len());
        let n = room.min(data.len());
        pipe.buf.extend(&data[..n]);
        if n < data.len() {
            pipe.writer_waiting = true;
        }
        let notify = n > 0 && pipe.reader_armed;
        if notify {
            pipe.reader_armed = false;
            s.events[peer].push_back(ConnEvent::Readable { stream });
        }
        Ok(n)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        let peer = self.peer();
        let mut s = self.shared.lock().unwrap();
        if s.closed[0] || s.closed[1] {
            return Err(StreamError::Closed);
        }
        let st = s.streams.get_mut(&stream.0).ok_or(StreamError::Unknown)?;
        let pipe = st.pipes[peer].as_mut().ok_or(StreamError::Unknown)?;
        if let Some(code) = pipe.stopped {
            return Err(StreamError::Stopped(code));
        }
        if pipe.fin || pipe.reset.is_some() {
            return Err(StreamError::Finished);
        }
        pipe.fin = true;
        let notify = pipe.reader_armed;
        if notify {
            pipe.reader_armed = false;
            s.events[peer].push_back(ConnEvent::Readable { stream });
        }
        Ok(())
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        let peer = self.peer();
        let mut s = self.shared.lock().unwrap();
        if !s.multi {
            drop(s);
            self.close(code, b"");
            return;
        }
        if s.closed[0] || s.closed[1] {
            return;
        }
        let Some(st) = s.streams.get_mut(&stream.0) else {
            return;
        };
        let Some(pipe) = st.pipes[peer].as_mut() else {
            return;
        };
        if pipe.fin && pipe.buf.is_empty() || pipe.reset.is_some() || pipe.reader_done {
            return;
        }
        pipe.buf.clear();
        pipe.reset = Some(code);
        s.events[peer].push_back(ConnEvent::Reset { stream, code });
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        let (me, peer) = (self.side, self.peer());
        let mut s = self.shared.lock().unwrap();
        if !s.multi {
            drop(s);
            self.close(code, b"");
            return;
        }
        if s.closed[0] || s.closed[1] {
            return;
        }
        let Some(st) = s.streams.get_mut(&stream.0) else {
            return;
        };
        let Some(pipe) = st.pipes[me].as_mut() else {
            return;
        };
        if pipe.stopped.is_some() || pipe.reader_done || pipe.reset.is_some() {
            return;
        }
        pipe.buf.clear();
        pipe.stopped = Some(code);
        s.events[peer].push_back(ConnEvent::Stopped { stream, code });
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        let (me, peer) = (self.side, self.peer());
        let mut s = self.shared.lock().unwrap();
        if s.closed[0] || s.closed[1] {
            return;
        }
        s.closed[me] = true;
        s.events[me].push_back(ConnEvent::Closed {
            reason: CloseReason::Local,
        });
        s.events[peer].push_back(ConnEvent::Closed {
            reason: CloseReason::Peer {
                code,
                reason: Bytes::copy_from_slice(reason),
            },
        });
    }

    fn can_start_tls(&self) -> bool {
        self.tls_offered
    }

    /// Starts the handshake, which [`MemConn::finish_tls`] finishes. What
    /// this end has not read is dropped, and so is whatever is sent to it
    /// until then.
    fn start_tls(&mut self) -> bool {
        if !self.tls_offered {
            return false;
        }
        self.tls_offered = false;
        let me = self.side;
        let mut s = self.shared.lock().unwrap();
        s.starting_tls[me] = true;
        if let Some(pipe) = s
            .streams
            .get_mut(&StreamId::SINGLE.0)
            .and_then(|stream| stream.pipes[me].as_mut())
        {
            pipe.buf.clear();
        }
        true
    }
}

/// A gateway that records what it is handed and answers as it is told.
#[derive(Default)]
pub struct Recorder {
    /// Messages submitted and not refused, in order.
    pub messages: Vec<Message>,
    /// Messages handed over to be judged and not refused, in order. They
    /// are not among `messages`: nothing is routed for them.
    pub judged: Vec<Message>,
    /// Blobs handed over to be stored.
    pub stored: Vec<(RequestId, Bytes)>,
    /// Blobs asked for.
    pub loaded: Vec<(RequestId, BlobRef)>,
    /// Subscriptions let go of without an answer.
    pub dropped: Vec<RequestId>,
    /// What came with each blob request, in order.
    pub blob_asks: Vec<Message>,
    /// Refusals to hand out, one per call, before anything is recorded.
    pub refuse: VecDeque<Refusal>,
    /// The time `wall` reports.
    pub now: Timestamp,
    /// The budget `budget` reports: unlimited unless a test sets one.
    pub budget: Budget,
    /// Who `judge_caller` says the sender of a message it lets through is:
    /// no one is said unless a test sets one.
    pub caller: Option<crate::carrier::Judged>,
    /// Start times passed to [`Dispatch::request_finished`].
    pub finished: Vec<zr_core::Nanos>,
}

impl Recorder {
    /// A recorder that accepts everything.
    pub fn new() -> Recorder {
        Recorder::default()
    }

    /// Takes the recorded messages.
    pub fn take(&mut self) -> Vec<Message> {
        std::mem::take(&mut self.messages)
    }
}

impl Dispatch for Recorder {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        if let Some(r) = self.refuse.pop_front() {
            return Err(r);
        }
        self.messages.push(message);
        Ok(())
    }

    fn judge(&mut self, message: Message) -> Result<(), Refusal> {
        if let Some(r) = self.refuse.pop_front() {
            return Err(r);
        }
        self.judged.push(message);
        Ok(())
    }

    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal> {
        if let Some(r) = self.refuse.pop_front() {
            return Err(r);
        }
        self.stored.push((ask.request, data));
        self.blob_asks.push(ask);
        Ok(())
    }

    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal> {
        if let Some(r) = self.refuse.pop_front() {
            return Err(r);
        }
        self.loaded.push((ask.request, blob));
        self.blob_asks.push(ask);
        Ok(())
    }

    fn drop_subscription(&mut self, request: RequestId) {
        self.dropped.push(request);
    }

    fn wall(&self) -> Timestamp {
        self.now
    }

    fn budget(&self) -> &Budget {
        &self.budget
    }

    fn judge_caller(
        &mut self,
        message: Message,
    ) -> Result<Option<crate::carrier::Judged>, Refusal> {
        self.judge(message)?;
        Ok(self.caller.clone())
    }

    fn request_finished(&mut self, started: zr_core::Nanos) {
        self.finished.push(started);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_stream_round_trip_with_end() {
        let (mut c, mut s) = MemConn::pair_single();
        assert!(!c.is_multi_stream());
        assert_eq!(c.open(StreamKind::Bi), Err(StreamError::Unsupported));
        c.write_all(StreamId::SINGLE, b"hello");
        assert_eq!(
            s.events(),
            vec![ConnEvent::Readable {
                stream: StreamId::SINGLE
            }]
        );
        // More data before the reader has drained raises no second event.
        c.write_all(StreamId::SINGLE, b" world");
        assert!(s.events().is_empty());
        assert_eq!(
            s.read_available(StreamId::SINGLE).unwrap(),
            (b"hello world".to_vec(), false)
        );
        c.finish(StreamId::SINGLE).unwrap();
        assert_eq!(
            s.events(),
            vec![ConnEvent::Readable {
                stream: StreamId::SINGLE
            }]
        );
        assert_eq!(s.read_available(StreamId::SINGLE).unwrap(), (vec![], true));
        assert_eq!(c.write(StreamId::SINGLE, b"x"), Err(StreamError::Finished));
        // The other direction is still open.
        s.write_all(StreamId::SINGLE, b"bye");
        assert_eq!(c.read_available(StreamId::SINGLE).unwrap().0, b"bye");
    }

    #[test]
    fn streams_are_numbered_like_quic() {
        let (mut c, mut s) = MemConn::pair_multi();
        assert_eq!(c.open(StreamKind::Bi).unwrap(), StreamId(0));
        assert_eq!(c.open(StreamKind::Bi).unwrap(), StreamId(4));
        assert_eq!(c.open(StreamKind::Uni).unwrap(), StreamId(2));
        assert_eq!(s.open(StreamKind::Bi).unwrap(), StreamId(1));
        assert_eq!(s.open(StreamKind::Uni).unwrap(), StreamId(3));
        assert_eq!(s.open(StreamKind::Uni).unwrap(), StreamId(7));
        assert!(StreamId(4).client_initiated() && StreamId(4).kind() == StreamKind::Bi);
        assert!(!StreamId(7).client_initiated() && StreamId(7).kind() == StreamKind::Uni);
        assert_eq!(
            s.events(),
            vec![
                ConnEvent::Opened {
                    stream: StreamId(0),
                    kind: StreamKind::Bi
                },
                ConnEvent::Opened {
                    stream: StreamId(4),
                    kind: StreamKind::Bi
                },
                ConnEvent::Opened {
                    stream: StreamId(2),
                    kind: StreamKind::Uni
                },
            ]
        );
        // A one-way stream cannot be written by the side that did not open it.
        assert_eq!(s.write(StreamId(2), b"x"), Err(StreamError::Unknown));
        assert_eq!(
            c.read(StreamId(2), &mut [0u8; 4]),
            Err(StreamError::Unknown)
        );
    }

    #[test]
    fn a_full_window_cuts_the_write_and_reports_writable_later() {
        let (mut c, mut s) = MemConn::pair_multi();
        c.set_window(4);
        let id = c.open(StreamKind::Bi).unwrap();
        assert_eq!(c.write(id, b"abcdef").unwrap(), 4);
        assert_eq!(c.write(id, b"ef").unwrap(), 0);
        assert!(c.events().is_empty());
        let mut buf = [0u8; 2];
        assert_eq!(s.read(id, &mut buf).unwrap(), Read::Data(2));
        assert_eq!(c.events(), vec![ConnEvent::Writable { stream: id }]);
        assert_eq!(c.write(id, b"ef").unwrap(), 2);
        assert_eq!(s.read_available(id).unwrap().0, b"cdef");
    }

    #[test]
    fn reset_and_stop_reach_the_peer() {
        let (mut c, mut s) = MemConn::pair_multi();
        let id = c.open(StreamKind::Bi).unwrap();
        c.write_all(id, b"partial");
        s.events();
        c.reset(id, 42);
        assert_eq!(
            s.events(),
            vec![ConnEvent::Reset {
                stream: id,
                code: 42
            }]
        );
        assert_eq!(s.read(id, &mut [0u8; 8]), Err(StreamError::Reset(42)));
        // Stop the other direction.
        c.stop(id, 7);
        assert_eq!(
            s.events(),
            vec![ConnEvent::Stopped {
                stream: id,
                code: 7
            }]
        );
        assert_eq!(s.write(id, b"x"), Err(StreamError::Stopped(7)));
    }

    #[test]
    fn close_ends_both_sides() {
        let (mut c, mut s) = MemConn::pair_multi();
        let id = c.open(StreamKind::Bi).unwrap();
        s.events();
        s.close(3, b"going away");
        assert_eq!(
            s.events(),
            vec![ConnEvent::Closed {
                reason: CloseReason::Local
            }]
        );
        assert_eq!(
            c.events(),
            vec![ConnEvent::Closed {
                reason: CloseReason::Peer {
                    code: 3,
                    reason: Bytes::from_static(b"going away")
                }
            }]
        );
        assert_eq!(c.write(id, b"x"), Err(StreamError::Closed));
        assert_eq!(c.open(StreamKind::Bi), Err(StreamError::Closed));
    }

    #[test]
    fn stream_limit_and_early_data() {
        let (mut c, mut s) = MemConn::pair_multi();
        c.set_max_streams(1);
        c.open(StreamKind::Bi).unwrap();
        assert_eq!(c.open(StreamKind::Bi), Err(StreamError::Limit));
        c.open(StreamKind::Uni).unwrap();
        c.set_early(true);
        assert!(s.in_early_data());
        s.events();
        c.set_early(false);
        assert!(!s.in_early_data());
        assert_eq!(s.events(), vec![ConnEvent::Connected]);
    }

    #[test]
    fn tls_started_on_a_stream_drops_what_came_before_and_during_the_handshake() {
        let (mut c, mut s) = MemConn::pair_single();
        assert!(!s.can_start_tls());
        assert!(!s.start_tls());
        s.offer_tls();
        assert!(s.can_start_tls());
        c.write_all(StreamId::SINGLE, b"before");
        assert!(s.start_tls());
        assert!(!s.can_start_tls());
        assert!(s.is_starting_tls());
        // The handshake takes what is sent while it runs.
        c.write_all(StreamId::SINGLE, b"during");
        let mut buf = [0u8; 16];
        assert_eq!(s.read(StreamId::SINGLE, &mut buf), Ok(Read::Blocked));
        s.events();
        s.finish_tls();
        assert!(!s.is_starting_tls());
        assert_eq!(s.events(), vec![ConnEvent::Connected]);
        assert_eq!(s.info().transport, Transport::Tls);
        assert!(!s.start_tls());
        c.write_all(StreamId::SINGLE, b"after");
        assert_eq!(
            s.read_available(StreamId::SINGLE),
            Ok((b"after".to_vec(), false))
        );
    }

    #[test]
    fn recorder_records_and_refuses() {
        let mut r = Recorder::new();
        r.refuse.push_back(Refusal::overloaded(10));
        assert!(r.submit(Message::subscribe(1, "k")).is_err());
        r.submit(Message::subscribe(2, "k")).unwrap();
        r.store_blob(Message::store_blob(3), Bytes::from_static(b"b"))
            .unwrap();
        assert_eq!(r.take().len(), 1);
        assert_eq!(r.stored.len(), 1);
    }
}
