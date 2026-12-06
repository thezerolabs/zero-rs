//! Connections that fail under the carrier: errors from reads and writes,
//! and streams the client abandons.

mod support;

use std::collections::VecDeque;

use bytes::Bytes;
use support::{SECOND, Script};
use zero_rs_h1::{H1Carrier, H1Config};
use zr_core::{Lsn, Position};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier, ConnEvent, ConnInfo, Connection, Outbound, Read, Reply, StreamError, StreamId,
    StreamKind,
};

/// The server end of an in-memory connection, with faults to switch on.
struct Faulty {
    inner: MemConn,
    /// Events reported before the connection's own.
    events: VecDeque<ConnEvent>,
    fail_writes: bool,
    fail_reads: bool,
    /// Reads report zero bytes instead of blocking.
    empty_reads: bool,
    reads: usize,
    /// The code the carrier closed the connection with.
    closed_with: Option<u64>,
    finished: bool,
}

impl Connection for Faulty {
    fn info(&self) -> &ConnInfo {
        self.inner.info()
    }

    fn is_multi_stream(&self) -> bool {
        false
    }

    fn in_early_data(&self) -> bool {
        self.inner.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.events.pop_front().or_else(|| self.inner.poll_event())
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.inner.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        self.reads += 1;
        assert!(
            self.reads < 100_000,
            "the carrier keeps reading without progress"
        );
        if self.fail_reads {
            return Err(StreamError::Closed);
        }
        match self.inner.read(stream, buf)? {
            Read::Blocked if self.empty_reads => Ok(Read::Data(0)),
            other => Ok(other),
        }
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.fail_writes {
            return Err(StreamError::Closed);
        }
        self.inner.write(stream, data)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.finished = true;
        self.inner.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.inner.reset(stream, code);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.inner.stop(stream, code);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.closed_with = Some(code);
        self.inner.close(code, reason);
    }
}

struct Rig {
    client: MemConn,
    conn: Faulty,
    carrier: H1Carrier<Script>,
    gateway: Recorder,
    now: u64,
}

impl Rig {
    fn new() -> Rig {
        let (client, server) = MemConn::pair_single();
        let conn = Faulty {
            inner: server,
            events: VecDeque::new(),
            fail_writes: false,
            fail_reads: false,
            empty_reads: false,
            reads: 0,
            closed_with: None,
            finished: false,
        };
        Rig {
            client,
            conn,
            carrier: H1Carrier::new(Script::default(), H1Config::default()),
            gateway: Recorder::new(),
            now: 50 * SECOND,
        }
    }

    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.conn, &mut self.gateway, self.now);
    }

    fn send(&mut self, data: &str) {
        self.client.write_all(StreamId::SINGLE, data.as_bytes());
        self.drive();
    }

    fn deliver(&mut self, reply: Reply) {
        let out = Outbound::new(1, reply);
        self.carrier
            .deliver(&mut self.conn, &mut self.gateway, out, self.now);
    }
}

fn push(body: &'static str) -> Reply {
    Reply::Push {
        topic: Bytes::new(),
        place: zr_core::Place::whole(Position {
            partition: 0,
            lsn: Lsn(1),
        }),
        body: Bytes::from_static(body.as_bytes()),
    }
}

#[test]
fn a_stream_the_client_resets_or_stops_ends_the_open_exchange() {
    for event in [
        ConnEvent::Reset {
            stream: StreamId::SINGLE,
            code: 8,
        },
        ConnEvent::Stopped {
            stream: StreamId::SINGLE,
            code: 8,
        },
    ] {
        let mut rig = Rig::new();
        rig.send("GET /later HTTP/1.1\r\nHost: h\r\n\r\n");
        rig.conn.events.push_back(event);
        rig.drive();
        assert_eq!(rig.carrier.handler().closed, vec![1]);
        assert!(rig.carrier.is_done());
        assert!(rig.conn.closed_with.is_some_and(|code| code != 0));
        assert!(!rig.conn.finished);
    }
}

#[test]
fn events_that_mean_nothing_here_are_ignored() {
    let mut rig = Rig::new();
    rig.conn.events.push_back(ConnEvent::Connected);
    rig.conn.events.push_back(ConnEvent::Opened {
        stream: StreamId(4),
        kind: StreamKind::Bi,
    });
    rig.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(rig.carrier.handler().requests.len(), 1);
    assert!(!rig.carrier.is_done());
}

#[test]
fn a_failed_write_of_a_streamed_body_ends_the_exchange() {
    let mut rig = Rig::new();
    rig.send("GET /events HTTP/1.1\r\nHost: h\r\n\r\n");
    rig.conn.fail_writes = true;
    rig.deliver(push("lost"));
    assert_eq!(rig.carrier.handler().closed, vec![1]);
    assert!(rig.carrier.is_done());
    assert!(rig.conn.closed_with.is_some_and(|code| code != 0));
    assert_eq!(rig.carrier.next_timeout(), None);
}

#[test]
fn a_failed_write_of_a_whole_response_closes_without_a_report() {
    let mut rig = Rig::new();
    rig.conn.fail_writes = true;
    rig.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    // The handler had already answered in full.
    assert!(rig.carrier.handler().closed.is_empty());
    assert!(rig.carrier.is_done());
}

#[test]
fn a_failed_read_closes_the_connection() {
    let mut rig = Rig::new();
    rig.drive();
    rig.conn.fail_reads = true;
    rig.send("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(rig.carrier.is_done());
    assert!(rig.carrier.handler().requests.is_empty());

    // In the middle of a body.
    let mut rig = Rig::new();
    rig.send("POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nabc");
    rig.conn.fail_reads = true;
    rig.send("def");
    assert!(rig.carrier.is_done());
    assert!(rig.carrier.handler().requests.is_empty() && rig.carrier.handler().closed.is_empty());

    // On a tunnel the handler is told.
    let mut rig = Rig::new();
    rig.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    rig.conn.fail_reads = true;
    rig.send("abc");
    assert!(rig.carrier.is_done());
    assert_eq!(rig.carrier.handler().closed, vec![1]);
}

#[test]
fn a_read_of_no_bytes_is_taken_as_nothing_to_read() {
    let mut rig = Rig::new();
    rig.conn.empty_reads = true;
    rig.send("GET /hello HTTP/1.1\r\nHost: h\r\n");
    rig.send("\r\nGET /hello HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_eq!(rig.carrier.handler().requests.len(), 2);
    assert!(rig.conn.reads < 20);
    assert!(!rig.carrier.is_done());
}
