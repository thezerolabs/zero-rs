//! End-to-end promise, read point, position incarnation, `wait_durable`, and
//! `boundaries` path through the server carrier, gateway, backend, and runtime.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_core::{Lsn, Position, Promise, RefusalCode};
use zr_gateway::{Kind, Message, Outbound, Reply};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_wire::frame::{CAP_PROMISE, CAPABILITIES};
use zr_wire::{ClientCodec, ClientConfig, ClientEvent};

struct RawConn {
    stream: TcpStream,
    codec: ClientCodec,
    buf: Vec<u8>,
    pos: usize,
}

impl RawConn {
    fn connect(addr: SocketAddr, ask: u32) -> RawConn {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        let mut codec = ClientCodec::asking(ClientConfig::default(), ask);
        codec.hello().unwrap();
        let mut conn = RawConn {
            stream,
            codec,
            buf: Vec::new(),
            pos: 0,
        };
        conn.flush();
        while conn.codec.awaiting_hello() {
            let _ = conn.next_event();
        }
        conn
    }

    fn flush(&mut self) {
        while !self.codec.output().is_empty() {
            let n = self.stream.write(self.codec.output()).unwrap();
            assert!(n > 0, "short write on loopback");
            self.codec.advance(n);
        }
    }

    fn next_event(&mut self) -> Option<ClientEvent> {
        loop {
            if self.pos < self.buf.len() {
                let was_awaiting = self.codec.awaiting_hello();
                let mut slice = &self.buf[self.pos..];
                let event = self.codec.receive(&mut slice).unwrap();
                self.pos = self.buf.len() - slice.len();
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                if event.is_some() || (was_awaiting && !self.codec.awaiting_hello()) {
                    return event;
                }
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).unwrap();
            assert!(n > 0, "server closed connection unexpectedly");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn call(&mut self, message: Message) -> Outbound {
        let id = self.codec.request(message).unwrap();
        self.flush();
        loop {
            if let Some(ClientEvent::Outbound(out)) = self.next_event()
                && out.request == id
            {
                return out;
            }
        }
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[test]
fn the_promise_and_read_point_reach_the_engine_and_the_promise_reached_comes_back_in_the_reply() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();

    // Default server configuration does not advertise CAP_PROMISE yet.
    let default_server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let default_conn =
        RawConn::connect(default_server.addr(Protocol::Native).unwrap(), CAP_PROMISE);
    assert_eq!(default_conn.codec.capabilities() & CAP_PROMISE, 0);
    drop(default_conn);
    default_server.shutdown();

    // Enable CAP_PROMISE via WireConfig's test seam to exercise the full path.
    let server = Server::builder(&runtime)
        .configure(|cfg| {
            cfg.wire.capabilities = CAPABILITIES | CAP_PROMISE;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let mut conn = RawConn::connect(addr, CAP_PROMISE);
    assert_ne!(conn.codec.capabilities() & CAP_PROMISE, 0);

    // Command asking for Replicated (mode is off, so answered Durable and wrapped).
    let mut cmd_rep = Message::command(0, "deposit", "alice", "5");
    cmd_rep.promise = Some(Promise::Replicated);
    let out1 = conn.call(cmd_rep);
    let pos1 = match &out1.reply {
        Reply::Accepted { position, body } => {
            assert_eq!(body.as_ref(), b"5");
            *position
        }
        other => panic!("expected Accepted, got {other:?}"),
    };
    let promised1 = out1.promised.expect("positioned reply must be wrapped");
    assert_eq!(promised1.incarnation, 0);
    assert!(promised1.durable_through >= pos1.lsn);
    assert_eq!(out1.promise(), Some(Promise::Durable));

    // Command with the promise bit clear (decoded as None, resolved to Durable).
    let mut cmd_default = Message::command(0, "deposit", "alice", "7");
    cmd_default.promise = None;
    let out2 = conn.call(cmd_default);
    let pos2 = match &out2.reply {
        Reply::Accepted { position, body } => {
            assert_eq!(body.as_ref(), b"12");
            *position
        }
        other => panic!("expected Accepted, got {other:?}"),
    };
    let promised2 = out2.promised.expect("positioned reply must be wrapped");
    assert_eq!(promised2.incarnation, 0);
    assert!(promised2.durable_through >= pos2.lsn);
    assert_eq!(out2.promise(), Some(Promise::Durable));

    // Query at the memory point with after in incarnation 0 is served and wrapped.
    let mut q_ok = Message::query(0, "balance", "alice", "").with_after(pos2);
    q_ok.after_incarnation = Some(0);
    q_ok.promise = Some(Promise::Replicated);
    let q_out = conn.call(q_ok);
    let q_pos = match &q_out.reply {
        Reply::Answer { position, body } => {
            assert_eq!(body.as_ref(), b"12");
            *position
        }
        other => panic!("expected Answer, got {other:?}"),
    };
    let q_promised = q_out.promised.expect("query answer must be wrapped");
    assert_eq!(q_promised.incarnation, 0);
    assert!(q_promised.durable_through >= q_pos.lsn);
    assert_eq!(q_out.promise(), Some(Promise::Durable));

    // Query with after in future incarnation 1 is refused NotCaughtUp { incarnation: 0 }.
    let mut q_future = Message::query(0, "balance", "alice", "").with_after(pos1);
    q_future.after_incarnation = Some(1);
    let q_refused = conn.call(q_future);
    match q_refused.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
            assert!(refusal.retry_after_ms > 0);
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // Subscribe at the memory point with after in incarnation 0 is answered and wrapped.
    let mut sub_ok = Message::subscribe(0, "alice").with_after(pos2);
    sub_ok.after_incarnation = Some(0);
    sub_ok.promise = Some(Promise::Replicated);
    let sub_out = conn.call(sub_ok);
    let sub_pos = match &sub_out.reply {
        Reply::Subscribed { mark } => mark.position(),
        other => panic!("expected Subscribed, got {other:?}"),
    };
    let sub_promised = sub_out.promised.expect("Subscribed must be wrapped");
    assert_eq!(sub_promised.incarnation, 0);
    assert!(sub_promised.durable_through >= sub_pos.lsn);
    assert_eq!(sub_out.promise(), Some(Promise::Durable));

    // Subscribe with after in incarnation 1 is refused NotCaughtUp.
    let mut sub_future = Message::subscribe(0, "bob").with_after(pos1);
    sub_future.after_incarnation = Some(1);
    let sub_refused = conn.call(sub_future);
    match sub_refused.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // wait_durable in incarnation 0 answers Durable; in incarnation 1 answers NotCaughtUp.
    let mut wait_ok = Message::new(Kind::WaitDurable, 0).with_after(pos2);
    wait_ok.after_incarnation = Some(0);
    let wait_out = conn.call(wait_ok);
    assert_eq!(
        wait_out.reply,
        Reply::Durable {
            incarnation: 0,
            position: pos2,
        }
    );

    let mut wait_future = Message::new(Kind::WaitDurable, 0).with_after(pos1);
    wait_future.after_incarnation = Some(1);
    match conn.call(wait_future).reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // boundaries returns an empty list at incarnation 0.
    let bounds = Message::new(Kind::Boundaries, 0).with_after(Position {
        partition: 0,
        lsn: Lsn::ZERO,
    });
    assert_eq!(
        conn.call(bounds).reply,
        Reply::Boundaries {
            boundaries: Vec::new(),
        }
    );

    drop(conn);
    server.shutdown();
    runtime.shutdown();
}
