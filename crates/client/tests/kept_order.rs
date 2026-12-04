//! The order in which a client hands out what it kept from a connection
//! that is over, and the error that ended it: every reply kept first, in
//! the order it came and each once, then the error, and the error again
//! on every call after that, whether or not the client connects again.
//!
//! The server here answers the hello and then reads nothing, so that the
//! client is held up sending. Told to, it answers two requests, says it is
//! closing with a code that refuses the client, which a client that
//! connects again does not make good, and ends its side. The client finds
//! all of it while it is held up.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_client::{
    Client, ClientError, FrameLimits, Message, Outbound, RefusalCode, Reply, RequestId,
};
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello};

/// How long either side waits for the other before it gives the test up.
const PATIENCE: Duration = Duration::from_secs(20);

/// The requests the server answers before it closes.
const ANSWERED: [RequestId; 2] = [1, 2];

/// The server's end of the one connection, and the test's word to it.
struct Script {
    thread: JoinHandle<()>,
    go: mpsc::Sender<()>,
    written: mpsc::Receiver<()>,
    finished: mpsc::Sender<()>,
}

impl Script {
    /// Has the server answer, say why it is closing and end its side, and
    /// waits until it has.
    fn answer_and_close(&self) {
        self.go.send(()).unwrap();
        self.written
            .recv_timeout(PATIENCE)
            .expect("the server has answered and closed");
    }

    /// Lets the client go, then the server, and passes on the server's
    /// failures.
    fn done(self, client: Client) {
        drop(client);
        let _ = self.finished.send(());
        self.thread.join().expect("the server's script");
    }
}

/// Reads the bytes every client opens with and its hello, and answers
/// with a server's hello of this version.
fn hello(stream: &mut TcpStream) {
    let mut opening = [0u8; 4];
    stream
        .read_exact(&mut opening)
        .expect("the client opens the connection");
    assert_eq!(opening, PREFACE);
    let mut decoder = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).expect("reading the client's hello");
        assert!(n > 0, "the client went away before its hello");
        let mut input = &buf[..n];
        let frame = decoder.decode(&mut input).expect("a well-formed frame");
        if let Some(frame) = frame {
            let ClientFrame::Ping(body) = ClientFrame::parse(frame).expect("a frame that decodes")
            else {
                panic!("the client's hello comes first");
            };
            ClientHello::parse(&body).expect("the client's hello");
            assert!(input.is_empty(), "nothing comes before the server's hello");
            break;
        }
    }
    let mut out = Vec::new();
    frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
    stream.write_all(&out).expect("answering the hello");
}

/// A client of a server that answers its hello and reads nothing more,
/// connecting again if `reconnect`, and the server's script.
fn connected(reconnect: bool) -> (Client, Script) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
    let addr = listener.local_addr().unwrap();
    let (go, told) = mpsc::channel::<()>();
    let (wrote, written) = mpsc::channel::<()>();
    let (finished, over) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection from the client");
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        hello(&mut stream);
        told.recv_timeout(PATIENCE)
            .expect("the test says when to answer");
        let mut out = Vec::new();
        let max = FrameLimits::default().max_outbound();
        for request in ANSWERED {
            let reply = Reply::Signalled;
            frame::put_outbound(&mut out, &Outbound::new(request, reply), max).unwrap();
        }
        frame::put_goaway(
            &mut out,
            RefusalCode::Unauthorized,
            "the credential was revoked",
        );
        stream.write_all(&out).expect("writing to the client");
        stream
            .shutdown(Shutdown::Write)
            .expect("ending the server's side");
        wrote.send(()).unwrap();
        // It reads nothing more, and keeps the connection until the test is
        // done with it, so that nothing it sent is lost to a reset.
        let _ = over.recv_timeout(PATIENCE);
    });
    let mut client = Client::connect(addr).expect("connecting to the scripted server");
    client.set_keepalive(None).unwrap();
    if reconnect {
        client.set_reconnect(Some(PATIENCE)).unwrap();
    }
    client
        .set_write_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let script = Script {
        thread,
        go,
        written,
        finished,
    };
    (client, script)
}

/// Sends signals with `send` until the connection takes no more and the
/// write timeout passes: what is left is still queued.
fn hold_up(mut send: impl FnMut(Message) -> io::Result<RequestId>) {
    let payload = Bytes::from(vec![7u8; 256 * 1024]);
    let mut sent = 0;
    loop {
        assert!(sent < 400, "100 MiB went into a connection nobody reads");
        match send(Message::signal(0, "note", "k", payload.clone())) {
            Ok(_) => sent += 1,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
            Err(error) => panic!("sending was not held up: {error}"),
        }
    }
    assert!(sent >= ANSWERED.len(), "{sent}");
}

/// The protocol's own error inside an `io::Error`, if it carries one.
fn wire(error: &io::Error) -> Option<&ClientError> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
}

/// Checks that `error` is the server's word that it closed.
fn gone(error: &io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert!(
        matches!(
            wire(error),
            Some(ClientError::GoneAway {
                code: RefusalCode::Unauthorized,
                ..
            })
        ),
        "{error}"
    );
}

/// Checks that `next` gives every reply kept, in order and each once, and
/// then the error, twice.
fn kept_then_error(mut next: impl FnMut() -> io::Result<Outbound>) {
    for request in ANSWERED {
        let got = next().unwrap_or_else(|error| {
            panic!("the reply to request {request} was kept, and the error came first: {error}")
        });
        let reply = Reply::Signalled;
        assert_eq!(got, Outbound::new(request, reply));
    }
    for _ in 0..2 {
        let error = next().expect_err("nothing more was kept");
        gone(&error);
    }
}

#[test]
fn with_reconnect_the_replies_kept_from_a_connection_that_is_over_come_before_its_error() {
    let (mut client, script) = connected(true);
    hold_up(|message| client.send(message));
    script.answer_and_close();
    // The wait for a reply is what finds the end, while it sends what is
    // still queued.
    kept_then_error(|| client.recv());
    assert_eq!(client.waiting(), 0);
    script.done(client);
}

#[test]
fn without_reconnect_the_replies_kept_from_a_connection_that_is_over_come_before_its_error() {
    let (mut client, script) = connected(false);
    hold_up(|message| client.send(message));
    script.answer_and_close();
    kept_then_error(|| client.recv());
    assert_eq!(client.waiting(), 0);
    script.done(client);
}

#[test]
fn a_pipeline_hands_out_the_replies_kept_from_a_connection_that_is_over_before_its_error() {
    for reconnect in [false, true] {
        let (mut client, script) = connected(reconnect);
        {
            let mut pipeline = client.pipeline(1024);
            hold_up(|message| pipeline.send(message));
            script.answer_and_close();
            kept_then_error(|| pipeline.recv());
            assert_eq!(pipeline.waiting(), 0, "reconnect: {reconnect}");
        }
        script.done(client);
    }
}

#[test]
fn a_call_that_meets_the_end_fails_with_it_and_the_replies_kept_still_come_before_it() {
    for reconnect in [false, true] {
        let (mut client, script) = connected(reconnect);
        hold_up(|message| client.send(message));
        script.answer_and_close();
        // The call cannot send what it was given: it finds the end first.
        let error = client.signal("note", "k", "").unwrap_err();
        gone(&error);
        kept_then_error(|| client.recv());
        assert_eq!(client.waiting(), 0, "reconnect: {reconnect}");
        script.done(client);
    }
}
