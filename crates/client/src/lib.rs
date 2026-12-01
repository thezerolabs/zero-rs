//! A Rust client for the zero-rs native protocol.
//!
//! A [`Client`] is one blocking TCP connection to a server. It sends
//! commands, queries, signals and blobs, subscribes to keys, and hands back
//! the server's replies and pushes. The protocol itself, its frames and its
//! rules, comes from `zero-rs-wire`; the client only moves the bytes.
//!
//! ```no_run
//! use zero_rs_client::{Client, Reply};
//!
//! fn main() -> std::io::Result<()> {
//!     let mut client = Client::connect("127.0.0.1:7000")?;
//!     match client.command("deposit", "account-7", "100")? {
//!         Reply::Accepted { position, body } => println!("done at {position:?}: {body:?}"),
//!         Reply::Rejected { body } => println!("turned down: {body:?}"),
//!         Reply::Refused(refusal) => println!("refused: {refusal}"),
//!         other => println!("unexpected: {other:?}"),
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # One request at a time
//!
//! [`Client::call`] sends one message and waits for its final reply. The
//! methods named after what they send, such as [`Client::command`] and
//! [`Client::query`], are built on it. A reply is returned as it came: a
//! server that refuses a request answers with [`Reply::Refused`], which is an
//! `Ok` here. An `Err` means the connection, not the request, has a problem.
//!
//! # Many requests at once
//!
//! [`Client::send`] queues a message and returns its request id without
//! waiting for the reply, and [`Client::recv`] returns replies as they
//! arrive, which may be in any order. With
//! [`set_autoflush(false)`](Client::set_autoflush), requests are gathered and
//! go out together on [`Client::flush`], or when a call has to wait for the
//! server.
//!
//! A server answers only so many requests at a time and stops reading while
//! its replies are not taken. A client that sends a great many requests
//! without receiving in between is therefore held back in the end:
//! [`Client::send`] and [`Client::flush`] then fail with
//! [`io::ErrorKind::WouldBlock`], and go on once some replies have been
//! received.
//!
//! # Subscriptions
//!
//! [`Client::subscribe`] returns the request id of the subscription. Pushes
//! carry that id and arrive through [`Client::recv`], mixed with the replies
//! to other requests. While a call such as [`Client::command`] waits for its
//! own reply, everything else that arrives is kept, in order, for later
//! calls of [`Client::recv`].
//!
//! # Keeping the connection open
//!
//! A server closes a connection it has heard nothing from for some time. While
//! a call is waiting for the server, the client sends a ping on its own
//! whenever it has sent nothing else for a while: see
//! [`Client::set_keepalive`]. A client that is not being called sends
//! nothing, so a program that leaves a client unused for long should call
//! [`Client::ping`] now and then.
//!
//! # Limits
//!
//! Everything the client holds has a limit: requests waiting to be sent
//! ([`ClientConfig::max_output`]), replies and pushes waiting to be received
//! ([`Client::set_max_queued`]), and bytes read ahead of the caller
//! ([`Client::set_max_read_ahead`]).
//!
//! # Errors
//!
//! | What happened | [`io::ErrorKind`] | The connection afterwards |
//! |---|---|---|
//! | The server said it is closing (`GOAWAY`) | `ConnectionAborted` | over |
//! | The server closed without a word | `ConnectionAborted` | over |
//! | The connection ended inside a frame | `UnexpectedEof` | over |
//! | The server sent something that is not the protocol | `InvalidData` | over |
//! | The request is too large to send | `InvalidInput` | as before |
//! | A read or write timeout passed | `TimedOut` | as before |
//! | Replies have to be received first | `WouldBlock` | as before |
//!
//! An error of one of the first five kinds carries a [`ClientError`], which
//! [`io::Error::get_ref`] gives access to. Once a connection is over, every
//! call returns the error that ended it, except that [`Client::recv`] first
//! hands out what had already arrived.
//!
//! Sending can be over while receiving is not: after [`Client::finish`], or
//! when the server no longer takes what is sent. Calls that send then fail
//! with [`io::ErrorKind::BrokenPipe`] or with the operating system's own
//! error, and [`Client::recv`] goes on returning what the server sent until
//! that ends as well. Any other error comes from the operating system and
//! ends the connection.
//!
//! A read timeout limits a whole call that waits for the server, whatever
//! the call is waiting on, and a write timeout limits how long sending may
//! make no progress: see [`Client::set_read_timeout`] and
//! [`Client::set_write_timeout`].
//!
//! # Asking a server how it is
//!
//! The `zr-ctl` binary of this crate asks a server's HTTP listener for its
//! health and its counters. [`ctl`] holds what it does.

#![forbid(unsafe_code)]

pub mod ctl;
mod inbox;

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_wire::{ClientCodec, ClientEvent};

use crate::inbox::Inbox;

pub use zr_core::{BlobRef, IdemKey, Lsn, Position, Refusal, RefusalCode};
pub use zr_gateway::{Kind, Message, Outbound, Reply, RequestId};
pub use zr_wire::{ClientConfig, ClientError, FrameLimits};

/// How many replies and pushes may wait to be received, unless
/// [`Client::set_max_queued`] says otherwise.
pub const DEFAULT_MAX_QUEUED: usize = 1024;

/// How many bytes may be read ahead of the caller, unless
/// [`Client::set_max_read_ahead`] says otherwise.
pub const DEFAULT_MAX_READ_AHEAD: usize = 4 * 1024 * 1024;

/// How long the client lets pass without sending anything before it sends a
/// ping, unless [`Client::set_keepalive`] says otherwise.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(20);

/// The shortest interval between keepalive pings. A shorter one is taken to
/// be this.
const MIN_KEEPALIVE: Duration = Duration::from_millis(1);

/// The size of the read buffer when nothing is being read ahead.
const READ_BUF: usize = 64 * 1024;

/// How long a write may wait for the server before the client looks at what
/// the server has sent in the meantime. It is short because a server that
/// has stopped taking requests is, as a rule, waiting for its replies to be
/// taken.
const STALL_TICK: Duration = Duration::from_millis(5);

/// Why the connection can no longer be used, or no longer be written to,
/// kept so that later calls can say so again.
#[derive(Clone, Debug)]
enum Failure {
    /// The protocol's own reason.
    Wire(ClientError),
    /// An error from the operating system, or one of the client's own, by
    /// kind and text.
    Other(io::ErrorKind, String),
}

impl Failure {
    fn from_io(error: &io::Error) -> Failure {
        Failure::Other(error.kind(), error.to_string())
    }

    fn to_error(&self) -> io::Error {
        match self {
            Failure::Wire(error) => wire_error(error.clone()),
            Failure::Other(kind, text) => io::Error::new(*kind, text.clone()),
        }
    }
}

/// How the server's side of the connection ended.
#[derive(Clone, Debug)]
enum ReadEnd {
    /// The server ended its side.
    Eof,
    /// Reading failed.
    Failed(Failure),
}

/// A blocking connection to a zero-rs server over TCP.
///
/// See the [crate documentation](crate) for how the calls fit together and
/// what the errors mean.
pub struct Client {
    stream: TcpStream,
    codec: ClientCodec,
    /// What arrived while a call was waiting for something else.
    inbox: Inbox,
    autoflush: bool,
    /// Bytes from the server that have not been decoded yet, from `rpos` to
    /// `rlen`.
    rbuf: Vec<u8>,
    rpos: usize,
    rlen: usize,
    max_read_ahead: usize,
    /// The server's side has ended. This is reported once everything read
    /// before it has been taken.
    read_end: Option<ReadEnd>,
    /// Nothing more can be sent, and why.
    write_end: Option<Failure>,
    /// The connection is over, and why.
    failed: Option<Failure>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    keepalive: Option<Duration>,
    /// What the socket's own read timeout is set to at the moment.
    socket_read_timeout: Option<Duration>,
    /// When the client last sent something.
    last_sent: Instant,
    last_request: RequestId,
    pings: u64,
}

impl fmt::Debug for Client {
    /// Shows where the connection goes and how much it holds, not the bytes
    /// themselves.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("peer", &self.stream.peer_addr().ok())
            .field("last_request", &self.last_request)
            .field("unsent", &self.codec.output().len())
            .field("waiting", &self.inbox.len())
            .field("over", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Connects to a server and sends the protocol's opening bytes.
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<Client> {
        Client::from_stream(TcpStream::connect(addr)?, ClientConfig::default())
    }

    /// Connects to a server, giving up after `timeout`, and sends the
    /// protocol's opening bytes.
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<Client> {
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        Client::from_stream(stream, ClientConfig::default())
    }

    /// Makes a client of a connection that is already open, and sends the
    /// protocol's opening bytes.
    ///
    /// The frame limits in `config` should be the server's own. The client
    /// takes charge of the stream's settings: it turns `TCP_NODELAY` on and
    /// sets the stream's timeouts as it needs them.
    pub fn from_stream(stream: TcpStream, config: ClientConfig) -> io::Result<Client> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(STALL_TICK))?;
        let mut client = Client {
            stream,
            codec: ClientCodec::new(config),
            inbox: Inbox::new(DEFAULT_MAX_QUEUED),
            autoflush: true,
            rbuf: vec![0; READ_BUF],
            rpos: 0,
            rlen: 0,
            max_read_ahead: DEFAULT_MAX_READ_AHEAD,
            read_end: None,
            write_end: None,
            failed: None,
            read_timeout: None,
            write_timeout: None,
            keepalive: Some(DEFAULT_KEEPALIVE),
            socket_read_timeout: None,
            last_sent: Instant::now(),
            last_request: 0,
            pings: 0,
        };
        // A server gives a new connection only a short time to say what it
        // speaks.
        client.flush()?;
        Ok(client)
    }

    /// Chooses whether each request is sent as soon as it is queued, which
    /// is how a client starts out, or whether requests are gathered until
    /// [`flush`](Client::flush) is called, a call has to wait for the
    /// server, or the output buffer is full.
    pub fn set_autoflush(&mut self, on: bool) {
        self.autoflush = on;
    }

    /// Sets the credential, such as a bearer token, that every message from
    /// now on carries, unless the message brings its own, and that every
    /// blob request carries. An empty credential stamps nothing.
    pub fn set_credential(&mut self, credential: impl Into<Bytes>) {
        self.codec.set_credential(credential);
    }

    /// Sets how long a call may wait for the server before it fails with
    /// [`io::ErrorKind::TimedOut`]. `None`, which is how a client starts
    /// out, waits for as long as it takes. Zero is not allowed.
    ///
    /// The limit is on a whole call that waits, such as
    /// [`recv`](Client::recv) or [`command`](Client::command), not on each
    /// read it makes. A call that times out leaves the connection as it
    /// was. A request it sent is still with the server, and its reply, when
    /// it comes, is returned by [`recv`](Client::recv): see
    /// [`last_request`](Client::last_request).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = nonzero(timeout)?;
        Ok(())
    }

    /// Sets how long sending may go without the server taking anything
    /// before it fails with [`io::ErrorKind::TimedOut`]. `None`, which is
    /// how a client starts out, waits for as long as it takes. Zero is not
    /// allowed.
    ///
    /// A flush that times out leaves the connection as it was: what was not
    /// sent stays queued, and the next flush goes on from there. In a call
    /// that waits for the server, such as [`recv`](Client::recv), the time
    /// starts again whenever the server sends something, and the read
    /// timeout limits the call as a whole.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = nonzero(timeout)?;
        let tick = timeout.map_or(STALL_TICK, |limit| limit.min(STALL_TICK));
        self.stream.set_write_timeout(Some(tick))?;
        self.write_timeout = timeout;
        Ok(())
    }

    /// Sets how long the client lets pass without sending anything before
    /// it sends a ping to show the server it is still there. `None` sends no
    /// pings. Zero is not allowed, and less than a millisecond is taken to
    /// be a millisecond. A client starts out with [`DEFAULT_KEEPALIVE`].
    ///
    /// Pings are sent only while a call is waiting for the server, and at
    /// the latest after twice the interval. The interval should be well
    /// under half of the server's idle timeout.
    pub fn set_keepalive(&mut self, interval: Option<Duration>) -> io::Result<()> {
        self.keepalive = nonzero(interval)?.map(|interval| interval.max(MIN_KEEPALIVE));
        Ok(())
    }

    /// Sets how many replies and pushes may wait to be received. A client
    /// starts out with [`DEFAULT_MAX_QUEUED`]. The limit is never taken to
    /// be less than 1.
    ///
    /// The queue fills while a call waits for its own reply and other
    /// replies and pushes arrive first. When it is full, such a call fails
    /// with [`io::ErrorKind::WouldBlock`] and nothing is lost: what has not
    /// been taken stays on the connection until [`recv`](Client::recv) has
    /// made room.
    pub fn set_max_queued(&mut self, max: usize) {
        self.inbox.set_max(max);
    }

    /// Sets how many bytes the client may read ahead of the caller. A client
    /// starts out with [`DEFAULT_MAX_READ_AHEAD`]. The limit is never taken
    /// to be less than 64 KiB.
    ///
    /// The client reads ahead only while it cannot send because the server
    /// has stopped reading, which a server does while its replies are not
    /// taken. Taking them lets both sides go on.
    pub fn set_max_read_ahead(&mut self, max: usize) {
        self.max_read_ahead = max.max(READ_BUF);
    }

    /// Queues a message and returns the request id it was given.
    ///
    /// The client chooses the id, whatever the message came with. The one
    /// exception is an unsubscribe, which keeps its id because that names
    /// the subscription to end. With autoflush on, the message is sent at
    /// once.
    ///
    /// An error means the message was not sent and will not be: either it
    /// was not queued, or the connection is over. If the message was queued
    /// but could not be sent just now, because a write timeout passed or
    /// replies have to be received first, the id is returned all the same
    /// and the message goes out with the next flush.
    pub fn send(&mut self, message: Message) -> io::Result<RequestId> {
        self.make_room()?;
        let request = match self.codec.request(message) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        self.queued(request)
    }

    /// Sends everything that is queued.
    ///
    /// When the server has stopped reading because its replies are not being
    /// taken, the client reads them ahead, up to
    /// [`set_max_read_ahead`](Client::set_max_read_ahead). Past that, the
    /// flush fails with [`io::ErrorKind::WouldBlock`]: receive some replies,
    /// then flush again.
    pub fn flush(&mut self) -> io::Result<()> {
        self.send_queued(None).map(|_| ())
    }

    /// Returns the next reply or push, waiting for it if none has arrived.
    ///
    /// What arrived while an earlier call was waiting for something else is
    /// returned first, in the order it arrived. Anything queued is sent
    /// before the wait begins.
    pub fn recv(&mut self) -> io::Result<Outbound> {
        if let Some(outbound) = self.inbox.pop() {
            return Ok(outbound);
        }
        let received = self.wait(|event| match event {
            ClientEvent::Outbound(outbound) => ControlFlow::Break(outbound),
            other => ControlFlow::Continue(other),
        });
        match received {
            Ok(outbound) => Ok(outbound),
            // If sending failed during the wait, what the server had sent
            // before that was kept. It comes before the news of the
            // failure, which the next call brings.
            Err(error) => self.inbox.pop().ok_or(error),
        }
    }

    /// Sends one message and waits for the final reply to it.
    ///
    /// Replies to other requests and pushes that arrive in the meantime are
    /// kept for [`recv`](Client::recv). For a subscribe, whose final reply
    /// comes only when the subscription ends, the first reply is returned
    /// instead: `Subscribed` or a refusal.
    ///
    /// If the call fails with a timeout or because replies have to be
    /// received first, a request it sent is still with the server.
    /// [`last_request`](Client::last_request) says which request that was,
    /// and its reply is returned by [`recv`](Client::recv) when it comes.
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        self.room_to_wait()?;
        let first = message.kind == Kind::Subscribe;
        let request = self.send(message)?;
        self.reply_to(request, first)
    }

    /// Sends a command and waits for its reply: `Accepted`, `Rejected` or a
    /// refusal.
    pub fn command(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload))
    }

    /// Sends a command that is safe to repeat and waits for its reply. A
    /// server that has already carried out a command with the same `idem`
    /// answers as it did then instead of carrying it out again.
    pub fn command_idem(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        idem: IdemKey,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload).with_idem(idem))
    }

    /// Sends a query and waits for its reply: `Answer` or a refusal.
    pub fn query(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::query(0, name, key, payload))
    }

    /// Sends a signal and waits for its reply: `Signalled` or a refusal.
    pub fn signal(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::signal(0, name, key, payload))
    }

    /// Subscribes to a key and waits for the server to say whether the
    /// subscription is in place: `Subscribed` or a refusal.
    ///
    /// The request id that is returned names the subscription. Its pushes
    /// carry it and arrive through [`recv`](Client::recv), and
    /// [`unsubscribe`](Client::unsubscribe) takes it to end the
    /// subscription. A server may also end a subscription itself, with
    /// `Lagged`, when the client does not keep up.
    pub fn subscribe(&mut self, key: impl Into<Bytes>) -> io::Result<(RequestId, Reply)> {
        self.room_to_wait()?;
        let request = self.send(Message::subscribe(0, key))?;
        let reply = self.reply_to(request, true)?;
        Ok((request, reply))
    }

    /// Ends the subscription that `request` names, which was made for `key`,
    /// and waits for the reply: `Unsubscribed` or a refusal.
    ///
    /// Pushes that arrive before the reply are kept for
    /// [`recv`](Client::recv).
    pub fn unsubscribe(&mut self, request: RequestId, key: impl Into<Bytes>) -> io::Result<Reply> {
        self.call(Message::unsubscribe(request, key))
    }

    /// Stores a blob and waits for the reply: `BlobStored`, which carries the
    /// blob's name, or a refusal.
    pub fn store_blob(&mut self, bytes: &[u8]) -> io::Result<Reply> {
        self.room_to_wait()?;
        self.make_room()?;
        let request = match self.codec.store_blob(bytes) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        let request = self.queued(request)?;
        self.reply_to(request, false)
    }

    /// Asks for a stored blob and waits for the reply: `Blob`, which carries
    /// its content, or a refusal.
    pub fn load_blob(&mut self, blob: &BlobRef) -> io::Result<Reply> {
        self.room_to_wait()?;
        self.make_room()?;
        let request = match self.codec.load_blob(blob) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        let request = self.queued(request)?;
        self.reply_to(request, false)
    }

    /// Sends a ping and waits for the server's answer. Returns how long the
    /// answer took.
    ///
    /// A ping tells the server that the client is still there, and tells the
    /// caller that the server is.
    pub fn ping(&mut self) -> io::Result<Duration> {
        self.room_to_wait()?;
        self.make_room()?;
        self.pings = self.pings.wrapping_add(1);
        let body = self.pings.to_le_bytes();
        if let Err(error) = self.codec.ping(&body) {
            return Err(self.wire_failure(error));
        }
        let started = Instant::now();
        self.wait(|event| match event {
            ClientEvent::Pong(answer) if answer[..] == body => ControlFlow::Break(()),
            other => ControlFlow::Continue(other),
        })?;
        Ok(started.elapsed())
    }

    /// Sends everything that is queued and then ends this side of the
    /// connection, which tells the server that no more requests will come.
    ///
    /// The server answers the requests it still holds and then ends its own
    /// side. [`recv`](Client::recv) returns those answers, and after the
    /// last of them an error of the kind
    /// [`io::ErrorKind::ConnectionAborted`]. Nothing can be sent any more.
    ///
    /// If what is queued cannot be sent, the error says why and this side
    /// is not ended.
    pub fn finish(&mut self) -> io::Result<()> {
        self.flush()?;
        if self.write_end.is_some() {
            return Ok(());
        }
        self.write_end = Some(Failure::Other(
            io::ErrorKind::BrokenPipe,
            "this side of the connection has been finished".into(),
        ));
        match self.stream.shutdown(Shutdown::Write) {
            // The server has closed the connection already, so there is
            // nothing left to end. The next `recv` says how it ended.
            Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
            other => other,
        }
    }

    /// How many replies and pushes have arrived and wait for
    /// [`recv`](Client::recv).
    pub fn waiting(&self) -> usize {
        self.inbox.len()
    }

    /// How many bytes of requests are queued and have not been sent yet.
    pub fn unsent(&self) -> usize {
        self.codec.output().len()
    }

    /// The id given to the request queued most recently, or 0 if there has
    /// been none. An unsubscribe counts with the id it was sent with.
    pub fn last_request(&self) -> RequestId {
        self.last_request
    }

    /// The address of the server.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Checks that requests can still be sent, and sends what is queued if
    /// the output buffer has no room for more.
    fn make_room(&mut self) -> io::Result<()> {
        if let Some(failure) = self.failed.as_ref().or(self.write_end.as_ref()) {
            return Err(failure.to_error());
        }
        if self.codec.output_is_full() {
            self.flush()?;
        }
        Ok(())
    }

    /// Notes a request that has just been queued, and sends it if autoflush
    /// is on.
    fn queued(&mut self, request: RequestId) -> io::Result<RequestId> {
        self.last_request = request;
        if self.autoflush
            && let Err(error) = self.flush()
            && (self.failed.is_some() || self.write_end.is_some())
        {
            return Err(error);
        }
        // The request is queued all the same. It could not be sent
        // just now, and the next flush says so if that is still
        // true.
        Ok(request)
    }

    /// Checks that a call may wait for its reply. While it waits, what
    /// arrives for others has to go to the queue.
    fn room_to_wait(&self) -> io::Result<()> {
        if self.inbox.is_full() {
            return Err(self.queue_full());
        }
        Ok(())
    }

    /// The error for a queue that has no room.
    fn queue_full(&self) -> io::Error {
        receive_first(format!(
            "{} replies and pushes are waiting to be received and the most allowed is {}",
            self.inbox.len(),
            self.inbox.max()
        ))
    }

    /// Waits for a reply to `request`: the first one if `first`, otherwise
    /// the final one.
    fn reply_to(&mut self, request: RequestId, first: bool) -> io::Result<Reply> {
        self.wait(|event| match event {
            ClientEvent::Outbound(outbound)
                if outbound.request == request && (first || outbound.reply.is_final()) =>
            {
                ControlFlow::Break(outbound.reply)
            }
            other => ControlFlow::Continue(other),
        })
    }

    /// Takes events from the server until `pick` breaks with what the caller
    /// is waiting for. Replies and pushes that `pick` passes on are queued
    /// for `recv`.
    fn wait<T>(
        &mut self,
        mut pick: impl FnMut(ClientEvent) -> ControlFlow<T, ClientEvent>,
    ) -> io::Result<T> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        let started = Instant::now();
        loop {
            // What has been read already comes first.
            loop {
                if self.inbox.is_full() {
                    return Err(self.queue_full());
                }
                let Some(event) = self.next_event()? else {
                    break;
                };
                if let ClientEvent::GoAway { code, detail } = event {
                    return Err(self.wire_failure(ClientError::GoneAway { code, detail }));
                }
                match pick(event) {
                    ControlFlow::Break(wanted) => return Ok(wanted),
                    ControlFlow::Continue(ClientEvent::Outbound(outbound)) => {
                        self.inbox.push(outbound);
                    }
                    // The answer to a ping nobody is waiting for.
                    ControlFlow::Continue(_) => {}
                }
            }
            if self.write_end.is_none() && !self.codec.output().is_empty() {
                // What was asked has to be on its way before there is an
                // answer to wait for. If the server will not take it but
                // has sent something, that is looked at first: it may be
                // what is waited for, and taking it lets the server go on.
                self.send_queued(Some(started))?;
                continue;
            }
            self.fill(started)?;
        }
    }

    /// Decodes the next event from the bytes already read, if they hold one.
    fn next_event(&mut self) -> io::Result<Option<ClientEvent>> {
        while self.rpos < self.rlen {
            let mut input = &self.rbuf[self.rpos..self.rlen];
            let result = self.codec.receive(&mut input);
            self.rpos = self.rlen - input.len();
            match result {
                Ok(Some(event)) => return Ok(Some(event)),
                Ok(None) => {}
                Err(error) => return Err(self.wire_failure(error)),
            }
        }
        Ok(None)
    }

    /// Waits until there are bytes from the server to decode. `started` is
    /// when the call that is waiting began.
    fn fill(&mut self, started: Instant) -> io::Result<()> {
        // A ping is followed by a read before there can be another, however
        // short the interval.
        let mut may_ping = true;
        loop {
            if self.rpos < self.rlen {
                return Ok(());
            }
            match self.read_end.clone() {
                Some(ReadEnd::Eof) => {
                    let error = self.codec.end_of_stream();
                    return Err(self.wire_failure(error));
                }
                Some(ReadEnd::Failed(failure)) => {
                    let error = failure.to_error();
                    self.failed = Some(failure);
                    return Err(error);
                }
                None => {}
            }
            self.rpos = 0;
            self.rlen = 0;
            if self.rbuf.len() > READ_BUF {
                // The buffer grew to read ahead. That is over.
                self.rbuf.truncate(READ_BUF);
                self.rbuf.shrink_to_fit();
            }
            let quiet = |every: Duration| self.last_sent.elapsed() >= every;
            if may_ping && self.write_end.is_none() && self.keepalive.is_some_and(quiet) {
                self.keepalive_ping(started)?;
                may_ping = false;
                continue;
            }
            may_ping = true;
            let mut wait = self.keepalive;
            if let Some(limit) = self.read_timeout {
                let spent = started.elapsed();
                if spent >= limit {
                    return Err(timed_out("timed out waiting for the server"));
                }
                // Right at the start the whole timeout is asked for, so that
                // the usual case asks for the same value every time and the
                // socket's setting can stay as it is.
                let left = if spent < Duration::from_millis(1) {
                    limit
                } else {
                    limit - spent
                };
                wait = Some(wait.map_or(left, |tick| tick.min(left)));
            }
            self.set_socket_read_timeout(wait)?;
            match self.stream.read(&mut self.rbuf) {
                Ok(0) => self.read_end = Some(ReadEnd::Eof),
                Ok(n) => self.rlen = n,
                // A timeout is looked into at the top of the loop.
                Err(error) if error.kind() == io::ErrorKind::Interrupted || is_timeout(&error) => {}
                Err(error) => {
                    self.failed = Some(Failure::from_io(&error));
                    return Err(error);
                }
            }
        }
    }

    /// Shows the server that the client is still there, when nothing else
    /// has been sent for a while. `started` is when the call that is waiting
    /// began.
    fn keepalive_ping(&mut self, started: Instant) -> io::Result<()> {
        // If something is still waiting to be sent, sending that will do. A
        // ping with an empty body is one whose answer nobody waits for.
        if self.codec.output().is_empty()
            && let Err(error) = self.codec.ping(&[])
        {
            return Err(self.wire_failure(error));
        }
        // If the server will not take it but has sent something, that comes
        // first.
        self.send_queued(Some(started)).map(|_| ())
    }

    /// Sends what is queued and returns whether all of it went out.
    ///
    /// While the server takes nothing, what it has sent is read ahead. For a
    /// call that is waiting for the server, `waiting` says since when: the
    /// function then returns `false` as soon as reading ahead brings
    /// anything in, so that the call can look at it, and gives up when the
    /// read timeout has passed. Without `waiting`, it goes on until
    /// everything is sent or there is no room to read ahead.
    fn send_queued(&mut self, waiting: Option<Instant>) -> io::Result<bool> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        if self.codec.output().is_empty() {
            return Ok(true);
        }
        if let Some(failure) = &self.write_end {
            return Err(failure.to_error());
        }
        let mut stalled: Option<Instant> = None;
        while !self.codec.output().is_empty() {
            match self.stream.write(self.codec.output()) {
                Ok(0) => {
                    let cause = Failure::Other(
                        io::ErrorKind::WriteZero,
                        "the connection took no bytes".into(),
                    );
                    return Err(self.writes_over(cause));
                }
                Ok(n) => {
                    self.codec.advance(n);
                    stalled = None;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    let since = *stalled.get_or_insert_with(Instant::now);
                    // A server that takes no more is, as a rule, waiting
                    // for its replies to be taken.
                    let room = self.read_ahead()?;
                    if self.read_end.is_some() {
                        let cause = Failure::Other(
                            io::ErrorKind::BrokenPipe,
                            "the server ended the connection before it took everything sent".into(),
                        );
                        return Err(self.writes_over(cause));
                    }
                    if let Some(started) = waiting {
                        if self.rpos < self.rlen {
                            return Ok(false);
                        }
                        if self
                            .read_timeout
                            .is_some_and(|limit| started.elapsed() >= limit)
                        {
                            return Err(timed_out("timed out waiting for the server"));
                        }
                    }
                    if !room {
                        return Err(receive_first(format!(
                            "the server is not taking requests, and {} bytes of what it sent \
                             are waiting to be received",
                            self.rlen - self.rpos
                        )));
                    }
                    if self
                        .write_timeout
                        .is_some_and(|limit| since.elapsed() >= limit)
                    {
                        return Err(timed_out("timed out sending to the server"));
                    }
                }
                Err(error) => return Err(self.writes_over(Failure::from_io(&error))),
            }
        }
        if self.keepalive.is_some() {
            self.last_sent = Instant::now();
        }
        Ok(true)
    }

    /// Reads what the server has already sent, without waiting for more, so
    /// that a server which has stopped reading until its replies are taken
    /// can go on. Returns whether there was room for all of it.
    fn read_ahead(&mut self) -> io::Result<bool> {
        if self.read_end.is_some() {
            return Ok(true);
        }
        if !self.read_room() {
            return Ok(false);
        }
        // The socket does not wait while this reads; it waits again for the
        // reads that do.
        self.stream.set_nonblocking(true)?;
        let room = self.read_what_is_there();
        self.stream.set_nonblocking(false)?;
        Ok(room)
    }

    /// The reading for [`Client::read_ahead`], on a socket that does not
    /// wait.
    fn read_what_is_there(&mut self) -> bool {
        loop {
            if self.read_end.is_some() {
                return true;
            }
            if !self.read_room() {
                return false;
            }
            match self.stream.read(&mut self.rbuf[self.rlen..]) {
                Ok(0) => self.read_end = Some(ReadEnd::Eof),
                Ok(n) => self.rlen += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => return true,
                Err(error) => self.read_end = Some(ReadEnd::Failed(Failure::from_io(&error))),
            }
        }
    }

    /// Makes room behind the bytes already read, by moving them to the front
    /// or by growing the buffer as far as it may grow. Returns whether there
    /// is room.
    fn read_room(&mut self) -> bool {
        if self.rpos == self.rlen {
            self.rpos = 0;
            self.rlen = 0;
        }
        if self.rlen < self.rbuf.len() {
            return true;
        }
        if self.rpos > 0 {
            self.rbuf.copy_within(self.rpos..self.rlen, 0);
            self.rlen -= self.rpos;
            self.rpos = 0;
            return true;
        }
        if self.rbuf.len() >= self.max_read_ahead {
            return false;
        }
        let grown = self.rbuf.len().saturating_mul(2).min(self.max_read_ahead);
        self.rbuf.resize(grown, 0);
        true
    }

    /// Sets the socket's read timeout, unless it is already set to that.
    fn set_socket_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        if self.socket_read_timeout != timeout {
            self.stream.set_read_timeout(timeout)?;
            self.socket_read_timeout = timeout;
        }
        Ok(())
    }

    /// Nothing more can be sent. A server says why before it closes a
    /// connection, so this looks through what the server has sent for the
    /// reason, keeps the replies it finds on the way, and returns the error
    /// to report.
    fn writes_over(&mut self, cause: Failure) -> io::Error {
        self.write_end = Some(cause.clone());
        if self.read_ahead().is_ok() {
            while !self.inbox.is_full() {
                match self.next_event() {
                    Ok(Some(ClientEvent::Outbound(outbound))) => self.inbox.push(outbound),
                    Ok(Some(ClientEvent::Pong(_))) => {}
                    Ok(Some(ClientEvent::GoAway { code, detail })) => {
                        return self.wire_failure(ClientError::GoneAway { code, detail });
                    }
                    Ok(None) => break,
                    Err(error) => return error,
                }
            }
        }
        cause.to_error()
    }

    /// Turns a protocol error into the error to return, and remembers it if
    /// it ends the connection.
    fn wire_failure(&mut self, error: ClientError) -> io::Error {
        if error.is_fatal() {
            self.failed = Some(Failure::Wire(error.clone()));
        }
        wire_error(error)
    }
}

/// The `io::Error` for a protocol error, which it carries inside.
fn wire_error(error: ClientError) -> io::Error {
    let kind = match &error {
        ClientError::Request(_) => io::ErrorKind::InvalidInput,
        ClientError::OutputFull { .. } => io::ErrorKind::WouldBlock,
        ClientError::Protocol(_) => io::ErrorKind::InvalidData,
        ClientError::GoneAway { .. } | ClientError::Closed => io::ErrorKind::ConnectionAborted,
        ClientError::Truncated => io::ErrorKind::UnexpectedEof,
    };
    io::Error::new(kind, error)
}

/// The error for a timeout that the caller set.
fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

/// The error for a call that cannot go on until replies have been received.
fn receive_first(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, what)
}

/// Whether a socket call gave up because its timeout passed. Which of the
/// two kinds that is depends on the platform.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Refuses a timeout of zero, which the operating system does not take.
fn nonzero(timeout: Option<Duration>) -> io::Result<Option<Duration>> {
    match timeout {
        Some(timeout) if timeout.is_zero() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a timeout of zero is not allowed; `None` means no timeout",
        )),
        other => Ok(other),
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    /// A client, and the server's end of its connection.
    fn pair() -> (Client, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (
            Client::from_stream(stream, ClientConfig::default()).unwrap(),
            server,
        )
    }

    #[test]
    fn reading_ahead_takes_what_is_there_without_waiting_for_more() {
        let (mut client, mut server) = pair();
        let started = Instant::now();
        for _ in 0..100 {
            assert!(client.read_ahead().unwrap());
        }
        let spent = started.elapsed();
        assert!(
            spent < Duration::from_millis(50),
            "reading ahead of nothing 100 times took {spent:?}"
        );

        server.write_all(b"pong").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while client.rlen - client.rpos < 4 {
            assert!(Instant::now() < deadline, "the bytes never came");
            assert!(client.read_ahead().unwrap());
        }
        assert_eq!(&client.rbuf[client.rpos..client.rlen], b"pong");

        // The socket waits again for the calls that do wait.
        client
            .set_socket_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 16];
        let error = client.stream.read(&mut buf).unwrap_err();
        assert!(is_timeout(&error), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(15));
    }
}
