//! What the single-stream transports share: the interface an event loop
//! drives them through, their buffer limits and their event bookkeeping.

use std::io;

use rustls::pki_types::CertificateDer;
use zr_core::Nanos;
use zr_gateway::{CloseReason, ConnEvent, Connection, Read, StreamError, StreamId};

use crate::pool::{BlockId, BlockPool};

/// A connection carried by one ordered byte stream, such as a TCP socket.
///
/// The event loop owns the socket and this object owns everything else. The
/// loop hands in what it read with [`feed`](ByteLink::feed), takes what to
/// write with [`take_output`](ByteLink::take_output), and lets a carrier use
/// the object through [`Connection`]. Nothing here blocks or does I/O.
///
/// One round of the loop, for one connection:
///
/// 1. While the socket is readable and [`read_paused`](ByteLink::read_paused)
///    is false, read and call `feed`. On end of stream call
///    [`feed_eof`](ByteLink::feed_eof); on a socket error call
///    [`fail`](ByteLink::fail).
/// 2. Drive the carrier.
/// 3. While [`has_output`](ByteLink::has_output), call `take_output` and write
///    the bytes to the socket.
/// 4. If [`wants_write_shutdown`](ByteLink::wants_write_shutdown), shut down
///    the sending side of the socket, once. If
///    [`wants_shutdown`](ByteLink::wants_shutdown), close the socket and drop
///    the connection.
///
/// Taking output makes room, and room is reported to a waiting writer as an
/// event. So when step 3 took bytes, drive the carrier again before the loop
/// goes to sleep.
pub trait ByteLink: Connection {
    /// Hands in bytes read from the socket.
    ///
    /// `now` is the monotonic time. The byte links keep no timers, so it is
    /// not used today; it is part of the call so that they can.
    fn feed(&mut self, data: &[u8], now: Nanos);

    /// Says the peer ended its side of the socket: a read returned zero.
    fn feed_eof(&mut self);

    /// Says the socket failed. The connection closes with
    /// [`CloseReason::Failed`] carrying `reason`, and pending output is
    /// dropped because it can no longer be sent.
    fn fail(&mut self, reason: &str);

    /// Appends up to `max` bytes to `out` for the event loop to write to the
    /// socket. Returns how many were appended.
    ///
    /// Bytes handed out are gone from the link. If the socket takes only part
    /// of them, the event loop keeps the rest.
    fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize;

    /// Whether [`take_output`](ByteLink::take_output) has something to give.
    fn has_output(&self) -> bool;

    /// Whether the connection is over and everything has been handed out, so
    /// the socket should now be closed.
    fn wants_shutdown(&self) -> bool;

    /// Whether the event loop should stop reading the socket for now: the
    /// receive buffer is full because the carrier is not reading.
    ///
    /// A link fed well past a full buffer fails the connection instead of
    /// growing without limit.
    fn read_paused(&self) -> bool;

    /// How many bytes the link holds: what the socket gave and the carrier
    /// has not read, and what the carrier wrote and
    /// [`take_output`](ByteLink::take_output) has not handed out. An event
    /// loop that keeps a memory budget charges the connection for them.
    ///
    /// It is the count of the link's queues. A TLS link adds what its
    /// engine says it holds, and has to ask the engine for it, which is why
    /// this takes `&mut self`.
    fn buffered(&mut self) -> usize;

    /// Whether the sending side of the socket should now be shut down while
    /// the receiving side stays open: this side finished its stream and
    /// everything written has been handed out.
    ///
    /// It stays true once it is, so the event loop acts on it once. Links
    /// that mark the end of their stream in the bytes themselves, as TLS
    /// does, never ask for this.
    fn wants_write_shutdown(&self) -> bool {
        false
    }

    /// The certificates the client proved itself with, its own first, on
    /// the side that took the connection once the handshake is through:
    /// what a host checks again when the roots or the revocation lists it
    /// trusts change. `None` for a client that sent none, for a transport
    /// without TLS, and on the side that dialled.
    fn client_chain(&self) -> Option<&[CertificateDer<'static>]> {
        None
    }

    /// Whether this link stores its receive and send queues inside an edge's
    /// [`BlockPool`].
    fn is_pooled(&self) -> bool {
        false
    }

    /// Remaining writable bytes in the tail block of a pooled receive queue,
    /// or zero if unpooled, empty, closed, or full.
    fn recv_tail_room(&self, _pool: &BlockPool) -> usize {
        0
    }

    /// Writable tail slice of a pooled receive queue for direct socket reads.
    fn recv_spare<'a>(&self, _pool: &'a mut BlockPool) -> Option<&'a mut [u8]> {
        None
    }

    /// Commits `n` bytes written into the slice returned by
    /// [`recv_spare`](ByteLink::recv_spare).
    fn commit_recv(&mut self, _n: usize, _now: Nanos, _pool: &mut BlockPool) {}

    /// Appends a freshly acquired pool block carrying `len` received bytes to
    /// a pooled receive queue, or releases it if the link accepts no more data.
    fn push_recv_block(&mut self, block: BlockId, _len: usize, _now: Nanos, pool: &mut BlockPool) {
        pool.release(block);
    }

    /// Feeds bytes from `data` using `pool` when pooled, returning how many
    /// bytes were accepted.
    fn feed_pooled(&mut self, data: &[u8], now: Nanos, _pool: &mut BlockPool) -> usize {
        self.feed(data, now);
        data.len()
    }

    /// Reads bytes from `stream` into `buf`, releasing emptied blocks to `pool`
    /// when pooled.
    fn read_pooled(
        &mut self,
        stream: StreamId,
        buf: &mut [u8],
        _pool: &mut BlockPool,
    ) -> Result<Read, StreamError> {
        self.read(stream, buf)
    }

    /// Writes bytes from `data` to `stream`, borrowing blocks from `pool` when
    /// pooled.
    fn write_pooled(
        &mut self,
        stream: StreamId,
        data: &[u8],
        _pool: &mut BlockPool,
    ) -> Result<usize, StreamError> {
        self.write(stream, data)
    }

    /// Whether the single stream is open for outbound writes (`!closed` and
    /// not finished).
    fn can_write_stream(&self) -> bool {
        false
    }

    /// Contiguous pending outbound bytes at the front of a pooled send queue.
    fn peek_output_pooled<'a>(&self, _pool: &'a BlockPool) -> &'a [u8] {
        &[]
    }

    /// Consumes `n` bytes from the front of a pooled send queue after the
    /// socket accepts them, returning emptied blocks to `pool`.
    fn advance_output_pooled(&mut self, _n: usize, _pool: &mut BlockPool) {}

    /// Copies up to `dst.len()` pending outbound bytes directly into `dst`
    /// without heap allocation. Returns how many bytes were copied.
    fn take_output_into(&mut self, _dst: &mut [u8]) -> usize {
        0
    }

    /// Writes pending outbound bytes straight from the link's queue to
    /// `writer` without copying through an intermediate buffer, using
    /// [`io::Write::write_vectored`] when queued bytes span multiple slices or
    /// pool blocks. Advances the queue only by the bytes `writer` actually
    /// took, returning that count.
    fn write_output(
        &mut self,
        writer: &mut dyn io::Write,
        pool: &mut BlockPool,
    ) -> io::Result<usize>;

    /// Whether a pooled write was cut short because the pool had no free block.
    fn pool_write_blocked(&self) -> bool {
        false
    }

    /// Signals room to a carrier whose write was cut short by pool exhaustion.
    fn notify_pool_writable(&mut self) {}

    /// Fails the link and returns any pending pooled outbound blocks to `pool`.
    fn fail_pooled(&mut self, reason: &str, _pool: &mut BlockPool) {
        self.fail(reason);
    }

    /// Returns all pooled blocks held by this link to `pool`.
    fn release_pooled(&mut self, _pool: &mut BlockPool) {}

    /// Buffered bytes kept outside the edge's [`BlockPool`], charged to the
    /// connection's own budget share. Pooled TCP links hold all queue bytes in
    /// the pool and report zero.
    fn unpooled_buffered(&mut self) -> usize {
        self.buffered()
    }

    /// Releases idle internal buffer capacity once the link has no unread
    /// input or pending output waiting to flush.
    fn reclaim_idle(&mut self) {}

    /// Whether this link runs over a kernel-offloaded `kTLS` socket.
    fn is_ktls(&self) -> bool {
        false
    }

    /// Whether this TLS link has completed its TLS 1.3 handshake, flushed all
    /// pending handshake/ticket records, sits on a clean record boundary, and
    /// can extract directional traffic keys for kernel `kTLS` installation.
    fn can_extract_ktls(&self) -> bool {
        false
    }

    /// Extracts directional `(tx_keys, rx_keys)` and returns a replacement
    /// [`ByteLink`] backed by kernel `kTLS` (using `pool` when `pooled` is
    /// `true`), dropping the user-space TLS state machine.
    fn extract_ktls(
        &mut self,
        _limits: LinkLimits,
        _pooled: bool,
        _pool: &mut BlockPool,
    ) -> Option<(
        Box<dyn ByteLink + Send>,
        zr_io::ktls::KtlsTrafficKeys,
        zr_io::ktls::KtlsTrafficKeys,
    )> {
        None
    }

    /// Whether a `kTLS` link has flushed all application data and owes a
    /// kernel-framed TLS `close_notify` alert record before socket close.
    fn needs_ktls_close_notify(&self) -> bool {
        false
    }

    /// Marks the outbound `kTLS` `close_notify` alert record as sent.
    fn mark_ktls_close_notify_sent(&mut self) {}

    /// Records that the peer sent an inbound `kTLS` `close_notify` alert
    /// record (`TLS_RECORD_TYPE_ALERT`, `[_, 0]`).
    fn note_ktls_peer_close_notify(&mut self) {}

    /// Grants extra hard-overrun headroom to accommodate in-flight asynchronous
    /// multishot receive completions queued by the kernel before a link disarms
    /// at [`ByteLink::read_paused`].
    #[doc(hidden)]
    fn set_async_recv_slack(&mut self, _bytes: usize) {}
}

/// Buffer limits of a byte link.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinkLimits {
    /// How many received bytes the link holds for a carrier that is not
    /// reading before [`ByteLink::read_paused`] turns true.
    pub recv: usize,
    /// How many written bytes the link holds for the socket. A write that
    /// would go past this is cut short.
    pub send: usize,
}

impl LinkLimits {
    /// The default for both limits: 256 KiB.
    pub const DEFAULT: usize = 256 * 1024;

    /// The same limits with zero raised to one byte, so that a link can
    /// always make progress.
    pub(crate) fn usable(self) -> LinkLimits {
        LinkLimits {
            recv: self.recv.max(1),
            send: self.send.max(1),
        }
    }

    /// The length at which a receive buffer stops being fed and fails the
    /// connection. It leaves room for one more read past the pause mark.
    pub(crate) fn hard_recv(self) -> usize {
        self.recv.saturating_add(self.recv.max(64 * 1024))
    }
}

impl Default for LinkLimits {
    fn default() -> LinkLimits {
        LinkLimits {
            recv: LinkLimits::DEFAULT,
            send: LinkLimits::DEFAULT,
        }
    }
}

/// The reason given when a link is fed past its hard receive limit.
pub(crate) const OVERRUN: &str = "receive buffer overrun";

/// The pending events of a single-stream connection.
///
/// Events are flags, not a queue, so they take the same memory however busy
/// the connection is. They are handed out in a fixed order: connected,
/// readable, writable, closed.
#[derive(Clone, Debug)]
pub(crate) struct Signals {
    connected: bool,
    readable: bool,
    writable: bool,
    closed: Option<CloseReason>,
    over: bool,
    reader_armed: bool,
    writer_waiting: bool,
}

impl Signals {
    /// No events pending, and the first data will be reported.
    pub(crate) fn new() -> Signals {
        Signals {
            connected: false,
            readable: false,
            writable: false,
            closed: None,
            over: false,
            reader_armed: true,
            writer_waiting: false,
        }
    }

    /// The handshake finished.
    pub(crate) fn connected(&mut self) {
        if !self.ended() {
            self.connected = true;
        }
    }

    /// There is something to read, or the stream reached its end. Reported
    /// only if the reader has seen everything that came before.
    pub(crate) fn data_ready(&mut self) {
        if self.reader_armed && !self.ended() {
            self.reader_armed = false;
            self.readable = true;
        }
    }

    /// A read found nothing. The next arrival is reported again.
    pub(crate) fn read_blocked(&mut self) {
        self.reader_armed = true;
        self.readable = false;
    }

    /// A write took fewer bytes than offered.
    pub(crate) fn write_short(&mut self) {
        self.writer_waiting = true;
    }

    /// Whether a writer is waiting for room.
    pub(crate) fn writer_waiting(&self) -> bool {
        self.writer_waiting
    }

    /// There is room to write again. Reported only to a waiting writer.
    pub(crate) fn room(&mut self) {
        if self.writer_waiting && !self.ended() {
            self.writer_waiting = false;
            self.writable = true;
        }
    }

    /// The connection is over. Only the first reason counts.
    pub(crate) fn close(&mut self, reason: CloseReason) {
        if !self.ended() {
            self.closed = Some(reason);
        }
    }

    /// Whether the close has been decided, reported or not.
    fn ended(&self) -> bool {
        self.over || self.closed.is_some()
    }

    /// The next event to hand to the carrier.
    pub(crate) fn poll(&mut self) -> Option<ConnEvent> {
        if self.over {
            return None;
        }
        if self.connected {
            self.connected = false;
            return Some(ConnEvent::Connected);
        }
        if self.readable {
            self.readable = false;
            return Some(ConnEvent::Readable {
                stream: StreamId::SINGLE,
            });
        }
        if self.writable {
            self.writable = false;
            return Some(ConnEvent::Writable {
                stream: StreamId::SINGLE,
            });
        }
        if let Some(reason) = self.closed.take() {
            self.over = true;
            return Some(ConnEvent::Closed { reason });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(sig: &mut Signals) -> Vec<ConnEvent> {
        std::iter::from_fn(|| sig.poll()).collect()
    }

    const READABLE: ConnEvent = ConnEvent::Readable {
        stream: StreamId::SINGLE,
    };
    const WRITABLE: ConnEvent = ConnEvent::Writable {
        stream: StreamId::SINGLE,
    };

    #[test]
    fn readable_is_reported_once_until_the_reader_blocks() {
        let mut sig = Signals::new();
        sig.data_ready();
        sig.data_ready();
        assert_eq!(drain(&mut sig), vec![READABLE]);
        sig.data_ready();
        assert!(drain(&mut sig).is_empty());
        sig.read_blocked();
        sig.data_ready();
        assert_eq!(drain(&mut sig), vec![READABLE]);
    }

    #[test]
    fn a_blocked_read_withdraws_a_stale_readable() {
        let mut sig = Signals::new();
        sig.data_ready();
        sig.read_blocked();
        assert!(drain(&mut sig).is_empty());
        sig.data_ready();
        assert_eq!(drain(&mut sig), vec![READABLE]);
    }

    #[test]
    fn writable_is_reported_only_to_a_waiting_writer() {
        let mut sig = Signals::new();
        sig.room();
        assert!(drain(&mut sig).is_empty());
        sig.write_short();
        assert!(sig.writer_waiting());
        sig.room();
        sig.room();
        assert_eq!(drain(&mut sig), vec![WRITABLE]);
        assert!(!sig.writer_waiting());
    }

    #[test]
    fn events_come_in_a_fixed_order_and_closed_is_last() {
        let mut sig = Signals::new();
        sig.write_short();
        sig.room();
        sig.data_ready();
        sig.connected();
        sig.close(CloseReason::Local);
        sig.close(CloseReason::TimedOut);
        assert_eq!(
            drain(&mut sig),
            vec![
                ConnEvent::Connected,
                READABLE,
                WRITABLE,
                ConnEvent::Closed {
                    reason: CloseReason::Local
                }
            ]
        );
        sig.read_blocked();
        sig.data_ready();
        sig.write_short();
        sig.room();
        sig.connected();
        sig.close(CloseReason::TimedOut);
        assert!(drain(&mut sig).is_empty());
    }

    #[test]
    fn nothing_new_is_raised_once_the_close_is_decided() {
        let mut sig = Signals::new();
        sig.write_short();
        sig.close(CloseReason::Failed("gone".into()));
        sig.data_ready();
        sig.room();
        sig.connected();
        assert_eq!(
            drain(&mut sig),
            vec![ConnEvent::Closed {
                reason: CloseReason::Failed("gone".into())
            }]
        );
    }

    #[test]
    fn limits_default_to_256_kib_and_never_reach_zero() {
        let limits = LinkLimits::default();
        assert_eq!(limits.recv, 256 * 1024);
        assert_eq!(limits.send, 256 * 1024);
        assert_eq!(limits.hard_recv(), 512 * 1024);
        let tiny = LinkLimits { recv: 0, send: 0 }.usable();
        assert_eq!(tiny, LinkLimits { recv: 1, send: 1 });
        assert_eq!(tiny.hard_recv(), 1 + 64 * 1024);
        let huge = LinkLimits {
            recv: usize::MAX,
            send: 1,
        };
        assert_eq!(huge.hard_recv(), usize::MAX);
    }
}
