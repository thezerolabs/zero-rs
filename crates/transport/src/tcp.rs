//! Plain TCP: the bytes of the socket are the bytes of the stream.

use std::io;

use zr_core::Nanos;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport,
};

use crate::buffer::ByteQueue;
use crate::link::{ByteLink, LinkLimits, OVERRUN, Signals};
use crate::pool::{BlockChain, BlockId, BlockPool};

/// Maximum pool blocks gathered into one `write_vectored` call (matches POSIX
/// `_XOPEN_IOV_MAX` and spans `16 * 16 KiB = 256 KiB`).
const MAX_IOV: usize = 16;

/// Backing storage for one direction of a [`TcpLink`].
#[derive(Debug)]
enum Queue {
    Heap(ByteQueue),
    Pooled(BlockChain),
}

impl Queue {
    fn len(&self) -> usize {
        match self {
            Queue::Heap(q) => q.len(),
            Queue::Pooled(c) => c.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Queue::Heap(q) => q.is_empty(),
            Queue::Pooled(c) => c.is_empty(),
        }
    }

    fn is_pooled(&self) -> bool {
        matches!(self, Queue::Pooled(_))
    }
}

/// A plain TCP connection as a carrier sees it.
///
/// The link holds two bounded buffers and no socket. Bytes the event loop
/// feeds wait in the receive buffer until the carrier reads them; bytes the
/// carrier writes wait in the send buffer until the event loop takes them.
///
/// How the ends of the stream map to the socket:
///
/// - The peer ending its side ([`ByteLink::feed_eof`]) is the end of the
///   stream: the carrier reads [`Read::End`]. The connection is not closed by
///   it, so a peer that half-closes still gets its answer.
/// - [`Connection::finish`] asks for the sending side of the socket to be
///   shut down once the send buffer is empty
///   ([`ByteLink::wants_write_shutdown`]).
/// - [`Connection::close`], and `reset` and `stop`, which a single stream
///   cannot tell apart from it, end the connection. What was already written
///   is still handed out; then [`ByteLink::wants_shutdown`] turns true. TCP
///   cannot carry the code or the reason to the peer.
#[derive(Debug)]
pub struct TcpLink {
    info: ConnInfo,
    limits: LinkLimits,
    hard_recv: usize,
    sig: Signals,
    recv: Queue,
    send: Queue,
    recv_eof: bool,
    send_fin: bool,
    closed: bool,
    pool_write_blocked: bool,
}

impl TcpLink {
    /// A link with the default buffer limits.
    ///
    /// `info` describes the connection: its number, the peer's address and
    /// the local one. The transport kind in it is set to
    /// [`Transport::Tcp`].
    pub fn new(info: ConnInfo) -> TcpLink {
        TcpLink::with_limits(info, LinkLimits::default())
    }

    /// A link with the given buffer limits. A limit of zero is raised to one
    /// byte.
    pub fn with_limits(mut info: ConnInfo, limits: LinkLimits) -> TcpLink {
        info.transport = Transport::Tcp;
        let limits = limits.usable();
        TcpLink {
            info,
            limits,
            hard_recv: limits.hard_recv(),
            sig: Signals::new(),
            recv: Queue::Heap(ByteQueue::new()),
            send: Queue::Heap(ByteQueue::new()),
            recv_eof: false,
            send_fin: false,
            closed: false,
            pool_write_blocked: false,
        }
    }

    /// A link whose receive and send queues borrow fixed-size blocks from an
    /// edge's [`BlockPool`] instead of owning per-connection heap buffers.
    ///
    /// Idle links hold zero blocks. Drive the link through the pooled methods
    /// on [`ByteLink`] and call [`ByteLink::release_pooled`] before dropping
    /// it.
    pub fn pooled(mut info: ConnInfo, limits: LinkLimits) -> TcpLink {
        info.transport = Transport::Tcp;
        Self::new_inner(info, limits, true)
    }

    pub(crate) fn new_with_transport(info: ConnInfo, limits: LinkLimits, pooled: bool) -> TcpLink {
        Self::new_inner(info, limits, pooled)
    }

    fn new_inner(info: ConnInfo, limits: LinkLimits, pooled: bool) -> TcpLink {
        let limits = limits.usable();
        let (recv, send) = if pooled {
            (
                Queue::Pooled(BlockChain::new()),
                Queue::Pooled(BlockChain::new()),
            )
        } else {
            (Queue::Heap(ByteQueue::new()), Queue::Heap(ByteQueue::new()))
        };
        TcpLink {
            info,
            limits,
            hard_recv: limits.hard_recv(),
            sig: Signals::new(),
            recv,
            send,
            recv_eof: false,
            send_fin: false,
            closed: false,
            pool_write_blocked: false,
        }
    }

    pub(crate) fn shut_peer_clean(&mut self) {
        self.shut(CloseReason::Peer {
            code: 0,
            reason: bytes::Bytes::new(),
        });
    }

    pub(crate) fn shut_failed(&mut self, reason: &str) {
        self.shut(CloseReason::Failed(reason.to_string()));
    }

    pub(crate) fn set_signals(&mut self, sig: Signals) {
        self.sig = sig;
    }

    fn shut(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
            self.pool_write_blocked = false;
            self.sig.close(reason);
        }
    }
}

impl ByteLink for TcpLink {
    fn feed(&mut self, data: &[u8], _now: Nanos) {
        if self.closed || self.recv_eof || data.is_empty() {
            return;
        }
        if self.recv.len().saturating_add(data.len()) > self.hard_recv {
            self.fail(OVERRUN);
            return;
        }
        match &mut self.recv {
            Queue::Heap(recv) => {
                recv.push(data);
                self.sig.data_ready();
            }
            Queue::Pooled(_) => {
                debug_assert!(false, "pooled TcpLink fed without a BlockPool");
            }
        }
    }

    fn feed_eof(&mut self) {
        if self.closed || self.recv_eof {
            return;
        }
        self.recv_eof = true;
        self.sig.data_ready();
    }

    fn fail(&mut self, reason: &str) {
        match &mut self.send {
            Queue::Heap(send) => send.clear(),
            Queue::Pooled(_) => {
                debug_assert!(false, "pooled TcpLink failed without a BlockPool");
            }
        }
        self.shut(CloseReason::Failed(reason.to_string()));
    }

    fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
        let Queue::Heap(send) = &mut self.send else {
            debug_assert!(false, "pooled TcpLink take_output without a BlockPool");
            return 0;
        };
        let n = send.pop_to_vec(out, max);
        if n > 0 && !self.closed && send.len() <= self.limits.send / 2 {
            self.sig.room();
        }
        n
    }

    fn has_output(&self) -> bool {
        !self.send.is_empty()
    }

    fn wants_shutdown(&self) -> bool {
        self.send.is_empty() && (self.closed || (self.recv_eof && self.send_fin))
    }

    fn read_paused(&self) -> bool {
        !self.closed && !self.recv_eof && self.recv.len() >= self.limits.recv
    }

    fn set_async_recv_slack(&mut self, bytes: usize) {
        self.hard_recv = self.limits.hard_recv().saturating_add(bytes);
    }

    fn buffered(&mut self) -> usize {
        self.recv.len() + self.send.len()
    }

    fn wants_write_shutdown(&self) -> bool {
        self.send_fin && self.send.is_empty()
    }

    fn is_pooled(&self) -> bool {
        self.recv.is_pooled()
    }

    fn recv_tail_room(&self, pool: &BlockPool) -> usize {
        if self.closed || self.recv_eof {
            return 0;
        }
        match &self.recv {
            Queue::Pooled(recv) => recv.tail_room(pool),
            Queue::Heap(_) => 0,
        }
    }

    fn recv_spare<'a>(&self, pool: &'a mut BlockPool) -> Option<&'a mut [u8]> {
        if self.closed || self.recv_eof {
            return None;
        }
        match &self.recv {
            Queue::Pooled(recv) => recv.tail_spare(pool),
            Queue::Heap(_) => None,
        }
    }

    fn commit_recv(&mut self, n: usize, _now: Nanos, pool: &mut BlockPool) {
        if self.closed || self.recv_eof || n == 0 {
            return;
        }
        if self.recv.len().saturating_add(n) > self.hard_recv {
            self.fail_pooled(OVERRUN, pool);
            return;
        }
        if let Queue::Pooled(recv) = &mut self.recv {
            recv.commit_tail(n, pool);
            self.sig.data_ready();
        }
    }

    fn push_recv_block(&mut self, block: BlockId, len: usize, _now: Nanos, pool: &mut BlockPool) {
        if self.closed || self.recv_eof || len == 0 {
            pool.release(block);
            return;
        }
        if self.recv.len().saturating_add(len) > self.hard_recv {
            pool.release(block);
            self.fail_pooled(OVERRUN, pool);
            return;
        }
        if let Queue::Pooled(recv) = &mut self.recv {
            recv.push_block(block, len, pool);
            self.sig.data_ready();
        } else {
            pool.release(block);
        }
    }

    fn feed_pooled(&mut self, data: &[u8], now: Nanos, pool: &mut BlockPool) -> usize {
        if !self.recv.is_pooled() {
            self.feed(data, now);
            return data.len();
        }
        if self.closed || self.recv_eof || data.is_empty() {
            return 0;
        }
        if self.recv.len().saturating_add(data.len()) > self.hard_recv {
            self.fail_pooled(OVERRUN, pool);
            return 0;
        }
        let Queue::Pooled(recv) = &mut self.recv else {
            unreachable!()
        };
        let n = recv.push_from(data, pool);
        if n > 0 {
            self.sig.data_ready();
        }
        n
    }

    fn read_pooled(
        &mut self,
        stream: StreamId,
        buf: &mut [u8],
        pool: &mut BlockPool,
    ) -> Result<Read, StreamError> {
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if !self.recv.is_empty() && !buf.is_empty() {
            let n = match &mut self.recv {
                Queue::Heap(recv) => recv.pop_into(buf),
                Queue::Pooled(recv) => recv.pop_into(buf, pool),
            };
            return Ok(Read::Data(n));
        }
        if self.recv.is_empty() && self.recv_eof {
            return Ok(Read::End);
        }
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sig.read_blocked();
        Ok(Read::Blocked)
    }

    fn write_pooled(
        &mut self,
        stream: StreamId,
        data: &[u8],
        pool: &mut BlockPool,
    ) -> Result<usize, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.send_fin {
            return Err(StreamError::Finished);
        }
        let room = self.limits.send.saturating_sub(self.send.len());
        let want = room.min(data.len());
        let n = match &mut self.send {
            Queue::Heap(send) => {
                send.push(&data[..want]);
                want
            }
            Queue::Pooled(send) => send.push_from(&data[..want], pool),
        };
        if n < data.len() {
            self.sig.write_short();
            if n < want {
                self.pool_write_blocked = true;
            }
        }
        Ok(n)
    }

    fn can_write_stream(&self) -> bool {
        !self.closed && !self.send_fin
    }

    fn peek_output_pooled<'a>(&self, pool: &'a BlockPool) -> &'a [u8] {
        match &self.send {
            Queue::Pooled(send) => send.front(pool),
            Queue::Heap(_) => &[],
        }
    }

    fn advance_output_pooled(&mut self, n: usize, pool: &mut BlockPool) {
        let Queue::Pooled(send) = &mut self.send else {
            return;
        };
        let take = n.min(send.len());
        send.consume(take, pool);
        if take > 0 && !self.closed {
            if self.pool_write_blocked {
                if send.len() < self.limits.send && (pool.has_free() || send.tail_room(pool) > 0) {
                    self.pool_write_blocked = false;
                    self.sig.room();
                }
            } else if send.len() <= self.limits.send / 2 {
                self.sig.room();
            }
        }
    }

    fn take_output_into(&mut self, dst: &mut [u8]) -> usize {
        let Queue::Heap(send) = &mut self.send else {
            return 0;
        };
        let n = send.pop_into(dst);
        if n > 0 && !self.closed && send.len() <= self.limits.send / 2 {
            self.sig.room();
        }
        n
    }

    fn write_output(
        &mut self,
        writer: &mut dyn io::Write,
        pool: &mut BlockPool,
    ) -> io::Result<usize> {
        if self.send.is_pooled() {
            let mut iov = [io::IoSlice::new(&[]); MAX_IOV];
            let (count, queued) = match &self.send {
                Queue::Pooled(send) => (send.gather(pool, &mut iov), send.len()),
                Queue::Heap(_) => (0, 0),
            };
            if count == 0 {
                return Ok(0);
            }
            let n = if count == 1 {
                writer.write(&iov[0])?
            } else {
                writer.write_vectored(&iov[..count])?
            };
            let take = n.min(queued);
            self.advance_output_pooled(take, pool);
            return Ok(take);
        }
        let Queue::Heap(send) = &mut self.send else {
            return Ok(0);
        };
        let (first, second) = send.as_slices();
        if first.is_empty() {
            return Ok(0);
        }
        let n = if second.is_empty() {
            writer.write(first)?
        } else {
            let iov = [io::IoSlice::new(first), io::IoSlice::new(second)];
            writer.write_vectored(&iov)?
        };
        let take = n.min(send.len());
        send.consume(take);
        if take > 0 && !self.closed && send.len() <= self.limits.send / 2 {
            self.sig.room();
        }
        Ok(take)
    }

    fn pool_write_blocked(&self) -> bool {
        self.pool_write_blocked
    }

    fn notify_pool_writable(&mut self) {
        if self.pool_write_blocked {
            self.pool_write_blocked = false;
            if !self.closed && self.send.len() < self.limits.send {
                self.sig.room();
            }
        }
    }

    fn fail_pooled(&mut self, reason: &str, pool: &mut BlockPool) {
        match &mut self.send {
            Queue::Heap(send) => send.clear(),
            Queue::Pooled(send) => send.clear(pool),
        }
        self.shut(CloseReason::Failed(reason.to_string()));
    }

    fn release_pooled(&mut self, pool: &mut BlockPool) {
        if let Queue::Pooled(recv) = &mut self.recv {
            recv.clear(pool);
        }
        if let Queue::Pooled(send) = &mut self.send {
            send.clear(pool);
        }
        self.pool_write_blocked = false;
    }

    fn unpooled_buffered(&mut self) -> usize {
        if self.recv.is_pooled() {
            0
        } else {
            self.buffered()
        }
    }

    fn reclaim_idle(&mut self) {
        if let Queue::Heap(recv) = &mut self.recv
            && recv.is_empty()
        {
            recv.clear();
        }
        if let Queue::Heap(send) = &mut self.send
            && send.is_empty()
        {
            send.clear();
        }
    }
}

impl Connection for TcpLink {
    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn is_multi_stream(&self) -> bool {
        false
    }

    fn in_early_data(&self) -> bool {
        false
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.sig.poll()
    }

    fn open(&mut self, _kind: StreamKind) -> Result<StreamId, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        Err(StreamError::Unsupported)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if !self.recv.is_empty() && !buf.is_empty() {
            return match &mut self.recv {
                Queue::Heap(recv) => Ok(Read::Data(recv.pop_into(buf))),
                Queue::Pooled(_) => {
                    debug_assert!(false, "pooled TcpLink read without a BlockPool");
                    Ok(Read::Blocked)
                }
            };
        }
        if self.recv.is_empty() && self.recv_eof {
            return Ok(Read::End);
        }
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sig.read_blocked();
        Ok(Read::Blocked)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.send_fin {
            return Err(StreamError::Finished);
        }
        let Queue::Heap(send) = &mut self.send else {
            debug_assert!(false, "pooled TcpLink write without a BlockPool");
            return Ok(0);
        };
        let room = self.limits.send.saturating_sub(send.len());
        let n = room.min(data.len());
        send.push(&data[..n]);
        if n < data.len() {
            self.sig.write_short();
        }
        Ok(n)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.send_fin {
            return Err(StreamError::Finished);
        }
        self.send_fin = true;
        Ok(())
    }

    fn reset(&mut self, _stream: StreamId, code: u64) {
        self.close(code, b"");
    }

    fn stop(&mut self, _stream: StreamId, code: u64) {
        self.close(code, b"");
    }

    fn close(&mut self, _code: u64, _reason: &[u8]) {
        self.shut(CloseReason::Local);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READABLE: ConnEvent = ConnEvent::Readable {
        stream: StreamId::SINGLE,
    };
    const WRITABLE: ConnEvent = ConnEvent::Writable {
        stream: StreamId::SINGLE,
    };

    fn events(link: &mut TcpLink) -> Vec<ConnEvent> {
        std::iter::from_fn(|| link.poll_event()).collect()
    }

    fn link(recv: usize, send: usize) -> TcpLink {
        TcpLink::with_limits(ConnInfo::memory(7), LinkLimits { recv, send })
    }

    #[test]
    fn the_link_describes_itself_as_tcp() {
        let l = TcpLink::new(ConnInfo::memory(7));
        assert_eq!(l.info().id, 7);
        assert_eq!(l.info().transport, Transport::Tcp);
        assert!(!l.info().is_secure());
        assert!(!l.is_multi_stream());
        assert!(!l.in_early_data());
        assert!(!l.has_output());
        assert!(!l.wants_shutdown());
        assert!(!l.wants_write_shutdown());
        assert!(!l.read_paused());
    }

    #[test]
    fn fed_bytes_are_read_and_reported_once() {
        let mut l = link(64, 64);
        l.feed(b"hello", 0);
        l.feed(b" world", 0);
        assert_eq!(events(&mut l), vec![READABLE]);
        let mut buf = [0u8; 8];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(8)));
        assert_eq!(&buf, b"hello wo");
        l.feed(b"!", 0);
        assert!(events(&mut l).is_empty());
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(4)));
        assert_eq!(&buf[..4], b"rld!");
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Blocked));
        l.feed(b"again", 0);
        assert_eq!(events(&mut l), vec![READABLE]);
    }

    #[test]
    fn a_full_send_buffer_cuts_the_write_and_reports_writable_when_it_drains() {
        let mut l = link(64, 8);
        assert_eq!(l.write(StreamId::SINGLE, b"0123456789"), Ok(8));
        assert_eq!(l.write(StreamId::SINGLE, b"89"), Ok(0));
        assert!(events(&mut l).is_empty());
        let mut out = Vec::new();
        assert_eq!(l.take_output(&mut out, 3), 3);
        assert!(events(&mut l).is_empty());
        assert_eq!(l.take_output(&mut out, 3), 3);
        assert_eq!(events(&mut l), vec![WRITABLE]);
        assert_eq!(l.write(StreamId::SINGLE, b"89"), Ok(2));
        assert_eq!(l.take_output(&mut out, 100), 4);
        assert_eq!(out, b"0123456789");
        assert!(events(&mut l).is_empty());
    }

    #[test]
    fn the_peer_ending_its_side_is_the_end_of_the_stream_not_a_close() {
        let mut l = link(64, 64);
        l.feed(b"req", 0);
        l.feed_eof();
        l.feed(b"late", 0);
        assert_eq!(events(&mut l), vec![READABLE]);
        let mut buf = [0u8; 8];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(3)));
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::End));
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::End));
        assert!(events(&mut l).is_empty());
        assert_eq!(l.write(StreamId::SINGLE, b"answer"), Ok(6));
        assert!(!l.wants_shutdown());
        assert_eq!(l.finish(StreamId::SINGLE), Ok(()));
        assert!(!l.wants_write_shutdown());
        let mut out = Vec::new();
        l.take_output(&mut out, 100);
        assert_eq!(out, b"answer");
        assert!(l.wants_write_shutdown());
        assert!(l.wants_shutdown());
        assert!(events(&mut l).is_empty());
    }

    #[test]
    fn close_flushes_what_was_written_and_then_asks_for_shutdown() {
        let mut l = link(64, 64);
        l.feed(b"unread", 0);
        assert_eq!(l.write(StreamId::SINGLE, b"bye"), Ok(3));
        l.close(0, b"");
        l.close(9, b"again");
        assert_eq!(
            events(&mut l),
            vec![
                READABLE,
                ConnEvent::Closed {
                    reason: CloseReason::Local
                }
            ]
        );
        assert!(l.has_output());
        assert!(!l.wants_shutdown());
        assert_eq!(l.write(StreamId::SINGLE, b"x"), Err(StreamError::Closed));
        assert_eq!(l.finish(StreamId::SINGLE), Err(StreamError::Closed));
        assert_eq!(l.open(StreamKind::Bi), Err(StreamError::Closed));
        // What arrived before the close can still be read; later bytes are dropped.
        l.feed(b"dropped", 0);
        let mut buf = [0u8; 16];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(6)));
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Err(StreamError::Closed));
        let mut out = Vec::new();
        assert_eq!(l.take_output(&mut out, 100), 3);
        assert!(l.wants_shutdown());
        assert!(!l.read_paused());
        assert!(events(&mut l).is_empty());
    }

    #[test]
    fn reset_and_stop_close_the_connection() {
        for stop in [false, true] {
            let mut l = link(64, 64);
            if stop {
                l.stop(StreamId(4), 3);
            } else {
                l.reset(StreamId::SINGLE, 3);
            }
            assert_eq!(
                events(&mut l),
                vec![ConnEvent::Closed {
                    reason: CloseReason::Local
                }]
            );
            assert!(l.wants_shutdown());
        }
    }

    #[test]
    fn a_socket_failure_closes_with_the_reason_and_drops_output() {
        let mut l = link(64, 64);
        assert_eq!(l.write(StreamId::SINGLE, b"lost"), Ok(4));
        l.fail("connection reset by peer");
        l.fail("again");
        assert_eq!(
            events(&mut l),
            vec![ConnEvent::Closed {
                reason: CloseReason::Failed("connection reset by peer".into())
            }]
        );
        assert!(!l.has_output());
        assert!(l.wants_shutdown());
        let mut out = Vec::new();
        assert_eq!(l.take_output(&mut out, 100), 0);
    }

    #[test]
    fn wrong_streams_and_finished_streams_are_refused() {
        let mut l = link(64, 64);
        let mut buf = [0u8; 4];
        assert_eq!(l.open(StreamKind::Bi), Err(StreamError::Unsupported));
        assert_eq!(l.open(StreamKind::Uni), Err(StreamError::Unsupported));
        assert_eq!(l.read(StreamId(4), &mut buf), Err(StreamError::Unknown));
        assert_eq!(l.write(StreamId(4), b"x"), Err(StreamError::Unknown));
        assert_eq!(l.finish(StreamId(4)), Err(StreamError::Unknown));
        assert_eq!(l.write(StreamId::SINGLE, b""), Ok(0));
        assert_eq!(l.finish(StreamId::SINGLE), Ok(()));
        assert_eq!(l.finish(StreamId::SINGLE), Err(StreamError::Finished));
        assert_eq!(l.write(StreamId::SINGLE, b"x"), Err(StreamError::Finished));
        assert!(events(&mut l).is_empty());
    }

    #[test]
    fn reading_pauses_at_the_limit_and_an_overrun_fails_the_connection() {
        let mut l = link(8, 8);
        l.feed(b"1234567", 0);
        assert!(!l.read_paused());
        l.feed(b"8", 0);
        assert!(l.read_paused());
        let mut buf = [0u8; 4];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(4)));
        assert!(!l.read_paused());
        // A loop that ignores the pause is cut off instead of growing the buffer.
        l.feed(&vec![0u8; 80 * 1024], 0);
        assert_eq!(
            events(&mut l),
            vec![
                READABLE,
                ConnEvent::Closed {
                    reason: CloseReason::Failed(OVERRUN.into())
                }
            ]
        );
        assert!(l.wants_shutdown());
    }

    #[test]
    fn an_empty_read_buffer_reads_nothing() {
        let mut l = link(64, 64);
        l.feed(b"abc", 0);
        assert_eq!(l.read(StreamId::SINGLE, &mut []), Ok(Read::Blocked));
        let mut buf = [0u8; 4];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(3)));
        l.feed_eof();
        assert_eq!(l.read(StreamId::SINGLE, &mut []), Ok(Read::End));
    }

    #[test]
    fn the_link_counts_the_bytes_it_holds_in_both_directions() {
        let mut l = link(64, 8);
        assert_eq!(l.buffered(), 0);
        // What the socket gave waits for the carrier.
        l.feed(b"hello", 0);
        assert_eq!(l.buffered(), 5);
        // What the carrier wrote waits for the socket, as far as the send
        // limit let it in.
        assert_eq!(l.write(StreamId::SINGLE, b"an answer of many bytes"), Ok(8));
        assert_eq!(l.buffered(), 13);
        // Each goes out of the count as it leaves the link.
        let mut buf = [0u8; 3];
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(3)));
        assert_eq!(l.buffered(), 10);
        let mut out = Vec::new();
        assert_eq!(l.take_output(&mut out, 6), 6);
        assert_eq!(l.buffered(), 4);
        assert_eq!(l.take_output(&mut out, 6), 2);
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(2)));
        assert_eq!(l.buffered(), 0);

        // A link that fails drops what it had for the socket. What it had
        // for the carrier can still be read, so it is still counted.
        l.feed(b"late", 0);
        assert_eq!(l.write(StreamId::SINGLE, b"lost"), Ok(4));
        assert_eq!(l.buffered(), 8);
        l.fail("the socket broke");
        assert_eq!(l.buffered(), 4);
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(3)));
        assert_eq!(l.read(StreamId::SINGLE, &mut buf), Ok(Read::Data(1)));
        assert_eq!(l.buffered(), 0);
    }

    #[test]
    fn queue_enum_adds_no_size_over_byte_queue() {
        assert_eq!(
            std::mem::size_of::<Queue>(),
            std::mem::size_of::<ByteQueue>()
        );
    }

    #[test]
    fn pooled_link_borrows_and_returns_blocks_across_recv_and_send() {
        use crate::pool::BLOCK_SIZE;

        let mut pool = BlockPool::with_blocks(2);
        let mut l = TcpLink::pooled(ConnInfo::memory(9), LinkLimits::default());
        assert!(l.is_pooled());
        assert_eq!(pool.in_use(), 0);
        assert_eq!(l.unpooled_buffered(), 0);

        let block = pool.acquire().unwrap();
        pool.block_mut(block)[..5].copy_from_slice(b"hello");
        l.push_recv_block(block, 5, 0, &mut pool);
        assert_eq!(pool.in_use(), 1);
        assert_eq!(l.buffered(), 5);
        assert_eq!(l.unpooled_buffered(), 0);
        assert_eq!(events(&mut l), vec![READABLE]);

        let spare = l.recv_spare(&mut pool).unwrap();
        spare[..6].copy_from_slice(b" world");
        l.commit_recv(6, 0, &mut pool);
        assert_eq!(pool.in_use(), 1);
        assert_eq!(l.buffered(), 11);

        let mut buf = [0u8; 32];
        assert_eq!(
            l.read_pooled(StreamId::SINGLE, &mut buf, &mut pool),
            Ok(Read::Data(11))
        );
        assert_eq!(&buf[..11], b"hello world");
        assert_eq!(pool.in_use(), 0);

        // Filling past the 2-block pool cuts writes short and sets pool_write_blocked.
        let big = vec![0xab; 3 * BLOCK_SIZE];
        assert_eq!(
            l.write_pooled(StreamId::SINGLE, &big, &mut pool),
            Ok(2 * BLOCK_SIZE)
        );
        assert!(l.pool_write_blocked());
        assert_eq!(pool.in_use(), 2);
        assert!(events(&mut l).is_empty());

        // Partial drain within block 0 does not yet free a block or emit Writable.
        assert_eq!(l.peek_output_pooled(&pool).len(), BLOCK_SIZE);
        l.advance_output_pooled(1024, &mut pool);
        assert_eq!(pool.in_use(), 2);
        assert!(l.pool_write_blocked());
        assert!(events(&mut l).is_empty());

        // Finishing block 0 frees it and wakes the writer.
        l.advance_output_pooled(BLOCK_SIZE - 1024, &mut pool);
        assert_eq!(pool.in_use(), 1);
        assert!(!l.pool_write_blocked());
        assert_eq!(events(&mut l), vec![WRITABLE]);

        // Failing releases outbound blocks immediately while keeping unread recv.
        assert_eq!(l.feed_pooled(b"tail", 0, &mut pool), 4);
        assert_eq!(pool.in_use(), 2);
        l.fail_pooled("broken", &mut pool);
        assert_eq!(pool.in_use(), 1);
        assert!(!l.has_output());
        l.release_pooled(&mut pool);
        assert_eq!(pool.in_use(), 0);
    }

    #[test]
    fn pooled_link_wakes_writer_when_another_link_returns_a_block() {
        use crate::pool::BLOCK_SIZE;

        let mut pool = BlockPool::with_blocks(1);
        let mut a = TcpLink::pooled(ConnInfo::memory(1), LinkLimits::default());
        let mut b = TcpLink::pooled(ConnInfo::memory(2), LinkLimits::default());

        assert_eq!(
            a.write_pooled(StreamId::SINGLE, &vec![1u8; BLOCK_SIZE], &mut pool),
            Ok(BLOCK_SIZE)
        );
        assert_eq!(pool.free(), 0);

        // Link b cannot acquire a block yet.
        assert_eq!(b.write_pooled(StreamId::SINGLE, b"reply", &mut pool), Ok(0));
        assert!(b.pool_write_blocked());
        assert!(events(&mut b).is_empty());

        // Link a drains, returning the single block; notifying b emits Writable.
        a.advance_output_pooled(BLOCK_SIZE, &mut pool);
        assert_eq!(pool.free(), 1);
        b.notify_pool_writable();
        assert!(!b.pool_write_blocked());
        assert_eq!(events(&mut b), vec![WRITABLE]);
        assert_eq!(b.write_pooled(StreamId::SINGLE, b"reply", &mut pool), Ok(5));
        assert_eq!(b.peek_output_pooled(&pool), b"reply");
        b.advance_output_pooled(5, &mut pool);
        assert_eq!(pool.in_use(), 0);
    }

    struct SpyWriter {
        out: Vec<u8>,
        cap_per_call: usize,
        write_calls: usize,
        vectored_calls: usize,
        max_iov: usize,
        would_block: bool,
    }

    impl SpyWriter {
        fn new(cap_per_call: usize) -> SpyWriter {
            SpyWriter {
                out: Vec::new(),
                cap_per_call,
                write_calls: 0,
                vectored_calls: 0,
                max_iov: 0,
                would_block: false,
            }
        }
    }

    impl io::Write for SpyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            if self.would_block {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let n = buf.len().min(self.cap_per_call);
            self.out.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
            self.vectored_calls += 1;
            self.max_iov = self.max_iov.max(bufs.len());
            if self.would_block {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let mut left = self.cap_per_call;
            let mut moved = 0;
            for slice in bufs {
                if left == 0 {
                    break;
                }
                let n = slice.len().min(left);
                self.out.extend_from_slice(&slice[..n]);
                left -= n;
                moved += n;
            }
            Ok(moved)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_output_gathers_wrapped_heap_queue_in_one_vectored_call() {
        let mut pool = BlockPool::disabled();
        let mut link = TcpLink::new(ConnInfo::memory(1));
        assert_eq!(link.write(StreamId::SINGLE, &[1u8; 700]), Ok(700));
        let mut drop_prefix = Vec::new();
        assert_eq!(link.take_output(&mut drop_prefix, 600), 600);
        assert_eq!(link.write(StreamId::SINGLE, &[2u8; 500]), Ok(500));

        // WouldBlock leaves every queued byte intact.
        let mut spy = SpyWriter::new(usize::MAX);
        spy.would_block = true;
        assert_eq!(
            link.write_output(&mut spy, &mut pool).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(link.buffered(), 600);

        // Unblocked drain flushes both ring halves in one write_vectored call.
        spy.would_block = false;
        spy.vectored_calls = 0;
        assert_eq!(link.write_output(&mut spy, &mut pool).unwrap(), 600);
        assert_eq!(spy.vectored_calls, 1);
        assert_eq!(spy.max_iov, 2);
        assert_eq!(spy.write_calls, 0);
        assert!(!link.has_output());
        let mut want = vec![1u8; 100];
        want.extend_from_slice(&[2u8; 500]);
        assert_eq!(spy.out, want);
    }

    #[test]
    fn write_output_gathers_pooled_blocks_and_handles_partial_and_max_iov() {
        use crate::pool::BLOCK_SIZE;

        let limits = LinkLimits {
            recv: LinkLimits::DEFAULT,
            send: 24 * BLOCK_SIZE,
        };
        let mut pool = BlockPool::with_blocks(20);
        let mut link = TcpLink::pooled(ConnInfo::memory(2), limits);
        let payload: Vec<u8> = (0..18 * BLOCK_SIZE + 77)
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        assert_eq!(
            link.write_pooled(StreamId::SINGLE, &payload, &mut pool),
            Ok(payload.len())
        );
        assert_eq!(pool.in_use(), 19);

        // Partial vectored write spanning the boundary between block 1 and block 2.
        let mut spy = SpyWriter::new(BLOCK_SIZE + 19);
        assert_eq!(
            link.write_output(&mut spy, &mut pool).unwrap(),
            BLOCK_SIZE + 19
        );
        assert_eq!(spy.vectored_calls, 1);
        assert_eq!(spy.max_iov, MAX_IOV);
        assert_eq!(pool.in_use(), 18);

        // Drain the rest: first call gathers MAX_IOV (16) blocks, second gathers the last 2.
        spy.cap_per_call = usize::MAX;
        while link.has_output() {
            let n = link.write_output(&mut spy, &mut pool).unwrap();
            assert!(n > 0);
        }
        assert_eq!(spy.vectored_calls, 3);
        assert_eq!(spy.write_calls, 0);
        assert_eq!(pool.in_use(), 0);
        assert_eq!(spy.out, payload);
    }
}
