//! Plain TCP: the bytes of the socket are the bytes of the stream.

use zr_core::Nanos;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport,
};

use crate::buffer::ByteQueue;
use crate::link::{ByteLink, LinkLimits, OVERRUN, Signals};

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
    recv: ByteQueue,
    send: ByteQueue,
    recv_eof: bool,
    send_fin: bool,
    closed: bool,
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
            recv: ByteQueue::new(),
            send: ByteQueue::new(),
            recv_eof: false,
            send_fin: false,
            closed: false,
        }
    }

    fn shut(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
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
        self.recv.push(data);
        self.sig.data_ready();
    }

    fn feed_eof(&mut self) {
        if self.closed || self.recv_eof {
            return;
        }
        self.recv_eof = true;
        self.sig.data_ready();
    }

    fn fail(&mut self, reason: &str) {
        self.send.clear();
        self.shut(CloseReason::Failed(reason.to_string()));
    }

    fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
        let n = self.send.pop_to_vec(out, max);
        if n > 0 && !self.closed && self.send.len() <= self.limits.send / 2 {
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

    fn buffered(&mut self) -> usize {
        self.recv.len() + self.send.len()
    }

    fn wants_write_shutdown(&self) -> bool {
        self.send_fin && self.send.is_empty()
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
            return Ok(Read::Data(self.recv.pop_into(buf)));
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
        let room = self.limits.send.saturating_sub(self.send.len());
        let n = room.min(data.len());
        self.send.push(&data[..n]);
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
}
