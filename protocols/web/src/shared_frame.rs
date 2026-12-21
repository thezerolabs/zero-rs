//! Encode-once plaintext WebSocket broadcast framing ([`SharedFrame`]) and
//! non-blocking, partial-write-safe fan-out helpers for both direct socket
//! writes and slab-pooled user-space TLS scratch encryption.
//!
//! When one message fans out to thousands of WebSocket subscribers, encoding
//! and framing the RFC 6455 server frame per recipient wastes both CPU and
//! heap allocations. [`SharedFrame`] wraps an `Arc<[u8]>` containing the
//! complete unmasked server WebSocket frame so the payload is serialized and
//! framed **once**, then shared across every subscriber:
//!
//! * [`KtlsDirectSink`] wraps any non-blocking [`std::io::Write`] (such as a
//!   `kTLS`-offloaded socket or plain TCP stream) and writes `&frame[..]`
//!   directly without copying through a user-space crypto buffer.
//! * [`ScratchTlsRecipient`] and [`fanout_shared_frame_with_scratch`] reuse a
//!   single per-edge or thread-local scratch buffer across all recipients on
//!   the fast path.
//!
//! Writers `W` must be non-blocking for slow-subscriber isolation: a blocking
//! writer stalls the fan-out loop. Healthy sinks that accept every write
//! immediately allocate nothing and retain zero bytes. Backpressured sinks
//! that return [`std::io::ErrorKind::WouldBlock`] retain bounded per-sink
//! pending state (defaulting to 64 frames / 1 MiB, dropping back to zero
//! bytes once flushed). Callers must close any sink reported as
//! [`SinkStatus::Broken`].

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::ops::Deref;
use std::sync::Arc;

use bytes::Bytes;
use zr_core::Place;
use zr_gateway::RequestId;

use crate::ws::Opcode;

/// Maximum encoded frame size built on the stack so [`SharedFrame::encode_ws_frame`]
/// performs a single heap allocation (the `Arc<[u8]>` itself) without an
/// intermediate `Vec<u8>`.
const STACK_ENCODE_CAP: usize = 4096;

/// An immutable, reference-counted pre-encoded WebSocket frame (`Arc<[u8]>`).
///
/// Cloning a `SharedFrame` bumps only an atomic reference count and never
/// copies or reallocates the framed payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedFrame(Arc<[u8]>);

impl SharedFrame {
    /// Wraps an already-encoded `Arc<[u8]>` frame buffer.
    pub fn from_raw(bytes: Arc<[u8]>) -> SharedFrame {
        SharedFrame(bytes)
    }

    /// Encodes a single final (`FIN = 1`), unmasked server RFC 6455 WebSocket
    /// frame with `opcode` and `payload` into a [`SharedFrame`].
    ///
    /// Frames up to 4 KiB are assembled on the stack before constructing the
    /// `Arc<[u8]>`, performing exactly one heap allocation. Larger frames can
    /// also achieve a single heap allocation by reusing a caller buffer via
    /// [`SharedFrame::encode_ws_frame_with_scratch`].
    pub fn encode_ws_frame(opcode: Opcode, payload: &[u8]) -> SharedFrame {
        let header_len = server_frame_header_len(payload.len());
        let total = header_len
            .checked_add(payload.len())
            .expect("WebSocket frame length overflow");

        if total <= STACK_ENCODE_CAP {
            let mut stack = [0u8; STACK_ENCODE_CAP];
            write_server_frame_header(&mut stack[..header_len], opcode, payload.len());
            stack[header_len..total].copy_from_slice(payload);
            return SharedFrame(Arc::from(&stack[..total]));
        }

        let mut buf = Vec::with_capacity(total);
        encode_unmasked_server_frame_into(&mut buf, opcode, payload);
        SharedFrame(Arc::from(buf.as_slice()))
    }

    /// Encodes a single final (`FIN = 1`), unmasked server RFC 6455 WebSocket
    /// frame using `scratch` as a staging buffer so constructing the
    /// [`SharedFrame`] performs only the single `Arc<[u8]>` heap allocation
    /// for payloads of any size once `scratch` has sufficient capacity.
    pub fn encode_ws_frame_with_scratch(
        opcode: Opcode,
        payload: &[u8],
        scratch: &mut Vec<u8>,
    ) -> SharedFrame {
        scratch.clear();
        encode_unmasked_server_frame_into(scratch, opcode, payload);
        SharedFrame(Arc::from(scratch.as_slice()))
    }

    /// Encodes a UTF-8 WebSocket text message (`Opcode::Text`) once into a
    /// [`SharedFrame`].
    pub fn encode_ws_text(payload: &str) -> SharedFrame {
        SharedFrame::encode_ws_frame(Opcode::Text, payload.as_bytes())
    }

    /// Encodes a WebSocket binary message (`Opcode::Binary`) once into a
    /// [`SharedFrame`].
    pub fn encode_ws_binary(payload: &[u8]) -> SharedFrame {
        SharedFrame::encode_ws_frame(Opcode::Binary, payload)
    }

    /// Returns the complete pre-encoded RFC 6455 wire bytes of this frame.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the byte length of the encoded WebSocket frame (header +
    /// payload).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the backing byte slice is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the current strong reference count (`Arc::strong_count`) of the
    /// shared frame buffer.
    pub fn ref_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Returns `true` when `self` and `other` point to the exact same shared
    /// allocation.
    pub fn ptr_eq(&self, other: &SharedFrame) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Borrows the inner `Arc<[u8]>`.
    pub fn as_arc(&self) -> &Arc<[u8]> {
        &self.0
    }

    /// Consumes the wrapper and returns the inner `Arc<[u8]>`.
    pub fn into_inner(self) -> Arc<[u8]> {
        self.0
    }
}

impl Deref for SharedFrame {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for SharedFrame {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Arc<[u8]>> for SharedFrame {
    fn from(bytes: Arc<[u8]>) -> SharedFrame {
        SharedFrame(bytes)
    }
}

/// Returns the RFC 6455 header byte count for an unmasked server frame of
/// `payload_len` bytes.
const fn server_frame_header_len(payload_len: usize) -> usize {
    if payload_len < 126 {
        2
    } else if payload_len <= 0xffff {
        4
    } else {
        10
    }
}

/// Writes the exact unmasked RFC 6455 server frame header into `dst`.
fn write_server_frame_header(dst: &mut [u8], opcode: Opcode, payload_len: usize) {
    dst[0] = 0x80 | (opcode as u8);
    if payload_len < 126 {
        dst[1] = payload_len as u8;
    } else if payload_len <= 0xffff {
        dst[1] = 126;
        dst[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
    } else {
        dst[1] = 127;
        dst[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
    }
}

/// Appends one unmasked final RFC 6455 server frame to `out` with exact
/// capacity reservation.
fn encode_unmasked_server_frame_into(out: &mut Vec<u8>, opcode: Opcode, payload: &[u8]) {
    let header_len = server_frame_header_len(payload.len());
    out.reserve(header_len + payload.len());
    let mut header = [0u8; 10];
    write_server_frame_header(&mut header[..header_len], opcode, payload.len());
    out.extend_from_slice(&header[..header_len]);
    out.extend_from_slice(payload);
}

/// Default per-sink cap on buffered frames while backpressured.
const DEFAULT_MAX_QUEUED_FRAMES: usize = 64;

/// Default per-sink cap on buffered bytes while backpressured (1 MiB).
const DEFAULT_MAX_QUEUED_BYTES: usize = 1024 * 1024;

/// Per-recipient delivery status returned by non-blocking fan-out and flush
/// operations.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkStatus {
    /// The complete frame (or all pending data) was accepted by the writer.
    Delivered,
    /// The writer returned [`io::ErrorKind::WouldBlock`]; the remaining bytes
    /// are queued on the sink within its configured bounds until flushed.
    Queued {
        /// Total pending bytes currently buffered on this sink.
        pending_bytes: usize,
        /// Total pending frames currently buffered on this sink, including any
        /// partially written head frame or TLS record.
        pending_frames: usize,
    },
    /// The sink encountered a fatal I/O error, encryptor error, or queue
    /// overflow and is permanently latched broken. The caller must close it.
    Broken {
        /// The error kind that latched the sink broken.
        kind: io::ErrorKind,
    },
}

/// Outcome recorded in [`FanoutReport::incomplete`] for a sink that did not
/// complete immediate delivery.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkOutcome {
    /// Index of the sink in the slice passed to the fan-out or flush helper.
    pub index: usize,
    /// Exact number of wire bytes accepted by the writer during this call.
    pub bytes_written: usize,
    /// Resulting status of the sink after this call.
    pub status: SinkStatus,
}

/// Writes as much of `buf` as `writer` accepts without blocking.
///
/// Retries [`io::ErrorKind::Interrupted`], turns `Ok(0)` into
/// [`io::ErrorKind::WriteZero`], and returns `(written_so_far, Err(err))` on
/// [`io::ErrorKind::WouldBlock`] or any fatal error so callers never lose
/// partial write progress.
fn write_nonblocking<W: io::Write>(writer: &mut W, buf: &[u8]) -> (usize, io::Result<()>) {
    let mut written = 0usize;
    while written < buf.len() {
        match writer.write(&buf[written..]) {
            Ok(0) => {
                return (
                    written,
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    )),
                );
            }
            Ok(n) => {
                let Some(next) = written.checked_add(n).filter(|&end| end <= buf.len()) else {
                    return (
                        written,
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "writer reported more bytes written than offered",
                        )),
                    );
                };
                written = next;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return (written, Err(err)),
        }
    }
    (written, Ok(()))
}

fn outcome_to_io_result(bytes_written: usize, status: SinkStatus) -> io::Result<usize> {
    match status {
        SinkStatus::Delivered => Ok(bytes_written),
        SinkStatus::Queued { .. } => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "shared frame queued for later flush",
        )),
        SinkStatus::Broken { kind } => Err(io::Error::new(kind, "broadcast sink is broken")),
    }
}

/// A recipient transport capable of accepting a pre-encoded [`SharedFrame`].
pub trait BroadcastSink {
    /// Writes `frame` to this recipient, returning the number of wire bytes
    /// written on success.
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize>;

    /// Sends `frame` non-blockingly, returning the exact wire bytes accepted
    /// during this call and the sink's resulting [`SinkStatus`].
    fn send_shared_frame_outcome(&mut self, frame: &SharedFrame) -> (usize, SinkStatus) {
        match self.send_shared_frame(frame) {
            Ok(n) => (n, SinkStatus::Delivered),
            Err(err) => (0, SinkStatus::Broken { kind: err.kind() }),
        }
    }

    /// Attempts to flush any bounded pending state held by this sink,
    /// returning `(bytes_written, status)`.
    fn flush_pending(&mut self) -> (usize, SinkStatus) {
        if self.is_broken() {
            (
                0,
                SinkStatus::Broken {
                    kind: io::ErrorKind::BrokenPipe,
                },
            )
        } else {
            (0, SinkStatus::Delivered)
        }
    }

    /// Number of pending bytes currently buffered on this sink.
    fn pending_bytes(&self) -> usize {
        0
    }

    /// Whether this sink is permanently latched broken and must be closed.
    fn is_broken(&self) -> bool {
        false
    }
}

/// Per-recipient TLS record encryptor that encrypts plaintext into a
/// caller-provided reusable scratch buffer rather than retaining a per-socket
/// heap buffer.
pub trait ScratchEncryptor {
    /// Encrypts `plaintext` into `scratch` (which is cleared before each call)
    /// and returns the number of ciphertext bytes written to `scratch`.
    fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize>;
}

/// Direct broadcast sink wrapping any non-blocking [`io::Write`] (such as a
/// `kTLS`-offloaded socket or plain TCP stream).
///
/// Writes `frame.as_bytes()` straight to `W` without copying through a
/// user-space crypto buffer. On immediate delivery nothing is cloned or
/// allocated. When `W` returns [`io::ErrorKind::WouldBlock`], the remaining
/// tail of the frame (and subsequent frames while draining) is queued within
/// bounded per-sink limits (default: 64 frames / 1 MiB) and released back to
/// zero bytes once flushed. Queue overflow or any non-`WouldBlock` error
/// permanently latches the sink broken.
#[derive(Debug)]
pub struct KtlsDirectSink<W> {
    writer: W,
    pending: VecDeque<SharedFrame>,
    head_offset: usize,
    queued_bytes: usize,
    max_queued_frames: usize,
    max_queued_bytes: usize,
    broken: bool,
    last_error: Option<io::ErrorKind>,
}

impl<W> KtlsDirectSink<W> {
    /// Wraps `writer` as a direct non-blocking broadcast sink with default
    /// queue limits (64 frames / 1 MiB).
    pub fn new(writer: W) -> KtlsDirectSink<W> {
        KtlsDirectSink {
            writer,
            pending: VecDeque::new(),
            head_offset: 0,
            queued_bytes: 0,
            max_queued_frames: DEFAULT_MAX_QUEUED_FRAMES,
            max_queued_bytes: DEFAULT_MAX_QUEUED_BYTES,
            broken: false,
            last_error: None,
        }
    }

    /// Overrides the maximum number of queued frames and queued bytes retained
    /// while backpressured before latching broken.
    pub fn with_queue_limits(
        mut self,
        max_queued_frames: usize,
        max_queued_bytes: usize,
    ) -> KtlsDirectSink<W> {
        self.max_queued_frames = max_queued_frames;
        self.max_queued_bytes = max_queued_bytes;
        self
    }

    /// Borrows the wrapped writer.
    pub fn inner(&self) -> &W {
        &self.writer
    }

    /// Mutably borrows the wrapped writer.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    /// Unwraps the inner writer.
    pub fn into_inner(self) -> W {
        self.writer
    }

    /// Number of unsent bytes currently buffered on this sink.
    pub fn pending_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Number of queued frames currently buffered on this sink.
    pub fn pending_frames(&self) -> usize {
        self.pending.len()
    }

    /// Whether this sink has permanently latched broken and must be closed.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Error kind that caused this sink to latch broken, if any.
    pub fn broken_error(&self) -> Option<io::ErrorKind> {
        self.last_error
    }

    fn broken_status(&self) -> SinkStatus {
        SinkStatus::Broken {
            kind: self.last_error.unwrap_or(io::ErrorKind::BrokenPipe),
        }
    }

    fn latch_broken(&mut self, kind: io::ErrorKind) -> SinkStatus {
        self.broken = true;
        self.last_error = Some(kind);
        self.pending = VecDeque::new();
        self.head_offset = 0;
        self.queued_bytes = 0;
        SinkStatus::Broken { kind }
    }

    fn pending_status(&self) -> SinkStatus {
        SinkStatus::Queued {
            pending_bytes: self.queued_bytes,
            pending_frames: self.pending.len(),
        }
    }

    fn reset_if_empty(&mut self) {
        if self.pending.is_empty() && self.pending.capacity() > 0 {
            self.pending = VecDeque::new();
            self.head_offset = 0;
            self.queued_bytes = 0;
        }
    }

    fn queue_frame(&mut self, frame: &SharedFrame, offset: usize) -> SinkStatus {
        let rem = frame.len().saturating_sub(offset);
        let next_frames = self.pending.len().saturating_add(1);
        let next_bytes = self.queued_bytes.saturating_add(rem);
        if next_frames > self.max_queued_frames || next_bytes > self.max_queued_bytes {
            return self.latch_broken(io::ErrorKind::OutOfMemory);
        }
        if self.pending.is_empty() {
            self.head_offset = offset;
        }
        self.pending.push_back(frame.clone());
        self.queued_bytes = next_bytes;
        self.pending_status()
    }

    /// Attempts to write queued bytes without blocking, returning
    /// `(bytes_written, status)`.
    pub fn flush_pending(&mut self) -> (usize, SinkStatus)
    where
        W: io::Write,
    {
        if self.broken {
            return (0, self.broken_status());
        }
        let mut total = 0usize;
        while let Some(front) = self.pending.front() {
            let slice = &front.as_bytes()[self.head_offset..];
            let (written, res) = write_nonblocking(&mut self.writer, slice);
            total += written;
            self.queued_bytes = self.queued_bytes.saturating_sub(written);
            match res {
                Ok(()) => {
                    self.pending.pop_front();
                    self.head_offset = 0;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.head_offset += written;
                    return (total, self.pending_status());
                }
                Err(err) => {
                    return (total, self.latch_broken(err.kind()));
                }
            }
        }
        self.reset_if_empty();
        (total, SinkStatus::Delivered)
    }

    fn send_outcome(&mut self, frame: &SharedFrame) -> (usize, SinkStatus)
    where
        W: io::Write,
    {
        if self.broken {
            return (0, self.broken_status());
        }
        let flushed = if !self.pending.is_empty() {
            let (n, status) = self.flush_pending();
            match status {
                SinkStatus::Delivered => n,
                SinkStatus::Queued { .. } => {
                    let next = self.queue_frame(frame, 0);
                    return (n, next);
                }
                SinkStatus::Broken { .. } => return (n, status),
            }
        } else {
            0
        };
        let (written, res) = write_nonblocking(&mut self.writer, frame.as_bytes());
        let total = flushed + written;
        let status = match res {
            Ok(()) => SinkStatus::Delivered,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => self.queue_frame(frame, written),
            Err(err) => self.latch_broken(err.kind()),
        };
        (total, status)
    }
}

impl<W: io::Write> BroadcastSink for KtlsDirectSink<W> {
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize> {
        let (written, status) = self.send_outcome(frame);
        outcome_to_io_result(written, status)
    }

    fn send_shared_frame_outcome(&mut self, frame: &SharedFrame) -> (usize, SinkStatus) {
        self.send_outcome(frame)
    }

    fn flush_pending(&mut self) -> (usize, SinkStatus) {
        KtlsDirectSink::flush_pending(self)
    }

    fn pending_bytes(&self) -> usize {
        KtlsDirectSink::pending_bytes(self)
    }

    fn is_broken(&self) -> bool {
        KtlsDirectSink::is_broken(self)
    }
}

/// Fallback user-space TLS recipient that borrows a shared scratch buffer on
/// the fast path and retains zero bytes while idle.
///
/// Writers `W` must be non-blocking for slow-subscriber isolation. If `W`
/// returns [`io::ErrorKind::WouldBlock`] mid-record, the unsent ciphertext
/// tail is saved in `unsent_ciphertext` so the AEAD record sequence number is
/// never lost or desynchronized. Subsequent frames arriving while draining
/// stay unencrypted in `pending_frames` within bounded limits (default: 64
/// frames / 1 MiB) and are encrypted one at a time during flush once
/// `unsent_ciphertext` drains. When fully drained, all per-recipient buffers
/// reset to zero bytes. Any encryptor error, queue overflow, or non-`WouldBlock`
/// write error permanently latches the recipient broken.
#[derive(Debug)]
pub struct ScratchTlsRecipient<E, W> {
    encryptor: E,
    writer: W,
    unsent_ciphertext: Vec<u8>,
    ciphertext_offset: usize,
    pending_frames: VecDeque<SharedFrame>,
    queued_plaintext_bytes: usize,
    max_queued_frames: usize,
    max_queued_bytes: usize,
    broken: bool,
    last_error: Option<io::ErrorKind>,
}

impl<E, W> ScratchTlsRecipient<E, W> {
    /// Pairs a per-connection [`ScratchEncryptor`] with its underlying
    /// non-blocking wire writer using default queue limits (64 frames / 1 MiB).
    pub fn new(encryptor: E, writer: W) -> ScratchTlsRecipient<E, W> {
        ScratchTlsRecipient {
            encryptor,
            writer,
            unsent_ciphertext: Vec::new(),
            ciphertext_offset: 0,
            pending_frames: VecDeque::new(),
            queued_plaintext_bytes: 0,
            max_queued_frames: DEFAULT_MAX_QUEUED_FRAMES,
            max_queued_bytes: DEFAULT_MAX_QUEUED_BYTES,
            broken: false,
            last_error: None,
        }
    }

    /// Overrides the maximum number of queued frames and queued bytes retained
    /// while backpressured before latching broken.
    pub fn with_queue_limits(
        mut self,
        max_queued_frames: usize,
        max_queued_bytes: usize,
    ) -> ScratchTlsRecipient<E, W> {
        self.max_queued_frames = max_queued_frames;
        self.max_queued_bytes = max_queued_bytes;
        self
    }

    /// Borrows the encryptor.
    pub fn encryptor(&self) -> &E {
        &self.encryptor
    }

    /// Mutably borrows the encryptor.
    pub fn encryptor_mut(&mut self) -> &mut E {
        &mut self.encryptor
    }

    /// Borrows the underlying writer.
    pub fn writer(&self) -> &W {
        &self.writer
    }

    /// Mutably borrows the underlying writer.
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    /// Consumes this recipient and returns `(encryptor, writer)`.
    pub fn into_parts(self) -> (E, W) {
        (self.encryptor, self.writer)
    }

    /// Total unsent ciphertext and queued plaintext bytes retained on this
    /// recipient.
    pub fn pending_bytes(&self) -> usize {
        self.unsent_ciphertext
            .len()
            .saturating_sub(self.ciphertext_offset)
            .saturating_add(self.queued_plaintext_bytes)
    }

    /// Total pending frames on this recipient, counting an unsent ciphertext
    /// tail as one frame.
    pub fn pending_frames(&self) -> usize {
        usize::from(self.ciphertext_offset < self.unsent_ciphertext.len())
            .saturating_add(self.pending_frames.len())
    }

    /// Whether this recipient has permanently latched broken and must be
    /// closed.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Error kind that caused this recipient to latch broken, if any.
    pub fn broken_error(&self) -> Option<io::ErrorKind> {
        self.last_error
    }

    fn broken_status(&self) -> SinkStatus {
        SinkStatus::Broken {
            kind: self.last_error.unwrap_or(io::ErrorKind::BrokenPipe),
        }
    }

    fn latch_broken(&mut self, kind: io::ErrorKind) -> SinkStatus {
        self.broken = true;
        self.last_error = Some(kind);
        self.unsent_ciphertext = Vec::new();
        self.ciphertext_offset = 0;
        self.pending_frames = VecDeque::new();
        self.queued_plaintext_bytes = 0;
        SinkStatus::Broken { kind }
    }

    fn pending_status(&self) -> SinkStatus {
        SinkStatus::Queued {
            pending_bytes: self.pending_bytes(),
            pending_frames: self.pending_frames(),
        }
    }

    fn has_pending(&self) -> bool {
        self.ciphertext_offset < self.unsent_ciphertext.len() || !self.pending_frames.is_empty()
    }

    fn reset_if_empty(&mut self) {
        if self.ciphertext_offset >= self.unsent_ciphertext.len()
            && self.unsent_ciphertext.capacity() > 0
        {
            self.unsent_ciphertext = Vec::new();
            self.ciphertext_offset = 0;
        }
        if self.pending_frames.is_empty() && self.pending_frames.capacity() > 0 {
            self.pending_frames = VecDeque::new();
            self.queued_plaintext_bytes = 0;
        }
    }

    fn save_unsent_ciphertext(&mut self, tail: &[u8]) -> SinkStatus {
        let next_frames = self.pending_frames.len().saturating_add(1);
        let next_bytes = self.queued_plaintext_bytes.saturating_add(tail.len());
        if next_frames > self.max_queued_frames || next_bytes > self.max_queued_bytes {
            return self.latch_broken(io::ErrorKind::OutOfMemory);
        }
        self.unsent_ciphertext = tail.to_vec();
        self.ciphertext_offset = 0;
        self.pending_status()
    }

    fn queue_frame(&mut self, frame: &SharedFrame) -> SinkStatus {
        let next_frames = self.pending_frames().saturating_add(1);
        let next_bytes = self.pending_bytes().saturating_add(frame.len());
        if next_frames > self.max_queued_frames || next_bytes > self.max_queued_bytes {
            return self.latch_broken(io::ErrorKind::OutOfMemory);
        }
        self.pending_frames.push_back(frame.clone());
        self.queued_plaintext_bytes = self.queued_plaintext_bytes.saturating_add(frame.len());
        self.pending_status()
    }

    fn encrypt_and_send(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> (usize, SinkStatus)
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        scratch.clear();
        let ct_len = match self.encryptor.encrypt_into(plaintext, scratch) {
            Ok(n) if n <= scratch.len() => n,
            Ok(_) => {
                scratch.clear();
                return (0, self.latch_broken(io::ErrorKind::InvalidData));
            }
            Err(err) => {
                scratch.clear();
                return (0, self.latch_broken(err.kind()));
            }
        };
        let (written, res) = write_nonblocking(&mut self.writer, &scratch[..ct_len]);
        let status = match res {
            Ok(()) => SinkStatus::Delivered,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                self.save_unsent_ciphertext(&scratch[written..ct_len])
            }
            Err(err) => self.latch_broken(err.kind()),
        };
        scratch.clear();
        (written, status)
    }

    /// Encrypts `frame` into the reusable `scratch` buffer and writes the
    /// resulting ciphertext to this recipient's non-blocking wire writer.
    pub fn send_with_scratch(
        &mut self,
        frame: &SharedFrame,
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize>
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        let (written, status) = self.send_with_scratch_outcome(frame, scratch);
        outcome_to_io_result(written, status)
    }

    fn send_with_scratch_outcome(
        &mut self,
        frame: &SharedFrame,
        scratch: &mut Vec<u8>,
    ) -> (usize, SinkStatus)
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        if self.broken {
            return (0, self.broken_status());
        }
        let flushed = if self.has_pending() {
            let (n, status) = self.flush_with_scratch(scratch);
            match status {
                SinkStatus::Delivered => n,
                SinkStatus::Queued { .. } => {
                    let next = self.queue_frame(frame);
                    return (n, next);
                }
                SinkStatus::Broken { .. } => return (n, status),
            }
        } else {
            0
        };
        let (written, status) = self.encrypt_and_send(frame.as_bytes(), scratch);
        (flushed + written, status)
    }

    /// Drains any saved unsent ciphertext tail and then encrypts and writes
    /// queued frames one at a time using `scratch`, returning
    /// `(bytes_written, status)`.
    pub fn flush_with_scratch(&mut self, scratch: &mut Vec<u8>) -> (usize, SinkStatus)
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        if self.broken {
            return (0, self.broken_status());
        }
        let mut total = 0usize;
        if self.ciphertext_offset < self.unsent_ciphertext.len() {
            let (written, res) = write_nonblocking(
                &mut self.writer,
                &self.unsent_ciphertext[self.ciphertext_offset..],
            );
            total += written;
            match res {
                Ok(()) => {
                    self.unsent_ciphertext = Vec::new();
                    self.ciphertext_offset = 0;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.ciphertext_offset += written;
                    return (total, self.pending_status());
                }
                Err(err) => {
                    return (total, self.latch_broken(err.kind()));
                }
            }
        }
        while let Some(frame) = self.pending_frames.pop_front() {
            self.queued_plaintext_bytes = self.queued_plaintext_bytes.saturating_sub(frame.len());
            let (written, status) = self.encrypt_and_send(frame.as_bytes(), scratch);
            total += written;
            if status != SinkStatus::Delivered {
                return (total, status);
            }
        }
        scratch.clear();
        self.reset_if_empty();
        (total, SinkStatus::Delivered)
    }

    /// Flushes any pending ciphertext and queued frames using the calling
    /// thread's reusable scratch encryption buffer.
    pub fn flush_pending(&mut self) -> (usize, SinkStatus)
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        TLS_FANOUT_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let res = self.flush_with_scratch(&mut scratch);
            scratch.clear();
            res
        })
    }
}

thread_local! {
    static TLS_FANOUT_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl<E: ScratchEncryptor, W: io::Write> BroadcastSink for ScratchTlsRecipient<E, W> {
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize> {
        let (written, status) = self.send_shared_frame_outcome(frame);
        outcome_to_io_result(written, status)
    }

    fn send_shared_frame_outcome(&mut self, frame: &SharedFrame) -> (usize, SinkStatus) {
        TLS_FANOUT_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let res = self.send_with_scratch_outcome(frame, &mut scratch);
            scratch.clear();
            res
        })
    }

    fn flush_pending(&mut self) -> (usize, SinkStatus) {
        ScratchTlsRecipient::flush_pending(self)
    }

    fn pending_bytes(&self) -> usize {
        ScratchTlsRecipient::pending_bytes(self)
    }

    fn is_broken(&self) -> bool {
        ScratchTlsRecipient::is_broken(self)
    }
}

/// Aggregate delivery counters returned by [`fanout_shared_frame`],
/// [`fanout_shared_frame_with_scratch`], [`fanout_shared_frame_tls_fallback`],
/// and the `flush_*` helpers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FanoutReport {
    /// Recipients that delivered the complete frame (or flushed all pending
    /// data).
    pub delivered: usize,
    /// Recipients that returned [`io::ErrorKind::WouldBlock`] and retain
    /// bounded pending state.
    pub queued: usize,
    /// Recipients permanently latched [`SinkStatus::Broken`].
    pub failed: usize,
    /// Exact total wire bytes accepted across all writers during this call,
    /// including partial writes made before `WouldBlock` or an error.
    pub bytes_written: usize,
    /// Per-sink outcomes for every recipient whose status is not
    /// [`SinkStatus::Delivered`]. Stays empty (zero allocations) when every
    /// sink delivers immediately.
    pub incomplete: Vec<SinkOutcome>,
}

fn record_outcome(
    report: &mut FanoutReport,
    index: usize,
    bytes_written: usize,
    status: SinkStatus,
) {
    report.bytes_written += bytes_written;
    match status {
        SinkStatus::Delivered => {
            report.delivered += 1;
        }
        SinkStatus::Queued { .. } => {
            report.queued += 1;
            report.incomplete.push(SinkOutcome {
                index,
                bytes_written,
                status,
            });
        }
        SinkStatus::Broken { .. } => {
            report.failed += 1;
            report.incomplete.push(SinkOutcome {
                index,
                bytes_written,
                status,
            });
        }
    }
}

/// Fans out one pre-encoded [`SharedFrame`] to every sink in `sinks` without
/// re-encoding or reallocating the frame.
///
/// Writers must be non-blocking for slow-subscriber isolation. Backpressure
/// (`WouldBlock`) and fatal errors from individual sinks are isolated and
/// recorded in [`FanoutReport::incomplete`] so one stalled or closed recipient
/// never blocks delivery to the remaining subscribers.
pub fn fanout_shared_frame<S: BroadcastSink>(frame: &SharedFrame, sinks: &mut [S]) -> FanoutReport {
    let mut report = FanoutReport::default();
    for (index, sink) in sinks.iter_mut().enumerate() {
        let (written, status) = sink.send_shared_frame_outcome(frame);
        record_outcome(&mut report, index, written, status);
    }
    report
}

/// Attempts to flush pending data on every sink in `sinks`, reporting any sink
/// that remains queued or is latched broken in [`FanoutReport::incomplete`].
pub fn flush_shared_sinks<S: BroadcastSink>(sinks: &mut [S]) -> FanoutReport {
    let mut report = FanoutReport::default();
    for (index, sink) in sinks.iter_mut().enumerate() {
        let (written, status) = sink.flush_pending();
        record_outcome(&mut report, index, written, status);
    }
    report
}

/// Fans out one pre-encoded [`SharedFrame`] across `recipients` on the
/// slab-pooled TLS fallback path, reusing the single `scratch` buffer across
/// all recipients and clearing it before returning.
pub fn fanout_shared_frame_with_scratch<E: ScratchEncryptor, W: io::Write>(
    frame: &SharedFrame,
    recipients: &mut [ScratchTlsRecipient<E, W>],
    scratch: &mut Vec<u8>,
) -> FanoutReport {
    let mut report = FanoutReport::default();
    for (index, recipient) in recipients.iter_mut().enumerate() {
        let (written, status) = recipient.send_with_scratch_outcome(frame, scratch);
        record_outcome(&mut report, index, written, status);
    }
    scratch.clear();
    report
}

/// Flushes pending ciphertext and queued frames across `recipients`, reusing
/// the single `scratch` buffer and clearing it before returning.
pub fn flush_tls_recipients_with_scratch<E: ScratchEncryptor, W: io::Write>(
    recipients: &mut [ScratchTlsRecipient<E, W>],
    scratch: &mut Vec<u8>,
) -> FanoutReport {
    let mut report = FanoutReport::default();
    for (index, recipient) in recipients.iter_mut().enumerate() {
        let (written, status) = recipient.flush_with_scratch(scratch);
        record_outcome(&mut report, index, written, status);
    }
    scratch.clear();
    report
}

/// Fans out one pre-encoded [`SharedFrame`] across `recipients` using the
/// calling thread's single reusable scratch encryption buffer.
pub fn fanout_shared_frame_tls_fallback<E: ScratchEncryptor, W: io::Write>(
    frame: &SharedFrame,
    recipients: &mut [ScratchTlsRecipient<E, W>],
) -> FanoutReport {
    TLS_FANOUT_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fanout_shared_frame_with_scratch(frame, recipients, &mut scratch)
    })
}

/// Flushes pending ciphertext and queued frames across `recipients` using the
/// calling thread's single reusable scratch encryption buffer.
pub fn flush_tls_recipients_tls_fallback<E: ScratchEncryptor, W: io::Write>(
    recipients: &mut [ScratchTlsRecipient<E, W>],
) -> FanoutReport {
    TLS_FANOUT_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        flush_tls_recipients_with_scratch(recipients, &mut scratch)
    })
}

/// Number of recent broadcast WebSocket push frames memoized per edge thread.
const PUSH_MEMO_SLOTS: usize = 8;

/// Maximum encoded WebSocket frame byte length retained in the per-thread
/// broadcast memo ring so single oversized pushes do not stay pinned once
/// delivered.
const PUSH_MEMO_MAX_FRAME_BYTES: usize = 256 * 1024;

/// Maximum idle capacity retained by the per-thread push scratch buffers.
const PUSH_SCRATCH_KEEP_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct PushMemoEntry {
    request: RequestId,
    reads_marks: bool,
    place: Place,
    topic: Bytes,
    body: Bytes,
    frame: SharedFrame,
}

impl PushMemoEntry {
    #[inline]
    fn matches(
        &self,
        request: RequestId,
        reads_marks: bool,
        place: Place,
        topic: &Bytes,
        body: &Bytes,
    ) -> bool {
        self.request == request
            && self.reads_marks == reads_marks
            && self.place == place
            && bytes_fast_eq(&self.topic, topic)
            && bytes_fast_eq(&self.body, body)
    }
}

#[inline]
fn bytes_fast_eq(a: &Bytes, b: &Bytes) -> bool {
    a.len() == b.len() && (a.as_ptr() == b.as_ptr() || a == b)
}

#[derive(Default)]
struct PushFanoutMemo {
    entries: [Option<PushMemoEntry>; PUSH_MEMO_SLOTS],
    cursor: usize,
    payload_scratch: Vec<u8>,
    frame_scratch: Vec<u8>,
    encodes: u64,
    reuses: u64,
}

thread_local! {
    static SHARED_PUSH_ARMED: Cell<bool> = const { Cell::new(false) };
    static TAKEN_SHARED_PUSH: RefCell<Option<SharedFrame>> = const { RefCell::new(None) };
    static PUSH_FANOUT_MEMO: RefCell<PushFanoutMemo> = RefCell::new(PushFanoutMemo::default());
}

struct SharedPushArmGuard(bool);

impl Drop for SharedPushArmGuard {
    fn drop(&mut self) {
        SHARED_PUSH_ARMED.with(|c| c.set(self.0));
        if !self.0 {
            TAKEN_SHARED_PUSH.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

/// Runs `f` with the thread-local WebSocket `SharedFrame` push hand-off armed,
/// returning `(result, Some(frame))` when `PlainSession` emitted an
/// encode-once [`SharedFrame`].
pub(crate) fn with_shared_push_slot<R>(f: impl FnOnce() -> R) -> (R, Option<SharedFrame>) {
    let prev = SHARED_PUSH_ARMED.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    TAKEN_SHARED_PUSH.with(|slot| *slot.borrow_mut() = None);
    let _guard = SharedPushArmGuard(prev);
    let res = f();
    let taken = TAKEN_SHARED_PUSH.with(|slot| slot.borrow_mut().take());
    (res, taken)
}

/// Memoizes or reuses an encode-once [`SharedFrame`] for a WebSocket
/// `Reply::Push` when called inside [`with_shared_push_slot`].
pub(crate) fn try_emit_shared_push(
    request: RequestId,
    reads_marks: bool,
    place: Place,
    topic: &Bytes,
    body: &Bytes,
    encode_payload: impl FnOnce(&mut Vec<u8>),
) -> bool {
    if !SHARED_PUSH_ARMED.with(Cell::get) {
        return false;
    }
    let frame = PUSH_FANOUT_MEMO.with(|cell| {
        let mut memo = cell.borrow_mut();
        for entry in memo.entries.iter().flatten() {
            if entry.matches(request, reads_marks, place, topic, body) {
                let cloned = entry.frame.clone();
                memo.reuses = memo.reuses.saturating_add(1);
                return cloned;
            }
        }
        memo.encodes = memo.encodes.saturating_add(1);
        let PushFanoutMemo {
            entries,
            cursor,
            payload_scratch,
            frame_scratch,
            ..
        } = &mut *memo;
        payload_scratch.clear();
        encode_payload(payload_scratch);
        let built = SharedFrame::encode_ws_frame_with_scratch(
            Opcode::Binary,
            payload_scratch,
            frame_scratch,
        );
        payload_scratch.clear();
        if payload_scratch.capacity() > PUSH_SCRATCH_KEEP_BYTES {
            payload_scratch.shrink_to(PUSH_SCRATCH_KEEP_BYTES);
        }
        frame_scratch.clear();
        if frame_scratch.capacity() > PUSH_SCRATCH_KEEP_BYTES {
            frame_scratch.shrink_to(PUSH_SCRATCH_KEEP_BYTES);
        }
        if built.len() <= PUSH_MEMO_MAX_FRAME_BYTES {
            let slot = *cursor % PUSH_MEMO_SLOTS;
            *cursor = cursor.wrapping_add(1);
            entries[slot] = Some(PushMemoEntry {
                request,
                reads_marks,
                place,
                topic: topic.clone(),
                body: body.clone(),
                frame: built.clone(),
            });
        }
        built
    });
    TAKEN_SHARED_PUSH.with(|slot| *slot.borrow_mut() = Some(frame));
    true
}

/// Returns `(encodes, reuses)` for the calling thread's encode-once WebSocket
/// `SharedFrame` push fan-out cache.
#[doc(hidden)]
pub fn shared_push_fanout_stats() -> (u64, u64) {
    PUSH_FANOUT_MEMO.with(|cell| {
        let memo = cell.borrow();
        (memo.encodes, memo.reuses)
    })
}

/// Resets the calling thread's encode-once WebSocket `SharedFrame` push
/// fan-out cache and counters.
#[doc(hidden)]
pub fn reset_shared_push_fanout_stats() {
    PUSH_FANOUT_MEMO.with(|cell| {
        let mut memo = cell.borrow_mut();
        memo.entries = Default::default();
        memo.cursor = 0;
        memo.encodes = 0;
        memo.reuses = 0;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws::{Decoder, WsEvent, encode_frame};

    /// Test encryptor XORing plaintext with a per-connection key byte plus a
    /// 1-byte key tag prefix to model per-recipient AEAD ciphertext expansion.
    struct TestXorEncryptor {
        key: u8,
    }

    impl ScratchEncryptor for TestXorEncryptor {
        fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize> {
            scratch.reserve(plaintext.len() + 1);
            scratch.push(self.key);
            for &b in plaintext {
                scratch.push(b ^ self.key);
            }
            Ok(scratch.len())
        }
    }

    fn decrypt_test_xor(ciphertext: &[u8]) -> Vec<u8> {
        let (&key, body) = ciphertext.split_first().expect("key prefix byte");
        body.iter().map(|&b| b ^ key).collect()
    }

    struct FailingWriter;

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn decode_one_server_frame(wire: &[u8]) -> WsEvent {
        let mut decoder = Decoder::client(1024 * 1024);
        let mut slice = wire;
        let ev = decoder
            .decode(&mut slice)
            .expect("valid RFC 6455 frame")
            .expect("complete frame");
        assert!(slice.is_empty(), "trailing bytes after single frame");
        ev
    }

    #[test]
    fn shared_frame_matches_ws_encode_frame_across_all_length_classes() {
        let sizes = [0usize, 1, 5, 125, 126, 512, 4092, 4096, 65_535, 70_000];
        for size in sizes {
            let text_payload = "a".repeat(size);
            let frame = SharedFrame::encode_ws_text(&text_payload);
            let mut expected = Vec::new();
            encode_frame(
                &mut expected,
                true,
                Opcode::Text,
                text_payload.as_bytes(),
                None,
            );
            assert_eq!(frame.as_bytes(), expected.as_slice(), "text size={size}");
            assert_eq!(frame.len(), expected.len());
            assert!(!frame.is_empty());

            match decode_one_server_frame(frame.as_bytes()) {
                WsEvent::Message { data, binary } => {
                    assert!(!binary);
                    assert_eq!(data.as_ref(), text_payload.as_bytes());
                }
                other => panic!("unexpected event for text size={size}: {other:?}"),
            }

            let bin_payload: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(31)).collect();
            let bin_frame = SharedFrame::encode_ws_binary(&bin_payload);
            let mut expected_bin = Vec::new();
            encode_frame(&mut expected_bin, true, Opcode::Binary, &bin_payload, None);
            assert_eq!(
                bin_frame.as_bytes(),
                expected_bin.as_slice(),
                "binary size={size}"
            );

            // Scratch encoder produces identical wire bytes.
            let mut scratch = Vec::with_capacity(size + 16);
            let via_scratch = SharedFrame::encode_ws_frame_with_scratch(
                Opcode::Binary,
                &bin_payload,
                &mut scratch,
            );
            assert_eq!(via_scratch, bin_frame);
        }
    }

    #[test]
    fn shared_frame_clones_share_one_arc_allocation() {
        let frame = SharedFrame::encode_ws_text("{\"type\":\"tick\",\"seq\":42}");
        assert_eq!(frame.ref_count(), 1);

        let clones: Vec<SharedFrame> = (0..256).map(|_| frame.clone()).collect();
        assert_eq!(frame.ref_count(), 257);
        for c in &clones {
            assert!(frame.ptr_eq(c));
            assert_eq!(c.as_bytes(), frame.as_bytes());
        }
        drop(clones);
        assert_eq!(frame.ref_count(), 1);
    }

    #[test]
    fn ktls_and_slab_tls_fallback_fanout_deliver_identical_plaintext_frames() {
        let frame = SharedFrame::encode_ws_text("broadcast-payload-parity-check");

        // Path 1: kTLS direct zero-copy fan-out.
        let mut ktls_sinks: Vec<KtlsDirectSink<Vec<u8>>> =
            (0..32).map(|_| KtlsDirectSink::new(Vec::new())).collect();
        let ktls_report = fanout_shared_frame(&frame, &mut ktls_sinks);
        assert_eq!(ktls_report.delivered, 32);
        assert_eq!(ktls_report.failed, 0);
        assert_eq!(ktls_report.bytes_written, 32 * frame.len());
        for sink in &ktls_sinks {
            assert_eq!(sink.inner().as_slice(), frame.as_bytes());
        }

        // Path 2: Slab-pooled user-space TLS fallback with 1 shared scratch buffer.
        let mut tls_recipients: Vec<ScratchTlsRecipient<TestXorEncryptor, Vec<u8>>> = (0..32u8)
            .map(|i| {
                ScratchTlsRecipient::new(
                    TestXorEncryptor {
                        key: i.wrapping_add(1),
                    },
                    Vec::new(),
                )
            })
            .collect();
        let mut shared_scratch = Vec::with_capacity(1024);
        let scratch_ptr_before = shared_scratch.as_ptr();
        let tls_report =
            fanout_shared_frame_with_scratch(&frame, &mut tls_recipients, &mut shared_scratch);
        assert_eq!(tls_report.delivered, 32);
        assert_eq!(tls_report.failed, 0);
        assert_eq!(tls_report.bytes_written, 32 * (frame.len() + 1));
        assert!(shared_scratch.is_empty(), "scratch cleared after fan-out");
        assert_eq!(
            shared_scratch.as_ptr(),
            scratch_ptr_before,
            "single scratch allocation reused across all recipients"
        );
        for (i, recipient) in tls_recipients.iter().enumerate() {
            let wire = recipient.writer().as_slice();
            assert_eq!(wire[0], (i as u8).wrapping_add(1));
            let plaintext = decrypt_test_xor(wire);
            assert_eq!(plaintext.as_slice(), frame.as_bytes());
            assert_eq!(
                decode_one_server_frame(&plaintext),
                decode_one_server_frame(ktls_sinks[i].inner())
            );
        }

        // Thread-local fallback helper delivers identically.
        let mut tl_recipients: Vec<ScratchTlsRecipient<TestXorEncryptor, Vec<u8>>> = (0..8u8)
            .map(|i| ScratchTlsRecipient::new(TestXorEncryptor { key: 0x80 | i }, Vec::new()))
            .collect();
        let tl_report = fanout_shared_frame_tls_fallback(&frame, &mut tl_recipients);
        assert_eq!(tl_report.delivered, 8);
        assert_eq!(tl_report.failed, 0);
        for recipient in &tl_recipients {
            assert_eq!(decrypt_test_xor(recipient.writer()), frame.as_bytes());
        }
    }

    #[test]
    fn fanout_isolates_failing_recipients() {
        let frame = SharedFrame::encode_ws_binary(b"ping-all");
        let mut failing = [KtlsDirectSink::new(FailingWriter)];
        let report = fanout_shared_frame(&frame, &mut failing);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.queued, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(report.bytes_written, 0);
        assert_eq!(report.incomplete.len(), 1);
    }

    #[test]
    fn shared_push_arm_guard_clears_taken_slot_on_panic() {
        let res = std::panic::catch_unwind(|| {
            with_shared_push_slot(|| {
                let emitted = try_emit_shared_push(
                    1,
                    false,
                    Place::whole(zr_core::Position {
                        partition: 0,
                        lsn: zr_core::Lsn(1),
                    }),
                    &Bytes::from_static(b"t"),
                    &Bytes::from_static(b"b"),
                    |out| out.extend_from_slice(b"hello"),
                );
                assert!(emitted);
                panic!("boom inside shared push slot");
            })
        });
        assert!(res.is_err());
        assert!(!SHARED_PUSH_ARMED.with(Cell::get));
        assert!(TAKEN_SHARED_PUSH.with(|slot| slot.borrow().is_none()));
    }
}
