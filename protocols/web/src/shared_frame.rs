//! Encode-once plaintext WebSocket broadcast framing ([`SharedFrame`]) and
//! zero-re-encoding fan-out helpers for both Linux `kTLS` direct writes and
//! slab-pooled user-space TLS scratch encryption.
//!
//! When one message fans out to thousands of WebSocket subscribers, encoding
//! and framing the RFC 6455 server frame per recipient wastes both CPU and
//! heap allocations. [`SharedFrame`] wraps an `Arc<[u8]>` containing the
//! complete unmasked server WebSocket frame so the payload is serialized and
//! framed **once**, then shared across every subscriber:
//!
//! * On Linux `kTLS` connections, [`KtlsDirectSink`] writes `&frame[..]`
//!   directly to the kernel socket with zero user-space crypto buffer copy.
//! * On user-space TLS connections (older Linux kernels, containers without
//!   `kTLS`, or macOS), [`ScratchTlsRecipient`] and
//!   [`fanout_shared_frame_with_scratch`] reuse a single per-edge or
//!   thread-local scratch buffer across all recipients, retaining zero
//!   per-connection outbound crypto buffers while idle.

use std::cell::{Cell, RefCell};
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

/// A recipient transport capable of accepting a pre-encoded [`SharedFrame`].
pub trait BroadcastSink {
    /// Writes `frame` to this recipient, returning the number of wire bytes
    /// written on success.
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize>;
}

/// Per-recipient TLS record encryptor that encrypts plaintext into a
/// caller-provided reusable scratch buffer rather than retaining a per-socket
/// heap buffer.
pub trait ScratchEncryptor {
    /// Encrypts `plaintext` into `scratch` (which is cleared before each call)
    /// and returns the number of ciphertext bytes written to `scratch`.
    fn encrypt_into(&mut self, plaintext: &[u8], scratch: &mut Vec<u8>) -> io::Result<usize>;
}

/// Direct zero-copy broadcast sink for Linux `kTLS`-offloaded sockets (or
/// plain TCP streams).
///
/// Writes `frame.as_bytes()` straight to `W` without copying through a
/// user-space crypto buffer.
#[derive(Debug)]
pub struct KtlsDirectSink<W> {
    writer: W,
}

impl<W> KtlsDirectSink<W> {
    /// Wraps `writer` as a direct zero-copy broadcast sink.
    pub fn new(writer: W) -> KtlsDirectSink<W> {
        KtlsDirectSink { writer }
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
}

impl<W: io::Write> BroadcastSink for KtlsDirectSink<W> {
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize> {
        let bytes = frame.as_bytes();
        self.writer.write_all(bytes)?;
        Ok(bytes.len())
    }
}

/// Fallback user-space TLS recipient that holds zero per-connection outbound
/// encryption buffers and borrows a shared scratch buffer only while writing.
#[derive(Debug)]
pub struct ScratchTlsRecipient<E, W> {
    encryptor: E,
    writer: W,
}

impl<E, W> ScratchTlsRecipient<E, W> {
    /// Pairs a per-connection [`ScratchEncryptor`] with its underlying wire
    /// writer.
    pub fn new(encryptor: E, writer: W) -> ScratchTlsRecipient<E, W> {
        ScratchTlsRecipient { encryptor, writer }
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

    /// Encrypts `frame` into the reusable `scratch` buffer and writes the
    /// resulting ciphertext to this recipient's wire writer.
    pub fn send_with_scratch(
        &mut self,
        frame: &SharedFrame,
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize>
    where
        E: ScratchEncryptor,
        W: io::Write,
    {
        scratch.clear();
        let written = self.encryptor.encrypt_into(frame.as_bytes(), scratch)?;
        if written > scratch.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ScratchEncryptor reported more bytes than present in scratch buffer",
            ));
        }
        self.writer.write_all(&scratch[..written])?;
        Ok(written)
    }
}

thread_local! {
    static TLS_FANOUT_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl<E: ScratchEncryptor, W: io::Write> BroadcastSink for ScratchTlsRecipient<E, W> {
    fn send_shared_frame(&mut self, frame: &SharedFrame) -> io::Result<usize> {
        TLS_FANOUT_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let res = self.send_with_scratch(frame, &mut scratch);
            scratch.clear();
            res
        })
    }
}

/// Aggregate delivery counters returned by [`fanout_shared_frame`] and
/// [`fanout_shared_frame_with_scratch`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FanoutReport {
    /// Recipients that successfully accepted the broadcast frame.
    pub delivered: usize,
    /// Recipients whose write returned an I/O error.
    pub failed: usize,
    /// Total wire bytes written across all delivered recipients.
    pub bytes_written: usize,
}

/// Fans out one pre-encoded [`SharedFrame`] to every sink in `sinks` without
/// re-encoding or reallocating the frame.
///
/// Errors from individual sinks are isolated and counted in
/// [`FanoutReport::failed`] so one stalled or closed recipient never blocks
/// delivery to the remaining subscribers.
pub fn fanout_shared_frame<S: BroadcastSink>(frame: &SharedFrame, sinks: &mut [S]) -> FanoutReport {
    let mut report = FanoutReport::default();
    for sink in sinks {
        match sink.send_shared_frame(frame) {
            Ok(n) => {
                report.delivered += 1;
                report.bytes_written += n;
            }
            Err(_) => {
                report.failed += 1;
            }
        }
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
    for recipient in recipients {
        match recipient.send_with_scratch(frame, scratch) {
            Ok(n) => {
                report.delivered += 1;
                report.bytes_written += n;
            }
            Err(_) => {
                report.failed += 1;
            }
        }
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
        assert_eq!(report.failed, 1);
        assert_eq!(report.bytes_written, 0);
    }
}
