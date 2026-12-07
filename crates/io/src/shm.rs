//! Shared-memory single-producer ring pair, untrusted frame decoding, Unix
//! peer credential checks, `SCM_RIGHTS` descriptor handoff, and wakeups.
//!
//! A mapping holds a page-aligned 4 KiB header followed by two power-of-two
//! single-producer, single-consumer (SPSC) byte rings carrying length-prefixed
//! frames (`u32` little-endian payload length followed by payload bytes):
//!
//! - `c2s`: client writes, server reads;
//! - `s2c`: server writes, client reads.
//!
//! # Untrusted peer soundness model
//!
//! Because both endpoints map the same backing file `MAP_SHARED` read-write, a
//! peer can mutate any mapped byte at any instant (including header metadata,
//! payload bytes mid-read, or our own ring index). Therefore:
//!
//! 1. No safe `&[u8]` or `&mut [u8]` reference is ever created into mapped
//!    shared memory. Every metadata byte and ring byte is copied via raw
//!    pointer atomic byte loads/stores (`AtomicU8::from_ptr` with `Relaxed`
//!    ordering, synchronized by `Acquire`/`Release` on the ring `head`/`tail`
//!    `AtomicU64` indices) into caller-owned process memory *before* trusting
//!    any length or payload byte.
//! 2. Fixed metadata (`cap`, `max_frame`) is validated once on attach from a
//!    stack copy and cached privately; subsequent peer edits to the header
//!    cannot alter our bounds checks.
//! 3. Each producer keeps a private `local_tail` and `last_seen_head`, and
//!    each consumer keeps a private `local_head`. Tampering with our own index
//!    or violating `head <= tail` / `tail - head <= cap` latches a permanent
//!    local fault and returns [`ShmError::Protocol`] without affecting any
//!    other mapping.
//! 4. On Linux, anonymous mappings use `memfd_create` with `MFD_ALLOW_SEALING`
//!    and apply `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` so a peer holding
//!    the descriptor cannot truncate the file to cause `SIGBUS`.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering, fence};
use std::time::{Duration, Instant};

/// Magic bytes at offset 0 of every shared-memory mapping header.
pub const MAGIC: [u8; 8] = *b"ZRSHM001";

/// Current shared-memory mapping layout version.
pub const VERSION: u32 = 1;

/// Cache-line spacing in bytes between shared atomic ring indices.
pub const CACHE_LINE: usize = 64;

/// Byte size of the fixed metadata block at the start of the header.
pub const META_SIZE: usize = 64;

/// Total byte size of the page-aligned mapping header preceding ring data.
pub const HEADER_SIZE: usize = 4096;

/// Byte length of each frame's little-endian `u32` payload length prefix.
pub const FRAME_HEADER_LEN: usize = 4;

/// Smallest allowed ring capacity in bytes for a mapped file (4 KiB).
pub const MIN_RING_CAP: usize = 4096;

/// Largest allowed capacity in bytes for each ring (64 MiB).
pub const MAX_RING_CAP: usize = 64 * 1024 * 1024;

/// Default capacity in bytes for each ring (256 KiB).
pub const DEFAULT_RING_CAP: usize = 256 * 1024;

/// Default maximum payload bytes per frame (64 KiB).
pub const DEFAULT_MAX_FRAME: usize = 64 * 1024;

/// Byte offset of the `c2s` producer `tail` `AtomicU64`.
pub const OFFSET_C2S_TAIL: usize = CACHE_LINE;

/// Byte offset of the `c2s` consumer `head` `AtomicU64`.
pub const OFFSET_C2S_HEAD: usize = CACHE_LINE * 2;

/// Byte offset of the `c2s` `closed` `AtomicU64` (`0` open, `1` closed).
pub const OFFSET_C2S_CLOSED: usize = CACHE_LINE * 3;

/// Byte offset of the `s2c` producer `tail` `AtomicU64`.
pub const OFFSET_S2C_TAIL: usize = CACHE_LINE * 4;

/// Byte offset of the `s2c` consumer `head` `AtomicU64`.
pub const OFFSET_S2C_HEAD: usize = CACHE_LINE * 5;

/// Byte offset of the `s2c` `closed` `AtomicU64` (`0` open, `1` closed).
pub const OFFSET_S2C_CLOSED: usize = CACHE_LINE * 6;

/// First byte of zero-filled reserved padding between indices and ring data.
pub const OFFSET_RESERVED_START: usize = CACHE_LINE * 7;

/// Maximum number of file descriptors sent or received in one `SCM_RIGHTS` call.
pub const MAX_PASS_FDS: usize = 4;

/// Stack control-message buffer size in bytes (comfortably exceeds
/// `CMSG_SPACE(MAX_PASS_FDS * size_of::<RawFd>())` on 64-bit Unix).
const CMSG_BUF_LEN: usize = 128;

/// Monotonic per-process counter for unique temporary mapping names.
static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

/// Which side of a shared-memory mapping an endpoint plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Server side: writes to `s2c`, reads from `c2s`.
    Server,
    /// Client side: writes to `c2s`, reads from `s2c`.
    Client,
}

/// Configuration for creating a shared-memory ring pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmConfig {
    /// Byte capacity of each ring (`c2s` and `s2c`); must be a power of two in
    /// `MIN_RING_CAP..=MAX_RING_CAP`.
    pub ring_cap: usize,
    /// Maximum payload bytes in a single frame; must be in
    /// `1..=ring_cap - FRAME_HEADER_LEN` and fit in `u32`.
    pub max_frame: usize,
}

impl Default for ShmConfig {
    fn default() -> ShmConfig {
        ShmConfig {
            ring_cap: DEFAULT_RING_CAP,
            max_frame: DEFAULT_MAX_FRAME,
        }
    }
}

impl ShmConfig {
    /// Validates `ring_cap` and `max_frame`, returning the total file size in bytes.
    pub fn validate(&self) -> Result<usize, ShmError> {
        validate_ring_params(self.ring_cap, self.max_frame)?;
        mapping_size(self.ring_cap).ok_or(ShmError::Protocol("mapping size overflow"))
    }
}

/// Validated metadata parsed from bytes `0..64` of a mapping header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmHeader {
    /// Layout version (always [`VERSION`]).
    pub version: u32,
    /// Reserved header flags (always `0` in version 1).
    pub flags: u32,
    /// Byte capacity of each ring (`c2s` and `s2c`).
    pub cap: usize,
    /// Maximum payload bytes per frame.
    pub max_frame: usize,
}

/// Result of attempting a non-blocking frame read from [`ShmReceiver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStatus {
    /// One complete frame was copied into the caller's buffer.
    Frame,
    /// The ring currently holds no unread bytes and is still open.
    Empty,
    /// The ring holds no unread bytes and the producer marked it closed.
    Closed,
}

/// Decoded contents of a single ring snapshot produced by [`decode_single_ring`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedRing {
    /// Whether the ring's `closed` flag is set (`1`).
    pub closed: bool,
    /// Initial consumer `head` index read from the snapshot.
    pub head: u64,
    /// Producer `tail` index read from the snapshot.
    pub tail: u64,
    /// Complete frames decoded in FIFO order.
    pub frames: Vec<Vec<u8>>,
}

/// Decoded contents of a full mapping image produced by [`decode_ring_from_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedRings {
    /// Validated mapping header.
    pub header: ShmHeader,
    /// Decoded client-to-server ring.
    pub c2s: DecodedRing,
    /// Decoded server-to-client ring.
    pub s2c: DecodedRing,
}

/// Errors returned by shared-memory mapping, ring I/O, and decoding.
#[derive(Debug)]
pub enum ShmError {
    /// Operating-system error from file creation, `fstat`, `mmap`, or wakeup.
    Io(io::Error),
    /// Backing file permissions or type violated owner-only `0600` regular-file rules.
    Permissions(&'static str),
    /// Peer-supplied metadata, ring index, closed flag, or frame length was invalid.
    Protocol(&'static str),
    /// Outgoing payload exceeded the mapping's configured `max_frame`.
    FrameTooLarge {
        /// Attempted payload byte length.
        len: usize,
        /// Configured maximum payload byte length.
        max: usize,
    },
    /// Ring was already closed before writing.
    Closed,
}

impl fmt::Display for ShmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShmError::Io(err) => write!(f, "shared-memory I/O error: {err}"),
            ShmError::Permissions(why) => write!(f, "shared-memory permission error: {why}"),
            ShmError::Protocol(why) => write!(f, "shared-memory protocol error: {why}"),
            ShmError::FrameTooLarge { len, max } => {
                write!(f, "shared-memory frame too large ({len} bytes, max {max})")
            }
            ShmError::Closed => f.write_str("shared-memory ring is closed"),
        }
    }
}

impl std::error::Error for ShmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ShmError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ShmError {
    fn from(err: io::Error) -> ShmError {
        ShmError::Io(err)
    }
}

/// Credentials of the peer connected to a Unix-domain stream socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective user ID of the peer.
    pub uid: u32,
    /// Effective group ID of the peer.
    pub gid: u32,
    /// Process ID of the peer when reported by the kernel.
    pub pid: Option<u32>,
}

/// Computes the exact mapped file byte size for a per-ring capacity `cap`.
///
/// Returns `None` if `cap` is outside `MIN_RING_CAP..=MAX_RING_CAP`, is not a
/// power of two, or overflows `usize`.
pub fn mapping_size(cap: usize) -> Option<usize> {
    if !(MIN_RING_CAP..=MAX_RING_CAP).contains(&cap) || !cap.is_power_of_two() {
        return None;
    }
    cap.checked_mul(2)?.checked_add(HEADER_SIZE)
}

fn validate_ring_params(cap: usize, max_frame: usize) -> Result<(), ShmError> {
    if !(MIN_RING_CAP..=MAX_RING_CAP).contains(&cap) {
        return Err(ShmError::Protocol("ring capacity out of bounds"));
    }
    if !cap.is_power_of_two() {
        return Err(ShmError::Protocol("ring capacity is not a power of two"));
    }
    let ceiling = cap.saturating_sub(FRAME_HEADER_LEN);
    if max_frame == 0 || max_frame > ceiling || u32::try_from(max_frame).is_err() {
        return Err(ShmError::Protocol("invalid max_frame"));
    }
    Ok(())
}

/// Encodes fixed header metadata into bytes `0..64`.
pub fn encode_header(cap: usize, max_frame: usize) -> Result<[u8; META_SIZE], ShmError> {
    validate_ring_params(cap, max_frame)?;
    let mut meta = [0u8; META_SIZE];
    meta[0..8].copy_from_slice(&MAGIC);
    meta[8..12].copy_from_slice(&VERSION.to_le_bytes());
    meta[12..16].copy_from_slice(&0u32.to_le_bytes());
    meta[16..24].copy_from_slice(&(cap as u64).to_le_bytes());
    meta[24..32].copy_from_slice(&(max_frame as u64).to_le_bytes());
    Ok(meta)
}

/// Parses and validates a 64-byte stack copy of the fixed mapping header.
pub fn parse_header(meta: &[u8; META_SIZE]) -> Result<ShmHeader, ShmError> {
    if meta[0..8] != MAGIC {
        return Err(ShmError::Protocol("bad mapping magic"));
    }
    let version = u32::from_le_bytes([meta[8], meta[9], meta[10], meta[11]]);
    if version != VERSION {
        return Err(ShmError::Protocol("unsupported mapping version"));
    }
    let flags = u32::from_le_bytes([meta[12], meta[13], meta[14], meta[15]]);
    if flags != 0 {
        return Err(ShmError::Protocol("nonzero header flags"));
    }
    let raw_cap = u64::from_le_bytes([
        meta[16], meta[17], meta[18], meta[19], meta[20], meta[21], meta[22], meta[23],
    ]);
    let raw_max_frame = u64::from_le_bytes([
        meta[24], meta[25], meta[26], meta[27], meta[28], meta[29], meta[30], meta[31],
    ]);
    if meta[32..64].iter().any(|&b| b != 0) {
        return Err(ShmError::Protocol("nonzero reserved header bytes"));
    }
    let cap = usize::try_from(raw_cap).map_err(|_| ShmError::Protocol("ring capacity overflow"))?;
    let max_frame =
        usize::try_from(raw_max_frame).map_err(|_| ShmError::Protocol("max_frame overflow"))?;
    validate_ring_params(cap, max_frame)?;
    Ok(ShmHeader {
        version,
        flags,
        cap,
        max_frame,
    })
}

/// Shared index and `closed`-flag validator used by both live rings and pure decoders.
fn validate_ring_indices(
    head: u64,
    tail: u64,
    closed: u64,
    cap: usize,
) -> Result<(usize, bool), ShmError> {
    let is_closed = match closed {
        0 => false,
        1 => true,
        _ => return Err(ShmError::Protocol("invalid closed flag")),
    };
    if tail < head {
        return Err(ShmError::Protocol("ring tail precedes head"));
    }
    let diff = tail - head;
    if diff > cap as u64 {
        return Err(ShmError::Protocol("ring occupancy exceeds capacity"));
    }
    Ok((diff as usize, is_closed))
}

/// Shared frame length validator used by both live rings and pure decoders.
fn validate_frame_len(hdr: [u8; 4], avail: usize, max_frame: usize) -> Result<usize, ShmError> {
    let len = u32::from_le_bytes(hdr) as usize;
    if len > max_frame {
        return Err(ShmError::Protocol("frame length exceeds max_frame"));
    }
    let total = FRAME_HEADER_LEN
        .checked_add(len)
        .ok_or(ShmError::Protocol("frame length overflow"))?;
    if total > avail {
        return Err(ShmError::Protocol("frame length exceeds unread ring bytes"));
    }
    Ok(len)
}

/// Copies `dst.len()` bytes starting at monotonic index `pos` from a
/// power-of-two byte ring slice, wrapping cleanly at `ring.len()`.
fn copy_from_slice_wrap(ring: &[u8], pos: u64, dst: &mut [u8]) {
    let cap = ring.len();
    let mask = (cap - 1) as u64;
    let start = (pos & mask) as usize;
    let first = dst.len().min(cap - start);
    dst[..first].copy_from_slice(&ring[start..start + first]);
    let second = dst.len() - first;
    if second > 0 {
        dst[first..].copy_from_slice(&ring[..second]);
    }
}

/// Decodes every complete frame from a single untrusted ring snapshot using the
/// exact same index, `closed`-flag, wrap-around, and length checks as live reads.
///
/// Accepts any power-of-two `ring.len()` in `FRAME_HEADER_LEN..=MAX_RING_CAP`
/// so fuzz targets can exercise small wrap-around rings as well as full pages.
/// At most `max_frames` frames are decoded; if more unread bytes remain after
/// `max_frames`, returns [`ShmError::Protocol`].
pub fn decode_single_ring(
    head: u64,
    tail: u64,
    closed: u64,
    max_frame: usize,
    ring: &[u8],
    max_frames: usize,
) -> Result<DecodedRing, ShmError> {
    let cap = ring.len();
    if cap < FRAME_HEADER_LEN || cap > MAX_RING_CAP || !cap.is_power_of_two() {
        return Err(ShmError::Protocol("invalid single-ring capacity"));
    }
    let ceiling = cap - FRAME_HEADER_LEN;
    if max_frame == 0 && ceiling > 0 {
        return Err(ShmError::Protocol("invalid max_frame"));
    }
    if max_frame > ceiling || u32::try_from(max_frame).is_err() {
        return Err(ShmError::Protocol("invalid max_frame"));
    }
    let (mut avail, is_closed) = validate_ring_indices(head, tail, closed, cap)?;
    let mut pos = head;
    let mut frames = Vec::new();
    while avail > 0 {
        if frames.len() >= max_frames {
            return Err(ShmError::Protocol("ring exceeds frame decode limit"));
        }
        if avail < FRAME_HEADER_LEN {
            return Err(ShmError::Protocol("truncated frame header"));
        }
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        copy_from_slice_wrap(ring, pos, &mut hdr);
        let len = validate_frame_len(hdr, avail, max_frame)?;
        let payload_pos = pos
            .checked_add(FRAME_HEADER_LEN as u64)
            .ok_or(ShmError::Protocol("ring index overflow"))?;
        let next_pos = payload_pos
            .checked_add(len as u64)
            .ok_or(ShmError::Protocol("ring index overflow"))?;
        let payload = if len == 0 {
            Vec::new()
        } else {
            let mut buf = vec![0u8; len];
            copy_from_slice_wrap(ring, payload_pos, &mut buf);
            buf
        };
        frames.push(payload);
        pos = next_pos;
        avail -= FRAME_HEADER_LEN + len;
    }
    Ok(DecodedRing {
        closed: is_closed,
        head,
        tail,
        frames,
    })
}

fn read_u64_le_at(bytes: &[u8], offset: usize) -> Result<u64, ShmError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(ShmError::Protocol("mapping truncated in header"))?;
    let raw: [u8; 8] = slice
        .try_into()
        .map_err(|_| ShmError::Protocol("mapping truncated in header"))?;
    Ok(u64::from_le_bytes(raw))
}

/// Decodes a complete untrusted shared-memory mapping image (`HEADER_SIZE + 2 * cap`).
///
/// Validates header magic, version, flags, ring capacity, `max_frame`,
/// reserved zero bytes, exact file length, both rings' `head`/`tail`/`closed`
/// slots, and every unread frame inside `c2s` and `s2c`.
pub fn decode_ring_from_bytes(bytes: &[u8]) -> Result<DecodedRings, ShmError> {
    if bytes.len() < HEADER_SIZE {
        return Err(ShmError::Protocol("mapping shorter than header"));
    }
    let meta: [u8; META_SIZE] = bytes[0..META_SIZE]
        .try_into()
        .map_err(|_| ShmError::Protocol("mapping shorter than header"))?;
    let header = parse_header(&meta)?;
    let expected = mapping_size(header.cap).ok_or(ShmError::Protocol("mapping size overflow"))?;
    if bytes.len() != expected {
        return Err(ShmError::Protocol(
            "mapping length does not match header capacity",
        ));
    }
    if bytes[OFFSET_RESERVED_START..HEADER_SIZE]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(ShmError::Protocol("nonzero reserved header padding"));
    }
    let c2s_tail = read_u64_le_at(bytes, OFFSET_C2S_TAIL)?;
    let c2s_head = read_u64_le_at(bytes, OFFSET_C2S_HEAD)?;
    let c2s_closed = read_u64_le_at(bytes, OFFSET_C2S_CLOSED)?;
    let s2c_tail = read_u64_le_at(bytes, OFFSET_S2C_TAIL)?;
    let s2c_head = read_u64_le_at(bytes, OFFSET_S2C_HEAD)?;
    let s2c_closed = read_u64_le_at(bytes, OFFSET_S2C_CLOSED)?;

    let c2s_slice = &bytes[HEADER_SIZE..HEADER_SIZE + header.cap];
    let s2c_slice = &bytes[HEADER_SIZE + header.cap..expected];
    let max_frames = header.cap / FRAME_HEADER_LEN;

    let c2s = decode_single_ring(
        c2s_head,
        c2s_tail,
        c2s_closed,
        header.max_frame,
        c2s_slice,
        max_frames,
    )?;
    let s2c = decode_single_ring(
        s2c_head,
        s2c_tail,
        s2c_closed,
        header.max_frame,
        s2c_slice,
        max_frames,
    )?;
    Ok(DecodedRings { header, c2s, s2c })
}

/// Owned `MAP_SHARED` memory region, unmapped automatically on drop.
struct RawMap {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: `RawMap` owns a valid `MAP_SHARED` region `[base, base + len)` until
// the final `Arc<RawMap>` drops. It never exposes `&[u8]` or `&mut [u8]` into
// the mapped memory; every access performs bounds-checked atomic operations.
unsafe impl Send for RawMap {}
// SAFETY: same invariant as `Send` above.
unsafe impl Sync for RawMap {}

impl RawMap {
    fn map_fd(fd: RawFd, len: usize) -> io::Result<RawMap> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot mmap zero bytes",
            ));
        }
        // SAFETY: `fd` is an open regular file descriptor of at least `len`
        // bytes (verified by `ftruncate` or `fstat` prior to calling `map_fd`).
        // Passing null asks the kernel to choose a fresh non-overlapping page-
        // aligned virtual address range.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base =
            NonNull::new(ptr.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))?;
        Ok(RawMap { base, len })
    }

    #[inline]
    fn load_u64(&self, offset: usize, order: Ordering) -> u64 {
        debug_assert!(offset.is_multiple_of(8) && offset + 8 <= self.len);
        // SAFETY: `self.base` is page-aligned (`>= 4096`), all callers pass a
        // constant 64-byte-aligned header offset (`64..=384`) strictly inside
        // `HEADER_SIZE <= self.len`, and the slot is valid for 8-byte atomic
        // access for the entire lifetime of `self`.
        unsafe {
            let slot = self.base.as_ptr().add(offset).cast::<u64>();
            AtomicU64::from_ptr(slot).load(order)
        }
    }

    #[inline]
    fn store_u64(&self, offset: usize, val: u64, order: Ordering) {
        debug_assert!(offset.is_multiple_of(8) && offset + 8 <= self.len);
        // SAFETY: same alignment, bounds, and lifetime proof as `load_u64`.
        unsafe {
            let slot = self.base.as_ptr().add(offset).cast::<u64>();
            AtomicU64::from_ptr(slot).store(val, order);
        }
    }

    /// Copies `dst.len()` bytes starting at `offset` into process-owned memory
    /// using per-byte relaxed atomic loads (zero `&[u8]` into mapped memory).
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) {
        debug_assert!(offset.checked_add(dst.len()).is_some_and(|e| e <= self.len));
        let base = self.base.as_ptr();
        for (i, slot) in dst.iter_mut().enumerate() {
            // SAFETY: caller enforces `offset + dst.len() <= self.len`; each
            // byte lies inside our `MAP_SHARED` region and is read through an
            // atomic byte load without creating any slice reference to shm.
            *slot = unsafe { AtomicU8::from_ptr(base.add(offset + i)).load(Ordering::Relaxed) };
        }
    }

    /// Copies `src` into shared memory starting at `offset` using per-byte
    /// relaxed atomic stores (zero `&mut [u8]` into mapped memory).
    fn write_bytes(&self, offset: usize, src: &[u8]) {
        debug_assert!(offset.checked_add(src.len()).is_some_and(|e| e <= self.len));
        let base = self.base.as_ptr();
        for (i, &byte) in src.iter().enumerate() {
            // SAFETY: caller enforces `offset + src.len() <= self.len`; each
            // byte lies inside our writable `MAP_SHARED` region and is written
            // through an atomic byte store without creating any slice reference.
            unsafe {
                AtomicU8::from_ptr(base.add(offset + i)).store(byte, Ordering::Relaxed);
            }
        }
    }

    fn read_ring_wrap(&self, data_offset: usize, cap: usize, pos: u64, dst: &mut [u8]) {
        debug_assert!(cap.is_power_of_two() && dst.len() <= cap);
        let mask = (cap - 1) as u64;
        let start = (pos & mask) as usize;
        let first = dst.len().min(cap - start);
        self.read_bytes(data_offset + start, &mut dst[..first]);
        let second = dst.len() - first;
        if second > 0 {
            self.read_bytes(data_offset, &mut dst[first..]);
        }
    }

    fn write_ring_wrap(&self, data_offset: usize, cap: usize, pos: u64, src: &[u8]) {
        debug_assert!(cap.is_power_of_two() && src.len() <= cap);
        let mask = (cap - 1) as u64;
        let start = (pos & mask) as usize;
        let first = src.len().min(cap - start);
        self.write_bytes(data_offset + start, &src[..first]);
        let second = src.len() - first;
        if second > 0 {
            self.write_bytes(data_offset, &src[first..]);
        }
    }
}

impl Drop for RawMap {
    fn drop(&mut self) {
        // SAFETY: `self.base` and `self.len` were returned together by `mmap`
        // and no references into the mapping can outlive `self`.
        let _ = unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

/// Byte offsets identifying one directional SPSC ring inside a mapping.
#[derive(Clone, Copy, Debug)]
struct RingLayout {
    tail_offset: usize,
    head_offset: usize,
    closed_offset: usize,
    data_offset: usize,
    cap: usize,
    max_frame: usize,
}

impl RingLayout {
    fn c2s(cap: usize, max_frame: usize) -> RingLayout {
        RingLayout {
            tail_offset: OFFSET_C2S_TAIL,
            head_offset: OFFSET_C2S_HEAD,
            closed_offset: OFFSET_C2S_CLOSED,
            data_offset: HEADER_SIZE,
            cap,
            max_frame,
        }
    }

    fn s2c(cap: usize, max_frame: usize) -> RingLayout {
        RingLayout {
            tail_offset: OFFSET_S2C_TAIL,
            head_offset: OFFSET_S2C_HEAD,
            closed_offset: OFFSET_S2C_CLOSED,
            data_offset: HEADER_SIZE + cap,
            cap,
            max_frame,
        }
    }
}

/// Single-producer write half of one shared-memory ring.
pub struct ShmSender {
    map: Arc<RawMap>,
    layout: RingLayout,
    local_tail: u64,
    last_seen_head: u64,
    closed_local: bool,
    faulted: bool,
}

impl fmt::Debug for ShmSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmSender")
            .field("cap", &self.layout.cap)
            .field("max_frame", &self.layout.max_frame)
            .field("local_tail", &self.local_tail)
            .field("closed_local", &self.closed_local)
            .field("faulted", &self.faulted)
            .finish()
    }
}

impl ShmSender {
    fn fail(&mut self, why: &'static str) -> ShmError {
        self.faulted = true;
        ShmError::Protocol(why)
    }

    /// Maximum payload bytes accepted per frame.
    pub fn max_frame(&self) -> usize {
        self.layout.max_frame
    }

    /// Capacity of this ring in bytes.
    pub fn capacity(&self) -> usize {
        self.layout.cap
    }

    /// Whether a protocol violation has latched this sender into a faulted state.
    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Attempts to write one length-prefixed frame without blocking.
    ///
    /// Returns `Ok(true)` if written and published, `Ok(false)` if the ring
    /// lacks free space (backpressure; no unread bytes are overwritten), or an
    /// error if the frame is oversized, closed, or the peer corrupted ring state.
    pub fn try_write(&mut self, payload: &[u8]) -> Result<bool, ShmError> {
        if self.faulted {
            return Err(ShmError::Protocol("link already faulted"));
        }
        if self.closed_local {
            return Err(ShmError::Closed);
        }
        if payload.len() > self.layout.max_frame {
            return Err(ShmError::FrameTooLarge {
                len: payload.len(),
                max: self.layout.max_frame,
            });
        }
        match self
            .map
            .load_u64(self.layout.closed_offset, Ordering::Acquire)
        {
            0 => {}
            1 => return Err(ShmError::Closed),
            _ => return Err(self.fail("invalid closed flag")),
        }
        let shm_tail = self
            .map
            .load_u64(self.layout.tail_offset, Ordering::Relaxed);
        if shm_tail != self.local_tail {
            return Err(self.fail("peer modified producer tail index"));
        }
        let peer_head = self
            .map
            .load_u64(self.layout.head_offset, Ordering::Acquire);
        if peer_head < self.last_seen_head {
            return Err(self.fail("peer moved consumer head backwards"));
        }
        let (used, _) = validate_ring_indices(peer_head, self.local_tail, 0, self.layout.cap)
            .inspect_err(|_| self.faulted = true)?;
        self.last_seen_head = peer_head;

        let total = FRAME_HEADER_LEN + payload.len();
        let free = self.layout.cap - used;
        if total > free {
            return Ok(false);
        }
        let new_tail = self
            .local_tail
            .checked_add(total as u64)
            .ok_or_else(|| self.fail("ring index overflow"))?;

        let hdr = (payload.len() as u32).to_le_bytes();
        self.map.write_ring_wrap(
            self.layout.data_offset,
            self.layout.cap,
            self.local_tail,
            &hdr,
        );
        if !payload.is_empty() {
            self.map.write_ring_wrap(
                self.layout.data_offset,
                self.layout.cap,
                self.local_tail + FRAME_HEADER_LEN as u64,
                payload,
            );
        }
        self.local_tail = new_tail;
        self.map
            .store_u64(self.layout.tail_offset, new_tail, Ordering::Release);
        Ok(true)
    }

    /// Marks this directional ring closed so the peer observes
    /// [`ReadStatus::Closed`] once it drains all previously written frames.
    pub fn close(&mut self) {
        if !self.closed_local {
            self.closed_local = true;
            self.map
                .store_u64(self.layout.closed_offset, 1, Ordering::Release);
        }
    }
}

/// Single-consumer read half of one shared-memory ring.
pub struct ShmReceiver {
    map: Arc<RawMap>,
    layout: RingLayout,
    local_head: u64,
    faulted: bool,
}

impl fmt::Debug for ShmReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmReceiver")
            .field("cap", &self.layout.cap)
            .field("max_frame", &self.layout.max_frame)
            .field("local_head", &self.local_head)
            .field("faulted", &self.faulted)
            .finish()
    }
}

impl ShmReceiver {
    fn fail(&mut self, why: &'static str) -> ShmError {
        self.faulted = true;
        ShmError::Protocol(why)
    }

    /// Maximum payload bytes accepted per frame.
    pub fn max_frame(&self) -> usize {
        self.layout.max_frame
    }

    /// Capacity of this ring in bytes.
    pub fn capacity(&self) -> usize {
        self.layout.cap
    }

    /// Whether a protocol violation has latched this receiver into a faulted state.
    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Attempts to read one complete frame into caller-owned `out` without blocking.
    ///
    /// Copies header and payload bytes out of shared memory before validating
    /// or returning them; `out` is cleared before writing. Any peer lie
    /// (backwards `tail`, `tail - head > cap`, tampered `head`, bad `closed`,
    /// truncated frame header, `frame_len > max_frame`, or `frame_len` past
    /// unread bytes) latches the receiver faulted and returns
    /// [`ShmError::Protocol`].
    pub fn try_read(&mut self, out: &mut Vec<u8>) -> Result<ReadStatus, ShmError> {
        out.clear();
        if self.faulted {
            return Err(ShmError::Protocol("link already faulted"));
        }
        let shm_head = self
            .map
            .load_u64(self.layout.head_offset, Ordering::Relaxed);
        if shm_head != self.local_head {
            return Err(self.fail("peer modified consumer head index"));
        }
        let peer_tail = self
            .map
            .load_u64(self.layout.tail_offset, Ordering::Acquire);
        let closed_raw = self
            .map
            .load_u64(self.layout.closed_offset, Ordering::Acquire);
        let (avail, is_closed) =
            validate_ring_indices(self.local_head, peer_tail, closed_raw, self.layout.cap)
                .inspect_err(|_| self.faulted = true)?;
        if avail == 0 {
            return Ok(if is_closed {
                ReadStatus::Closed
            } else {
                ReadStatus::Empty
            });
        }
        if avail < FRAME_HEADER_LEN {
            return Err(self.fail("truncated frame header"));
        }
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        self.map.read_ring_wrap(
            self.layout.data_offset,
            self.layout.cap,
            self.local_head,
            &mut hdr,
        );
        let len = validate_frame_len(hdr, avail, self.layout.max_frame)
            .inspect_err(|_| self.faulted = true)?;
        let payload_pos = self
            .local_head
            .checked_add(FRAME_HEADER_LEN as u64)
            .ok_or_else(|| self.fail("ring index overflow"))?;
        let new_head = payload_pos
            .checked_add(len as u64)
            .ok_or_else(|| self.fail("ring index overflow"))?;

        if len > 0 {
            out.resize(len, 0);
            self.map
                .read_ring_wrap(self.layout.data_offset, self.layout.cap, payload_pos, out);
        }
        self.local_head = new_head;
        self.map
            .store_u64(self.layout.head_offset, new_head, Ordering::Release);
        Ok(ReadStatus::Frame)
    }
}

/// Bidirectional shared-memory link endpoint wrapping both SPSC ring halves.
#[derive(Debug)]
pub struct ShmMapping {
    role: Role,
    header: ShmHeader,
    owner_uid: u32,
    tx: ShmSender,
    rx: ShmReceiver,
}

impl ShmMapping {
    /// Creates a new server-side owner-only (`0600`) mapping backed by a sealed
    /// `memfd` on Linux (falling back to an unlinked temp file if `memfd_create`
    /// is unavailable) or an unlinked temp file on macOS.
    ///
    /// Returns the server's [`ShmMapping`] alongside the [`OwnedFd`] to hand to
    /// the client over a Unix socket (`SCM_RIGHTS`).
    pub fn create(config: ShmConfig) -> Result<(ShmMapping, OwnedFd), ShmError> {
        let total = config.validate()?;
        #[cfg(target_os = "linux")]
        if let Some(fd) = try_create_sealed_memfd(total)? {
            return init_server_mapping(fd, config, total);
        }
        ShmMapping::create_in(&std::env::temp_dir(), config)
    }

    /// Creates a new server-side owner-only (`0600`) mapping backed by an
    /// immediately unlinked file inside `dir`.
    pub fn create_in(dir: &Path, config: ShmConfig) -> Result<(ShmMapping, OwnedFd), ShmError> {
        let total = config.validate()?;
        let file = create_unlinked_file(dir, total)?;
        let fd = OwnedFd::from(file);
        init_server_mapping(fd, config, total)
    }

    /// Attaches to an existing shared-memory mapping descriptor received from a
    /// peer, checking regular-file type, owner-only permissions (`mode & 0o077 == 0`),
    /// file size bounds, header validity, reserved zero padding, and initial
    /// ring indices before exposing the endpoint.
    pub fn attach(fd: BorrowedFd<'_>, role: Role) -> Result<ShmMapping, ShmError> {
        let stat = fstat_fd(fd.as_raw_fd())?;
        #[allow(
            clippy::unnecessary_cast,
            reason = "st_mode is u32 on Linux and u16 on macOS"
        )]
        let mode = stat.st_mode as u32;
        #[allow(
            clippy::unnecessary_cast,
            reason = "S_IFMT and S_IFREG match st_mode width per platform"
        )]
        if (mode & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
            return Err(ShmError::Permissions("mapping fd is not a regular file"));
        }
        if (mode & 0o077) != 0 {
            return Err(ShmError::Permissions(
                "mapping file must not be accessible to group or others",
            ));
        }
        if stat.st_size < HEADER_SIZE as libc::off_t {
            return Err(ShmError::Protocol("mapping file shorter than header"));
        }
        let max_total =
            mapping_size(MAX_RING_CAP).ok_or(ShmError::Protocol("mapping size overflow"))?;
        let file_size = usize::try_from(stat.st_size)
            .map_err(|_| ShmError::Protocol("mapping size overflow"))?;
        if file_size > max_total {
            return Err(ShmError::Protocol("mapping file exceeds maximum size"));
        }

        let map = Arc::new(RawMap::map_fd(fd.as_raw_fd(), file_size)?);
        fence(Ordering::Acquire);

        let mut meta = [0u8; META_SIZE];
        map.read_bytes(0, &mut meta);
        let header = parse_header(&meta)?;
        let expected =
            mapping_size(header.cap).ok_or(ShmError::Protocol("mapping size overflow"))?;
        if file_size != expected {
            return Err(ShmError::Protocol(
                "mapping file size does not match header capacity",
            ));
        }

        // Verify reserved padding bytes 448..4096 via stack chunks (zero shm slices).
        let mut pad = [0u8; 256];
        let mut off = OFFSET_RESERVED_START;
        while off < HEADER_SIZE {
            let chunk = pad.len().min(HEADER_SIZE - off);
            map.read_bytes(off, &mut pad[..chunk]);
            if pad[..chunk].iter().any(|&b| b != 0) {
                return Err(ShmError::Protocol("nonzero reserved header padding"));
            }
            off += chunk;
        }

        let (tx_layout, rx_layout) = match role {
            Role::Server => (
                RingLayout::s2c(header.cap, header.max_frame),
                RingLayout::c2s(header.cap, header.max_frame),
            ),
            Role::Client => (
                RingLayout::c2s(header.cap, header.max_frame),
                RingLayout::s2c(header.cap, header.max_frame),
            ),
        };

        let tx_head = map.load_u64(tx_layout.head_offset, Ordering::Acquire);
        let tx_tail = map.load_u64(tx_layout.tail_offset, Ordering::Acquire);
        let tx_closed = map.load_u64(tx_layout.closed_offset, Ordering::Acquire);
        let (_, tx_is_closed) = validate_ring_indices(tx_head, tx_tail, tx_closed, header.cap)?;

        let rx_head = map.load_u64(rx_layout.head_offset, Ordering::Acquire);
        let rx_tail = map.load_u64(rx_layout.tail_offset, Ordering::Acquire);
        let rx_closed = map.load_u64(rx_layout.closed_offset, Ordering::Acquire);
        validate_ring_indices(rx_head, rx_tail, rx_closed, header.cap)?;

        #[allow(
            clippy::unnecessary_cast,
            reason = "st_uid width may vary across Unix platforms"
        )]
        let owner_uid = stat.st_uid as u32;

        Ok(ShmMapping {
            role,
            header,
            owner_uid,
            tx: ShmSender {
                map: Arc::clone(&map),
                layout: tx_layout,
                local_tail: tx_tail,
                last_seen_head: tx_head,
                closed_local: tx_is_closed,
                faulted: false,
            },
            rx: ShmReceiver {
                map,
                layout: rx_layout,
                local_head: rx_head,
                faulted: false,
            },
        })
    }

    /// Which role this endpoint holds.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Validated header cached locally when the mapping was created or attached.
    pub fn header(&self) -> ShmHeader {
        self.header
    }

    /// Owner user ID reported by `fstat` when creating or attaching.
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    /// Splits this endpoint into independent [`ShmSender`] and [`ShmReceiver`] halves.
    pub fn split(self) -> (ShmSender, ShmReceiver) {
        (self.tx, self.rx)
    }

    /// Attempts to write one frame to this endpoint's outbound ring.
    pub fn try_write(&mut self, payload: &[u8]) -> Result<bool, ShmError> {
        self.tx.try_write(payload)
    }

    /// Attempts to read one frame from this endpoint's inbound ring into `out`.
    pub fn try_read(&mut self, out: &mut Vec<u8>) -> Result<ReadStatus, ShmError> {
        self.rx.try_read(out)
    }

    /// Marks this endpoint's outbound ring closed.
    pub fn close_tx(&mut self) {
        self.tx.close();
    }

    /// Whether either ring half has latched a protocol violation.
    pub fn is_faulted(&self) -> bool {
        self.tx.is_faulted() || self.rx.is_faulted()
    }
}

fn init_server_mapping(
    fd: OwnedFd,
    config: ShmConfig,
    total: usize,
) -> Result<(ShmMapping, OwnedFd), ShmError> {
    let stat = fstat_fd(fd.as_raw_fd())?;
    let meta = encode_header(config.ring_cap, config.max_frame)?;
    let map = Arc::new(RawMap::map_fd(fd.as_raw_fd(), total)?);
    map.write_bytes(0, &meta);
    map.store_u64(OFFSET_C2S_TAIL, 0, Ordering::Relaxed);
    map.store_u64(OFFSET_C2S_HEAD, 0, Ordering::Relaxed);
    map.store_u64(OFFSET_C2S_CLOSED, 0, Ordering::Relaxed);
    map.store_u64(OFFSET_S2C_TAIL, 0, Ordering::Relaxed);
    map.store_u64(OFFSET_S2C_HEAD, 0, Ordering::Relaxed);
    map.store_u64(OFFSET_S2C_CLOSED, 0, Ordering::Relaxed);
    fence(Ordering::Release);

    #[allow(
        clippy::unnecessary_cast,
        reason = "st_uid width may vary across Unix platforms"
    )]
    let owner_uid = stat.st_uid as u32;
    let header = ShmHeader {
        version: VERSION,
        flags: 0,
        cap: config.ring_cap,
        max_frame: config.max_frame,
    };
    let mapping = ShmMapping {
        role: Role::Server,
        header,
        owner_uid,
        tx: ShmSender {
            map: Arc::clone(&map),
            layout: RingLayout::s2c(config.ring_cap, config.max_frame),
            local_tail: 0,
            last_seen_head: 0,
            closed_local: false,
            faulted: false,
        },
        rx: ShmReceiver {
            map,
            layout: RingLayout::c2s(config.ring_cap, config.max_frame),
            local_head: 0,
            faulted: false,
        },
    };
    Ok((mapping, fd))
}

#[cfg(target_os = "linux")]
fn try_create_sealed_memfd(total: usize) -> io::Result<Option<OwnedFd>> {
    let name = c"zr-shm";
    // SAFETY: `name` is a static NUL-terminated C string; `memfd_create`
    // returns a fresh unshared descriptor with `CLOEXEC` and sealing enabled.
    let raw =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOSYS | libc::EINVAL | libc::EPERM) => Ok(None),
            _ => Err(err),
        };
    }
    // SAFETY: `raw` is a newly created descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let size = libc::off_t::try_from(total)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mapping size overflow"))?;
    // SAFETY: `fd` is open and writable; `ftruncate` zero-extends it to `size`.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is owned here; `0o600` restricts access to the owner.
    if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `fd` was created with `MFD_ALLOW_SEALING`; sealing shrink and
    // grow prevents a peer from truncating the mapping to cause `SIGBUS`.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(fd))
}

fn create_unlinked_file(dir: &Path, total: usize) -> io::Result<File> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("zr-shm-{pid}-{seq}.tmp"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(file) => {
                // Immediately unlink so no stale file stays behind on crash.
                fs::remove_file(&path)?;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                file.set_len(total as u64)?;
                return Ok(file);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique shared-memory file name",
    ))
}

fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct where all-zero is valid prior to `fstat`.
    let mut stat: libc::stat = unsafe { zeroed() };
    // SAFETY: `stat` lives across the call and `fstat` writes to it on success.
    if unsafe { libc::fstat(fd, &raw mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat)
}

#[cfg(not(target_os = "linux"))]
fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: queries descriptor flags on an open fd owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sets `FD_CLOEXEC` without clearing existing descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblock_and_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: queries file status flags on an open fd owned by the caller.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: adds `O_NONBLOCK` on an open fd owned by the caller.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: queries descriptor flags on an open fd owned by the caller.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: adds `FD_CLOEXEC` on an open fd owned by the caller.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Inspects the kernel-verified credentials of the peer connected on `stream`.
///
/// Uses `SO_PEERCRED` on Linux and `getpeereid` plus `LOCAL_PEERPID` on macOS.
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCred> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` live across `getsockopt`, which writes at
        // most `size_of::<libc::ucred>()` bytes into `cred` on success.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if (len as usize) != size_of::<libc::ucred>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SO_PEERCRED length",
            ));
        }
        Ok(PeerCred {
            uid: cred.uid,
            gid: cred.gid,
            pid: u32::try_from(cred.pid).ok().filter(|&p| p != 0),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: `uid` and `gid` are valid out-pointers for `getpeereid`.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pid: libc::pid_t = 0;
        let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
        // SAFETY: `pid` and `len` are valid out-pointers for `LOCAL_PEERPID`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut pid).cast(),
                &raw mut len,
            )
        };
        let pid = if rc == 0 && (len as usize) == size_of::<libc::pid_t>() {
            u32::try_from(pid).ok().filter(|&p| p != 0)
        } else {
            None
        };
        Ok(PeerCred { uid, gid, pid })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials unsupported on this platform",
        ))
    }
}

/// Properly aligned stack storage for Unix `SCM_RIGHTS` control messages.
#[repr(C)]
union CmsgBuf {
    _align: libc::cmsghdr,
    bytes: [u8; CMSG_BUF_LEN],
}

/// Sends `payload` together with up to [`MAX_PASS_FDS`] file descriptors over a
/// Unix-domain stream socket using `SCM_RIGHTS`.
///
/// `payload` must be non-empty because stream sockets require at least one byte
/// of in-band data to transport ancillary descriptors.
pub fn send_fds(stream: &UnixStream, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS requires at least one payload byte",
        ));
    }
    if fds.len() > MAX_PASS_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many file descriptors for SCM_RIGHTS",
        ));
    }
    let mut raw_fds: [RawFd; MAX_PASS_FDS] = [0; MAX_PASS_FDS];
    for (dst, fd) in raw_fds.iter_mut().zip(fds.iter()) {
        *dst = fd.as_raw_fd();
    }

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgBuf {
        bytes: [0u8; CMSG_BUF_LEN],
    };
    // SAFETY: `msghdr` is a plain C struct; zero-initializing handles platform
    // padding fields cleanly on both Linux and macOS.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let data_bytes = fds.len() * size_of::<RawFd>();
        let data_u32 = u32::try_from(data_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "fd list too large"))?;
        // SAFETY: `CMSG_SPACE` and `CMSG_LEN` perform pure size arithmetic.
        let space = unsafe { libc::CMSG_SPACE(data_u32) } as usize;
        // SAFETY: pure size arithmetic matching `data_u32`.
        let cmsg_len = unsafe { libc::CMSG_LEN(data_u32) } as usize;
        if space > CMSG_BUF_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control message exceeds buffer",
            ));
        }
        msg.msg_control = (&raw mut cmsg_buf.bytes).cast();
        #[allow(
            clippy::unnecessary_cast,
            reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
        )]
        {
            msg.msg_controllen = space as _;
        }
        // SAFETY: `msg.msg_control` points to `CmsgBuf` aligned to `cmsghdr`
        // with `space <= CMSG_BUF_LEN` bytes, large enough for `data_bytes`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            #[allow(
                clippy::unnecessary_cast,
                reason = "cmsg_len is usize on glibc and socklen_t on macOS/musl"
            )]
            {
                (*cmsg).cmsg_len = cmsg_len as _;
            }
            ptr::copy_nonoverlapping(
                raw_fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                data_bytes,
            );
        }
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    loop {
        // SAFETY: `msg`, `iov`, `payload`, and `cmsg_buf` all remain alive and
        // unchanged across `sendmsg`; `stream` owns a valid socket descriptor.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, flags) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

/// Receives in-band bytes into `payload` and up to `max_fds` file descriptors
/// (`<= MAX_PASS_FDS`) from a Unix-domain stream socket via `SCM_RIGHTS`.
///
/// All received descriptors have `FD_CLOEXEC` set (atomically via
/// `MSG_CMSG_CLOEXEC` on Linux, and via `fcntl(F_SETFD, FD_CLOEXEC)` on macOS).
/// If ancillary data is truncated (`MSG_CTRUNC`) or exceeds `max_fds`, every
/// received descriptor is closed before returning an error.
pub fn recv_fds(
    stream: &UnixStream,
    payload: &mut [u8],
    max_fds: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload buffer must be non-empty",
        ));
    }
    if max_fds > MAX_PASS_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_fds exceeds MAX_PASS_FDS",
        ));
    }
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = CmsgBuf {
        bytes: [0u8; CMSG_BUF_LEN],
    };
    // SAFETY: `msghdr` is a plain C struct; zeroing handles platform padding.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if max_fds > 0 {
        let cap_bytes = (max_fds * size_of::<RawFd>()) as u32;
        // SAFETY: pure size arithmetic.
        let space = (unsafe { libc::CMSG_SPACE(cap_bytes) } as usize).min(CMSG_BUF_LEN);
        msg.msg_control = (&raw mut cmsg_buf.bytes).cast();
        #[allow(
            clippy::unnecessary_cast,
            reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
        )]
        {
            msg.msg_controllen = space as _;
        }
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let n = loop {
        // SAFETY: `msg`, `iov`, `payload`, and `cmsg_buf` all remain valid for
        // the duration of `recvmsg`; `stream` owns a valid socket descriptor.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, flags) };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    };

    let mut received = Vec::new();
    #[allow(
        clippy::unnecessary_cast,
        reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
    )]
    let ctrl_len = (msg.msg_controllen as usize).min(CMSG_BUF_LEN);
    if !msg.msg_control.is_null() && ctrl_len > 0 {
        let ctrl_start = (&raw const cmsg_buf.bytes) as usize;
        let ctrl_end = ctrl_start + ctrl_len;
        // SAFETY: pure size arithmetic.
        let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
        // SAFETY: `msg` was just populated by the kernel pointing into `cmsg_buf`.
        // Every extracted descriptor is immediately wrapped in `OwnedFd` so
        // early error returns never leak file descriptors.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    #[allow(
                        clippy::unnecessary_cast,
                        reason = "cmsg_len is usize on glibc and socklen_t on macOS/musl"
                    )]
                    let clen = (*cmsg).cmsg_len as usize;
                    if clen < hdr_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "short SCM_RIGHTS control header",
                        ));
                    }
                    let payload_bytes = clen - hdr_len;
                    if !payload_bytes.is_multiple_of(size_of::<RawFd>()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "misaligned SCM_RIGHTS payload",
                        ));
                    }
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    let data_start = data_ptr as usize;
                    let data_end = data_start.checked_add(payload_bytes).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "control message overflow")
                    })?;
                    if data_start < ctrl_start || data_end > ctrl_end {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SCM_RIGHTS payload out of control buffer bounds",
                        ));
                    }
                    let count = payload_bytes / size_of::<RawFd>();
                    for i in 0..count {
                        let raw = ptr::read_unaligned(
                            data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>(),
                        );
                        if raw < 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "negative descriptor in SCM_RIGHTS",
                            ));
                        }
                        let owned = OwnedFd::from_raw_fd(raw);
                        #[cfg(not(target_os = "linux"))]
                        set_cloexec(owned.as_raw_fd())?;
                        received.push(owned);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg.cast_const());
            }
        }
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ancillary control data truncated",
        ));
    }
    if received.len() > max_fds {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "received more file descriptors than requested",
        ));
    }
    Ok((n, received))
}

/// Optional non-blocking cross-process wakeup handle for a shared-memory ring.
///
/// Backed by a single `eventfd` (`EFD_NONBLOCK | EFD_CLOEXEC`) on Linux and by
/// a non-blocking `pipe` pair elsewhere (macOS). In busy-poll latency mode,
/// callers omit the wakeup handle (`None`).
pub struct ShmWake {
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    read_fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: OwnedFd,
}

impl fmt::Debug for ShmWake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmWake").finish_non_exhaustive()
    }
}

impl ShmWake {
    /// Creates a new non-blocking, close-on-exec wakeup handle.
    pub fn new() -> io::Result<ShmWake> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `eventfd` takes no pointers and returns a fresh descriptor.
            let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created descriptor owned exclusively here.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            Ok(ShmWake { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fds: [RawFd; 2] = [-1; 2];
            // SAFETY: `fds` has room for 2 file descriptors written by `pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both descriptors were just returned by `pipe` and are owned here.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: second descriptor returned by `pipe`, distinct from `fds[0]`.
            let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            set_nonblock_and_cloexec(read_fd.as_raw_fd())?;
            set_nonblock_and_cloexec(write_fd.as_raw_fd())?;
            Ok(ShmWake { read_fd, write_fd })
        }
    }

    /// Wraps an `eventfd` descriptor received over `SCM_RIGHTS`, ensuring
    /// `O_NONBLOCK` and `FD_CLOEXEC` are set.
    #[cfg(target_os = "linux")]
    pub fn from_fd(fd: OwnedFd) -> io::Result<ShmWake> {
        set_nonblock_and_cloexec(fd.as_raw_fd())?;
        Ok(ShmWake { fd })
    }

    /// Borrows the underlying `eventfd` descriptor (for `SCM_RIGHTS` passing or polling).
    #[cfg(target_os = "linux")]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Wraps a `(read_fd, write_fd)` pipe pair received over `SCM_RIGHTS`,
    /// ensuring `O_NONBLOCK` and `FD_CLOEXEC` are set.
    #[cfg(not(target_os = "linux"))]
    pub fn from_pipe(read_fd: OwnedFd, write_fd: OwnedFd) -> io::Result<ShmWake> {
        set_nonblock_and_cloexec(read_fd.as_raw_fd())?;
        set_nonblock_and_cloexec(write_fd.as_raw_fd())?;
        Ok(ShmWake { read_fd, write_fd })
    }

    /// Borrows the pipe read end on non-Linux platforms.
    #[cfg(not(target_os = "linux"))]
    pub fn read_fd(&self) -> BorrowedFd<'_> {
        self.read_fd.as_fd()
    }

    /// Borrows the pipe write end on non-Linux platforms.
    #[cfg(not(target_os = "linux"))]
    pub fn write_fd(&self) -> BorrowedFd<'_> {
        self.write_fd.as_fd()
    }

    /// Signals the peer without blocking. Saturated wakes (`EAGAIN`) succeed
    /// because a pending notification is already queued.
    pub fn notify(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let one: u64 = 1;
            // SAFETY: writes 8 bytes of stack `one` to an open `eventfd` owned by `self`.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), (&raw const one).cast(), 8) };
            if n == 8 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            Err(err)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let byte: u8 = 1;
            // SAFETY: writes 1 byte of stack `byte` to an open pipe owned by `self`.
            let n = unsafe { libc::write(self.write_fd.as_raw_fd(), (&raw const byte).cast(), 1) };
            if n == 1 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            Err(err)
        }
    }

    /// Drains all pending notifications without blocking, returning how many
    /// wakes were consumed (`0` if none were pending).
    pub fn drain(&self) -> io::Result<u64> {
        #[cfg(target_os = "linux")]
        {
            let mut count: u64 = 0;
            // SAFETY: reads 8 bytes into stack `count` from a non-blocking `eventfd`.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), (&raw mut count).cast(), 8) };
            if n == 8 {
                return Ok(count);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            Err(err)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut total = 0u64;
            let mut buf = [0u8; 64];
            loop {
                // SAFETY: reads into `buf` from a non-blocking pipe owned by `self`.
                let n = unsafe {
                    libc::read(self.read_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if n > 0 {
                    total = total.saturating_add(n as u64);
                    if (n as usize) < buf.len() {
                        return Ok(total);
                    }
                    continue;
                }
                if n == 0 {
                    return Ok(total);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(total);
                }
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
        }
    }

    /// Waits up to `timeout` for a notification and drains it, returning `true`
    /// if a notification arrived.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        if self.drain()? > 0 {
            return Ok(true);
        }
        if timeout.is_zero() {
            return Ok(false);
        }
        let deadline = Instant::now().checked_add(timeout);
        #[cfg(target_os = "linux")]
        let poll_fd = self.fd.as_raw_fd();
        #[cfg(not(target_os = "linux"))]
        let poll_fd = self.read_fd.as_raw_fd();

        loop {
            let remaining = match deadline {
                Some(dl) => dl.saturating_duration_since(Instant::now()),
                None => timeout,
            };
            if remaining.is_zero() {
                return Ok(self.drain()? > 0);
            }
            let raw_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let ms = raw_ms.max(1);
            let mut pfd = libc::pollfd {
                fd: poll_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` lives across `poll` with `nfds == 1`.
            let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
            if rc > 0 {
                let _ = self.drain()?;
                return Ok(true);
            }
            if rc == 0 {
                return Ok(self.drain()? > 0);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_ring_frame(ring: &mut [u8], pos: &mut u64, payload: &[u8]) {
        let cap = ring.len();
        let mask = (cap - 1) as u64;
        let hdr = (payload.len() as u32).to_le_bytes();
        for &b in hdr.iter().chain(payload.iter()) {
            let idx = (*pos & mask) as usize;
            ring[idx] = b;
            *pos += 1;
        }
    }

    #[test]
    fn header_encode_parse_and_validation() {
        let meta = encode_header(MIN_RING_CAP, 1024).unwrap();
        let parsed = parse_header(&meta).unwrap();
        assert_eq!(
            parsed,
            ShmHeader {
                version: VERSION,
                flags: 0,
                cap: MIN_RING_CAP,
                max_frame: 1024,
            }
        );

        // Bad magic, version, flags, reserved byte, non-power-of-two cap, oversized max_frame.
        let mut bad = meta;
        bad[0] ^= 0xff;
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));

        let mut bad = meta;
        bad[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));

        let mut bad = meta;
        bad[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));

        let mut bad = meta;
        bad[40] = 1;
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));

        let mut bad = meta;
        bad[16..24].copy_from_slice(&6000u64.to_le_bytes());
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));

        let mut bad = meta;
        bad[24..32].copy_from_slice(&(MIN_RING_CAP as u64).to_le_bytes());
        assert!(matches!(parse_header(&bad), Err(ShmError::Protocol(_))));
    }

    #[test]
    fn pure_single_ring_handles_wrap_around_and_rejects_malicious_inputs() {
        let mut ring = [0u8; 16];
        let head = 14u64;
        let mut tail = head;
        // Frame header and payload both wrap across byte 16 -> 0.
        put_ring_frame(&mut ring, &mut tail, b"hello");
        put_ring_frame(&mut ring, &mut tail, b"");
        let decoded = decode_single_ring(head, tail, 1, 12, &ring, 16).unwrap();
        assert!(decoded.closed);
        assert_eq!(decoded.frames, vec![b"hello".to_vec(), Vec::new()]);

        // tail < head
        assert!(matches!(
            decode_single_ring(10, 9, 0, 12, &ring, 16),
            Err(ShmError::Protocol(_))
        ));
        // tail - head > cap
        assert!(matches!(
            decode_single_ring(0, 17, 0, 12, &ring, 16),
            Err(ShmError::Protocol(_))
        ));
        // invalid closed flag
        assert!(matches!(
            decode_single_ring(head, tail, 2, 12, &ring, 16),
            Err(ShmError::Protocol(_))
        ));
        // u32::MAX frame length
        let mut bad = [0u8; 16];
        bad[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode_single_ring(0, 8, 0, 12, &bad, 16),
            Err(ShmError::Protocol(_))
        ));
        // frame_len > unread bytes
        bad[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert!(matches!(
            decode_single_ring(0, 8, 0, 12, &bad, 16),
            Err(ShmError::Protocol(_))
        ));
        // truncated frame header
        assert!(matches!(
            decode_single_ring(0, 3, 0, 12, &bad, 16),
            Err(ShmError::Protocol(_))
        ));
        // u64 overflow on head + 4
        assert!(matches!(
            decode_single_ring(u64::MAX - 2, u64::MAX, 0, 12, &bad, 16),
            Err(ShmError::Protocol(_))
        ));
    }

    #[test]
    fn pure_full_mapping_image_decodes_both_rings() {
        let cap = MIN_RING_CAP;
        let total = mapping_size(cap).unwrap();
        let mut img = vec![0u8; total];
        img[0..META_SIZE].copy_from_slice(&encode_header(cap, 512).unwrap());

        let c2s_head = (cap - 2) as u64;
        let mut c2s_tail = c2s_head;
        put_ring_frame(
            &mut img[HEADER_SIZE..HEADER_SIZE + cap],
            &mut c2s_tail,
            b"ping-wrap",
        );
        img[OFFSET_C2S_HEAD..OFFSET_C2S_HEAD + 8].copy_from_slice(&c2s_head.to_le_bytes());
        img[OFFSET_C2S_TAIL..OFFSET_C2S_TAIL + 8].copy_from_slice(&c2s_tail.to_le_bytes());

        let mut s2c_tail = 0u64;
        put_ring_frame(&mut img[HEADER_SIZE + cap..total], &mut s2c_tail, b"pong");
        img[OFFSET_S2C_TAIL..OFFSET_S2C_TAIL + 8].copy_from_slice(&s2c_tail.to_le_bytes());
        img[OFFSET_S2C_CLOSED..OFFSET_S2C_CLOSED + 8].copy_from_slice(&1u64.to_le_bytes());

        let decoded = decode_ring_from_bytes(&img).unwrap();
        assert_eq!(decoded.c2s.frames, vec![b"ping-wrap".to_vec()]);
        assert!(!decoded.c2s.closed);
        assert_eq!(decoded.s2c.frames, vec![b"pong".to_vec()]);
        assert!(decoded.s2c.closed);

        // Nonzero reserved padding rejected.
        img[OFFSET_RESERVED_START + 10] = 0x55;
        assert!(matches!(
            decode_ring_from_bytes(&img),
            Err(ShmError::Protocol(_))
        ));
    }
}
