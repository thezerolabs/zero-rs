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
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering, fence};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Maximum bytes drained per [`ShmWake::drain`] call on pipe-backed wakeups,
/// preventing a hostile writer from pinning the reader thread indefinitely.
pub const MAX_PIPE_DRAIN: usize = 64 * 1024;

/// Magic prefix identifying a version-1 shared-memory Unix-socket handshake.
pub const HANDSHAKE_MAGIC: [u8; 8] = *b"ZRSHMHS1";

/// Shared-memory Unix-socket handshake wire version.
pub const HANDSHAKE_VERSION: u32 = 1;

/// Exact byte length of the client handshake request message.
pub const HANDSHAKE_REQ_LEN: usize = 16;

/// Exact byte length of the server handshake response message.
pub const HANDSHAKE_RESP_LEN: usize = 24;

/// Maximum number of descriptors transferred in one handshake response
/// (`map_fd` plus two directional wake descriptors).
const MAX_HANDSHAKE_FDS: usize = 3;

/// Handshake response status byte indicating acceptance.
const STATUS_OK: u8 = 0;

/// Wire encoding for no wake descriptors (busy-poll mode).
const WAKE_WIRE_NONE: u8 = 0;

/// Wire encoding for a Linux directional `eventfd` pair (`[map, c2s, s2c]`).
const WAKE_WIRE_EVENTFD: u8 = 1;

/// Wire encoding for a unidirectional split pipe pair
/// (`[map, c2s_write, s2c_read]`).
const WAKE_WIRE_PIPE: u8 = 2;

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

/// Pure single-snapshot oracle that decodes every complete frame from a byte
/// slice using the same index, `closed`-flag, and frame-length validators as
/// live reads.
///
/// Unlike [`ShmReceiver::try_read`], this operates on a static caller-owned
/// slice and does not exercise cross-read `head`/`tail`/`closed` monotonicity
/// checks or `RawMap::read_ring_wrap`.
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
    if !(FRAME_HEADER_LEN..=MAX_RING_CAP).contains(&cap) || !cap.is_power_of_two() {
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

/// Backing allocation kind for [`RawMap`].
enum MapBacking {
    Mmap,
    Heap(std::alloc::Layout),
}

/// Owned `MAP_SHARED` or page-aligned heap memory region, released automatically on drop.
struct RawMap {
    base: NonNull<u8>,
    len: usize,
    backing: MapBacking,
}

// SAFETY: `RawMap` owns a valid `MAP_SHARED` or heap region `[base, base + len)`
// until the final `Arc<RawMap>` drops. It never exposes `&[u8]` or `&mut [u8]`
// into the backing memory; every access performs bounds-checked atomic operations.
unsafe impl Send for RawMap {}
// SAFETY: same invariant as `Send` above.
unsafe impl Sync for RawMap {}

impl RawMap {
    fn new_heap(len: usize) -> io::Result<RawMap> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot allocate zero-byte shm buffer",
            ));
        }
        let layout = std::alloc::Layout::from_size_align(len, HEADER_SIZE)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shm heap layout"))?;
        // SAFETY: `len >= 1` and `HEADER_SIZE` (4096) is a non-zero power of two.
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let base = NonNull::new(raw).unwrap_or_else(|| std::alloc::handle_alloc_error(layout));
        Ok(RawMap {
            base,
            len,
            backing: MapBacking::Heap(layout),
        })
    }

    fn map_fd(fd: BorrowedFd<'_>, len: usize) -> io::Result<RawMap> {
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
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let base =
            NonNull::new(ptr.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))?;
        Ok(RawMap {
            base,
            len,
            backing: MapBacking::Mmap,
        })
    }

    /// Loads an 8-byte aligned atomic word at `offset`.
    ///
    /// # Safety
    /// `offset` must be a multiple of 8 and satisfy `offset + 8 <= self.len`.
    #[inline]
    unsafe fn load_u64(&self, offset: usize, order: Ordering) -> u64 {
        debug_assert!(offset.is_multiple_of(8) && offset + 8 <= self.len);
        // SAFETY: `self.base` is page-aligned (`>= 4096`); caller guarantees
        // `offset` is 8-byte aligned and `offset + 8 <= self.len`.
        unsafe {
            let slot = self.base.as_ptr().add(offset).cast::<u64>();
            AtomicU64::from_ptr(slot).load(order)
        }
    }

    /// Stores an 8-byte aligned atomic word at `offset`.
    ///
    /// # Safety
    /// `offset` must be a multiple of 8 and satisfy `offset + 8 <= self.len`.
    #[inline]
    unsafe fn store_u64(&self, offset: usize, val: u64, order: Ordering) {
        debug_assert!(offset.is_multiple_of(8) && offset + 8 <= self.len);
        // SAFETY: same alignment, bounds, and lifetime guarantee as `load_u64`.
        unsafe {
            let slot = self.base.as_ptr().add(offset).cast::<u64>();
            AtomicU64::from_ptr(slot).store(val, order);
        }
    }

    /// Copies `dst.len()` bytes starting at `offset` into process-owned memory
    /// using per-byte relaxed atomic loads (zero `&[u8]` into mapped memory).
    ///
    /// # Safety
    /// Caller must guarantee `offset + dst.len() <= self.len`.
    unsafe fn read_bytes(&self, offset: usize, dst: &mut [u8]) {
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
    ///
    /// # Safety
    /// Caller must guarantee `offset + src.len() <= self.len`.
    unsafe fn write_bytes(&self, offset: usize, src: &[u8]) {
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

    /// Copies `dst.len()` bytes out of a power-of-two ring starting at `pos`.
    ///
    /// # Safety
    /// `cap` must be a power of two, `dst.len() <= cap`, and
    /// `data_offset + cap <= self.len`.
    unsafe fn read_ring_wrap(&self, data_offset: usize, cap: usize, pos: u64, dst: &mut [u8]) {
        debug_assert!(cap.is_power_of_two() && dst.len() <= cap && data_offset + cap <= self.len);
        let mask = (cap - 1) as u64;
        let start = (pos & mask) as usize;
        let first = dst.len().min(cap - start);
        // SAFETY: `start + first <= cap` and `data_offset + cap <= self.len`.
        unsafe { self.read_bytes(data_offset + start, &mut dst[..first]) };
        let second = dst.len() - first;
        if second > 0 {
            // SAFETY: `second <= start < cap` and `data_offset + cap <= self.len`.
            unsafe { self.read_bytes(data_offset, &mut dst[first..]) };
        }
    }

    /// Copies `src` into a power-of-two ring starting at `pos`.
    ///
    /// # Safety
    /// `cap` must be a power of two, `src.len() <= cap`, and
    /// `data_offset + cap <= self.len`.
    unsafe fn write_ring_wrap(&self, data_offset: usize, cap: usize, pos: u64, src: &[u8]) {
        debug_assert!(cap.is_power_of_two() && src.len() <= cap && data_offset + cap <= self.len);
        let mask = (cap - 1) as u64;
        let start = (pos & mask) as usize;
        let first = src.len().min(cap - start);
        // SAFETY: `start + first <= cap` and `data_offset + cap <= self.len`.
        unsafe { self.write_bytes(data_offset + start, &src[..first]) };
        let second = src.len() - first;
        if second > 0 {
            // SAFETY: `second <= start < cap` and `data_offset + cap <= self.len`.
            unsafe { self.write_bytes(data_offset, &src[first..]) };
        }
    }
}

impl Drop for RawMap {
    fn drop(&mut self) {
        match self.backing {
            MapBacking::Mmap => {
                // SAFETY: `self.base` and `self.len` were returned together by `mmap`
                // and no references into the mapping can outlive `self`.
                let _ = unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
            }
            MapBacking::Heap(layout) => {
                // SAFETY: `self.base` was returned by `alloc_zeroed(layout)` and
                // no references into the heap buffer can outlive `self`.
                unsafe { std::alloc::dealloc(self.base.as_ptr(), layout) };
            }
        }
    }
}

/// Heap-backed shared-memory handle for Miri and fuzz tests that drive the
/// live [`ShmSender`] and [`ShmReceiver`] paths without `mmap` or syscalls.
#[doc(hidden)]
pub struct HeapShm {
    map: Arc<RawMap>,
    cap: usize,
    max_frame: usize,
}

impl HeapShm {
    /// Creates a zero-initialized heap-backed mapping and a connected
    /// `(sender, receiver)` pair over the `c2s` ring starting at index `0`.
    ///
    /// Accepts any power-of-two `cap` in `16..=MAX_RING_CAP` and `max_frame` in
    /// `1..=cap - FRAME_HEADER_LEN`.
    #[doc(hidden)]
    pub fn pair(
        cap: usize,
        max_frame: usize,
    ) -> Result<(HeapShm, ShmSender, ShmReceiver), ShmError> {
        HeapShm::pair_at(cap, max_frame, 0)
    }

    /// Creates a heap-backed mapping and connected `(sender, receiver)` pair
    /// over the `c2s` ring starting at `initial_index`.
    #[doc(hidden)]
    pub fn pair_at(
        cap: usize,
        max_frame: usize,
        initial_index: u64,
    ) -> Result<(HeapShm, ShmSender, ShmReceiver), ShmError> {
        if !(16..=MAX_RING_CAP).contains(&cap) || !cap.is_power_of_two() {
            return Err(ShmError::Protocol("heap ring capacity out of bounds"));
        }
        let ceiling = cap.saturating_sub(FRAME_HEADER_LEN);
        if max_frame == 0 || max_frame > ceiling || u32::try_from(max_frame).is_err() {
            return Err(ShmError::Protocol("invalid max_frame"));
        }
        let total = cap
            .checked_mul(2)
            .and_then(|n| n.checked_add(HEADER_SIZE))
            .ok_or(ShmError::Protocol("mapping size overflow"))?;
        let map = Arc::new(RawMap::new_heap(total)?);
        let mut meta = [0u8; META_SIZE];
        meta[0..8].copy_from_slice(&MAGIC);
        meta[8..12].copy_from_slice(&VERSION.to_le_bytes());
        meta[12..16].copy_from_slice(&0u32.to_le_bytes());
        meta[16..24].copy_from_slice(&(cap as u64).to_le_bytes());
        meta[24..32].copy_from_slice(&(max_frame as u64).to_le_bytes());
        // SAFETY: `total >= HEADER_SIZE > META_SIZE`, and all header index
        // offsets are 64-byte-aligned constants inside `HEADER_SIZE`.
        unsafe {
            map.write_bytes(0, &meta);
            map.store_u64(OFFSET_C2S_TAIL, initial_index, Ordering::Relaxed);
            map.store_u64(OFFSET_C2S_HEAD, initial_index, Ordering::Relaxed);
            map.store_u64(OFFSET_C2S_CLOSED, 0, Ordering::Relaxed);
            map.store_u64(OFFSET_S2C_TAIL, 0, Ordering::Relaxed);
            map.store_u64(OFFSET_S2C_HEAD, 0, Ordering::Relaxed);
            map.store_u64(OFFSET_S2C_CLOSED, 0, Ordering::Relaxed);
        }
        let layout = RingLayout::c2s(cap, max_frame);
        let tx = ShmSender {
            map: Arc::clone(&map),
            layout,
            local_tail: initial_index,
            last_seen_head: initial_index,
            closed_local: false,
            faulted: false,
        };
        let rx = ShmReceiver {
            map: Arc::clone(&map),
            layout,
            local_head: initial_index,
            last_seen_tail: initial_index,
            closed_seen: false,
            faulted: false,
        };
        Ok((
            HeapShm {
                map,
                cap,
                max_frame,
            },
            tx,
            rx,
        ))
    }

    /// Creates a fresh [`ShmReceiver`] over the `c2s` ring initialized with
    /// `local_head = head` and `last_seen_tail = head` for raw-poked fuzzing.
    #[doc(hidden)]
    pub fn receiver_at(&self, head: u64) -> ShmReceiver {
        ShmReceiver {
            map: Arc::clone(&self.map),
            layout: RingLayout::c2s(self.cap, self.max_frame),
            local_head: head,
            last_seen_tail: head,
            closed_seen: false,
            faulted: false,
        }
    }

    /// Total byte length of the backing buffer (`HEADER_SIZE + 2 * cap`).
    #[doc(hidden)]
    pub fn len(&self) -> usize {
        self.map.len
    }

    /// Returns `true` if the backing buffer is empty (always `false`).
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.map.len == 0
    }

    /// Configured ring capacity in bytes.
    #[doc(hidden)]
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Configured maximum payload size in bytes.
    #[doc(hidden)]
    pub fn max_frame(&self) -> usize {
        self.max_frame
    }

    /// Byte offset of the `c2s` consumer `head` word.
    #[doc(hidden)]
    pub fn head_offset(&self) -> usize {
        OFFSET_C2S_HEAD
    }

    /// Byte offset of the `c2s` producer `tail` word.
    #[doc(hidden)]
    pub fn tail_offset(&self) -> usize {
        OFFSET_C2S_TAIL
    }

    /// Byte offset of the `c2s` `closed` word.
    #[doc(hidden)]
    pub fn closed_offset(&self) -> usize {
        OFFSET_C2S_CLOSED
    }

    /// Byte offset of the `c2s` ring data region.
    #[doc(hidden)]
    pub fn ring_offset(&self) -> usize {
        HEADER_SIZE
    }

    /// Reads one byte at `offset` via relaxed atomic load.
    #[doc(hidden)]
    pub fn peek(&self, offset: usize) -> u8 {
        assert!(offset < self.map.len, "peek offset out of bounds");
        let mut byte = [0u8; 1];
        // SAFETY: asserted `offset < self.map.len`.
        unsafe { self.map.read_bytes(offset, &mut byte) };
        byte[0]
    }

    /// Writes one byte at `offset` via relaxed atomic store.
    #[doc(hidden)]
    pub fn poke(&self, offset: usize, value: u8) {
        assert!(offset < self.map.len, "poke offset out of bounds");
        // SAFETY: asserted `offset < self.map.len`.
        unsafe { self.map.write_bytes(offset, &[value]) };
    }

    /// Writes `bytes` starting at `offset` via per-byte relaxed atomic stores.
    #[doc(hidden)]
    pub fn poke_slice(&self, offset: usize, bytes: &[u8]) {
        assert!(
            offset
                .checked_add(bytes.len())
                .is_some_and(|end| end <= self.map.len),
            "poke_slice range out of bounds"
        );
        // SAFETY: asserted `offset + bytes.len() <= self.map.len`.
        unsafe { self.map.write_bytes(offset, bytes) };
    }

    /// Reads an 8-byte-aligned `u64` at `offset` via acquire atomic load.
    #[doc(hidden)]
    pub fn peek_u64(&self, offset: usize) -> u64 {
        assert!(
            offset.is_multiple_of(8)
                && offset.checked_add(8).is_some_and(|end| end <= self.map.len),
            "peek_u64 offset invalid or out of bounds"
        );
        // SAFETY: asserted 8-byte alignment and bounds.
        unsafe { self.map.load_u64(offset, Ordering::Acquire) }
    }

    /// Writes an 8-byte-aligned `u64` at `offset` via release atomic store.
    #[doc(hidden)]
    pub fn poke_u64(&self, offset: usize, value: u64) {
        assert!(
            offset.is_multiple_of(8)
                && offset.checked_add(8).is_some_and(|end| end <= self.map.len),
            "poke_u64 offset invalid or out of bounds"
        );
        // SAFETY: asserted 8-byte alignment and bounds.
        unsafe { self.map.store_u64(offset, value, Ordering::Release) };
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
///
/// Dropping a `ShmSender` does **not** automatically mark the ring closed;
/// callers that want the peer to observe [`ReadStatus::Closed`] must invoke
/// [`ShmSender::close`] explicitly (followed by [`ShmWake::notify`] when using
/// a wakeup handle).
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
        // SAFETY: `closed_offset`, `tail_offset`, and `head_offset` are constant
        // 64-byte-aligned header slots strictly inside `HEADER_SIZE <= map.len`.
        let closed_raw = unsafe {
            self.map
                .load_u64(self.layout.closed_offset, Ordering::Acquire)
        };
        match closed_raw {
            0 => {}
            1 => return Err(self.fail("peer modified producer closed flag")),
            _ => return Err(self.fail("invalid closed flag")),
        }
        // SAFETY: `tail_offset` is a 64-byte-aligned header slot inside `map.len`.
        let shm_tail = unsafe {
            self.map
                .load_u64(self.layout.tail_offset, Ordering::Relaxed)
        };
        if shm_tail != self.local_tail {
            return Err(self.fail("peer modified producer tail index"));
        }
        // SAFETY: `head_offset` is a 64-byte-aligned header slot inside `map.len`.
        let peer_head = unsafe {
            self.map
                .load_u64(self.layout.head_offset, Ordering::Acquire)
        };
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
        // SAFETY: `layout.cap` is validated power of two with
        // `data_offset + cap <= map.len`, and `hdr.len() == 4 <= cap`.
        unsafe {
            self.map.write_ring_wrap(
                self.layout.data_offset,
                self.layout.cap,
                self.local_tail,
                &hdr,
            );
        }
        if !payload.is_empty() {
            // SAFETY: `payload.len() <= max_frame < cap` and `data_offset + cap <= map.len`.
            unsafe {
                self.map.write_ring_wrap(
                    self.layout.data_offset,
                    self.layout.cap,
                    self.local_tail + FRAME_HEADER_LEN as u64,
                    payload,
                );
            }
        }
        self.local_tail = new_tail;
        // SAFETY: `tail_offset` is a 64-byte-aligned header slot inside `map.len`.
        unsafe {
            self.map
                .store_u64(self.layout.tail_offset, new_tail, Ordering::Release);
        }
        Ok(true)
    }

    /// Marks this directional ring closed so the peer observes
    /// [`ReadStatus::Closed`] once it drains all previously written frames.
    ///
    /// Not called automatically by `Drop`. When using [`ShmWake`], call
    /// [`ShmWake::notify`] *after* `close()`.
    pub fn close(&mut self) {
        if !self.closed_local {
            self.closed_local = true;
            // SAFETY: `closed_offset` is a 64-byte-aligned header slot inside `map.len`.
            unsafe {
                self.map
                    .store_u64(self.layout.closed_offset, 1, Ordering::Release);
            }
        }
    }
}

/// Single-consumer read half of one shared-memory ring.
pub struct ShmReceiver {
    map: Arc<RawMap>,
    layout: RingLayout,
    local_head: u64,
    last_seen_tail: u64,
    closed_seen: bool,
    faulted: bool,
}

impl fmt::Debug for ShmReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmReceiver")
            .field("cap", &self.layout.cap)
            .field("max_frame", &self.layout.max_frame)
            .field("local_head", &self.local_head)
            .field("last_seen_tail", &self.last_seen_tail)
            .field("closed_seen", &self.closed_seen)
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
    /// or returning them; `out` is cleared before writing. Loads `closed`
    /// (`Acquire`) *before* `tail` (`Acquire`) to pair with the producer's
    /// `tail` (`Release`) then `closed` (`Release`) ordering so the final frame
    /// before a graceful close is never lost. Any peer lie (backwards `tail`,
    /// `tail - head > cap`, tampered `head`, bad or reverted `closed`, `tail`
    /// advancing after `closed == 1`, truncated frame header,
    /// `frame_len > max_frame`, or `frame_len` past unread bytes) latches the
    /// receiver faulted and returns [`ShmError::Protocol`].
    pub fn try_read(&mut self, out: &mut Vec<u8>) -> Result<ReadStatus, ShmError> {
        out.clear();
        if self.faulted {
            return Err(ShmError::Protocol("link already faulted"));
        }
        // SAFETY: `head_offset` is a 64-byte-aligned header slot inside `map.len`.
        let shm_head = unsafe {
            self.map
                .load_u64(self.layout.head_offset, Ordering::Relaxed)
        };
        if shm_head != self.local_head {
            return Err(self.fail("peer modified consumer head index"));
        }
        // Load `closed` BEFORE `tail` (both Acquire): if we observe `closed == 1`,
        // it synchronizes-with the producer's `closed.store(1, Release)`, so the
        // subsequent `tail` load is guaranteed to observe every frame published
        // prior to `close()`.
        // SAFETY: `closed_offset` is a 64-byte-aligned header slot inside `map.len`.
        let closed_raw = unsafe {
            self.map
                .load_u64(self.layout.closed_offset, Ordering::Acquire)
        };
        // SAFETY: `tail_offset` is a 64-byte-aligned header slot inside `map.len`.
        let peer_tail = unsafe {
            self.map
                .load_u64(self.layout.tail_offset, Ordering::Acquire)
        };
        let (avail, is_closed) =
            validate_ring_indices(self.local_head, peer_tail, closed_raw, self.layout.cap)
                .inspect_err(|_| self.faulted = true)?;
        if peer_tail < self.last_seen_tail {
            return Err(self.fail("peer moved producer tail backwards"));
        }
        if self.closed_seen {
            if !is_closed {
                return Err(self.fail("peer cleared closed flag"));
            }
            if peer_tail != self.last_seen_tail {
                return Err(self.fail("peer advanced tail after close"));
            }
        }
        self.last_seen_tail = peer_tail;
        if is_closed {
            self.closed_seen = true;
        }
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
        // SAFETY: `layout.cap` is validated power of two with
        // `data_offset + cap <= map.len`, and `hdr.len() == 4 <= cap`.
        unsafe {
            self.map.read_ring_wrap(
                self.layout.data_offset,
                self.layout.cap,
                self.local_head,
                &mut hdr,
            );
        }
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
            // SAFETY: `len <= max_frame < cap` and `data_offset + cap <= map.len`.
            unsafe {
                self.map
                    .read_ring_wrap(self.layout.data_offset, self.layout.cap, payload_pos, out);
            }
        }
        self.local_head = new_head;
        // SAFETY: `head_offset` is a 64-byte-aligned header slot inside `map.len`.
        unsafe {
            self.map
                .store_u64(self.layout.head_offset, new_head, Ordering::Release);
        }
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
    /// Creates a new server-side owner-only (`0600`) mapping backed by a
    /// pre-allocated, size-sealed `memfd` on Linux (`F_SEAL_SHRINK |
    /// F_SEAL_GROW | F_SEAL_SEAL`, never silently falling back to an unsealed
    /// file), or an immediately unlinked temp file on non-Linux platforms.
    ///
    /// Whoever holds the descriptor of an unsealed file can truncate it,
    /// after which the creator's next access past the new end raises
    /// `SIGBUS`. The handshake servers therefore hand such a mapping only to
    /// peers of their own user ([`ShmRawServerConfig::check_peer_uid`]).
    ///
    /// Callers on Linux that explicitly want an unsealed directory-backed file
    /// must call [`ShmMapping::create_in`] together with
    /// [`ShmMapping::attach_unsealed`].
    ///
    /// Returns the server's [`ShmMapping`] alongside the [`OwnedFd`] to hand to
    /// the client over a Unix socket (`SCM_RIGHTS`). The caller must transfer
    /// `fd` through a synchronizing handoff (such as `send_fds`/`recv_fds`) so
    /// header initialization happens-before the peer's `attach`.
    pub fn create(config: ShmConfig) -> Result<(ShmMapping, OwnedFd), ShmError> {
        #[cfg(target_os = "linux")]
        {
            let total = config.validate()?;
            let fd = create_sealed_memfd(total)?;
            init_server_mapping(fd, config, total)
        }
        // `create_in` validates the configuration itself.
        #[cfg(not(target_os = "linux"))]
        {
            ShmMapping::create_in(&std::env::temp_dir(), config)
        }
    }

    /// Creates a new server-side owner-only (`0600`) mapping backed by an
    /// immediately unlinked regular file inside `dir`.
    ///
    /// Regular files cannot carry `memfd` size seals (`F_SEAL_SHRINK`); peers
    /// attaching to a descriptor from `create_in` on Linux must opt in via
    /// [`ShmMapping::attach_unsealed`] and trust the peer not to truncate it.
    pub fn create_in(dir: &Path, config: ShmConfig) -> Result<(ShmMapping, OwnedFd), ShmError> {
        let total = config.validate()?;
        let file = create_unlinked_file(dir, total)?;
        let fd = OwnedFd::from(file);
        init_server_mapping(fd, config, total)
    }

    /// Attaches to an existing shared-memory mapping descriptor received from a
    /// peer.
    ///
    /// On Linux, verifies `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` via
    /// `F_GET_SEALS` **strictly before** `fstat` so a hostile peer cannot
    /// truncate the backing file and trigger `SIGBUS`. Also checks regular-file
    /// type, strict owner-only non-executable permissions (`mode & 0o7177 == 0`),
    /// file size bounds, header validity, reserved zero padding, and initial
    /// ring indices.
    ///
    /// Callers accepting descriptors across security boundaries should also
    /// verify [`ShmMapping::owner_uid`] matches the expected peer UID from
    /// [`peer_credentials`]. Assumes the descriptor was transferred via a
    /// synchronizing handoff (such as `SCM_RIGHTS`) after header creation.
    pub fn attach(fd: BorrowedFd<'_>, role: Role) -> Result<ShmMapping, ShmError> {
        attach_inner(fd, role, true)
    }

    /// Attaches to an existing shared-memory mapping descriptor **without**
    /// requiring Linux `memfd` size seals (`F_SEAL_SHRINK | F_SEAL_GROW |
    /// F_SEAL_SEAL`).
    ///
    /// Use only for mappings created with [`ShmMapping::create_in`] (or on
    /// non-Linux platforms without `memfd` sealing) where the peer is trusted
    /// not to truncate the backing file (truncating a `MAP_SHARED` file can
    /// raise `SIGBUS`). All permission (`mode & 0o7177 == 0`), size, header,
    /// and index checks still apply; verify [`ShmMapping::owner_uid`] against
    /// [`peer_credentials`] as with [`ShmMapping::attach`].
    pub fn attach_unsealed(fd: BorrowedFd<'_>, role: Role) -> Result<ShmMapping, ShmError> {
        attach_inner(fd, role, false)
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
    ///
    /// Callers receiving a mapping from another process should check this value
    /// against the UID returned by [`peer_credentials`] (or the expected server
    /// UID) before reading or writing frames.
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

fn attach_inner(
    fd: BorrowedFd<'_>,
    role: Role,
    require_seals: bool,
) -> Result<ShmMapping, ShmError> {
    #[cfg(target_os = "linux")]
    if require_seals {
        verify_size_seals(fd)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = require_seals;

    let stat = fstat_fd(fd)?;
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
    if (mode & 0o7177) != 0 {
        return Err(ShmError::Permissions(
            "mapping file must be owner-only and non-executable without special bits",
        ));
    }
    if stat.st_size < HEADER_SIZE as libc::off_t {
        return Err(ShmError::Protocol("mapping file shorter than header"));
    }
    let max_total =
        mapping_size(MAX_RING_CAP).ok_or(ShmError::Protocol("mapping size overflow"))?;
    let file_size =
        usize::try_from(stat.st_size).map_err(|_| ShmError::Protocol("mapping size overflow"))?;
    if file_size > max_total {
        return Err(ShmError::Protocol("mapping file exceeds maximum size"));
    }

    let map = Arc::new(RawMap::map_fd(fd, file_size)?);
    // Ordering contract: external fd handoff (e.g. `SCM_RIGHTS` send/recv)
    // provides the happens-before edge from `init_server_mapping` to `attach`;
    // this acquire fence adds local hardware/compiler ordering before header loads.
    fence(Ordering::Acquire);

    let mut meta = [0u8; META_SIZE];
    // SAFETY: `file_size >= HEADER_SIZE > META_SIZE`.
    unsafe { map.read_bytes(0, &mut meta) };
    let header = parse_header(&meta)?;
    let expected = mapping_size(header.cap).ok_or(ShmError::Protocol("mapping size overflow"))?;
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
        // SAFETY: `off + chunk <= HEADER_SIZE <= file_size`.
        unsafe { map.read_bytes(off, &mut pad[..chunk]) };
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

    // SAFETY: all ring layout offsets are 64-byte-aligned constants inside `HEADER_SIZE`.
    let (tx_closed, tx_tail, tx_head, rx_closed, rx_tail, rx_head) = unsafe {
        (
            map.load_u64(tx_layout.closed_offset, Ordering::Acquire),
            map.load_u64(tx_layout.tail_offset, Ordering::Acquire),
            map.load_u64(tx_layout.head_offset, Ordering::Acquire),
            map.load_u64(rx_layout.closed_offset, Ordering::Acquire),
            map.load_u64(rx_layout.tail_offset, Ordering::Acquire),
            map.load_u64(rx_layout.head_offset, Ordering::Acquire),
        )
    };
    let (_, tx_is_closed) = validate_ring_indices(tx_head, tx_tail, tx_closed, header.cap)?;
    let (_, rx_is_closed) = validate_ring_indices(rx_head, rx_tail, rx_closed, header.cap)?;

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
            last_seen_tail: rx_tail,
            closed_seen: rx_is_closed,
            faulted: false,
        },
    })
}

fn init_server_mapping(
    fd: OwnedFd,
    config: ShmConfig,
    total: usize,
) -> Result<(ShmMapping, OwnedFd), ShmError> {
    let stat = fstat_fd(fd.as_fd())?;
    let meta = encode_header(config.ring_cap, config.max_frame)?;
    let map = Arc::new(RawMap::map_fd(fd.as_fd(), total)?);
    // SAFETY: `total >= HEADER_SIZE > META_SIZE` and every index offset is a
    // 64-byte-aligned constant inside `HEADER_SIZE`.
    unsafe {
        map.write_bytes(0, &meta);
        map.store_u64(OFFSET_C2S_TAIL, 0, Ordering::Relaxed);
        map.store_u64(OFFSET_C2S_HEAD, 0, Ordering::Relaxed);
        map.store_u64(OFFSET_C2S_CLOSED, 0, Ordering::Relaxed);
        map.store_u64(OFFSET_S2C_TAIL, 0, Ordering::Relaxed);
        map.store_u64(OFFSET_S2C_HEAD, 0, Ordering::Relaxed);
        map.store_u64(OFFSET_S2C_CLOSED, 0, Ordering::Relaxed);
    }
    // External fd handoff (e.g. `SCM_RIGHTS` send/recv) establishes the
    // cross-process happens-before edge; this release fence orders header
    // stores before returning `fd` to the caller.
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
            last_seen_tail: 0,
            closed_seen: false,
            faulted: false,
        },
    };
    Ok((mapping, fd))
}

#[cfg(target_os = "linux")]
fn verify_size_seals(fd: BorrowedFd<'_>) -> Result<(), ShmError> {
    // SAFETY: `F_GET_SEALS` queries immutable kernel inode seals on an open fd.
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EINVAL | libc::EBADF | libc::EOPNOTSUPP) => Err(ShmError::Permissions(
                "mapping fd lacks required memfd seals",
            )),
            _ => Err(ShmError::Io(err)),
        };
    }
    let required = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if (seals & required) != required {
        return Err(ShmError::Permissions(
            "mapping fd missing F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn preallocate_fd(fd: BorrowedFd<'_>, size: libc::off_t) -> io::Result<()> {
    loop {
        // SAFETY: `fd` is an open writable regular file descriptor; mode `0`
        // pre-allocates backing storage for `[0, size)` to surface `ENOSPC` at
        // creation time rather than via `SIGBUS` on a later page fault.
        let rc = unsafe { libc::fallocate(fd.as_raw_fd(), 0, 0, size) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EOPNOTSUPP | libc::ENOSYS) => return Ok(()),
            _ => return Err(err),
        }
    }
}

#[cfg(target_os = "linux")]
fn create_sealed_memfd(total: usize) -> io::Result<OwnedFd> {
    let name = c"zr-shm";
    // SAFETY: `name` is a static NUL-terminated C string; `memfd_create`
    // returns a fresh unshared descriptor with `CLOEXEC` and sealing enabled.
    let raw =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly created descriptor owned exclusively here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let size = libc::off_t::try_from(total)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mapping size overflow"))?;
    // SAFETY: `fd` is open and writable; `ftruncate` zero-extends it to `size`.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    preallocate_fd(fd.as_fd(), size)?;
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
    Ok(fd)
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn create_unlinked_file(dir: &Path, total: usize) -> io::Result<File> {
    let pid = u64::from(std::process::id());
    let stack_salt = (&raw const pid).addr() as u64;
    for attempt in 0u64..32 {
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let lo = splitmix64(nanos ^ stack_salt.rotate_left(17) ^ seq.wrapping_mul(0x517c_c1b7));
        let hi = splitmix64(lo ^ pid.rotate_left(32) ^ attempt);
        let path = dir.join(format!("zr-shm-{hi:016x}{lo:016x}.tmp"));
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
                #[cfg(target_os = "linux")]
                {
                    let size = libc::off_t::try_from(total).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "mapping size overflow")
                    })?;
                    preallocate_fd(file.as_fd(), size)?;
                }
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

fn fstat_fd(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct where all-zero is valid prior to `fstat`.
    let mut stat: libc::stat = unsafe { zeroed() };
    // SAFETY: `stat` lives across the call and `fstat` writes to it on success.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut stat) } != 0 {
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
        if cred.uid == u32::MAX || cred.gid == u32::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unmapped peer credentials",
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
    // Probe at least one descriptor slot even when `max_fds == 0`: BSD/macOS
    // silently drops ancillary `SCM_RIGHTS` messages without setting
    // `MSG_CTRUNC` when `msg_control` is null, whereas a non-empty buffer
    // delivers any unexpected descriptor so we can close it and reject the
    // peer below.
    let probe_fds = max_fds.max(1);
    let cap_bytes = u32::try_from(probe_fds * size_of::<RawFd>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "max_fds overflow"))?;
    // SAFETY: pure size arithmetic.
    let space = unsafe { libc::CMSG_SPACE(cap_bytes) } as usize;
    if space > CMSG_BUF_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control message buffer too small for max_fds",
        ));
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let n = loop {
        msg.msg_flags = 0;
        msg.msg_control = (&raw mut cmsg_buf.bytes).cast();
        #[allow(
            clippy::unnecessary_cast,
            reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
        )]
        {
            msg.msg_controllen = space as _;
        }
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
    let mut first_err: Option<io::Error> = None;
    let record_err = |slot: &mut Option<io::Error>, why: &'static str| {
        if slot.is_none() {
            *slot = Some(io::Error::new(io::ErrorKind::InvalidData, why));
        }
    };

    #[allow(
        clippy::unnecessary_cast,
        reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
    )]
    let raw_ctrl_len = msg.msg_controllen as usize;
    let ctrl_len = if raw_ctrl_len > space {
        record_err(&mut first_err, "returned control length exceeds buffer");
        #[allow(
            clippy::unnecessary_cast,
            reason = "msg_controllen is usize on glibc and socklen_t on macOS/musl"
        )]
        {
            msg.msg_controllen = space as _;
        }
        space
    } else {
        raw_ctrl_len
    };
    if !msg.msg_control.is_null() && ctrl_len > 0 {
        let ctrl_start = (&raw const cmsg_buf.bytes) as usize;
        let ctrl_end = ctrl_start + ctrl_len;
        // SAFETY: pure size arithmetic.
        let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
        // SAFETY: `msg` was just populated by the kernel pointing into `cmsg_buf`.
        // Every non-negative descriptor across all `SCM_RIGHTS` control headers
        // is wrapped into `OwnedFd` *before* returning any error or running
        // non-Linux `fcntl(FD_CLOEXEC)`, so `Drop` closes every fd with zero leaks.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                let cmsg_addr = cmsg as usize;
                let Some(cmsg_hdr_end) = cmsg_addr.checked_add(size_of::<libc::cmsghdr>()) else {
                    record_err(&mut first_err, "control header address overflow");
                    break;
                };
                if cmsg_addr < ctrl_start || cmsg_hdr_end > ctrl_end {
                    record_err(&mut first_err, "control header out of buffer bounds");
                    break;
                }
                #[allow(
                    clippy::unnecessary_cast,
                    reason = "cmsg_len is usize on glibc and socklen_t on macOS/musl"
                )]
                let clen = (*cmsg).cmsg_len as usize;
                // Guard against macOS `CMSG_NXTHDR` looping forever on zero/short `cmsg_len`.
                if clen < size_of::<libc::cmsghdr>() {
                    record_err(&mut first_err, "control header shorter than cmsghdr");
                    break;
                }
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    if clen < hdr_len {
                        record_err(&mut first_err, "short SCM_RIGHTS control header");
                    } else {
                        let payload_bytes = clen - hdr_len;
                        if !payload_bytes.is_multiple_of(size_of::<RawFd>()) {
                            record_err(&mut first_err, "misaligned SCM_RIGHTS payload");
                        }
                        let data_ptr = libc::CMSG_DATA(cmsg);
                        let data_start = data_ptr as usize;
                        match data_start.checked_add(payload_bytes) {
                            Some(data_end) if data_start >= ctrl_start && data_end <= ctrl_end => {
                                let count = payload_bytes / size_of::<RawFd>();
                                for i in 0..count {
                                    let raw = ptr::read_unaligned(
                                        data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>(),
                                    );
                                    if raw < 0 {
                                        record_err(
                                            &mut first_err,
                                            "negative descriptor in SCM_RIGHTS",
                                        );
                                        continue;
                                    }
                                    received.push(OwnedFd::from_raw_fd(raw));
                                }
                            }
                            _ => {
                                record_err(
                                    &mut first_err,
                                    "SCM_RIGHTS payload out of control buffer bounds",
                                );
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg.cast_const());
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    for owned in &received {
        if let Err(err) = set_cloexec(owned.as_raw_fd())
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }

    if let Some(err) = first_err {
        return Err(err);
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

/// Internal representation of a [`ShmWake`] handle.
enum WakeKind {
    #[cfg(target_os = "linux")]
    EventFd(OwnedFd),
    Pipe {
        read_fd: OwnedFd,
        write_fd: OwnedFd,
    },
}

/// Optional non-blocking cross-process wakeup handle for one directional
/// shared-memory ring (use one handle per direction; omit in busy-poll latency
/// mode).
///
/// # Ordering contract
///
/// The producer must complete [`ShmSender::try_write`] or [`ShmSender::close`]
/// (`Release`) **before** calling [`ShmWake::notify`]. The consumer must always
/// re-check [`ShmReceiver::try_read`] after [`ShmWake::wait`] returns and treat
/// wakeups as hints that may coalesce or fire spuriously.
///
/// # Shared open file description note (`O_NONBLOCK`)
///
/// On Linux, [`ShmWake::new`] uses a single `eventfd` (`EFD_NONBLOCK |
/// EFD_CLOEXEC`). Passing an `eventfd` (or both ends of a pipe) over
/// `SCM_RIGHTS` shares the underlying kernel open file description
/// (`struct file`), so an untrusted peer could clear `O_NONBLOCK` via
/// `fcntl(F_SETFL, 0)`. Against untrusted peers, use unidirectional split
/// pipes created via [`ShmWake::pipe_pair`] and wrapped with
/// [`ShmWake::from_pipe`] (supported on both Linux and non-Linux Unix), where
/// each side holds only its own read and write pipe ends (distinct kernel open
/// file descriptions).
///
/// On macOS, pipe write ends have `F_SETNOSIGPIPE` enabled. On Linux, Rust
/// binaries ignore `SIGPIPE` by default so writes to a closed pipe return
/// `EPIPE`; non-Rust callers embedding pipe-backed wakeups on Linux should
/// ignore `SIGPIPE`.
pub struct ShmWake {
    kind: WakeKind,
}

impl fmt::Debug for ShmWake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmWake").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
fn check_pipe_access(
    fd: BorrowedFd<'_>,
    expected: libc::c_int,
    msg: &'static str,
) -> io::Result<()> {
    // SAFETY: `F_GETFL` reads flags on an open descriptor owned by the caller.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_ACCMODE) != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
    }
    Ok(())
}

impl ShmWake {
    /// Creates a unidirectional non-blocking, close-on-exec pipe
    /// `(read_end, write_end)` whose two ends have distinct kernel open file
    /// descriptions (preventing a peer holding only one end from clearing
    /// `O_NONBLOCK` on the other end). Sets `F_SETNOSIGPIPE` on macOS.
    pub fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds: [RawFd; 2] = [-1; 2];
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `fds` has space for two descriptors written by `pipe2`.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fds[0]` is a fresh descriptor owned exclusively here.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: `fds[1]` is a fresh descriptor distinct from `fds[0]`.
            let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            Ok((read_fd, write_fd))
        }
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: `fds` has room for 2 file descriptors written by `pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fds[0]` was just returned by `pipe` and is owned here.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: `fds[1]` was just returned by `pipe`, distinct from `fds[0]`.
            let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            set_nonblock_and_cloexec(read_fd.as_raw_fd())?;
            set_nonblock_and_cloexec(write_fd.as_raw_fd())?;
            #[cfg(target_os = "macos")]
            {
                // SAFETY: disables `SIGPIPE` on our owned pipe write end.
                if unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok((read_fd, write_fd))
        }
    }

    /// Creates a new non-blocking, close-on-exec wakeup handle (`eventfd` on
    /// Linux, pipe pair on non-Linux Unix).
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
            Ok(ShmWake {
                kind: WakeKind::EventFd(fd),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (read_fd, write_fd) = ShmWake::pipe_pair()?;
            Ok(ShmWake {
                kind: WakeKind::Pipe { read_fd, write_fd },
            })
        }
    }

    /// Wraps an `eventfd` descriptor received over `SCM_RIGHTS`, ensuring
    /// `O_NONBLOCK` and `FD_CLOEXEC` are set.
    ///
    /// Note that `eventfd` descriptors transferred via `SCM_RIGHTS` share the
    /// same kernel open file description (`O_NONBLOCK` flag); prefer
    /// [`ShmWake::from_pipe`] with [`ShmWake::pipe_pair`] against untrusted
    /// peers.
    #[cfg(target_os = "linux")]
    pub fn from_fd(fd: OwnedFd) -> io::Result<ShmWake> {
        set_nonblock_and_cloexec(fd.as_raw_fd())?;
        Ok(ShmWake {
            kind: WakeKind::EventFd(fd),
        })
    }

    /// Borrows the underlying pollable descriptor (`eventfd` or pipe read end).
    ///
    /// For pipe-backed wakeups, prefer [`ShmWake::read_fd`] and
    /// [`ShmWake::write_fd`].
    #[cfg(target_os = "linux")]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.read_fd()
    }

    /// Wraps a `(read_fd, write_fd)` FIFO pipe pair (created locally or
    /// received over `SCM_RIGHTS`), verifying both descriptors are FIFOs
    /// (`S_IFIFO`), verifying `O_RDONLY`/`O_WRONLY` access modes on Linux, and
    /// ensuring `O_NONBLOCK` and `FD_CLOEXEC` (and `F_SETNOSIGPIPE` on macOS)
    /// are set.
    pub fn from_pipe(read_fd: OwnedFd, write_fd: OwnedFd) -> io::Result<ShmWake> {
        for fd in [read_fd.as_fd(), write_fd.as_fd()] {
            let st = fstat_fd(fd)?;
            #[allow(
                clippy::unnecessary_cast,
                reason = "st_mode is u16 on macOS and u32 on other Unix platforms"
            )]
            let mode = st.st_mode as u32;
            #[allow(
                clippy::unnecessary_cast,
                reason = "S_IFMT and S_IFIFO match st_mode width per platform"
            )]
            if (mode & libc::S_IFMT as u32) != libc::S_IFIFO as u32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "wake descriptor is not a pipe",
                ));
            }
        }
        #[cfg(target_os = "linux")]
        {
            check_pipe_access(
                read_fd.as_fd(),
                libc::O_RDONLY,
                "wake read descriptor is not read-only",
            )?;
            check_pipe_access(
                write_fd.as_fd(),
                libc::O_WRONLY,
                "wake write descriptor is not write-only",
            )?;
        }
        set_nonblock_and_cloexec(read_fd.as_raw_fd())?;
        set_nonblock_and_cloexec(write_fd.as_raw_fd())?;
        #[cfg(target_os = "macos")]
        {
            // SAFETY: disables `SIGPIPE` on our owned pipe write end.
            if unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(ShmWake {
            kind: WakeKind::Pipe { read_fd, write_fd },
        })
    }

    /// Borrows the descriptor signaled for inbound notifications (pipe read end
    /// or Linux `eventfd`).
    pub fn read_fd(&self) -> BorrowedFd<'_> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            WakeKind::EventFd(fd) => fd.as_fd(),
            WakeKind::Pipe { read_fd, .. } => read_fd.as_fd(),
        }
    }

    /// Borrows the descriptor written to notify the peer (pipe write end or
    /// Linux `eventfd`).
    pub fn write_fd(&self) -> BorrowedFd<'_> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            WakeKind::EventFd(fd) => fd.as_fd(),
            WakeKind::Pipe { write_fd, .. } => write_fd.as_fd(),
        }
    }

    /// Signals the peer without blocking. Saturated wakes (`EAGAIN`) succeed
    /// because a pending notification is already queued. Retries `EINTR`.
    pub fn notify(&self) -> io::Result<()> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            WakeKind::EventFd(fd) => {
                let one: u64 = 1;
                loop {
                    // SAFETY: writes 8 bytes of stack `one` to an open `eventfd` owned by `self`.
                    let n = unsafe { libc::write(fd.as_raw_fd(), (&raw const one).cast(), 8) };
                    if n == 8 {
                        return Ok(());
                    }
                    if n >= 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "short eventfd write",
                        ));
                    }
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        return Ok(());
                    }
                    return Err(err);
                }
            }
            WakeKind::Pipe { write_fd, .. } => {
                let byte: u8 = 1;
                loop {
                    // SAFETY: writes 1 byte of stack `byte` to an open pipe owned by `self`.
                    let n =
                        unsafe { libc::write(write_fd.as_raw_fd(), (&raw const byte).cast(), 1) };
                    if n == 1 {
                        return Ok(());
                    }
                    if n >= 0 {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short pipe write"));
                    }
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        return Ok(());
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Drains pending notifications without blocking, returning how many wakes
    /// were consumed (`0` if none were pending). Pipe-backed wakeups drain at
    /// most [`MAX_PIPE_DRAIN`] bytes per call.
    pub fn drain(&self) -> io::Result<u64> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            WakeKind::EventFd(fd) => {
                let mut count: u64 = 0;
                loop {
                    // SAFETY: reads 8 bytes into stack `count` from a non-blocking `eventfd`.
                    let n = unsafe { libc::read(fd.as_raw_fd(), (&raw mut count).cast(), 8) };
                    if n == 8 {
                        return Ok(count);
                    }
                    if n >= 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "short eventfd read",
                        ));
                    }
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        return Ok(0);
                    }
                    return Err(err);
                }
            }
            WakeKind::Pipe { read_fd, .. } => {
                let mut total = 0usize;
                let mut buf = [0u8; 4096];
                while total < MAX_PIPE_DRAIN {
                    let want = buf.len().min(MAX_PIPE_DRAIN - total);
                    // SAFETY: reads up to `want <= buf.len()` bytes from a non-blocking pipe.
                    let n =
                        unsafe { libc::read(read_fd.as_raw_fd(), buf.as_mut_ptr().cast(), want) };
                    if n > 0 {
                        let got = n as usize;
                        total = total.saturating_add(got);
                        if got < want {
                            break;
                        }
                        continue;
                    }
                    if n == 0 {
                        break;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                Ok(total as u64)
            }
        }
    }

    /// Waits up to `timeout` for a notification and drains it, returning
    /// `Ok(true)` only when at least one wake was drained, `Ok(false)` on
    /// timeout, or `Err` on `POLLERR`, `POLLNVAL`, or `POLLHUP` with no pending
    /// notifications.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        if self.drain()? > 0 {
            return Ok(true);
        }
        if timeout.is_zero() {
            return Ok(false);
        }
        let deadline = Instant::now().checked_add(timeout);
        let poll_fd = self.read_fd().as_raw_fd();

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
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "wake descriptor is invalid",
                    ));
                }
                if (pfd.revents & libc::POLLERR) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wake descriptor reported POLLERR",
                    ));
                }
                if self.drain()? > 0 {
                    return Ok(true);
                }
                if (pfd.revents & libc::POLLHUP) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wake peer closed (POLLHUP)",
                    ));
                }
                continue;
            }
            if rc == 0 {
                if self.drain()? > 0 {
                    return Ok(true);
                }
                if deadline.is_none_or(|dl| Instant::now() < dl) {
                    continue;
                }
                return Ok(false);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
    }
}

/// Whether a shared-memory link uses kernel wakeup descriptors or pure
/// busy-polling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShmWakeMode {
    /// No wakeup descriptors (single mapping fd transferred). Use for
    /// busy-poll latency profiles where the event loop polls rings directly.
    None,
    /// Hardened unidirectional split-pipe wakeups (two pipes created via
    /// [`ShmWake::pipe_pair`], where each endpoint holds only its own read
    /// end and write end).
    ///
    /// On the server side, the server creates both pipes and transfers only
    /// `c2s_write` and `s2c_read` to the client, dropping its copies
    /// immediately; because the read and write ends of a Unix pipe refer to
    /// distinct kernel open file descriptions, an untrusted client cannot
    /// clear `O_NONBLOCK` on the server's polled `c2s_read` or `s2c_write`
    /// descriptors. On the client side, a trusted server provides distinct
    /// pipe ends with the same isolation (a hostile server that deliberately
    /// retained a duplicate of the transferred fd would still share that end's
    /// open file description). This is the safe default on both Linux and
    /// non-Linux Unix platforms.
    #[default]
    Enabled,
    /// Linux `eventfd` wakeup pair (`[map, c2s_eventfd, s2c_eventfd]`) when
    /// both endpoints explicitly opt in on Linux; falls back to split pipes
    /// ([`ShmWakeMode::Enabled`]) on non-Linux Unix platforms.
    ///
    /// # Untrusted-peer caveat
    ///
    /// An `eventfd` transferred over `SCM_RIGHTS` shares one kernel open file
    /// description (`struct file`), including `O_NONBLOCK`, with the peer.
    /// Reserve this mode for trusted local peers or controlled benchmarks; use
    /// [`ShmWakeMode::Enabled`] (split pipes) or [`ShmWakeMode::None`]
    /// (busy-poll) when serving untrusted peers.
    EventFd,
}

/// Peer user-ID authorization policy applied during shared-memory handshakes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PeerUidRule {
    /// Require the peer's kernel-verified UID from [`peer_credentials`] to
    /// match the mapping file's [`ShmMapping::owner_uid`].
    ///
    /// On the server this checks `peer_cred.uid == server_mapping.owner_uid()`;
    /// on the client this checks `attached_mapping.owner_uid() == peer_cred.uid`
    /// so a peer cannot forward another user's descriptor.
    #[default]
    SameAsOwner,
    /// Require the peer's kernel-verified UID (and, on the client, the mapping
    /// file's owner UID) to equal this exact UID.
    Exact(u32),
    /// Accept any kernel-verified peer UID. Callers should inspect the returned
    /// credentials and owner UID themselves.
    ///
    /// A server whose mapping cannot be sealed against truncation (every
    /// platform but Linux, or a file in a chosen directory) still admits
    /// only peers of its own effective user.
    Any,
}

/// Internal backing kind of a [`ShmLinkWake`].
#[derive(Debug)]
enum LinkWakeKind {
    #[cfg(target_os = "linux")]
    EventFd {
        rx: ShmWake,
        tx: ShmWake,
    },
    Pipe(ShmWake),
}

/// Directional wakeup handle owned by one end of a shared-memory link.
///
/// Defaults to unidirectional split pipes created via [`ShmWake::pipe_pair`]
/// on both Linux and non-Linux Unix platforms so each endpoint holds only its
/// own read and write pipe ends (distinct kernel open file descriptions). On
/// Linux, trusted peers may also construct an `eventfd`-backed pair via
/// `ShmLinkWake::pair_eventfd` or `ShmLinkWake::from_eventfds`.
#[derive(Debug)]
pub struct ShmLinkWake {
    kind: LinkWakeKind,
}

impl ShmLinkWake {
    /// Creates a connected `(server_wake, client_wake)` unidirectional
    /// split-pipe pair for in-process or custom-handoff setups.
    pub fn pair() -> io::Result<(ShmLinkWake, ShmLinkWake)> {
        let (c2s_read, c2s_write) = ShmWake::pipe_pair()?;
        let (s2c_read, s2c_write) = ShmWake::pipe_pair()?;
        let server = ShmLinkWake::from_pipe(c2s_read, s2c_write)?;
        let client = ShmLinkWake::from_pipe(s2c_read, c2s_write)?;
        Ok((server, client))
    }

    /// Creates a connected `(server_wake, client_wake)` Linux `eventfd` pair
    /// for trusted local peers.
    #[cfg(target_os = "linux")]
    pub fn pair_eventfd() -> io::Result<(ShmLinkWake, ShmLinkWake)> {
        let c2s = ShmWake::new()?;
        let s2c = ShmWake::new()?;
        let client_tx = ShmWake::from_fd(c2s.as_fd().try_clone_to_owned()?)?;
        let client_rx = ShmWake::from_fd(s2c.as_fd().try_clone_to_owned()?)?;
        Ok((
            ShmLinkWake::from_eventfds(c2s, s2c),
            ShmLinkWake::from_eventfds(client_rx, client_tx),
        ))
    }

    /// Wraps a pair of Linux `eventfd` wakeup handles (`rx` inbound, `tx`
    /// outbound).
    #[cfg(target_os = "linux")]
    pub fn from_eventfds(rx: ShmWake, tx: ShmWake) -> ShmLinkWake {
        ShmLinkWake {
            kind: LinkWakeKind::EventFd { rx, tx },
        }
    }

    /// Wraps a unidirectional split pipe pair (`rx_read` written by the peer,
    /// `tx_write` read by the peer). Supported on both Linux and non-Linux
    /// Unix platforms.
    pub fn from_pipe(rx_read: OwnedFd, tx_write: OwnedFd) -> io::Result<ShmLinkWake> {
        Ok(ShmLinkWake {
            kind: LinkWakeKind::Pipe(ShmWake::from_pipe(rx_read, tx_write)?),
        })
    }

    /// Borrows the descriptor signaled when the peer writes frames or closes
    /// its outbound ring (for registration with an external poller).
    pub fn rx_fd(&self) -> BorrowedFd<'_> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            LinkWakeKind::EventFd { rx, .. } => rx.read_fd(),
            LinkWakeKind::Pipe(inner) => inner.read_fd(),
        }
    }

    /// Borrows the descriptor written to notify the peer.
    pub fn tx_fd(&self) -> BorrowedFd<'_> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            LinkWakeKind::EventFd { tx, .. } => tx.write_fd(),
            LinkWakeKind::Pipe(inner) => inner.write_fd(),
        }
    }

    /// Signals the peer without blocking. Saturated wakes succeed.
    pub fn notify(&self) -> io::Result<()> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            LinkWakeKind::EventFd { tx, .. } => tx.notify(),
            LinkWakeKind::Pipe(inner) => inner.notify(),
        }
    }

    /// Drains pending inbound wakeups without blocking.
    pub fn drain(&self) -> io::Result<u64> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            LinkWakeKind::EventFd { rx, .. } => rx.drain(),
            LinkWakeKind::Pipe(inner) => inner.drain(),
        }
    }

    /// Waits up to `timeout` for a peer notification and drains it.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        match &self.kind {
            #[cfg(target_os = "linux")]
            LinkWakeKind::EventFd { rx, .. } => rx.wait(timeout),
            LinkWakeKind::Pipe(inner) => inner.wait(timeout),
        }
    }
}

/// Low-level server-side settings for [`accept_shm_raw`] and
/// [`ShmServerHandshake`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShmRawServerConfig {
    /// Ring capacity and maximum frame size for the newly created mapping.
    pub shm: ShmConfig,
    /// Maximum wake mode offered by the server.
    pub wake: ShmWakeMode,
    /// Whether a client requesting [`ShmWakeMode::None`] (busy-poll) is
    /// accepted when [`ShmRawServerConfig::wake`] is not [`ShmWakeMode::None`].
    ///
    /// Defaults to `true` for standalone handshake callers; event-loop servers
    /// running a frugal profile should set this to `false` so local clients
    /// cannot force an edge thread into busy-polling.
    pub allow_no_wake: bool,
    /// Peer UID authorization rule checked before transmitting the mapping fd.
    ///
    /// When the mapping cannot be sealed against truncation (on every
    /// platform but Linux, and wherever [`ShmRawServerConfig::dir`] is set),
    /// only peers of the server's own effective user are admitted, whatever
    /// the rule; see [`ShmRawServerConfig::check_peer_uid`].
    pub peer_uid: PeerUidRule,
    /// Optional directory for an unlinked file-backed mapping created with
    /// [`ShmMapping::create_in`] instead of [`ShmMapping::create`]. Such a
    /// mapping goes only to peers of the server's own user.
    pub dir: Option<PathBuf>,
}

impl Default for ShmRawServerConfig {
    fn default() -> ShmRawServerConfig {
        ShmRawServerConfig {
            shm: ShmConfig::default(),
            wake: ShmWakeMode::Enabled,
            allow_no_wake: true,
            peer_uid: PeerUidRule::SameAsOwner,
            dir: None,
        }
    }
}

impl ShmRawServerConfig {
    /// Checks that [`ShmRawServerConfig::peer_uid`] fits the mapping this
    /// configuration makes, so a server can refuse it when it starts.
    ///
    /// A mapping that cannot be sealed against truncation (on every platform
    /// but Linux, and wherever [`ShmRawServerConfig::dir`] is set) goes only
    /// to peers of the server's own effective user: a peer holding its
    /// descriptor could shrink it and end the server with `SIGBUS`. There the
    /// rule must be [`PeerUidRule::SameAsOwner`] or [`PeerUidRule::Exact`]
    /// naming that user. The handshake refuses every other peer whether or
    /// not this is called.
    pub fn check_peer_uid(&self) -> Result<(), ShmError> {
        check_unsealed_rule(
            self.peer_uid,
            server_mapping_unsealed(self),
            effective_uid(),
        )
    }
}

/// Low-level client-side settings for [`connect_shm_raw`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShmRawClientConfig {
    /// Wake mode requested from the server.
    pub wake: ShmWakeMode,
    /// Server UID and mapping owner UID authorization rule.
    pub peer_uid: PeerUidRule,
    /// Largest per-ring byte capacity this client will accept before calling
    /// `mmap` (clamped to [`MAX_RING_CAP`]).
    pub max_ring_cap: usize,
    /// On Linux, opt in to attaching unsealed regular-file mappings via
    /// [`ShmMapping::attach_unsealed`] (default `false`).
    pub allow_unsealed: bool,
}

impl Default for ShmRawClientConfig {
    fn default() -> ShmRawClientConfig {
        ShmRawClientConfig {
            wake: ShmWakeMode::Enabled,
            peer_uid: PeerUidRule::SameAsOwner,
            max_ring_cap: MAX_RING_CAP,
            allow_unsealed: false,
        }
    }
}

/// Completed low-level Unix-socket shared-memory handshake output.
#[derive(Debug)]
pub struct ShmRawHandshake {
    /// Mapped shared-memory ring pair.
    pub mapping: ShmMapping,
    /// Negotiated directional wakeup handle, or `None` in busy-poll mode.
    pub wake: Option<ShmLinkWake>,
    /// Kernel-verified credentials of the connected Unix-socket peer.
    pub peer_cred: PeerCred,
    /// Owner user ID reported by `fstat` for the backing mapping descriptor.
    pub owner_uid: u32,
    /// Negotiated wakeup mode attached to the mapping.
    pub wake_mode: ShmWakeMode,
}

/// Prepared server-side mapping, wake handles, wire response, and descriptors
/// ready to send to the client over `SCM_RIGHTS`.
struct PreparedServerResponse {
    resp: [u8; HANDSHAKE_RESP_LEN],
    send_fds: Vec<OwnedFd>,
    mapping: ShmMapping,
    server_wake: Option<ShmLinkWake>,
    owner_uid: u32,
    wake_mode: ShmWakeMode,
}

fn negotiate_wake_mode(server: ShmWakeMode, client: ShmWakeMode) -> ShmWakeMode {
    match (server, client) {
        (ShmWakeMode::None, _) | (_, ShmWakeMode::None) => ShmWakeMode::None,
        #[cfg(target_os = "linux")]
        (ShmWakeMode::EventFd, ShmWakeMode::EventFd) => ShmWakeMode::EventFd,
        _ => ShmWakeMode::Enabled,
    }
}

/// This process's effective user ID.
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no pointers and always succeeds on Unix.
    #[allow(
        clippy::unnecessary_cast,
        reason = "uid_t width may vary across Unix platforms"
    )]
    let euid = unsafe { libc::geteuid() } as u32;
    euid
}

/// Whether the mapping a server with `config` creates can be resized by
/// whoever holds its descriptor. Only the size-sealed `memfd` that
/// [`ShmMapping::create`] makes on Linux cannot; a regular file, which every
/// other platform uses and `dir` asks for, can be truncated, and the
/// server's next access past the new end raises `SIGBUS`, which ends the
/// whole process.
fn server_mapping_unsealed(config: &ShmRawServerConfig) -> bool {
    !cfg!(target_os = "linux") || config.dir.is_some()
}

/// Checks `rule` for a server whose mapping is `unsealed` and whose
/// effective user ID is `euid`: an unsealed mapping may go only to peers of
/// that user, so the rule must admit no one else.
fn check_unsealed_rule(rule: PeerUidRule, unsealed: bool, euid: u32) -> Result<(), ShmError> {
    match rule {
        _ if !unsealed => Ok(()),
        PeerUidRule::SameAsOwner => Ok(()),
        PeerUidRule::Exact(uid) if uid == euid => Ok(()),
        PeerUidRule::Exact(_) | PeerUidRule::Any => Err(ShmError::Permissions(
            "the mapping cannot be sealed against truncation, so only peers of the server's own \
             user may be admitted",
        )),
    }
}

fn check_server_peer_uid_early(
    config: &ShmRawServerConfig,
    peer_cred: PeerCred,
) -> Result<(), ShmError> {
    let euid = effective_uid();
    // A peer that could truncate the mapping must be one that could signal
    // the server anyway, whatever the rule admits.
    if server_mapping_unsealed(config) && peer_cred.uid != euid {
        return Err(ShmError::Permissions(
            "peer uid differs from the server's, and the mapping cannot be sealed against \
             truncation",
        ));
    }
    match config.peer_uid {
        PeerUidRule::Exact(expected) if peer_cred.uid != expected => {
            Err(ShmError::Permissions("peer uid rejected by server policy"))
        }
        PeerUidRule::SameAsOwner if peer_cred.uid != euid => Err(ShmError::Permissions(
            "peer uid does not match server effective uid",
        )),
        PeerUidRule::SameAsOwner | PeerUidRule::Exact(_) | PeerUidRule::Any => Ok(()),
    }
}

fn prepare_server_response(
    config: &ShmRawServerConfig,
    peer_cred: PeerCred,
    client_wake: ShmWakeMode,
) -> Result<PreparedServerResponse, ShmError> {
    if client_wake == ShmWakeMode::None && config.wake != ShmWakeMode::None && !config.allow_no_wake
    {
        return Err(ShmError::Protocol("server requires wakeup descriptors"));
    }
    // The callers checked this before reading the request; checked again
    // here so that no unsealed mapping is ever made for a peer of another
    // user.
    check_server_peer_uid_early(config, peer_cred)?;
    let (mapping, map_fd) = match &config.dir {
        Some(dir) => ShmMapping::create_in(dir, config.shm)?,
        None => ShmMapping::create(config.shm)?,
    };
    let owner_uid = mapping.owner_uid();
    if let PeerUidRule::SameAsOwner = config.peer_uid
        && peer_cred.uid != owner_uid
    {
        return Err(ShmError::Permissions(
            "peer uid does not match mapping owner uid",
        ));
    }

    let header = mapping.header();
    let ring_cap_u32 = u32::try_from(header.cap)
        .map_err(|_| ShmError::Protocol("ring capacity exceeds u32 handshake field"))?;
    let max_frame_u32 = u32::try_from(header.max_frame)
        .map_err(|_| ShmError::Protocol("max frame exceeds u32 handshake field"))?;

    let negotiated = negotiate_wake_mode(config.wake, client_wake);
    let (resp, send_fds, server_wake) = match negotiated {
        ShmWakeMode::None => (
            encode_response(WAKE_WIRE_NONE, ring_cap_u32, max_frame_u32),
            vec![map_fd],
            None,
        ),
        ShmWakeMode::Enabled => {
            let (c2s_read, c2s_write) = ShmWake::pipe_pair()?;
            let (s2c_read, s2c_write) = ShmWake::pipe_pair()?;
            let wake = ShmLinkWake::from_pipe(c2s_read, s2c_write)?;
            let resp = encode_response(WAKE_WIRE_PIPE, ring_cap_u32, max_frame_u32);
            (resp, vec![map_fd, c2s_write, s2c_read], Some(wake))
        }
        ShmWakeMode::EventFd => {
            #[cfg(target_os = "linux")]
            {
                let c2s = ShmWake::new()?;
                let s2c = ShmWake::new()?;
                let c2s_send = c2s.as_fd().try_clone_to_owned()?;
                let s2c_send = s2c.as_fd().try_clone_to_owned()?;
                let resp = encode_response(WAKE_WIRE_EVENTFD, ring_cap_u32, max_frame_u32);
                (
                    resp,
                    vec![map_fd, c2s_send, s2c_send],
                    Some(ShmLinkWake::from_eventfds(c2s, s2c)),
                )
            }
            #[cfg(not(target_os = "linux"))]
            {
                let (c2s_read, c2s_write) = ShmWake::pipe_pair()?;
                let (s2c_read, s2c_write) = ShmWake::pipe_pair()?;
                let wake = ShmLinkWake::from_pipe(c2s_read, s2c_write)?;
                let resp = encode_response(WAKE_WIRE_PIPE, ring_cap_u32, max_frame_u32);
                (resp, vec![map_fd, c2s_write, s2c_read], Some(wake))
            }
        }
    };

    Ok(PreparedServerResponse {
        resp,
        send_fds,
        mapping,
        server_wake,
        owner_uid,
        wake_mode: negotiated,
    })
}

/// Blocking server side of the Unix-socket shared-memory handshake.
///
/// Authenticates the peer via [`peer_credentials`], reads and validates the
/// 16-byte client request (rejecting unexpected `SCM_RIGHTS` descriptors),
/// creates the owner-only (`0600`) mapping, verifies
/// [`ShmRawServerConfig::peer_uid`] before transmitting any descriptor, sends
/// the 24-byte response with `SCM_RIGHTS` descriptors, and drops the server's
/// copies of the transferred descriptors immediately after sending.
pub fn accept_shm_raw(
    stream: &UnixStream,
    config: &ShmRawServerConfig,
) -> Result<ShmRawHandshake, ShmError> {
    let _ = config.shm.validate()?;
    let peer_cred = peer_credentials(stream)?;
    check_server_peer_uid_early(config, peer_cred)?;

    let req = read_exact_no_fds(stream)?;
    let client_wake = decode_request(&req)?;
    let prepared = prepare_server_response(config, peer_cred, client_wake)?;

    let borrowed: Vec<BorrowedFd<'_>> = prepared.send_fds.iter().map(AsFd::as_fd).collect();
    send_all_with_fds(stream, &prepared.resp, &borrowed)?;
    drop(borrowed);
    drop(prepared.send_fds);

    Ok(ShmRawHandshake {
        mapping: prepared.mapping,
        wake: prepared.server_wake,
        peer_cred,
        owner_uid: prepared.owner_uid,
        wake_mode: prepared.wake_mode,
    })
}

/// Non-blocking server-side state machine for the Unix-socket shared-memory
/// handshake, designed for event-loop integration without blocking an edge
/// thread on stalled peers.
pub struct ShmServerHandshake {
    stream: UnixStream,
    config: ShmRawServerConfig,
    peer_cred: PeerCred,
    phase: ServerHandshakePhase,
}

enum ServerHandshakePhase {
    ReadReq {
        buf: [u8; HANDSHAKE_REQ_LEN],
        filled: usize,
    },
    WriteResp(Box<ServerHandshakeWrite>),
    Done,
}

struct ServerHandshakeWrite {
    resp: [u8; HANDSHAKE_RESP_LEN],
    sent: usize,
    pending_fds: Vec<OwnedFd>,
    mapping: Option<ShmMapping>,
    server_wake: Option<ShmLinkWake>,
    owner_uid: u32,
    wake_mode: ShmWakeMode,
}

impl fmt::Debug for ShmServerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShmServerHandshake")
            .field("peer_cred", &self.peer_cred)
            .field("wants_write", &self.wants_write())
            .finish_non_exhaustive()
    }
}

impl ShmServerHandshake {
    /// Starts a non-blocking server handshake over `stream`.
    ///
    /// Validates `config.shm`, ensures `stream` is non-blocking, queries
    /// kernel [`peer_credentials`], and enforces [`PeerUidRule::Exact`] and
    /// [`PeerUidRule::SameAsOwner`] (against the process's effective UID)
    /// immediately before reading any client bytes or allocating a mapping.
    pub fn new(stream: UnixStream, config: ShmRawServerConfig) -> Result<Self, ShmError> {
        let _ = config.shm.validate()?;
        stream.set_nonblocking(true)?;
        let peer_cred = peer_credentials(&stream)?;
        check_server_peer_uid_early(&config, peer_cred)?;
        Ok(ShmServerHandshake {
            stream,
            config,
            peer_cred,
            phase: ServerHandshakePhase::ReadReq {
                buf: [0u8; HANDSHAKE_REQ_LEN],
                filled: 0,
            },
        })
    }

    /// Borrows the underlying Unix socket descriptor for event-loop poller
    /// registration.
    pub fn stream_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    /// Whether the handshake is waiting for socket writability to finish
    /// sending its response.
    pub fn wants_write(&self) -> bool {
        matches!(self.phase, ServerHandshakePhase::WriteResp(_))
    }

    /// Kernel-verified credentials of the connected peer.
    pub fn peer_cred(&self) -> PeerCred {
        self.peer_cred
    }

    /// Advances the handshake without blocking.
    ///
    /// Returns `Ok(None)` when waiting for more socket readiness,
    /// `Ok(Some(handshake))` once the response and descriptors have been sent,
    /// or `Err` on protocol, permission, or I/O failure. Any non-`WouldBlock`
    /// error latches the handshake permanently finished and releases any
    /// staged descriptors.
    pub fn step(&mut self) -> Result<Option<ShmRawHandshake>, ShmError> {
        match self.step_inner() {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                self.phase = ServerHandshakePhase::Done;
                Err(err)
            }
        }
    }

    fn step_inner(&mut self) -> Result<Option<ShmRawHandshake>, ShmError> {
        loop {
            match &mut self.phase {
                ServerHandshakePhase::ReadReq { buf, filled } => {
                    while *filled < HANDSHAKE_REQ_LEN {
                        match recv_fds(&self.stream, &mut buf[*filled..], 0) {
                            Ok((0, _)) => {
                                return Err(ShmError::Io(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated shared-memory handshake request",
                                )));
                            }
                            Ok((_, fds)) if !fds.is_empty() => {
                                return Err(ShmError::Protocol(
                                    "unexpected file descriptor in handshake request",
                                ));
                            }
                            Ok((n, _)) => {
                                *filled += n;
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                return Ok(None);
                            }
                            Err(err) => return Err(ShmError::Io(err)),
                        }
                    }
                    let client_wake = decode_request(buf)?;
                    let prepared =
                        prepare_server_response(&self.config, self.peer_cred, client_wake)?;
                    self.phase = ServerHandshakePhase::WriteResp(Box::new(ServerHandshakeWrite {
                        resp: prepared.resp,
                        sent: 0,
                        pending_fds: prepared.send_fds,
                        mapping: Some(prepared.mapping),
                        server_wake: prepared.server_wake,
                        owner_uid: prepared.owner_uid,
                        wake_mode: prepared.wake_mode,
                    }));
                }
                ServerHandshakePhase::WriteResp(state) => {
                    while state.sent < HANDSHAKE_RESP_LEN {
                        let send_res = match state.pending_fds.as_slice() {
                            [] => send_fds(&self.stream, &state.resp[state.sent..], &[]),
                            [a] => send_fds(&self.stream, &state.resp[state.sent..], &[a.as_fd()]),
                            [a, b, c] => send_fds(
                                &self.stream,
                                &state.resp[state.sent..],
                                &[a.as_fd(), b.as_fd(), c.as_fd()],
                            ),
                            other => {
                                let borrowed: Vec<BorrowedFd<'_>> =
                                    other.iter().map(AsFd::as_fd).collect();
                                send_fds(&self.stream, &state.resp[state.sent..], &borrowed)
                            }
                        };
                        match send_res {
                            Ok(0) => {
                                return Err(ShmError::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "handshake response wrote zero bytes",
                                )));
                            }
                            Ok(n) => {
                                state.sent += n;
                                // Drop transferred descriptors immediately so we
                                // never resend SCM_RIGHTS or hold peer pipe ends.
                                state.pending_fds.clear();
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                return Ok(None);
                            }
                            Err(err) => return Err(ShmError::Io(err)),
                        }
                    }
                    let Some(mapping) = state.mapping.take() else {
                        return Err(ShmError::Protocol("handshake already completed"));
                    };
                    let wake = state.server_wake.take();
                    let owner_uid = state.owner_uid;
                    let wake_mode = state.wake_mode;
                    self.phase = ServerHandshakePhase::Done;
                    return Ok(Some(ShmRawHandshake {
                        mapping,
                        wake,
                        peer_cred: self.peer_cred,
                        owner_uid,
                        wake_mode,
                    }));
                }
                ServerHandshakePhase::Done => {
                    return Err(ShmError::Protocol("handshake already completed"));
                }
            }
        }
    }
}

/// Client side of the Unix-socket shared-memory handshake.
///
/// Checks the server's kernel [`peer_credentials`], sends the 16-byte client
/// request, receives the 24-byte server response and `SCM_RIGHTS` descriptors,
/// validates `ring_cap` against [`ShmRawClientConfig::max_ring_cap`] and
/// checks the received descriptor's regular-file type, owner UID, and exact
/// byte length via `fstat` strictly before calling `mmap`, attaches via
/// [`ShmMapping::attach`] (or [`ShmMapping::attach_unsealed`] when enabled /
/// non-Linux), verifies the post-attach header and authoritative
/// [`ShmMapping::owner_uid`], and drops the received mapping descriptor after
/// `mmap`.
pub fn connect_shm_raw(
    stream: &UnixStream,
    config: &ShmRawClientConfig,
) -> Result<ShmRawHandshake, ShmError> {
    let peer_cred = peer_credentials(stream)?;
    if let PeerUidRule::Exact(expected) = config.peer_uid
        && peer_cred.uid != expected
    {
        return Err(ShmError::Permissions(
            "server uid rejected by client policy",
        ));
    }

    let req = encode_request(config.wake);
    write_all_nosigpipe(stream, &req)?;

    let (resp, mut fds) = read_response_with_fds(stream)?;
    let parsed = decode_response(&resp)?;

    if config.wake == ShmWakeMode::None && parsed.wake_wire != WAKE_WIRE_NONE {
        return Err(ShmError::Protocol(
            "server returned wake descriptors when client requested none",
        ));
    }
    if config.wake == ShmWakeMode::Enabled && parsed.wake_wire == WAKE_WIRE_EVENTFD {
        return Err(ShmError::Protocol(
            "server returned eventfd wakeups when client requested split-pipe wakeups",
        ));
    }

    let cap_limit = config.max_ring_cap.min(MAX_RING_CAP);
    if !(MIN_RING_CAP..=cap_limit).contains(&parsed.ring_cap) {
        return Err(ShmError::Protocol(
            "server ring capacity outside client bounds",
        ));
    }
    let expected_len =
        mapping_size(parsed.ring_cap).ok_or(ShmError::Protocol("invalid server ring capacity"))?;
    let expected_len_u64 =
        u64::try_from(expected_len).map_err(|_| ShmError::Protocol("mapping size exceeds u64"))?;

    let expected_fds = match parsed.wake_wire {
        WAKE_WIRE_NONE => 1,
        WAKE_WIRE_PIPE => 3,
        WAKE_WIRE_EVENTFD => {
            #[cfg(target_os = "linux")]
            {
                3
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(ShmError::Protocol(
                    "eventfd wake mode is only supported on Linux",
                ));
            }
        }
        _ => return Err(ShmError::Protocol("unknown wake mode")),
    };

    if fds.len() != expected_fds {
        return Err(ShmError::Protocol(
            "unexpected descriptor count in handshake response",
        ));
    }

    let mut drain = fds.drain(..);
    let map_fd = drain
        .next()
        .ok_or(ShmError::Protocol("missing mapping descriptor"))?;

    // On Linux (unless unsealed mappings were explicitly allowed), verify
    // `memfd` size seals strictly before calling `fstat` so a hostile server
    // cannot shrink the file between size validation and `mmap`. Pre-validate
    // descriptor type, owner UID, and exact byte length via `fstat` strictly
    // before calling `mmap` so a hostile server cannot coax the client into
    // mapping an oversized or foreign-owned file.
    let map_file = File::from(map_fd);
    #[cfg(target_os = "linux")]
    if !config.allow_unsealed {
        verify_size_seals(map_file.as_fd())?;
    }
    let meta = map_file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(ShmError::Permissions("mapping fd is not a regular file"));
    }
    check_client_owner_uid(config.peer_uid, peer_cred.uid, meta.uid())?;
    if meta.len() != expected_len_u64 {
        return Err(ShmError::Protocol(
            "mapping file size disagrees with handshake response",
        ));
    }

    let mapping = attach_client_mapping(map_file.as_fd(), config.allow_unsealed)?;
    drop(map_file);

    let header = mapping.header();
    if header.cap != parsed.ring_cap || header.max_frame != parsed.max_frame {
        return Err(ShmError::Protocol(
            "handshake response disagrees with mapping header",
        ));
    }

    let owner_uid = mapping.owner_uid();
    check_client_owner_uid(config.peer_uid, peer_cred.uid, owner_uid)?;

    let (wake_mode, client_wake) = match parsed.wake_wire {
        WAKE_WIRE_NONE => (ShmWakeMode::None, None),
        WAKE_WIRE_PIPE => {
            let c2s_write = drain
                .next()
                .ok_or(ShmError::Protocol("missing c2s pipe descriptor"))?;
            let s2c_read = drain
                .next()
                .ok_or(ShmError::Protocol("missing s2c pipe descriptor"))?;
            let wake = ShmLinkWake::from_pipe(s2c_read, c2s_write)?;
            (ShmWakeMode::Enabled, Some(wake))
        }
        #[cfg(target_os = "linux")]
        WAKE_WIRE_EVENTFD => {
            let c2s_fd = drain
                .next()
                .ok_or(ShmError::Protocol("missing c2s wake descriptor"))?;
            let s2c_fd = drain
                .next()
                .ok_or(ShmError::Protocol("missing s2c wake descriptor"))?;
            let tx = ShmWake::from_fd(c2s_fd)?;
            let rx = ShmWake::from_fd(s2c_fd)?;
            (
                ShmWakeMode::EventFd,
                Some(ShmLinkWake::from_eventfds(rx, tx)),
            )
        }
        _ => return Err(ShmError::Protocol("unsupported wake mode")),
    };

    Ok(ShmRawHandshake {
        mapping,
        wake: client_wake,
        peer_cred,
        owner_uid,
        wake_mode,
    })
}

fn check_client_owner_uid(
    rule: PeerUidRule,
    peer_uid: u32,
    owner_uid: u32,
) -> Result<(), ShmError> {
    match rule {
        PeerUidRule::SameAsOwner if owner_uid != peer_uid => Err(ShmError::Permissions(
            "mapping owner uid does not match server socket uid",
        )),
        PeerUidRule::Exact(expected) if owner_uid != expected => Err(ShmError::Permissions(
            "mapping owner uid does not match expected server uid",
        )),
        PeerUidRule::SameAsOwner | PeerUidRule::Exact(_) | PeerUidRule::Any => Ok(()),
    }
}

fn attach_client_mapping(fd: BorrowedFd<'_>, allow_unsealed: bool) -> Result<ShmMapping, ShmError> {
    #[cfg(target_os = "linux")]
    {
        if allow_unsealed {
            ShmMapping::attach_unsealed(fd, Role::Client)
        } else {
            ShmMapping::attach(fd, Role::Client)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux platforms lack memfd size seals; explicitly invoke
        // `attach_unsealed` so the unsealed contract stays visible.
        let _ = allow_unsealed;
        ShmMapping::attach_unsealed(fd, Role::Client)
    }
}

/// Decoded fields of a validated version-1 handshake response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedHandshakeResponse {
    wake_wire: u8,
    ring_cap: usize,
    max_frame: usize,
}

fn encode_request(wake: ShmWakeMode) -> [u8; HANDSHAKE_REQ_LEN] {
    let mut buf = [0u8; HANDSHAKE_REQ_LEN];
    buf[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
    buf[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
    buf[12] = match wake {
        ShmWakeMode::None => 0,
        ShmWakeMode::Enabled => 1,
        ShmWakeMode::EventFd => 2,
    };
    buf
}

fn decode_request(req: &[u8; HANDSHAKE_REQ_LEN]) -> Result<ShmWakeMode, ShmError> {
    if req[0..8] != HANDSHAKE_MAGIC {
        return Err(ShmError::Protocol("invalid handshake request magic"));
    }
    let version = u32::from_le_bytes([req[8], req[9], req[10], req[11]]);
    if version != HANDSHAKE_VERSION {
        return Err(ShmError::Protocol("unsupported handshake request version"));
    }
    if req[13] != 0 || req[14] != 0 || req[15] != 0 {
        return Err(ShmError::Protocol(
            "non-zero reserved bytes in handshake request",
        ));
    }
    match req[12] {
        0 => Ok(ShmWakeMode::None),
        1 => Ok(ShmWakeMode::Enabled),
        2 => Ok(ShmWakeMode::EventFd),
        _ => Err(ShmError::Protocol("invalid requested wake mode")),
    }
}

fn encode_response(wake_wire: u8, ring_cap: u32, max_frame: u32) -> [u8; HANDSHAKE_RESP_LEN] {
    let mut buf = [0u8; HANDSHAKE_RESP_LEN];
    buf[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
    buf[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
    buf[12] = STATUS_OK;
    buf[13] = wake_wire;
    buf[16..20].copy_from_slice(&ring_cap.to_le_bytes());
    buf[20..24].copy_from_slice(&max_frame.to_le_bytes());
    buf
}

fn decode_response(resp: &[u8; HANDSHAKE_RESP_LEN]) -> Result<ParsedHandshakeResponse, ShmError> {
    if resp[0..8] != HANDSHAKE_MAGIC {
        return Err(ShmError::Protocol("invalid handshake response magic"));
    }
    let version = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
    if version != HANDSHAKE_VERSION {
        return Err(ShmError::Protocol("unsupported handshake response version"));
    }
    if resp[12] != STATUS_OK {
        return Err(ShmError::Protocol("server refused shared-memory handshake"));
    }
    if resp[14] != 0 || resp[15] != 0 {
        return Err(ShmError::Protocol(
            "non-zero reserved bytes in handshake response",
        ));
    }
    let wake_wire = resp[13];
    if !matches!(
        wake_wire,
        WAKE_WIRE_NONE | WAKE_WIRE_EVENTFD | WAKE_WIRE_PIPE
    ) {
        return Err(ShmError::Protocol(
            "unknown wake mode in handshake response",
        ));
    }
    let ring_cap_u32 = u32::from_le_bytes([resp[16], resp[17], resp[18], resp[19]]);
    let max_frame_u32 = u32::from_le_bytes([resp[20], resp[21], resp[22], resp[23]]);
    let ring_cap = usize::try_from(ring_cap_u32)
        .map_err(|_| ShmError::Protocol("ring capacity exceeds addressable size"))?;
    let max_frame = usize::try_from(max_frame_u32)
        .map_err(|_| ShmError::Protocol("max frame exceeds addressable size"))?;
    Ok(ParsedHandshakeResponse {
        wake_wire,
        ring_cap,
        max_frame,
    })
}

fn write_all_nosigpipe(stream: &UnixStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = send_fds(stream, buf, &[])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "handshake write returned zero bytes",
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

fn send_all_with_fds(stream: &UnixStream, buf: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sent = send_fds(stream, buf, fds)?;
    if sent == 0 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "handshake response wrote zero bytes",
        ));
    }
    if sent < buf.len() {
        write_all_nosigpipe(stream, &buf[sent..])?;
    }
    Ok(())
}

fn read_exact_no_fds(stream: &UnixStream) -> io::Result<[u8; HANDSHAKE_REQ_LEN]> {
    let mut buf = [0u8; HANDSHAKE_REQ_LEN];
    let mut read = 0usize;
    while read < buf.len() {
        let (n, fds) = recv_fds(stream, &mut buf[read..], 0)?;
        if !fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected file descriptor in handshake request",
            ));
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated shared-memory handshake request",
            ));
        }
        read += n;
    }
    Ok(buf)
}

fn read_response_with_fds(
    stream: &UnixStream,
) -> io::Result<([u8; HANDSHAKE_RESP_LEN], Vec<OwnedFd>)> {
    let mut buf = [0u8; HANDSHAKE_RESP_LEN];
    let mut read = 0usize;
    let mut collected = Vec::new();
    while read < buf.len() {
        // Once ancillary descriptors have arrived, disallow any additional
        // descriptors on trailing stream fragments.
        let max_fds = if collected.is_empty() {
            MAX_HANDSHAKE_FDS
        } else {
            0
        };
        let (n, fds) = recv_fds(stream, &mut buf[read..], max_fds)?;
        if !fds.is_empty() {
            collected.extend(fds);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated shared-memory handshake response",
            ));
        }
        read += n;
    }
    Ok((buf, collected))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer of another user than this process.
    fn foreign_peer() -> PeerCred {
        PeerCred {
            uid: effective_uid().wrapping_add(1),
            gid: 0,
            pid: None,
        }
    }

    /// A mapping in a regular file can be truncated by whoever holds its
    /// descriptor, which kills the server with `SIGBUS` on its next access.
    /// The server hands such a mapping only to a peer of its own user, who
    /// could signal it anyway, whatever the configured rule admits.
    #[test]
    fn unsealed_mappings_go_only_to_peers_of_the_server_user() {
        let unsealed = ShmRawServerConfig {
            peer_uid: PeerUidRule::Any,
            dir: Some(std::env::temp_dir()),
            ..ShmRawServerConfig::default()
        };
        let foreign = foreign_peer();
        assert!(matches!(
            prepare_server_response(&unsealed, foreign, ShmWakeMode::Enabled),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            check_server_peer_uid_early(&unsealed, foreign),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            unsealed.check_peer_uid(),
            Err(ShmError::Permissions(_))
        ));
        let exact = ShmRawServerConfig {
            peer_uid: PeerUidRule::Exact(foreign.uid),
            ..unsealed.clone()
        };
        assert!(matches!(
            prepare_server_response(&exact, foreign, ShmWakeMode::Enabled),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            check_server_peer_uid_early(&exact, foreign),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            exact.check_peer_uid(),
            Err(ShmError::Permissions(_))
        ));

        // A peer of the server's own user is still served.
        let own = PeerCred {
            uid: foreign.uid.wrapping_sub(1),
            ..foreign
        };
        assert!(check_server_peer_uid_early(&unsealed, own).is_ok());
        assert!(prepare_server_response(&unsealed, own, ShmWakeMode::Enabled).is_ok());
        let own_exact = ShmRawServerConfig {
            peer_uid: PeerUidRule::Exact(own.uid),
            ..unsealed.clone()
        };
        assert!(own_exact.check_peer_uid().is_ok());
        let same_as_owner = ShmRawServerConfig {
            peer_uid: PeerUidRule::SameAsOwner,
            ..unsealed
        };
        assert!(same_as_owner.check_peer_uid().is_ok());
    }

    /// The rule for an unsealed mapping, on any platform.
    #[test]
    fn unsealed_rules_admit_only_the_server_user() {
        assert!(check_unsealed_rule(PeerUidRule::SameAsOwner, true, 501).is_ok());
        assert!(check_unsealed_rule(PeerUidRule::Exact(501), true, 501).is_ok());
        assert!(check_unsealed_rule(PeerUidRule::Exact(502), true, 501).is_err());
        assert!(check_unsealed_rule(PeerUidRule::Any, true, 501).is_err());
        for rule in [
            PeerUidRule::SameAsOwner,
            PeerUidRule::Exact(502),
            PeerUidRule::Any,
        ] {
            assert!(check_unsealed_rule(rule, false, 501).is_ok());
        }
    }

    /// On Linux the default mapping is a size-sealed `memfd`, which no peer
    /// can truncate, so a rule that admits other users still holds.
    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_mappings_go_to_peers_the_rule_admits() {
        let sealed = ShmRawServerConfig {
            peer_uid: PeerUidRule::Any,
            ..ShmRawServerConfig::default()
        };
        let foreign = foreign_peer();
        assert!(check_server_peer_uid_early(&sealed, foreign).is_ok());
        assert!(sealed.check_peer_uid().is_ok());
        assert!(prepare_server_response(&sealed, foreign, ShmWakeMode::Enabled).is_ok());
    }

    /// On macOS no mapping can be sealed, so the default one goes only to a
    /// peer of the server's own user too.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_mappings_go_only_to_peers_of_the_server_user() {
        let default = ShmRawServerConfig {
            peer_uid: PeerUidRule::Any,
            ..ShmRawServerConfig::default()
        };
        let foreign = foreign_peer();
        assert!(matches!(
            check_server_peer_uid_early(&default, foreign),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            default.check_peer_uid(),
            Err(ShmError::Permissions(_))
        ));
        assert!(matches!(
            prepare_server_response(&default, foreign, ShmWakeMode::Enabled),
            Err(ShmError::Permissions(_))
        ));
    }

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
        // truncated 2-byte header right at the u64::MAX index ceiling
        assert!(matches!(
            decode_single_ring(u64::MAX - 2, u64::MAX, 0, 12, &bad, 16),
            Err(ShmError::Protocol(_))
        ));
        // exact 4-byte empty frame landing at u64::MAX (u64::MAX - 4 + 4 == u64::MAX)
        let zeros = [0u8; 16];
        let at_max = decode_single_ring(u64::MAX - 4, u64::MAX, 0, 12, &zeros, 16).unwrap();
        assert_eq!(at_max.frames, vec![Vec::<u8>::new()]);
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    #[test]
    fn linux_attach_rejects_unsealed_and_partially_sealed_memfd() {
        let total = mapping_size(MIN_RING_CAP).unwrap();
        let meta = encode_header(MIN_RING_CAP, 512).unwrap();
        let make_memfd = |flags: libc::c_uint, seals: Option<libc::c_int>| -> OwnedFd {
            let name = c"zr-shm-test-unsealed";
            // SAFETY: static C string; creates a fresh test-only memfd.
            let raw = unsafe { libc::memfd_create(name.as_ptr(), flags) };
            assert!(raw >= 0);
            // SAFETY: `raw` is a newly created descriptor owned exclusively here.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: extends our owned writable memfd to `total` bytes.
            assert_eq!(
                unsafe { libc::ftruncate(fd.as_raw_fd(), total as libc::off_t) },
                0
            );
            // SAFETY: restricts permissions to owner-only `0o600`.
            assert_eq!(unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) }, 0);
            // SAFETY: writes the valid 64-byte header at offset 0.
            assert_eq!(
                unsafe { libc::pwrite(fd.as_raw_fd(), meta.as_ptr().cast(), meta.len(), 0) },
                meta.len() as isize
            );
            if let Some(s) = seals {
                // SAFETY: applies test seal subset to our owned memfd.
                assert_eq!(
                    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, s) },
                    0
                );
            }
            fd
        };

        // 1. Created without MFD_ALLOW_SEALING (unsealable -> lacks shrink/grow).
        let unsealable = make_memfd(libc::MFD_CLOEXEC, None);
        assert!(matches!(
            ShmMapping::attach(unsealable.as_fd(), Role::Client),
            Err(ShmError::Permissions(_))
        ));
        assert!(ShmMapping::attach_unsealed(unsealable.as_fd(), Role::Client).is_ok());

        // 2. Created with MFD_ALLOW_SEALING but zero seals applied.
        let unsealed = make_memfd(libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING, None);
        assert!(matches!(
            ShmMapping::attach(unsealed.as_fd(), Role::Client),
            Err(ShmError::Permissions(_))
        ));

        // 3. Partially sealed (missing F_SEAL_GROW and F_SEAL_SEAL).
        let partial = make_memfd(
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            Some(libc::F_SEAL_SHRINK),
        );
        assert!(matches!(
            ShmMapping::attach(partial.as_fd(), Role::Client),
            Err(ShmError::Permissions(_))
        ));

        // 4. Fully sealed with F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL succeeds.
        let sealed = make_memfd(
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            Some(libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL),
        );
        assert!(ShmMapping::attach(sealed.as_fd(), Role::Client).is_ok());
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

    #[test]
    fn handshake_wire_round_trip_and_wake_negotiation() {
        for mode in [
            ShmWakeMode::None,
            ShmWakeMode::Enabled,
            ShmWakeMode::EventFd,
        ] {
            let enc = encode_request(mode);
            assert_eq!(decode_request(&enc).unwrap(), mode);
        }

        let mut bad_magic = encode_request(ShmWakeMode::None);
        bad_magic[0] ^= 0xff;
        assert!(matches!(
            decode_request(&bad_magic),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_ver = encode_request(ShmWakeMode::None);
        bad_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(matches!(
            decode_request(&bad_ver),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_mode = encode_request(ShmWakeMode::None);
        bad_mode[12] = 3;
        assert!(matches!(
            decode_request(&bad_mode),
            Err(ShmError::Protocol(_))
        ));

        for idx in [13, 14, 15] {
            let mut bad_res = encode_request(ShmWakeMode::Enabled);
            bad_res[idx] = 1;
            assert!(matches!(
                decode_request(&bad_res),
                Err(ShmError::Protocol(_))
            ));
        }

        for wake_wire in [WAKE_WIRE_NONE, WAKE_WIRE_EVENTFD, WAKE_WIRE_PIPE] {
            let enc = encode_response(wake_wire, 16_384, 4_096);
            let parsed = decode_response(&enc).unwrap();
            assert_eq!(
                parsed,
                ParsedHandshakeResponse {
                    wake_wire,
                    ring_cap: 16_384,
                    max_frame: 4_096,
                }
            );
        }

        let mut bad_status = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_status[12] = 1;
        assert!(matches!(
            decode_response(&bad_status),
            Err(ShmError::Protocol(_))
        ));

        let mut bad_wake = encode_response(WAKE_WIRE_NONE, 4096, 1024);
        bad_wake[13] = 7;
        assert!(matches!(
            decode_response(&bad_wake),
            Err(ShmError::Protocol(_))
        ));

        for idx in [14, 15] {
            let mut bad_res = encode_response(WAKE_WIRE_NONE, 4096, 1024);
            bad_res[idx] = 0x80;
            assert!(matches!(
                decode_response(&bad_res),
                Err(ShmError::Protocol(_))
            ));
        }

        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::None, ShmWakeMode::Enabled),
            ShmWakeMode::None
        );
        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::Enabled, ShmWakeMode::None),
            ShmWakeMode::None
        );
        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::Enabled, ShmWakeMode::EventFd),
            ShmWakeMode::Enabled
        );
        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::EventFd, ShmWakeMode::Enabled),
            ShmWakeMode::Enabled
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::EventFd, ShmWakeMode::EventFd),
            ShmWakeMode::EventFd
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            negotiate_wake_mode(ShmWakeMode::EventFd, ShmWakeMode::EventFd),
            ShmWakeMode::Enabled
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn split_pipe_wake_and_nonblocking_server_handshake() {
        let (srv_wake, cli_wake) = ShmLinkWake::pair().unwrap();
        assert_eq!(srv_wake.drain().unwrap(), 0);
        cli_wake.notify().unwrap();
        assert!(srv_wake.wait(Duration::from_millis(200)).unwrap());
        srv_wake.notify().unwrap();
        assert!(cli_wake.wait(Duration::from_millis(200)).unwrap());

        // Non-pipe descriptors are rejected by `ShmWake::from_pipe`.
        let (sock_a, sock_b) = UnixStream::pair().unwrap();
        assert!(ShmWake::from_pipe(OwnedFd::from(sock_a), OwnedFd::from(sock_b)).is_err());

        // On Linux, swapped pipe ends (write fd passed as read fd) are rejected.
        #[cfg(target_os = "linux")]
        {
            let (r, w) = ShmWake::pipe_pair().unwrap();
            assert!(ShmWake::from_pipe(w, r).is_err());
        }

        // Non-blocking `ShmServerHandshake` handles staggered request bytes.
        let (cli_sock, srv_sock) = UnixStream::pair().unwrap();
        let mut hs = ShmServerHandshake::new(
            srv_sock,
            ShmRawServerConfig {
                shm: ShmConfig {
                    ring_cap: MIN_RING_CAP,
                    max_frame: 1024,
                },
                wake: ShmWakeMode::Enabled,
                ..ShmRawServerConfig::default()
            },
        )
        .unwrap();
        assert!(hs.step().unwrap().is_none());
        assert!(!hs.wants_write());

        let cli_handle = std::thread::spawn(move || {
            connect_shm_raw(
                &cli_sock,
                &ShmRawClientConfig {
                    wake: ShmWakeMode::Enabled,
                    ..ShmRawClientConfig::default()
                },
            )
            .unwrap()
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        let srv_done = loop {
            assert!(Instant::now() < deadline, "server handshake timed out");
            if let Some(done) = hs.step().unwrap() {
                break done;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let cli_done = cli_handle.join().unwrap();
        assert_eq!(srv_done.wake_mode, ShmWakeMode::Enabled);
        assert_eq!(cli_done.wake_mode, ShmWakeMode::Enabled);
        assert!(srv_done.wake.is_some());
        assert!(cli_done.wake.is_some());
        // Calling step() again after completion returns a protocol error.
        assert!(matches!(hs.step(), Err(ShmError::Protocol(_))));
    }

    #[test]
    #[cfg(not(miri))]
    fn nonblocking_server_handshake_refuses_no_wake_when_disallowed_and_latches_done() {
        let (srv_sock, cli_sock) = UnixStream::pair().unwrap();
        let mut hs = ShmServerHandshake::new(
            srv_sock,
            ShmRawServerConfig {
                wake: ShmWakeMode::Enabled,
                allow_no_wake: false,
                ..ShmRawServerConfig::default()
            },
        )
        .unwrap();

        let cli_handle = std::thread::spawn(move || {
            connect_shm_raw(
                &cli_sock,
                &ShmRawClientConfig {
                    wake: ShmWakeMode::None,
                    ..ShmRawClientConfig::default()
                },
            )
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        let first_err = loop {
            assert!(Instant::now() < deadline, "server handshake timed out");
            match hs.step() {
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Ok(Some(_)) => panic!("expected server to refuse ShmWakeMode::None"),
                Err(err) => break err,
            }
        };
        assert!(matches!(first_err, ShmError::Protocol(_)));
        // Error latches Done: subsequent step() fails immediately without re-reading.
        assert!(matches!(hs.step(), Err(ShmError::Protocol(_))));
        drop(hs);
        assert!(cli_handle.join().unwrap().is_err());
    }
}

#[cfg(test)]
mod miri_tests {
    use super::*;

    #[test]
    fn duplex_wrap_around_and_buffer_too_small() {
        // Start near the ring edge so the 4-byte header splits 2+2 across wrap.
        let (shm, mut tx, mut rx) = HeapShm::pair_at(32, 20, 30).unwrap();
        let mut out = Vec::new();
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Empty);

        // Oversized payload is rejected cleanly without mutating the ring.
        assert!(matches!(
            tx.try_write(&[0xaa; 21]),
            Err(ShmError::FrameTooLarge { len: 21, max: 20 })
        ));
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Empty);

        // First frame splits both header (2+2) and payload across offset 32.
        assert!(tx.try_write(b"wrap-payload!").unwrap());
        // Ring has 32 - (4 + 13) = 15 bytes free; 12-byte payload needs 16 -> backpressure.
        assert!(!tx.try_write(&[7u8; 12]).unwrap());
        // 11-byte payload needs 15 -> fits exactly to full capacity.
        assert!(tx.try_write(&[9u8; 11]).unwrap());
        assert!(!tx.try_write(b"x").unwrap());

        // Drain verifies `out` is cleared and payloads match FIFO.
        out.extend_from_slice(b"stale");
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Frame);
        assert_eq!(out, b"wrap-payload!");

        // Now ring is partially free; push an empty frame and close.
        assert!(tx.try_write(b"").unwrap());
        tx.close();
        assert!(matches!(tx.try_write(b"nope"), Err(ShmError::Closed)));

        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Frame);
        assert_eq!(out, [9u8; 11]);
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Frame);
        assert!(out.is_empty());
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Closed);
        assert_eq!(shm.peek_u64(shm.closed_offset()), 1);
    }

    #[test]
    fn corrupted_header_and_ring_bytes_never_cause_ub() {
        let mut out = Vec::new();

        // Bad closed flag.
        let (shm, mut tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_u64(shm.closed_offset(), 2);
        assert!(matches!(tx.try_write(b"a"), Err(ShmError::Protocol(_))));
        assert!(tx.is_faulted());
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // tail < head.
        let (shm, _tx, mut rx) = HeapShm::pair_at(32, 20, 10).unwrap();
        shm.poke_u64(shm.tail_offset(), 9);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // tail - head > cap.
        let (shm, _tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_u64(shm.tail_offset(), 33);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // Tampered consumer head.
        let (shm, _tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_u64(shm.head_offset(), 1);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // Truncated frame header.
        let (shm, _tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_u64(shm.tail_offset(), 2);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // u32::MAX frame length.
        let (shm, _tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_slice(shm.ring_offset(), &u32::MAX.to_le_bytes());
        shm.poke_u64(shm.tail_offset(), 8);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // Frame length exceeds unread bytes.
        let (shm, _tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        shm.poke_slice(shm.ring_offset(), &8u32.to_le_bytes());
        shm.poke_u64(shm.tail_offset(), 6);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // Closed flag cleared after being observed.
        let (shm, mut tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        tx.close();
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Closed);
        shm.poke_u64(shm.closed_offset(), 0);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());

        // Tail advanced after close.
        let (shm, mut tx, mut rx) = HeapShm::pair(32, 20).unwrap();
        tx.close();
        assert_eq!(rx.try_read(&mut out).unwrap(), ReadStatus::Closed);
        shm.poke_u64(shm.tail_offset(), 4);
        assert!(matches!(rx.try_read(&mut out), Err(ShmError::Protocol(_))));
        assert!(rx.is_faulted());
    }

    #[test]
    fn concurrent_spsc_sender_and_receiver_threads() {
        const FRAMES: usize = 64;
        let (_shm, mut tx, mut rx) = HeapShm::pair(64, 32).unwrap();
        let expected: Vec<Vec<u8>> = (0..FRAMES)
            .map(|i| {
                let len = i % 24;
                (0..len)
                    .map(|j| (i.wrapping_mul(37).wrapping_add(j)) as u8)
                    .collect()
            })
            .collect();
        let to_send = expected.clone();

        let producer = std::thread::spawn(move || {
            for frame in &to_send {
                while !tx.try_write(frame).unwrap() {
                    std::thread::yield_now();
                }
            }
            tx.close();
        });

        let mut got = Vec::with_capacity(FRAMES);
        let mut buf = Vec::new();
        loop {
            match rx.try_read(&mut buf).unwrap() {
                ReadStatus::Frame => got.push(buf.clone()),
                ReadStatus::Empty => std::thread::yield_now(),
                ReadStatus::Closed => break,
            }
        }
        producer.join().unwrap();
        assert_eq!(got, expected);
    }
}
