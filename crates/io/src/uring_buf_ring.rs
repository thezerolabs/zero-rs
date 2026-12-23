//! `io_uring` provided-buffer pool (`PROVIDE_BUFFERS`) and multishot receive
//! (`RECV_MULTISHOT`) support for zero-idle-buffer socket I/O.
//!
//! Idle connections hold zero heap read buffers. Instead, an edge thread owns
//! one shared [`ProvidedBufPool`] whose fixed-size slots are registered with
//! the kernel via `IORING_OP_PROVIDE_BUFFERS` and consumed on demand by
//! `IORING_OP_RECV` with `IORING_RECV_MULTISHOT` and `IOSQE_BUFFER_SELECT`.
//! When data arrives on a socket, the kernel selects one buffer from the group
//! and hands its identifier back in the completion queue entry; the caller
//! receives an RAII [`BufLease`] and drops it as soon as the bytes are parsed
//! or forwarded, immediately queueing the slot for replenishment back to the
//! kernel.
//!
//! On non-Linux targets (such as macOS) or on kernels/containers where
//! `io_uring` provided-buffer multishot receives are unavailable,
//! [`probe_multishot_recv_support`] reports [`MultishotRecvSupport::Unsupported`]
//! and [`UringRecvRing::new`] returns [`io::ErrorKind::Unsupported`] so callers
//! activate their fallback receive path cleanly.

use std::alloc::{self, Layout};
use std::io;
use std::ops::Deref;
use std::os::unix::io::RawFd;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;
#[cfg(target_os = "linux")]
use std::thread::{self, ThreadId};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use io_uring::{IoUring, Probe, cqueue, opcode, types};

/// Default number of buffer slots in a [`BufRingConfig`].
pub const DEFAULT_BUF_COUNT: u16 = 64;

/// Default byte size of each buffer slot in a [`BufRingConfig`] (4 KiB).
pub const DEFAULT_BUF_SIZE: usize = 4096;

/// Default submission queue size when constructing a [`UringRecvRing`].
pub const DEFAULT_RECV_SQ_ENTRIES: u32 = 256;

/// High-bit tag mask reserved for internal `PROVIDE_BUFFERS` and
/// `ASYNC_CANCEL` submission queue entries inside [`UringRecvRing`].
///
/// Caller-supplied `conn_tag` values passed to
/// [`UringRecvRing::arm_recv_multishot`] must leave bit 63 clear.
pub const INTERNAL_TAG_BIT: u64 = 1 << 63;

#[cfg(target_os = "linux")]
const PROVIDE_TAG: u64 = INTERNAL_TAG_BIT | 1;

/// Bit marking replenish `PROVIDE_BUFFERS` SQEs whose low 32 bits encode
/// `(start_id << 16) | run_len`. Always paired with [`INTERNAL_TAG_BIT`].
#[cfg(any(target_os = "linux", test))]
const PROVIDE_REPLENISH_BIT: u64 = 1 << 62;

#[cfg(any(target_os = "linux", test))]
const fn encode_provide_replenish_tag(start_id: u16, run_len: u16) -> u64 {
    INTERNAL_TAG_BIT | PROVIDE_REPLENISH_BIT | ((start_id as u64) << 16) | (run_len as u64)
}

#[cfg(target_os = "linux")]
const CANCEL_TAG: u64 = INTERNAL_TAG_BIT | 2;

/// The cancel of every armed receive that dropping a [`UringRecvRing`]
/// submits.
#[cfg(target_os = "linux")]
const DRAIN_TAG: u64 = INTERNAL_TAG_BIT | 3;

/// The longest a dropped [`UringRecvRing`] waits for the kernel to end its
/// armed receives. Past it, the drop leaks the buffer memory instead.
#[cfg(target_os = "linux")]
const DRAIN_BOUND: Duration = Duration::from_secs(1);

/// How long one wait of the drain lasts before it asks the kernel to cancel
/// again.
#[cfg(target_os = "linux")]
const DRAIN_TICK: Duration = Duration::from_millis(10);

/// Configuration for a provided-buffer group shared across sockets on one ring.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BufRingConfig {
    /// Buffer group identifier (`bgid`) passed to `PROVIDE_BUFFERS` and
    /// `RECV_MULTISHOT`.
    pub group_id: u16,
    /// Number of fixed-size buffer slots in the group (at least 1).
    pub buf_count: u16,
    /// Byte capacity of each buffer slot (at least 1 and at most `i32::MAX`).
    pub buf_size: usize,
}

impl BufRingConfig {
    /// Creates a new provided-buffer group configuration.
    pub const fn new(group_id: u16, buf_count: u16, buf_size: usize) -> BufRingConfig {
        BufRingConfig {
            group_id,
            buf_count,
            buf_size,
        }
    }

    /// Total backing memory in bytes across all slots, or `None` on overflow.
    pub const fn total_bytes(&self) -> Option<usize> {
        (self.buf_count as usize).checked_mul(self.buf_size)
    }

    /// Checks that the configuration satisfies kernel `PROVIDE_BUFFERS` bounds.
    pub fn validate(&self) -> io::Result<()> {
        if self.buf_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_count must be at least 1",
            ));
        }
        if self.buf_size == 0 || self.buf_size > i32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_size must be between 1 and i32::MAX bytes",
            ));
        }
        let Some(total) = self.total_bytes() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_count * buf_size overflows usize",
            ));
        };
        if total > isize::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total buffer pool size exceeds allocation limit",
            ));
        }
        Ok(())
    }
}

impl Default for BufRingConfig {
    fn default() -> BufRingConfig {
        BufRingConfig {
            group_id: 0,
            buf_count: DEFAULT_BUF_COUNT,
            buf_size: DEFAULT_BUF_SIZE,
        }
    }
}

/// Startup probe outcome for `io_uring` `PROVIDE_BUFFERS` + `RECV_MULTISHOT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultishotRecvSupport {
    /// The running kernel accepts both `IORING_OP_PROVIDE_BUFFERS` and
    /// multishot `IORING_OP_RECV` with `IOSQE_BUFFER_SELECT`.
    Supported,
    /// Provided-buffer multishot receives are unavailable; callers should use
    /// the fallback receive path.
    Unsupported {
        /// Human-readable reason explaining why support was not detected.
        reason: &'static str,
    },
}

impl MultishotRecvSupport {
    /// Returns `true` when provided-buffer multishot receives are supported.
    pub const fn is_supported(&self) -> bool {
        matches!(self, MultishotRecvSupport::Supported)
    }
}

/// Probes whether the current operating system and kernel support `io_uring`
/// `PROVIDE_BUFFERS` combined with `RECV_MULTISHOT` (`IORING_RECV_MULTISHOT` +
/// `IOSQE_BUFFER_SELECT`).
///
/// On Linux, this constructs a small ephemeral ring, checks opcode capability
/// via `IORING_REGISTER_PROBE`, and performs a non-destructive 1-byte
/// provided-buffer multishot receive on an ephemeral non-blocking Unix
/// socketpair so kernels older than 6.0 (which support `IORING_OP_RECV` but
/// reject `IORING_RECV_MULTISHOT` with `EINVAL`) are detected accurately.
///
/// On non-Linux targets, this returns [`MultishotRecvSupport::Unsupported`].
pub fn probe_multishot_recv_support() -> MultishotRecvSupport {
    static PROBE: std::sync::OnceLock<MultishotRecvSupport> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(|| {
            // Run the ephemeral io_uring probe on a short-lived helper thread
            // so Linux `io_ring_exit_work` teardown (`TWA_SIGNAL` /
            // `TIF_NOTIFY_SIGNAL`) never interrupts blocking socket syscalls
            // with `EINTR` on the calling thread.
            std::thread::Builder::new()
                .name("zr-uring-probe".into())
                .spawn(probe_multishot_recv_os)
                .ok()
                .and_then(|h| h.join().ok())
                .unwrap_or_else(probe_multishot_recv_os)
        })
        .clone()
}

#[cfg(not(target_os = "linux"))]
fn probe_multishot_recv_os() -> MultishotRecvSupport {
    MultishotRecvSupport::Unsupported {
        reason: "io_uring provided-buffer multishot receive requires Linux",
    }
}

#[cfg(target_os = "linux")]
fn probe_multishot_recv_os() -> MultishotRecvSupport {
    // First confirm io_uring creation and opcode advertisement.
    {
        let Ok(ring) = IoUring::new(8) else {
            return MultishotRecvSupport::Unsupported {
                reason: "io_uring_setup rejected by kernel or container policy",
            };
        };
        let mut probe = Probe::new();
        if ring.submitter().register_probe(&mut probe).is_err() {
            return MultishotRecvSupport::Unsupported {
                reason: "IORING_REGISTER_PROBE failed",
            };
        }
        if !probe.is_supported(opcode::ProvideBuffers::CODE) {
            return MultishotRecvSupport::Unsupported {
                reason: "IORING_OP_PROVIDE_BUFFERS not supported by kernel",
            };
        }
        if !probe.is_supported(opcode::RecvMulti::CODE) {
            return MultishotRecvSupport::Unsupported {
                reason: "IORING_OP_RECV not supported by kernel",
            };
        }
    }

    // Perform a live non-destructive 1-byte multishot recv on an ephemeral
    // non-blocking Unix socketpair to confirm `IORING_RECV_MULTISHOT` (6.0+).
    // Declaration order (`buf`, then `rx_fd`, then `ring`) guarantees `ring`
    // is always dropped before `rx_fd` and `buf` on every exit path.
    let mut buf = [0u8; 64];
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid, properly aligned 2-element `c_int` array
    // writable by `socketpair`.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return MultishotRecvSupport::Unsupported {
            reason: "ephemeral socketpair failed during multishot recv probe",
        };
    }
    // SAFETY: `socketpair` succeeded and returned two newly opened, exclusively
    // owned file descriptors.
    let rx_fd = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: as above for `fds[1]`.
    let tx_fd = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fds[1]) };

    let byte: [u8; 1] = [0x5a];
    // SAFETY: `tx_fd` is open and `byte` is a valid 1-byte readable buffer.
    let wrote = unsafe {
        libc::send(
            std::os::unix::io::AsRawFd::as_raw_fd(&tx_fd),
            byte.as_ptr().cast(),
            1,
            libc::MSG_NOSIGNAL,
        )
    };
    if wrote != 1 {
        return MultishotRecvSupport::Unsupported {
            reason: "failed to seed ephemeral probe socketpair",
        };
    }
    // Close the writer immediately so the multishot recv sees the 1 byte and
    // then terminates on EOF without blocking.
    drop(tx_fd);

    let Ok(mut ring) = IoUring::new(8) else {
        return MultishotRecvSupport::Unsupported {
            reason: "io_uring_setup rejected by kernel or container policy",
        };
    };

    let provide = opcode::ProvideBuffers::new(buf.as_mut_ptr(), buf.len() as i32, 1, 0, 0)
        .build()
        .user_data(PROVIDE_TAG);
    // SAFETY: `provide` hands the kernel the address of `buf`'s 64 bytes,
    // which stay valid while `ring` lives. The kernel writes there only for
    // a receive that selects the buffer, and only the receive below can;
    // see its note for why that ends before `buf` goes away.
    let pushed = unsafe { ring.submission().push(&provide).is_ok() };
    if !pushed || ring.submit_and_wait(1).is_err() {
        return MultishotRecvSupport::Unsupported {
            reason: "failed to submit PROVIDE_BUFFERS probe",
        };
    }
    let Some(provide_cqe) = ring.completion().next() else {
        return MultishotRecvSupport::Unsupported {
            reason: "missing completion for PROVIDE_BUFFERS probe",
        };
    };
    if provide_cqe.result() < 0 {
        return MultishotRecvSupport::Unsupported {
            reason: "kernel rejected PROVIDE_BUFFERS probe",
        };
    }

    let recv = opcode::RecvMulti::new(types::Fd(std::os::unix::io::AsRawFd::as_raw_fd(&rx_fd)), 0)
        .build()
        .user_data(1);
    // SAFETY: closing the ring does not by itself end the kernel's use of
    // `buf`, so this rests on the group holding one buffer only. The byte and
    // the end of the stream are queued before the receive is submitted, so
    // the kernel serves it at submission: it consumes the one buffer, after
    // which no buffer is left to select and nothing is written to `buf`
    // again, or it fails without selecting one. `rx_fd` outlives the
    // submission.
    let pushed = unsafe { ring.submission().push(&recv).is_ok() };
    if !pushed || ring.submit_and_wait(1).is_err() {
        return MultishotRecvSupport::Unsupported {
            reason: "failed to submit RECV_MULTISHOT probe",
        };
    }

    let first_cqe = ring.completion().next();
    match first_cqe {
        Some(cqe) if cqe.result() == 1 && cqueue::buffer_select(cqe.flags()) == Some(0) => {
            if cqueue::more(cqe.flags()) {
                let _ = ring.submit_and_wait(1);
                let mut cq = ring.completion();
                while cq.next().is_some() {}
            }
            MultishotRecvSupport::Supported
        }
        Some(cqe) if cqe.result() == -libc::EINVAL => MultishotRecvSupport::Unsupported {
            reason: "kernel rejected IORING_RECV_MULTISHOT (requires Linux >= 6.0)",
        },
        _ => MultishotRecvSupport::Unsupported {
            reason: "unexpected completion from RECV_MULTISHOT probe",
        },
    }
}

/// Contiguous backing memory for [`ProvidedBufPool`], never reallocated or
/// moved while the pool or any [`BufLease`] is alive.
struct RawSlotBacking {
    ptr: NonNull<u8>,
    layout: Layout,
    buf_count: u16,
    buf_size: usize,
}

// SAFETY: `RawSlotBacking` owns its allocation exclusively. Disjoint slots are
// governed by the `SlotState` state machine under `PoolInner::state` so no two
// references alias the same slot bytes.
unsafe impl Send for RawSlotBacking {}
// SAFETY: Shared references to `RawSlotBacking` only compute disjoint slot
// pointers synchronized through `PoolInner::state`.
unsafe impl Sync for RawSlotBacking {}

impl RawSlotBacking {
    fn new(config: BufRingConfig) -> io::Result<RawSlotBacking> {
        config.validate()?;
        let total = config
            .total_bytes()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pool size overflow"))?;
        let layout = Layout::from_size_align(total, 64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid pool layout"))?;
        // SAFETY: `config.validate()` guarantees `total >= 1` and `<= isize::MAX`.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            alloc::handle_alloc_error(layout);
        };
        Ok(RawSlotBacking {
            ptr,
            layout,
            buf_count: config.buf_count,
            buf_size: config.buf_size,
        })
    }

    fn slot_ptr(&self, buf_id: u16) -> *mut u8 {
        assert!(
            buf_id < self.buf_count,
            "buffer id {buf_id} out of range for pool of {} slots",
            self.buf_count
        );
        let offset = usize::from(buf_id) * self.buf_size;
        // SAFETY: `buf_id < buf_count` guarantees `offset < layout.size()`, so
        // the resulting pointer stays strictly within the allocated object.
        unsafe { self.ptr.as_ptr().add(offset) }
    }
}

impl Drop for RawSlotBacking {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated via `alloc::alloc_zeroed` with
        // `self.layout` and is freed once here after all leases and rings have
        // dropped.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

/// Exclusive ownership state of one slot inside [`ProvidedBufPool`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SlotState {
    /// Held in user space, available for local leasing or initial registration.
    Free,
    /// Provided to the Linux kernel via `IORING_OP_PROVIDE_BUFFERS`. User space
    /// must not read or write this slot while in this state.
    #[cfg(any(target_os = "linux", test))]
    Provided,
    /// Leased to exactly one live [`BufLease`].
    Leased,
    /// Returned when its [`BufLease`] dropped; awaiting replenishment back to
    /// the kernel ring (or local reclaim).
    PendingReplenish,
}

struct PoolState {
    slots: Vec<SlotState>,
    pending_replenish: Vec<u16>,
    free_list: Vec<u16>,
    provided: usize,
    leased: usize,
    leases_total: u64,
    replenishes_total: u64,
}

impl PoolState {
    fn new(buf_count: u16) -> PoolState {
        let count = usize::from(buf_count);
        let free_list = (0..buf_count).rev().collect();
        PoolState {
            slots: vec![SlotState::Free; count],
            pending_replenish: Vec::with_capacity(count),
            free_list,
            provided: 0,
            leased: 0,
            leases_total: 0,
            replenishes_total: 0,
        }
    }
}

struct PoolInner {
    config: BufRingConfig,
    backing: RawSlotBacking,
    state: Mutex<PoolState>,
}

impl PoolInner {
    fn lock_state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn return_lease(&self, buf_id: u16) {
        let mut st = self.lock_state();
        let idx = usize::from(buf_id);
        if st.slots.get(idx) == Some(&SlotState::Leased) {
            st.slots[idx] = SlotState::PendingReplenish;
            st.leased -= 1;
            st.pending_replenish.push(buf_id);
        }
    }
}

/// Snapshot of [`ProvidedBufPool`] slot occupancy and replenishment statistics.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProvidedBufPoolStats {
    /// Buffer group identifier (`bgid`).
    pub group_id: u16,
    /// Total fixed-size buffer slots in the pool.
    pub buf_count: u16,
    /// Byte size of each slot.
    pub buf_size: usize,
    /// Total backing memory in bytes across all slots.
    pub total_bytes: usize,
    /// Slots currently provided to the kernel via `PROVIDE_BUFFERS`.
    pub provided: usize,
    /// Slots currently checked out via live [`BufLease`] handles.
    pub leased: usize,
    /// Slots returned by dropped [`BufLease`] handles awaiting replenishment.
    pub pending_replenish: usize,
    /// Slots sitting free in user space.
    pub free: usize,
    /// Cumulative number of buffer leases issued.
    pub leases_total: u64,
    /// Cumulative number of buffer slots replenished back to the pool/kernel.
    pub replenishes_total: u64,
    /// Heap buffer bytes held by an idle connection (always `0`).
    pub idle_conn_bytes: usize,
}

/// Shared pool of fixed-size receive buffers for `io_uring` `PROVIDE_BUFFERS`
/// and `RECV_MULTISHOT`.
///
/// Connections hold zero heap buffers while idle ([`Self::idle_conn_bytes`] is
/// always `0`). A slot is leased via [`BufLease`] only for the brief duration
/// while a completed receive payload is processed, and dropping [`BufLease`]
/// immediately queues the slot for replenishment back to the ring.
#[derive(Clone)]
pub struct ProvidedBufPool {
    inner: Arc<PoolInner>,
}

impl ProvidedBufPool {
    /// Allocates a new provided-buffer pool with the given [`BufRingConfig`].
    pub fn new(config: BufRingConfig) -> io::Result<ProvidedBufPool> {
        let backing = RawSlotBacking::new(config)?;
        let state = PoolState::new(config.buf_count);
        Ok(ProvidedBufPool {
            inner: Arc::new(PoolInner {
                config,
                backing,
                state: Mutex::new(state),
            }),
        })
    }

    /// Returns the pool's configuration.
    pub fn config(&self) -> BufRingConfig {
        self.inner.config
    }

    /// Bytes of receive buffer memory retained per idle connection (always `0`).
    pub const fn idle_conn_bytes(&self) -> usize {
        0
    }

    /// Number of buffers currently leased out as live [`BufLease`] handles.
    pub fn leased_count(&self) -> usize {
        self.inner.lock_state().leased
    }

    /// Number of returned buffers waiting to be replenished to the kernel ring
    /// or reclaimed locally.
    pub fn pending_replenish_count(&self) -> usize {
        self.inner.lock_state().pending_replenish.len()
    }

    /// Returns a consistent snapshot of the pool's slot counts and totals.
    pub fn stats(&self) -> ProvidedBufPoolStats {
        let st = self.inner.lock_state();
        let cfg = self.inner.config;
        ProvidedBufPoolStats {
            group_id: cfg.group_id,
            buf_count: cfg.buf_count,
            buf_size: cfg.buf_size,
            total_bytes: usize::from(cfg.buf_count) * cfg.buf_size,
            provided: st.provided,
            leased: st.leased,
            pending_replenish: st.pending_replenish.len(),
            free: st.free_list.len(),
            leases_total: st.leases_total,
            replenishes_total: st.replenishes_total,
            idle_conn_bytes: 0,
        }
    }

    /// Moves all locally returned slots (`PendingReplenish`) back to the free
    /// list, returning how many slots were reclaimed.
    ///
    /// On Linux with a [`UringRecvRing`], call [`UringRecvRing::replenish`]
    /// instead so returned slots are provided back to the kernel via
    /// `IORING_OP_PROVIDE_BUFFERS`.
    pub fn reclaim_returned(&self) -> usize {
        let mut st = self.inner.lock_state();
        let mut reclaimed = 0;
        while let Some(buf_id) = st.pending_replenish.pop() {
            let idx = usize::from(buf_id);
            if st.slots[idx] == SlotState::PendingReplenish {
                st.slots[idx] = SlotState::Free;
                st.free_list.push(buf_id);
                reclaimed += 1;
            }
        }
        st.replenishes_total += reclaimed as u64;
        reclaimed
    }

    /// Portable, safe checkout of one free slot populated with `data`,
    /// returning an RAII [`BufLease`].
    ///
    /// Useful for fallback paths and cross-platform testing of the lease/return
    /// lifecycle. Returns [`io::ErrorKind::WouldBlock`] if no free slot is
    /// currently available, or [`io::ErrorKind::InvalidInput`] if `data.len()`
    /// exceeds `buf_size`.
    pub fn lease_copy(&self, data: &[u8]) -> io::Result<BufLease> {
        if data.len() > self.inner.config.buf_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "payload exceeds provided buffer slot size",
            ));
        }
        let buf_id = {
            let mut st = self.inner.lock_state();
            let Some(id) = st.free_list.pop() else {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "provided buffer pool has no free slots",
                ));
            };
            st.slots[usize::from(id)] = SlotState::Leased;
            st.leased += 1;
            st.leases_total += 1;
            id
        };
        let ptr = self.inner.backing.slot_ptr(buf_id);
        // SAFETY: `buf_id` just transitioned exclusively from `Free` to
        // `Leased`, so no other thread or kernel operation accesses this slot,
        // and `data.len() <= buf_size` guarantees the write stays within slot
        // bounds.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        Ok(BufLease {
            inner: Arc::clone(&self.inner),
            buf_id,
            len: data.len(),
        })
    }

    /// Transitions a kernel-provided slot `buf_id` to `Leased` after a
    /// `RECV_MULTISHOT` CQE returns `len` bytes in that slot.
    #[cfg(target_os = "linux")]
    fn lease_from_cqe(&self, buf_id: u16, len: usize) -> io::Result<BufLease> {
        if usize::from(buf_id) >= usize::from(self.inner.config.buf_count)
            || len > self.inner.config.buf_size
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel reported out-of-range buffer id or length",
            ));
        }
        let mut st = self.inner.lock_state();
        let idx = usize::from(buf_id);
        if st.slots[idx] != SlotState::Provided {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel selected buffer slot not in Provided state",
            ));
        }
        st.slots[idx] = SlotState::Leased;
        st.provided -= 1;
        st.leased += 1;
        st.leases_total += 1;
        drop(st);
        Ok(BufLease {
            inner: Arc::clone(&self.inner),
            buf_id,
            len,
        })
    }

    /// Marks a kernel-provided slot returned on a zero-length / error CQE as
    /// pending replenishment so it is not leaked.
    #[cfg(target_os = "linux")]
    fn recycle_provided_on_empty_cqe(&self, buf_id: u16) {
        let mut st = self.inner.lock_state();
        let idx = usize::from(buf_id);
        if st.slots.get(idx) == Some(&SlotState::Provided) {
            st.slots[idx] = SlotState::PendingReplenish;
            st.provided -= 1;
            st.pending_replenish.push(buf_id);
        }
    }

    /// Rolls back slots in `start_id..start_id + run_len` that are currently in
    /// `SlotState::Provided` back to `SlotState::PendingReplenish` after a
    /// failed replenish `PROVIDE_BUFFERS` CQE.
    #[cfg(any(target_os = "linux", test))]
    fn rollback_failed_provide(&self, start_id: u16, run_len: u16) {
        let mut st = self.inner.lock_state();
        for offset in 0..run_len {
            let Some(id) = start_id.checked_add(offset) else {
                break;
            };
            let idx = usize::from(id);
            if st.slots.get(idx) == Some(&SlotState::Provided) {
                st.slots[idx] = SlotState::PendingReplenish;
                st.provided = st.provided.saturating_sub(1);
                st.replenishes_total = st.replenishes_total.saturating_sub(1);
                st.pending_replenish.push(id);
            }
        }
    }

    /// Drains pending replenish slots, sorts them, and invokes `submit_run` for
    /// each contiguous `(addr, buf_size, run_len, group_id, start_id)` run
    /// after marking those slots `SlotState::Provided`. On error, rolls back
    /// the current run and re-queues every remaining unsubmitted slot.
    #[cfg(any(target_os = "linux", test))]
    fn replenish_runs(
        &self,
        mut submit_run: impl FnMut(*mut u8, usize, u16, u16, u16) -> io::Result<()>,
    ) -> io::Result<usize> {
        let mut to_provide = {
            let mut st = self.inner.lock_state();
            if st.pending_replenish.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut st.pending_replenish)
        };
        to_provide.sort_unstable();

        let cfg = self.config();
        let mut submitted_slots = 0usize;
        let mut i = 0usize;

        while i < to_provide.len() {
            let start_id = to_provide[i];
            let mut run_len: u16 = 1;
            while i + usize::from(run_len) < to_provide.len()
                && to_provide[i + usize::from(run_len)] == start_id.wrapping_add(run_len)
            {
                run_len += 1;
            }

            let addr = self.inner.backing.slot_ptr(start_id);
            // Transition this run to `Provided` before exposing pointers to the
            // kernel; if pushing or submitting fails, roll them back below.
            {
                let mut st = self.inner.lock_state();
                for offset in 0..run_len {
                    let id = start_id + offset;
                    st.slots[usize::from(id)] = SlotState::Provided;
                }
                st.provided += usize::from(run_len);
            }

            if let Err(err) = submit_run(addr, cfg.buf_size, run_len, cfg.group_id, start_id) {
                // Roll back this run and every remaining unsubmitted slot.
                let mut st = self.inner.lock_state();
                for offset in 0..run_len {
                    let id = start_id + offset;
                    st.slots[usize::from(id)] = SlotState::PendingReplenish;
                    st.provided -= 1;
                    st.pending_replenish.push(id);
                }
                for &rem in &to_provide[i + usize::from(run_len)..] {
                    st.pending_replenish.push(rem);
                }
                return Err(err);
            }
            submitted_slots += usize::from(run_len);
            i += usize::from(run_len);
        }

        Ok(submitted_slots)
    }
}

impl std::fmt::Debug for ProvidedBufPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvidedBufPool")
            .field("stats", &self.stats())
            .finish()
    }
}

/// RAII handle owning one leased slot from a [`ProvidedBufPool`].
///
/// Dropping a `BufLease` immediately releases the slot back to the pool's
/// replenishment queue so idle connections retain zero bytes of I/O buffers.
pub struct BufLease {
    inner: Arc<PoolInner>,
    buf_id: u16,
    len: usize,
}

impl BufLease {
    /// Identifier of this buffer slot within its buffer group.
    pub const fn buf_id(&self) -> u16 {
        self.buf_id
    }

    /// Identifier of the buffer group (`bgid`) owning this slot.
    pub fn group_id(&self) -> u16 {
        self.inner.config.group_id
    }

    /// Number of valid received bytes in this lease.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the leased payload is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the received payload bytes held by this lease.
    pub fn as_slice(&self) -> &[u8] {
        let ptr = self.inner.backing.slot_ptr(self.buf_id);
        // SAFETY: This `BufLease` holds exclusive ownership of slot `buf_id`
        // (in `SlotState::Leased`) until `Drop` runs. All `len` bytes were
        // initialized either by `alloc_zeroed`, `lease_copy`, or the completed
        // kernel `RecvMulti` write, and `len <= buf_size`.
        unsafe { std::slice::from_raw_parts(ptr, self.len) }
    }
}

impl Deref for BufLease {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for BufLease {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for BufLease {
    fn drop(&mut self) {
        self.inner.return_lease(self.buf_id);
    }
}

impl std::fmt::Debug for BufLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufLease")
            .field("group_id", &self.group_id())
            .field("buf_id", &self.buf_id)
            .field("len", &self.len)
            .finish()
    }
}

/// Returns `true` when `err` is `-ECANCELED` from an explicit `io_uring`
/// `ASYNC_CANCEL` operation.
pub fn is_uring_canceled_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(libc::ECANCELED)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = err;
        false
    }
}

/// One event produced by a `RECV_MULTISHOT` completion on [`UringRecvRing`].
#[derive(Debug)]
pub enum RecvCompletion {
    /// Received bytes carried in a leased provided buffer.
    ///
    /// When `more` is `false`, the multishot operation terminated and must be
    /// re-armed if the connection remains open.
    Data {
        /// Caller-supplied connection identifier passed to
        /// [`UringRecvRing::arm_recv_multishot`].
        conn_tag: u64,
        /// Leased buffer holding the received bytes; drop promptly to return
        /// the slot to the pool.
        lease: BufLease,
        /// Whether `IORING_CQE_F_MORE` is set (multishot remains armed).
        more: bool,
    },
    /// Peer closed the write side of the socket (0-byte read).
    Eof {
        /// Caller-supplied connection identifier.
        conn_tag: u64,
        /// Whether `IORING_CQE_F_MORE` is set.
        more: bool,
    },
    /// The provided-buffer group was temporarily exhausted (`-ENOBUFS`).
    ///
    /// Call [`UringRecvRing::replenish`] once leases are dropped and re-arm
    /// the socket if `more` is `false`.
    NoBuffers {
        /// Caller-supplied connection identifier.
        conn_tag: u64,
        /// Whether `IORING_CQE_F_MORE` is set.
        more: bool,
    },
    /// Socket receive failed with an OS error.
    Error {
        /// Caller-supplied connection identifier.
        conn_tag: u64,
        /// Underlying OS error.
        error: io::Error,
        /// Whether `IORING_CQE_F_MORE` is set.
        more: bool,
    },
}

/// `io_uring` multishot receive driver backed by a [`ProvidedBufPool`].
///
/// On Linux, registers all slots of its [`ProvidedBufPool`] into the ring via
/// `IORING_OP_PROVIDE_BUFFERS`, arms sockets with `IORING_OP_RECV`
/// (`IORING_RECV_MULTISHOT` + `IOSQE_BUFFER_SELECT`), and automatically
/// replenishes dropped [`BufLease`] slots back to the kernel.
///
/// On non-Linux targets, [`UringRecvRing::new`] returns
/// [`io::ErrorKind::Unsupported`].
///
/// # Dropping
///
/// The kernel may write into a provided buffer for as long as a receive is
/// armed, and closing the ring does not end an armed receive before the
/// close returns. So dropping the ring first cancels every armed receive and
/// waits, up to one second, until the kernel has posted the last completion
/// of each; only then is the buffer memory freed. That wait needs the thread
/// that armed the receives: the kernel finishes them there. Dropped on
/// another thread, with a receive still armed, or when the wait fails or
/// runs out, the ring leaks its buffer memory for the rest of the process
/// rather than free memory the kernel may still write. Drop the ring on the
/// thread that armed it, or after every receive has ended (a completion with
/// `more == false`), to get the memory back.
pub struct UringRecvRing {
    #[cfg(target_os = "linux")]
    ring: IoUring,
    pool: ProvidedBufPool,
    #[cfg(target_os = "linux")]
    pending_events: VecDeque<RecvCompletion>,
    /// Receives pushed to the submission queue whose last completion (the
    /// one without `IORING_CQE_F_MORE`) has not been reaped yet. The kernel
    /// may select a provided buffer for any of them.
    #[cfg(target_os = "linux")]
    armed: usize,
    /// The thread that armed every receive counted in `armed`, or `None`
    /// when more than one thread did. Meaningless while `armed` is zero.
    #[cfg(target_os = "linux")]
    armer: Option<ThreadId>,
}

impl UringRecvRing {
    /// Creates a new `io_uring` multishot receive ring and registers every slot
    /// of a fresh [`ProvidedBufPool`] via `IORING_OP_PROVIDE_BUFFERS`.
    ///
    /// Returns [`io::ErrorKind::Unsupported`] on non-Linux platforms or kernels
    /// that lack provided-buffer multishot receive support.
    #[cfg(target_os = "linux")]
    pub fn new(config: BufRingConfig, sq_entries: u32) -> io::Result<UringRecvRing> {
        config.validate()?;
        if !probe_multishot_recv_support().is_supported() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel does not support io_uring PROVIDE_BUFFERS + RECV_MULTISHOT",
            ));
        }
        let entries = sq_entries.max(16).next_power_of_two();
        // No receive is armed on an early error return, so no request can
        // select a buffer and the order the two drop in does not matter.
        let pool = ProvidedBufPool::new(config)?;
        let mut ring = IoUring::new(entries)?;

        let base_ptr = pool.inner.backing.slot_ptr(0);
        let provide = opcode::ProvideBuffers::new(
            base_ptr,
            config.buf_size as i32,
            config.buf_count,
            config.group_id,
            0,
        )
        .build()
        .user_data(PROVIDE_TAG);

        // SAFETY: this hands the kernel only the slots' addresses; it writes
        // there only for an armed receive. The backing memory never moves,
        // and it is freed only once no receive is armed: on an error below
        // none is, and `UringRecvRing`'s `Drop` waits for every armed
        // receive to end or leaks the memory. All slots start in `Free` and
        // transition to `Provided` before any user code can observe them.
        unsafe {
            ring.submission()
                .push(&provide)
                .map_err(|_| io::Error::other("io_uring submission queue full"))?;
        }
        ring.submit_and_wait(1)?;
        let cqe = ring
            .completion()
            .next()
            .ok_or_else(|| io::Error::other("missing completion for initial PROVIDE_BUFFERS"))?;
        if cqe.result() < 0 {
            return Err(io::Error::from_raw_os_error(-cqe.result()));
        }

        {
            let mut st = pool.inner.lock_state();
            st.free_list.clear();
            st.slots.fill(SlotState::Provided);
            st.provided = usize::from(config.buf_count);
        }

        Ok(UringRecvRing {
            ring,
            pool,
            pending_events: VecDeque::new(),
            armed: 0,
            armer: None,
        })
    }

    /// Creates a new `io_uring` multishot receive ring.
    ///
    /// Always returns [`io::ErrorKind::Unsupported`] on non-Linux platforms so
    /// callers fall back cleanly.
    #[cfg(not(target_os = "linux"))]
    pub fn new(config: BufRingConfig, _sq_entries: u32) -> io::Result<UringRecvRing> {
        config.validate()?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Returns a reference to the underlying [`ProvidedBufPool`].
    pub fn pool(&self) -> &ProvidedBufPool {
        &self.pool
    }

    /// Returns the raw `io_uring` file descriptor on Linux so an `epoll` /
    /// `mio::Poll` event loop can wake on completion queue readiness without
    /// spinning (`None` on non-Linux targets).
    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> Option<RawFd> {
        Some(std::os::unix::io::AsRawFd::as_raw_fd(&self.ring))
    }

    /// Returns the raw `io_uring` file descriptor (`None` on non-Linux targets).
    #[cfg(not(target_os = "linux"))]
    pub fn raw_fd(&self) -> Option<RawFd> {
        None
    }

    /// Number of currently armed multishot receives whose final (`!more`)
    /// completion has not yet been reaped.
    #[cfg(target_os = "linux")]
    pub fn armed_count(&self) -> usize {
        self.armed
    }

    /// Number of currently armed multishot receives (`0` on non-Linux targets).
    #[cfg(not(target_os = "linux"))]
    pub fn armed_count(&self) -> usize {
        0
    }

    /// Reaps any ready CQEs without blocking and returns `true` when at least
    /// one [`RecvCompletion`] is buffered for [`Self::poll_completions`].
    #[cfg(target_os = "linux")]
    pub fn has_pending_completions(&mut self) -> bool {
        self.reap_cqes();
        !self.pending_events.is_empty()
    }

    /// Returns `true` when at least one completion is buffered (`false` on
    /// non-Linux targets).
    #[cfg(not(target_os = "linux"))]
    pub fn has_pending_completions(&mut self) -> bool {
        false
    }

    /// Arms a multishot receive (`IORING_OP_RECV` with `IORING_RECV_MULTISHOT`
    /// and `IOSQE_BUFFER_SELECT`) for socket descriptor `fd` tagged with
    /// `conn_tag`.
    ///
    /// `conn_tag` must have [`INTERNAL_TAG_BIT`] clear. The caller must keep
    /// `fd` open until a completion arrives with `more == false` or
    /// [`Self::cancel_recv`] finishes.
    ///
    /// Drop the ring on the thread that armed its receives; see
    /// [`UringRecvRing`]'s section on dropping.
    #[cfg(target_os = "linux")]
    pub fn arm_recv_multishot(&mut self, fd: RawFd, conn_tag: u64) -> io::Result<()> {
        if conn_tag & INTERNAL_TAG_BIT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conn_tag must not set INTERNAL_TAG_BIT",
            ));
        }
        let sqe = opcode::RecvMulti::new(types::Fd(fd), self.pool.config().group_id)
            .build()
            .user_data(conn_tag);
        // SAFETY: `RecvMulti` writes only into buffers owned by the kernel in
        // `group_id` (all in `SlotState::Provided`, inside `self.pool`'s
        // backing memory). The receive is counted in `armed` as soon as it is
        // queued, and that memory is freed only once every counted receive
        // has posted its last completion: `Drop` waits for that or leaks the
        // memory. `fd` is kept valid by the caller while armed.
        unsafe {
            if self.ring.submission().push(&sqe).is_err() {
                self.ring.submit()?;
                self.ring
                    .submission()
                    .push(&sqe)
                    .map_err(|_| io::Error::other("io_uring submission queue full"))?;
            }
        }
        // Counted from the moment it is queued: if the submit below fails,
        // the entry stays queued and goes to the kernel with the next one.
        self.note_armed();
        self.ring.submit()?;
        Ok(())
    }

    /// Counts one more armed receive, armed by this thread.
    #[cfg(target_os = "linux")]
    fn note_armed(&mut self) {
        let me = thread::current().id();
        if self.armed == 0 {
            self.armer = Some(me);
        } else if self.armer != Some(me) {
            self.armer = None;
        }
        self.armed += 1;
    }

    /// Counts, in `armed`, the end of an armed receive whose completion was
    /// just reaped with `flags`, if it is that receive's last.
    #[cfg(target_os = "linux")]
    fn note_completion(armed: &mut usize, flags: u32) {
        if !cqueue::more(flags) {
            debug_assert!(*armed > 0, "a receive ended that was never armed");
            *armed = armed.saturating_sub(1);
        }
    }

    /// Arms a multishot receive (unsupported on non-Linux).
    #[cfg(not(target_os = "linux"))]
    pub fn arm_recv_multishot(&mut self, _fd: RawFd, _conn_tag: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Requests cancellation of an armed multishot receive matching `conn_tag`.
    #[cfg(target_os = "linux")]
    pub fn cancel_recv(&mut self, conn_tag: u64) -> io::Result<()> {
        if conn_tag & INTERNAL_TAG_BIT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conn_tag must not set INTERNAL_TAG_BIT",
            ));
        }
        let sqe = opcode::AsyncCancel::new(conn_tag)
            .build()
            .user_data(CANCEL_TAG);
        // SAFETY: `AsyncCancel` references no user memory.
        unsafe {
            if self.ring.submission().push(&sqe).is_err() {
                self.ring.submit()?;
                self.ring
                    .submission()
                    .push(&sqe)
                    .map_err(|_| io::Error::other("io_uring submission queue full"))?;
            }
        }
        self.ring.submit()?;
        Ok(())
    }

    /// Requests cancellation of an armed multishot receive (unsupported on non-Linux).
    #[cfg(not(target_os = "linux"))]
    pub fn cancel_recv(&mut self, _conn_tag: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Cancels an armed multishot receive for `conn_tag` and waits (up to 1s)
    /// until its final (`!more`) completion has been reaped, discarding any
    /// completions for `conn_tag` while preserving completions for all other
    /// connections so the caller may safely close `conn_tag`'s socket fd.
    #[cfg(target_os = "linux")]
    pub fn cancel_and_drain_conn(&mut self, conn_tag: u64) -> io::Result<()> {
        if conn_tag & INTERNAL_TAG_BIT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conn_tag must not set INTERNAL_TAG_BIT",
            ));
        }
        let drain_matching = |pending: &mut VecDeque<RecvCompletion>| -> bool {
            let mut saw_end = false;
            let mut kept = VecDeque::with_capacity(pending.len());
            while let Some(ev) = pending.pop_front() {
                let (tag, more) = match &ev {
                    RecvCompletion::Data { conn_tag, more, .. }
                    | RecvCompletion::Eof { conn_tag, more }
                    | RecvCompletion::NoBuffers { conn_tag, more }
                    | RecvCompletion::Error { conn_tag, more, .. } => (*conn_tag, *more),
                };
                if tag == conn_tag {
                    if !more {
                        saw_end = true;
                    }
                    drop(ev);
                } else {
                    kept.push_back(ev);
                }
            }
            *pending = kept;
            saw_end
        };

        self.reap_cqes();
        if drain_matching(&mut self.pending_events) || self.armed == 0 {
            let _ = self.replenish();
            return Ok(());
        }
        self.cancel_recv(conn_tag)?;
        let deadline = Instant::now() + DRAIN_BOUND;
        loop {
            self.reap_cqes();
            if drain_matching(&mut self.pending_events) || self.armed == 0 {
                let _ = self.replenish();
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                let _ = self.replenish();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for cancelled multishot receive completion",
                ));
            }
            let tick = types::Timespec::from((deadline - now).min(DRAIN_TICK));
            let args = types::SubmitArgs::new().timespec(&tick);
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ETIME | libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    ) => {}
                Err(err) => return Err(err),
            }
        }
    }

    /// Cancels and drains an armed multishot receive (unsupported on non-Linux).
    #[cfg(not(target_os = "linux"))]
    pub fn cancel_and_drain_conn(&mut self, _conn_tag: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Cancels an armed multishot receive for `conn_tag` on a live connection
    /// and waits (up to 1s) until its final (`!more`) completion has been
    /// reaped, appending any non-cancelled completions for `conn_tag` to `out`
    /// so no already-received socket bytes are lost across a disarm.
    #[cfg(target_os = "linux")]
    #[doc(hidden)]
    pub fn cancel_and_collect_conn(
        &mut self,
        conn_tag: u64,
        out: &mut Vec<RecvCompletion>,
    ) -> io::Result<()> {
        if conn_tag & INTERNAL_TAG_BIT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conn_tag must not set INTERNAL_TAG_BIT",
            ));
        }
        let collect_matching = |pending: &mut VecDeque<RecvCompletion>,
                                dst: &mut Vec<RecvCompletion>|
         -> bool {
            let mut saw_end = false;
            let mut kept = VecDeque::with_capacity(pending.len());
            while let Some(ev) = pending.pop_front() {
                let (tag, more) = match &ev {
                    RecvCompletion::Data { conn_tag, more, .. }
                    | RecvCompletion::Eof { conn_tag, more }
                    | RecvCompletion::NoBuffers { conn_tag, more }
                    | RecvCompletion::Error { conn_tag, more, .. } => (*conn_tag, *more),
                };
                if tag == conn_tag {
                    if !more {
                        saw_end = true;
                    }
                    if matches!(&ev, RecvCompletion::Error { error, .. } if is_uring_canceled_error(error))
                    {
                        drop(ev);
                    } else {
                        dst.push(ev);
                    }
                } else {
                    kept.push_back(ev);
                }
            }
            *pending = kept;
            saw_end
        };

        self.reap_cqes();
        if collect_matching(&mut self.pending_events, out) || self.armed == 0 {
            return Ok(());
        }
        self.cancel_recv(conn_tag)?;
        let deadline = Instant::now() + DRAIN_BOUND;
        loop {
            self.reap_cqes();
            if collect_matching(&mut self.pending_events, out) || self.armed == 0 {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for cancelled multishot receive completion",
                ));
            }
            let tick = types::Timespec::from((deadline - now).min(DRAIN_TICK));
            let args = types::SubmitArgs::new().timespec(&tick);
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::ETIME | libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    ) => {}
                Err(err) => return Err(err),
            }
        }
    }

    /// Cancels and collects an armed multishot receive (unsupported on non-Linux).
    #[cfg(not(target_os = "linux"))]
    #[doc(hidden)]
    pub fn cancel_and_collect_conn(
        &mut self,
        _conn_tag: u64,
        _out: &mut Vec<RecvCompletion>,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    #[cfg(any(target_os = "linux", test))]
    fn replenish_with<C>(
        pool: &ProvidedBufPool,
        ctx: &mut C,
        mut submit_run: impl FnMut(&mut C, *mut u8, usize, u16, u16, u16) -> io::Result<()>,
        final_submit: impl FnOnce(&mut C) -> io::Result<()>,
    ) -> io::Result<usize> {
        let submitted_slots =
            pool.replenish_runs(|addr, buf_size, run_len, group_id, start_id| {
                submit_run(ctx, addr, buf_size, run_len, group_id, start_id)
            })?;
        if submitted_slots == 0 {
            return Ok(0);
        }
        final_submit(ctx)?;
        {
            let mut st = pool.inner.lock_state();
            st.replenishes_total += submitted_slots as u64;
        }
        Ok(submitted_slots)
    }

    /// Submits `IORING_OP_PROVIDE_BUFFERS` entries for every returned
    /// [`BufLease`] waiting in the pool's replenishment queue, coalescing
    /// contiguous buffer IDs into single SQEs.
    ///
    /// Returns the number of buffer slots provided back to the kernel.
    #[cfg(target_os = "linux")]
    pub fn replenish(&mut self) -> io::Result<usize> {
        Self::replenish_with(
            &self.pool,
            &mut self.ring,
            |ring, addr, buf_size, run_len, group_id, start_id| {
                let sqe =
                    opcode::ProvideBuffers::new(addr, buf_size as i32, run_len, group_id, start_id)
                        .build()
                        .user_data(encode_provide_replenish_tag(start_id, run_len));
                // SAFETY: Every slot in `start_id..start_id + run_len` was returned
                // by a dropped `BufLease` (no user reference exists) and is
                // contiguous in `self.pool`'s backing memory, which is freed only
                // once no receive is armed (see `Drop`).
                unsafe {
                    if ring.submission().push(&sqe).is_err() {
                        ring.submit()?;
                        ring.submission()
                            .push(&sqe)
                            .map_err(|_| io::Error::other("io_uring submission queue full"))?;
                    }
                }
                Ok(())
            },
            |ring| ring.submit().map(|_| ()),
        )
    }

    /// Replenishes returned buffers (unsupported on non-Linux).
    #[cfg(not(target_os = "linux"))]
    pub fn replenish(&mut self) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Replenishes any dropped leases and collects completed multishot receive
    /// events. When `wait` is `true` and no events are buffered yet, blocks
    /// until at least one completion arrives.
    pub fn poll_completions(&mut self, wait: bool) -> io::Result<Vec<RecvCompletion>> {
        let mut out = Vec::new();
        let _ = self.poll_completions_into(wait, &mut out)?;
        Ok(out)
    }

    /// Replenishes any dropped leases and appends completed multishot receive
    /// events into caller-owned `out` without allocating a fresh vector each
    /// turn. Returns the number of events appended.
    #[cfg(target_os = "linux")]
    pub fn poll_completions_into(
        &mut self,
        wait: bool,
        out: &mut Vec<RecvCompletion>,
    ) -> io::Result<usize> {
        let _ = self.replenish()?;
        self.reap_cqes();
        if wait {
            while self.pending_events.is_empty() {
                self.ring.submit_and_wait(1)?;
                self.reap_cqes();
            }
        }
        let n = self.pending_events.len();
        out.extend(self.pending_events.drain(..));
        Ok(n)
    }

    /// Appends completed multishot receive events into `out` (unsupported on
    /// non-Linux).
    #[cfg(not(target_os = "linux"))]
    pub fn poll_completions_into(
        &mut self,
        _wait: bool,
        _out: &mut Vec<RecvCompletion>,
    ) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "io_uring provided-buffer multishot receive requires Linux",
        ))
    }

    /// Rolls back a failed replenish `PROVIDE_BUFFERS` run encoded in
    /// `user_data` back to `SlotState::PendingReplenish`.
    #[cfg(any(target_os = "linux", test))]
    fn handle_provide_cqe(pool: &ProvidedBufPool, user_data: u64, result: i32) {
        if user_data & INTERNAL_TAG_BIT == 0 || user_data & PROVIDE_REPLENISH_BIT == 0 {
            return;
        }
        if result >= 0 {
            return;
        }
        let start_id = ((user_data >> 16) & 0xffff) as u16;
        let run_len = (user_data & 0xffff) as u16;
        pool.rollback_failed_provide(start_id, run_len);
    }

    #[cfg(target_os = "linux")]
    fn reap_cqes(&mut self) {
        for cqe in self.ring.completion() {
            let tag = cqe.user_data();
            let res = cqe.result();
            let flags = cqe.flags();

            if tag & INTERNAL_TAG_BIT != 0 {
                Self::handle_provide_cqe(&self.pool, tag, res);
                continue;
            }
            Self::note_completion(&mut self.armed, flags);

            let more = cqueue::more(flags);
            let bid = cqueue::buffer_select(flags);

            if res > 0 {
                if let Some(buf_id) = bid {
                    match self.pool.lease_from_cqe(buf_id, res as usize) {
                        Ok(lease) => self.pending_events.push_back(RecvCompletion::Data {
                            conn_tag: tag,
                            lease,
                            more,
                        }),
                        Err(error) => self.pending_events.push_back(RecvCompletion::Error {
                            conn_tag: tag,
                            error,
                            more,
                        }),
                    }
                } else {
                    self.pending_events.push_back(RecvCompletion::Error {
                        conn_tag: tag,
                        error: io::Error::new(
                            io::ErrorKind::InvalidData,
                            "multishot recv returned bytes without a selected buffer id",
                        ),
                        more,
                    });
                }
            } else if res == 0 {
                if let Some(buf_id) = bid {
                    self.pool.recycle_provided_on_empty_cqe(buf_id);
                }
                self.pending_events.push_back(RecvCompletion::Eof {
                    conn_tag: tag,
                    more,
                });
            } else if res == -libc::ENOBUFS {
                self.pending_events.push_back(RecvCompletion::NoBuffers {
                    conn_tag: tag,
                    more,
                });
            } else {
                if let Some(buf_id) = bid {
                    self.pool.recycle_provided_on_empty_cqe(buf_id);
                }
                self.pending_events.push_back(RecvCompletion::Error {
                    conn_tag: tag,
                    error: io::Error::from_raw_os_error(-res),
                    more,
                });
            }
        }
    }

    /// Reaps what has completed, counting the receives that ended and
    /// throwing their bytes away, and returns whether a drain's cancel
    /// completed and whether the kernel turned it down as unknown.
    #[cfg(target_os = "linux")]
    fn reap_for_drop(&mut self) -> (bool, bool) {
        let mut cancel_done = false;
        let mut cancel_unknown = false;
        for cqe in self.ring.completion() {
            let tag = cqe.user_data();
            if tag == DRAIN_TAG {
                cancel_done = true;
                cancel_unknown |= cqe.result() == -libc::EINVAL;
            } else if tag & INTERNAL_TAG_BIT != 0 {
                Self::handle_provide_cqe(&self.pool, tag, cqe.result());
            } else {
                Self::note_completion(&mut self.armed, cqe.flags());
            }
        }
        (cancel_done, cancel_unknown)
    }

    /// Ends every armed receive and returns whether the kernel has posted
    /// the last completion of each, which means it selects no provided
    /// buffer again. Returns `false` when that could not be seen.
    #[cfg(target_os = "linux")]
    fn drain(&mut self) -> bool {
        // Completions already posted count, wherever this runs: a thread
        // that exits has its receives ended for it.
        let _ = self.reap_for_drop();
        if self.armed == 0 {
            return true;
        }
        // The kernel finishes an armed receive, and posts its last
        // completion, on the thread that armed it. Another thread cannot
        // make that happen, so it does not wait for it.
        if self.armer != Some(thread::current().id()) {
            return false;
        }
        let deadline = Instant::now() + DRAIN_BOUND;
        let mut cancel_in_flight = false;
        let mut ask = true;
        loop {
            let (cancel_done, cancel_unknown) = self.reap_for_drop();
            if cancel_unknown {
                // A kernel that cannot cancel every request at once.
                return false;
            }
            cancel_in_flight &= !cancel_done;
            if self.armed == 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            if ask && !cancel_in_flight {
                let cancel = opcode::AsyncCancel2::new(types::CancelBuilder::any())
                    .build()
                    .user_data(DRAIN_TAG);
                // SAFETY: a cancel references no user memory.
                if unsafe { self.ring.submission().push(&cancel) }.is_ok() {
                    cancel_in_flight = true;
                    ask = false;
                }
                // With the queue full, the wait below submits what is queued
                // and the cancel is pushed on the next turn.
            }
            // Submits what is queued, runs the task work the kernel has for
            // this thread, which is where armed receives end, and waits a
            // tick for a completion.
            let tick = types::Timespec::from((deadline - now).min(DRAIN_TICK));
            let args = types::SubmitArgs::new().timespec(&tick);
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => {}
                // Nothing completed within the tick: ask again.
                Err(e) if e.raw_os_error() == Some(libc::ETIME) => ask = true,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINTR | libc::EAGAIN | libc::EBUSY)
                    ) => {}
                Err(_) => return false,
            }
        }
    }
}

// Soundness. The kernel writes into a provided slot only for a receive that
// selects one, and every such receive comes from `arm_recv_multishot`, which
// counts it in `armed` from the moment it is queued (internal entries carry
// `INTERNAL_TAG_BIT` and select no buffer). A receive may select buffers
// until it posts its last completion, the one without `IORING_CQE_F_MORE`,
// and never after; a receive the kernel refuses posts just that one. The
// kernel copies into a slot before it posts the completion for it, and the
// completion queue's tail is read with acquire ordering, so once that last
// completion is reaped and uncounted, every write the receive made happens
// before anything this thread does next. Closing the ring is not such an
// end: the kernel cancels what is still armed later, from its own exit work,
// and not at all while another descriptor (a child between `fork` and
// `exec`) holds the ring open.
//
// So the backing memory may be freed only when `armed` is zero. `drain` gets
// there by cancelling every request and reaping until the count is zero.
// When it cannot (dropped on a thread other than the one that armed every
// receive, a kernel without cancel-any, an error from the ring, or the bound
// running out), the drop leaks one reference to the pool, so its memory stays
// allocated for the rest of the process. Either way the pool's memory is
// freed, if at all, only after this, when the last `BufLease` or pool clone
// is dropped too; the field order no longer matters.
#[cfg(target_os = "linux")]
impl Drop for UringRecvRing {
    fn drop(&mut self) {
        if !self.drain() {
            std::mem::forget(self.pool.clone());
        }
    }
}

#[cfg(test)]
fn ensure_multishot_or_allow_skip(support: &MultishotRecvSupport, expect_uring: bool) -> bool {
    if support.is_supported() {
        return true;
    }
    if expect_uring {
        panic!("ZR_EXPECT_URING is set, but io_uring multishot recv is unavailable: {support:?}");
    }
    false
}

#[cfg(all(test, target_os = "linux"))]
fn have_multishot_recv() -> bool {
    ensure_multishot_or_allow_skip(
        &probe_multishot_recv_support(),
        std::env::var_os("ZR_EXPECT_URING").is_some(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_multishot_allows_skip_when_not_expected() {
        let unsupported = MultishotRecvSupport::Unsupported {
            reason: "test unavailable",
        };
        assert!(!ensure_multishot_or_allow_skip(&unsupported, false));
        assert!(ensure_multishot_or_allow_skip(
            &MultishotRecvSupport::Supported,
            false
        ));
        assert!(ensure_multishot_or_allow_skip(
            &MultishotRecvSupport::Supported,
            true
        ));
    }

    #[test]
    #[should_panic(expected = "ZR_EXPECT_URING")]
    fn ensure_multishot_panics_when_expected_and_unavailable() {
        let unsupported = MultishotRecvSupport::Unsupported {
            reason: "test unavailable",
        };
        let _ = ensure_multishot_or_allow_skip(&unsupported, true);
    }

    #[test]
    fn buf_ring_config_validates_bounds() {
        let ok = BufRingConfig::new(3, 16, 4096);
        assert!(ok.validate().is_ok());
        assert_eq!(ok.total_bytes(), Some(65_536));

        assert_eq!(
            BufRingConfig::new(0, 0, 4096)
                .validate()
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            BufRingConfig::new(0, 4, 0).validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            BufRingConfig::new(0, 4, (i32::MAX as usize) + 1)
                .validate()
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn provided_buf_pool_lease_drop_returns_zero_idle_conn_bytes() {
        let pool = ProvidedBufPool::new(BufRingConfig::new(5, 4, 1024)).expect("create pool");
        assert_eq!(pool.idle_conn_bytes(), 0);
        assert_eq!(pool.leased_count(), 0);
        assert_eq!(pool.stats().free, 4);
        assert_eq!(pool.stats().idle_conn_bytes, 0);

        let mut leases = Vec::new();
        for i in 0..4u8 {
            let payload = [i; 128];
            let lease = pool.lease_copy(&payload).expect("lease slot");
            assert_eq!(lease.group_id(), 5);
            assert_eq!(lease.len(), 128);
            assert_eq!(lease.as_slice(), &payload);
            leases.push(lease);
        }
        assert_eq!(pool.leased_count(), 4);
        assert_eq!(
            pool.lease_copy(b"overflow").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            pool.lease_copy(&[0u8; 1025]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Dropping every lease returns all 4 slots immediately to pending
        // replenishment so idle connections retain 0 bytes.
        drop(leases);
        assert_eq!(pool.leased_count(), 0);
        assert_eq!(pool.pending_replenish_count(), 4);
        assert_eq!(pool.idle_conn_bytes(), 0);

        assert_eq!(pool.reclaim_returned(), 4);
        let stats = pool.stats();
        assert_eq!(stats.free, 4);
        assert_eq!(stats.pending_replenish, 0);
        assert_eq!(stats.leases_total, 4);
        assert_eq!(stats.replenishes_total, 4);
        assert_eq!(stats.idle_conn_bytes, 0);

        // Reclaimed slots can be leased again with fresh contents.
        let reused = pool.lease_copy(b"fresh-frame").expect("reuse slot");
        assert_eq!(&*reused, b"fresh-frame");
        drop(reused);
        assert_eq!(pool.leased_count(), 0);
    }

    #[test]
    fn probe_multishot_recv_support_matches_platform() {
        #[cfg(not(target_os = "linux"))]
        {
            let probe = probe_multishot_recv_support();
            assert!(!probe.is_supported());
            assert_eq!(
                UringRecvRing::new(BufRingConfig::default(), 32)
                    .err()
                    .map(|e| e.kind()),
                Some(io::ErrorKind::Unsupported)
            );
        }
        #[cfg(target_os = "linux")]
        {
            // On Linux the probe must complete cleanly either way (unless
            // ZR_EXPECT_URING requires support); if supported, constructing a
            // real ring must succeed.
            if have_multishot_recv() {
                let ring = UringRecvRing::new(BufRingConfig::new(1, 8, 4096), 32)
                    .expect("create UringRecvRing when probe succeeded");
                assert_eq!(ring.pool().stats().provided, 8);
                assert_eq!(ring.pool().idle_conn_bytes(), 0);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_uring_provide_buffers_and_recv_multishot_end_to_end() {
        use std::io::Write as _;
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::io::AsRawFd as _;

        if !have_multishot_recv() {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut client = TcpStream::connect(addr).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        server.set_nonblocking(true).expect("nonblocking server");

        let mut ring =
            UringRecvRing::new(BufRingConfig::new(7, 8, 4096), 32).expect("create UringRecvRing");
        ring.arm_recv_multishot(server.as_raw_fd(), 42)
            .expect("arm multishot recv");

        let messages = [b"alpha-frame".as_slice(), b"beta-frame", b"gamma-frame"];
        let mut received = Vec::new();
        let expected: Vec<u8> = messages.iter().flat_map(|m| m.iter().copied()).collect();
        let mut target = 0usize;

        for msg in messages {
            target += msg.len();
            client.write_all(msg).expect("write message");
            while received.len() < target {
                let events = ring.poll_completions(true).expect("poll completions");
                let mut rearm = false;
                for ev in events {
                    match ev {
                        RecvCompletion::Data {
                            conn_tag,
                            lease,
                            more,
                        } => {
                            assert_eq!(conn_tag, 42);
                            received.extend_from_slice(lease.as_slice());
                            drop(lease);
                            if !more {
                                rearm = true;
                            }
                        }
                        RecvCompletion::NoBuffers { more, .. } => {
                            if !more {
                                rearm = true;
                            }
                        }
                        other => panic!("unexpected recv event: {other:?}"),
                    }
                }
                let _ = ring.replenish().expect("replenish buffers");
                if rearm {
                    ring.arm_recv_multishot(server.as_raw_fd(), 42)
                        .expect("re-arm multishot recv");
                }
            }
        }
        assert_eq!(received, expected);

        // Idle connection retains zero buffers and replenishment succeeded.
        let stats = ring.pool().stats();
        assert_eq!(stats.leased, 0);
        assert_eq!(stats.idle_conn_bytes, 0);
        assert!(stats.replenishes_total >= 1);

        // Peer close delivers EOF cleanly.
        drop(client);
        let events = ring.poll_completions(true).expect("poll eof");
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, RecvCompletion::Eof { conn_tag: 42, .. })),
            "expected EOF completion, got {events:?}"
        );
    }

    /// A connected loopback pair: the client end and the accepted end, which
    /// does not block.
    #[cfg(target_os = "linux")]
    fn loopback_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let client = TcpStream::connect(listener.local_addr().expect("local addr"))
            .expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        server.set_nonblocking(true).expect("nonblocking server");
        (client, server)
    }

    /// Dropping a ring with a receive armed ends that receive before the
    /// drop returns, even when the ring itself lives on: here a second
    /// descriptor holds it open, as a child process between `fork` and
    /// `exec` would. Bytes the peer sends afterwards stay in the socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_an_armed_ring_ends_its_receives_first() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::io::{AsRawFd as _, OwnedFd};

        if !have_multishot_recv() {
            return;
        }
        let (mut client, mut server) = loopback_pair();
        let mut ring =
            UringRecvRing::new(BufRingConfig::new(9, 4, 4096), 32).expect("create UringRecvRing");
        // Holding the pool keeps its slots allocated whatever the drop does,
        // so a receive that outlives the drop lands in live memory.
        let pool = ring.pool().clone();
        // SAFETY: `dup` takes a descriptor this ring owns and returns a new
        // one, owned from here on by `holder`.
        let holder = unsafe {
            let fd = libc::dup(ring.ring.as_raw_fd());
            assert!(fd >= 0, "dup: {}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(fd)
        };
        ring.arm_recv_multishot(server.as_raw_fd(), 5)
            .expect("arm multishot recv");
        drop(ring);

        client.write_all(b"after-drop").expect("write after drop");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut buf = [0u8; 64];
        let got = server.read(&mut buf);
        assert_eq!(
            got.as_ref().map_err(io::Error::kind),
            Ok(&10),
            "a receive outlived the drop of its ring and took the bytes"
        );
        assert_eq!(&buf[..10], b"after-drop");
        drop(holder);
        drop(pool);
    }

    /// The kernel finishes an armed receive on the thread that armed it, so
    /// a ring dropped on another thread cannot see the receive end. It keeps
    /// the buffer memory for the rest of the process rather than free memory
    /// the kernel may still write.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_an_armed_ring_on_another_thread_keeps_its_buffers() {
        use std::os::unix::io::AsRawFd as _;

        if !have_multishot_recv() {
            return;
        }
        let (_client, server) = loopback_pair();
        let mut ring =
            UringRecvRing::new(BufRingConfig::new(10, 4, 4096), 32).expect("create UringRecvRing");
        ring.arm_recv_multishot(server.as_raw_fd(), 6)
            .expect("arm multishot recv");
        let slots = Arc::downgrade(&ring.pool.inner);
        std::thread::spawn(move || drop(ring))
            .join()
            .expect("drop on another thread");
        assert!(
            slots.upgrade().is_some(),
            "the buffers of a receive that may still be armed were freed"
        );
    }

    /// A ring with nothing armed frees its buffers when dropped, on any
    /// thread.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_an_idle_ring_frees_its_buffers() {
        use std::io::Write as _;
        use std::os::unix::io::AsRawFd as _;

        if !have_multishot_recv() {
            return;
        }
        let (mut client, server) = loopback_pair();
        let mut ring =
            UringRecvRing::new(BufRingConfig::new(11, 4, 4096), 32).expect("create UringRecvRing");
        ring.arm_recv_multishot(server.as_raw_fd(), 7)
            .expect("arm multishot recv");
        // The peer's close ends the receive: its last completion carries no
        // `more`.
        client.write_all(b"last").expect("write");
        drop(client);
        let mut ended = false;
        while !ended {
            for ev in ring.poll_completions(true).expect("poll completions") {
                match ev {
                    RecvCompletion::Data { more, .. }
                    | RecvCompletion::Eof { more, .. }
                    | RecvCompletion::NoBuffers { more, .. }
                    | RecvCompletion::Error { more, .. } => ended |= !more,
                }
            }
        }
        let slots = Arc::downgrade(&ring.pool.inner);
        std::thread::spawn(move || drop(ring))
            .join()
            .expect("drop on another thread");
        assert!(slots.upgrade().is_none(), "an idle ring leaked its buffers");
    }

    #[test]
    fn handle_provide_cqe_rolls_back_slots_and_stats_on_enomem() {
        let pool = ProvidedBufPool::new(BufRingConfig::new(2, 6, 1024)).expect("create pool");
        {
            let mut st = pool.inner.lock_state();
            st.free_list.clear();
            st.slots.fill(SlotState::Provided);
            st.provided = 6;
            st.replenishes_total = 6;
        }
        #[cfg(not(target_os = "linux"))]
        let ring = UringRecvRing { pool: pool.clone() };
        #[cfg(target_os = "linux")]
        let ring = UringRecvRing {
            ring: IoUring::new(8).expect("create test ring"),
            pool: pool.clone(),
            pending_events: VecDeque::new(),
            armed: 0,
            armer: None,
        };

        let tag = encode_provide_replenish_tag(1, 3);
        // Ensure zero collision with CANCEL_TAG / DRAIN_TAG / PROVIDE_TAG.
        assert_ne!(tag & INTERNAL_TAG_BIT, 0);
        assert_ne!(tag & PROVIDE_REPLENISH_BIT, 0);
        assert_eq!(
            tag,
            INTERNAL_TAG_BIT | PROVIDE_REPLENISH_BIT | (1 << 16) | 3
        );

        // Positive result does not roll back.
        UringRecvRing::handle_provide_cqe(&ring.pool, tag, 0);
        assert_eq!(pool.stats().provided, 6);
        assert_eq!(pool.stats().pending_replenish, 0);

        // Negative result (-ENOMEM) rolls slots 1..4 back to PendingReplenish.
        UringRecvRing::handle_provide_cqe(&ring.pool, tag, -libc::ENOMEM);
        let stats = pool.stats();
        assert_eq!(stats.provided, 3);
        assert_eq!(stats.pending_replenish, 3);
        assert_eq!(stats.replenishes_total, 3);
        {
            let st = pool.inner.lock_state();
            assert_eq!(st.slots[0], SlotState::Provided);
            assert_eq!(st.slots[1], SlotState::PendingReplenish);
            assert_eq!(st.slots[2], SlotState::PendingReplenish);
            assert_eq!(st.slots[3], SlotState::PendingReplenish);
            assert_eq!(st.slots[4], SlotState::Provided);
            assert_eq!(st.slots[5], SlotState::Provided);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_failed_provide_cqe_rolls_back_slots_and_stats() {
        if !have_multishot_recv() {
            return;
        }
        let mut ring =
            UringRecvRing::new(BufRingConfig::new(12, 4, 4096), 16).expect("create UringRecvRing");
        let bad_tag = encode_provide_replenish_tag(0, 2);
        // `nbufs = 0` causes io_uring to fail PROVIDE_BUFFERS immediately with
        // -EINVAL without mutating the kernel buffer group or reading memory.
        let bad_provide = opcode::ProvideBuffers::new(std::ptr::null_mut(), 4096, 0, 12, 0)
            .build()
            .user_data(bad_tag);
        // SAFETY: `nbufs = 0` with a null pointer is rejected by the kernel
        // with `-EINVAL` before dereferencing `addr`, and we wait for its CQE
        // before returning.
        unsafe {
            ring.ring
                .submission()
                .push(&bad_provide)
                .expect("push invalid provide");
        }
        ring.ring.submit_and_wait(1).expect("wait invalid provide");
        assert!(!ring.has_pending_completions());

        let stats = ring.pool().stats();
        assert_eq!(stats.provided, 2);
        assert_eq!(stats.pending_replenish, 2);
    }

    #[test]
    fn replenish_rolls_back_current_and_remaining_runs_when_sq_flush_submit_fails() {
        let pool = ProvidedBufPool::new(BufRingConfig::new(4, 8, 1024)).expect("create pool");
        {
            let mut st = pool.inner.lock_state();
            st.free_list.clear();
            st.slots.fill(SlotState::Provided);
            st.provided = 2; // slots 2 and 5 remain Provided
            for id in [6u16, 1, 7, 3, 0, 4] {
                st.slots[usize::from(id)] = SlotState::PendingReplenish;
                st.pending_replenish.push(id);
            }
        }

        let mut seen_runs = Vec::new();
        let err = UringRecvRing::replenish_with(
            &pool,
            &mut seen_runs,
            |seen, _addr, buf_size, run_len, group_id, start_id| {
                assert_eq!(buf_size, 1024);
                assert_eq!(group_id, 4);
                seen.push((start_id, run_len));
                if start_id == 3 {
                    return Err(io::Error::other("sq flush submit failed"));
                }
                Ok(())
            },
            |_| panic!("final submit must not run after mid-batch failure"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("sq flush submit failed"), "{err}");
        assert_eq!(seen_runs, vec![(0, 2), (3, 2)]);

        let stats = pool.stats();
        assert_eq!(stats.provided, 4);
        assert_eq!(stats.pending_replenish, 4);
        assert_eq!(stats.replenishes_total, 0);
        {
            let st = pool.inner.lock_state();
            for id in [0usize, 1, 2, 5] {
                assert_eq!(st.slots[id], SlotState::Provided);
            }
            for id in [3usize, 4, 6, 7] {
                assert_eq!(st.slots[id], SlotState::PendingReplenish);
            }
            let mut pending = st.pending_replenish.clone();
            pending.sort_unstable();
            assert_eq!(pending, vec![3, 4, 6, 7]);
        }

        // Subsequent replenish succeeds for all remaining rolled-back runs.
        let mut recovered_runs = Vec::new();
        let provided = UringRecvRing::replenish_with(
            &pool,
            &mut recovered_runs,
            |recovered, _addr, _buf_size, run_len, _group_id, start_id| {
                recovered.push((start_id, run_len));
                Ok(())
            },
            |_| Ok(()),
        )
        .expect("recovery replenish");
        assert_eq!(provided, 4);
        assert_eq!(recovered_runs, vec![(3, 2), (6, 2)]);
        let stats = pool.stats();
        assert_eq!(stats.provided, 8);
        assert_eq!(stats.pending_replenish, 0);
        assert_eq!(stats.replenishes_total, 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_uring_replenish_sq_full_submit_failure_rolls_back_and_recovers() {
        if !have_multishot_recv() {
            return;
        }
        let mut ring =
            UringRecvRing::new(BufRingConfig::new(14, 6, 4096), 16).expect("create UringRecvRing");
        // Mark slots 0..2 and 4..6 pending replenish (two runs, leaving 2..4 Provided).
        {
            let mut st = ring.pool.inner.lock_state();
            st.provided = 2;
            for id in [0u16, 1, 4, 5] {
                st.slots[usize::from(id)] = SlotState::PendingReplenish;
                st.pending_replenish.push(id);
            }
        }
        // Fill the 16-entry SQ with NOPs so the next ProvideBuffers push fails SQ full.
        for i in 0..16u64 {
            let nop = opcode::Nop::new()
                .build()
                .user_data(INTERNAL_TAG_BIT | (100 + i));
            // SAFETY: Nop references no user memory.
            unsafe {
                ring.ring.submission().push(&nop).expect("fill SQ with NOP");
            }
        }

        let err = UringRecvRing::replenish_with(
            &ring.pool,
            &mut ring.ring,
            |io_ring, addr, buf_size, run_len, group_id, start_id| {
                let sqe =
                    opcode::ProvideBuffers::new(addr, buf_size as i32, run_len, group_id, start_id)
                        .build()
                        .user_data(encode_provide_replenish_tag(start_id, run_len));
                // SAFETY: slots are owned by `ring.pool` and no receive is armed.
                unsafe {
                    if io_ring.submission().push(&sqe).is_err() {
                        return Err(io::Error::other("injected SQ flush failure"));
                    }
                }
                Ok(())
            },
            |io_ring| io_ring.submit().map(|_| ()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("injected SQ flush failure"));
        assert_eq!(ring.pool.stats().provided, 2);
        assert_eq!(ring.pool.stats().pending_replenish, 4);

        // Recovery through live `replenish()` flushes the SQ and restores all 6 slots.
        let provided = ring.replenish().expect("recover replenish");
        assert_eq!(provided, 4);
        assert_eq!(ring.pool.stats().provided, 6);
        assert_eq!(ring.pool.stats().pending_replenish, 0);
        let _ = ring.has_pending_completions();
    }

    #[test]
    fn uring_recv_ring_new_early_errors_clean_up_pool() {
        assert_eq!(
            UringRecvRing::new(BufRingConfig::new(0, 0, 4096), 16)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            UringRecvRing::new(BufRingConfig::new(0, 1, 0), 16)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        #[cfg(target_os = "linux")]
        {
            if !have_multishot_recv() {
                return;
            }
            assert!(UringRecvRing::new(BufRingConfig::new(13, 4, 4096), 1 << 30).is_err());
        }
    }
}
