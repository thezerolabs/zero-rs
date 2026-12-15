//! The seam of the verbs, [`Verbs`], and the binding behind it, [`LibVerbs`].
//!
//! Everything above this file reaches the library through the trait, so that
//! a stand-in can take its place in tests. The trait is sealed: its
//! implementations are this crate's, because the buffers trust what they say
//! about memory.
//!
//! # What the binding checks at run time
//!
//! Before the first call through a context's table of calls, and again after
//! each object is made, the binding checks that the library's structures say
//! what the layouts kept by hand expect (`check_context`, `check_cq`,
//! `check_qp`). A failed check makes the library unusable for the rest of the
//! process, with a reason such as "layout check failed: the context's
//! poll_cq is null".
//!
//! # Events
//!
//! The completion channel's descriptor and the context's async descriptor are
//! set `O_NONBLOCK`, so that taking an event never blocks. An async event is
//! acknowledged in the same call that takes it, and completion events are
//! acknowledged every 64 and before their queue is destroyed: `ibv_destroy_qp`
//! and `ibv_destroy_cq` wait for the acknowledgement of every event that was
//! taken, so the thread that destroys never waits on itself.
//!
//! # Objects that cannot be destroyed
//!
//! Each object holds the objects it was made from. When a destroy or a
//! deregistration fails, the object is kept for the rest of the process, and
//! with it everything it holds: a kept queue pair keeps its completion queue,
//! channel, protection domain and context, and a kept region keeps its memory
//! mapped. A failure costs memory, never safety.

use core::ffi::{c_int, c_uint};
use core::fmt;
use core::marker::PhantomData;
use core::mem::{self, MaybeUninit};
use core::ptr::{self, NonNull};
use std::alloc::{self, Layout};
use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::loader::{self, Fork, Library, OpenError, Unavailable};
use super::net::{self, Sysfs};
use super::sys::{
    IBV_ACCESS_LOCAL_WRITE, IBV_EVENT_CLIENT_REREGISTER, IBV_EVENT_COMM_EST, IBV_EVENT_CQ_ERR,
    IBV_EVENT_GID_CHANGE, IBV_EVENT_LID_CHANGE, IBV_EVENT_PATH_MIG, IBV_EVENT_PATH_MIG_ERR,
    IBV_EVENT_PKEY_CHANGE, IBV_EVENT_PORT_ACTIVE, IBV_EVENT_PORT_ERR, IBV_EVENT_QP_ACCESS_ERR,
    IBV_EVENT_QP_FATAL, IBV_EVENT_QP_LAST_WQE_REACHED, IBV_EVENT_QP_REQ_ERR, IBV_EVENT_SM_CHANGE,
    IBV_EVENT_SQ_DRAINED, IBV_GID_TYPE_IB, IBV_GID_TYPE_ROCE_V1, IBV_GID_TYPE_ROCE_V2,
    IBV_LINK_LAYER_ETHERNET, IBV_LINK_LAYER_INFINIBAND, IBV_MTU_256, IBV_MTU_4096, IBV_PORT_ACTIVE,
    IBV_QP_ACCESS_FLAGS, IBV_QP_AV, IBV_QP_CAP, IBV_QP_DEST_QPN, IBV_QP_MAX_DEST_RD_ATOMIC,
    IBV_QP_MAX_QP_RD_ATOMIC, IBV_QP_MIN_RNR_TIMER, IBV_QP_PATH_MTU, IBV_QP_PKEY_INDEX, IBV_QP_PORT,
    IBV_QP_RETRY_CNT, IBV_QP_RNR_RETRY, IBV_QP_RQ_PSN, IBV_QP_SQ_PSN, IBV_QP_STATE, IBV_QP_TIMEOUT,
    IBV_QPS_ERR, IBV_QPS_INIT, IBV_QPS_RTR, IBV_QPS_RTS, IBV_QPT_RC, IBV_SEND_INLINE,
    IBV_SEND_SIGNALED, IBV_WC_RECV, IBV_WC_SUCCESS, IBV_WC_WITH_IMM, IBV_WC_WR_FLUSH_ERR,
    IBV_WR_SEND, IBV_WR_SEND_WITH_IMM, IbvAsyncEvent, IbvCompChannel, IbvContext, IbvCq, IbvDevice,
    IbvDeviceAttr, IbvGid, IbvGidEntry, IbvMr, IbvPd, IbvPortAttr, IbvQp, IbvQpAttr, IbvQpInitAttr,
    IbvRecvWr, IbvSendWr, IbvSge, IbvWc, PollCq, PostRecv, PostSend, ReqNotifyCq, Symbols,
};
use crate::mem::HUGE_PAGE;

/// A call into the verbs library that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed {
    call: &'static str,
    errno: i32,
}

impl Failed {
    pub(crate) fn new(call: &'static str, errno: i32) -> Self {
        Self { call, errno }
    }

    /// The failure of `call`, with the error number the system left.
    fn last(call: &'static str) -> Self {
        Self::new(call, io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }

    /// The call, by the library's name for it.
    pub fn call(&self) -> &'static str {
        self.call
    }

    /// The system's error number.
    pub fn errno(&self) -> i32 {
        self.errno
    }
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = io::Error::from_raw_os_error(self.errno);
        write!(f, "{} failed: {why}", self.call)
    }
}

impl std::error::Error for Failed {}

/// Why an object could not be made or a device used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A call failed; the library stays usable.
    Failed(Failed),
    /// RDMA is unusable for the rest of the process.
    Unavailable(Unavailable),
    /// The completion queue has no room for what was asked: it needs
    /// `needed` entries and `left` are free of what is reserved.
    NoRoom {
        /// Entries it needs.
        needed: u32,
        /// Entries left.
        left: u32,
    },
    /// A slot cannot have the shape asked for: a slot needs a receive
    /// buffer and a send buffer, and holds at most `most` buffers in all.
    BadShape {
        /// Receive buffers asked for.
        recv: u16,
        /// Send buffers asked for.
        send: u16,
        /// The most buffers a slot holds.
        most: u32,
    },
    /// The owner has made as many slots as a slot's number allows: it
    /// holds at most `most`.
    NoSlot {
        /// The most slots an owner holds.
        most: u16,
    },
    /// A destroy of one of the slot's pairs failed, so its buffers are kept
    /// out of use and it makes no more pairs.
    DeadSlot {
        /// The slot.
        slot: u16,
    },
    /// The slot holds an open pair, which is closed before the next is
    /// made, or two closed pairs, the most the completion queue has room
    /// for while they drain.
    SlotBusy {
        /// The slot.
        slot: u16,
        /// The generation of its open pair, if it has one.
        open: Option<u32>,
        /// Its closed pairs, not yet destroyed.
        closed: u32,
    },
    /// The slot has made the pair of its last generation.
    NoGeneration {
        /// The slot.
        slot: u16,
        /// Its last generation, the one made.
        last: u32,
    },
}

impl From<Failed> for Refused {
    fn from(failed: Failed) -> Self {
        Self::Failed(failed)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(failed) => failed.fmt(f),
            Self::Unavailable(why) => why.fmt(f),
            Self::NoRoom { needed, left } => write!(
                f,
                "the completion queue has room for {left} more entries, and this needs {needed}"
            ),
            Self::BadShape { recv: 0, .. } => {
                f.write_str("a slot needs a receive buffer, and this shape has none")
            }
            Self::BadShape { send: 0, .. } => {
                f.write_str("a slot needs a send buffer, and this shape has none")
            }
            Self::BadShape { recv, send, most } => write!(
                f,
                "a slot holds at most {most} buffers, and this shape has {}",
                u32::from(*recv) + u32::from(*send)
            ),
            Self::NoSlot { most } => write!(
                f,
                "an owner holds at most {most} slots, and this one has them all"
            ),
            Self::DeadSlot { slot } => write!(
                f,
                "slot {slot} makes no more pairs: a destroy of one of its pairs failed, and its \
                 buffers are kept out of use"
            ),
            Self::SlotBusy {
                slot,
                open: Some(generation),
                ..
            } => write!(
                f,
                "slot {slot}'s pair of generation {generation} is open, and is closed before the \
                 next is made"
            ),
            Self::SlotBusy { slot, closed, .. } => write!(
                f,
                "slot {slot} holds {closed} closed pairs, the most the completion queue has room \
                 for while they drain"
            ),
            Self::NoGeneration { slot, last } => write!(
                f,
                "slot {slot} has made the pair of its last generation, {last}"
            ),
        }
    }
}

impl std::error::Error for Refused {}

/// Why a destroy did not destroy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// An object made from it is still alive. It is destroyed when the last
    /// of them is, or never, if one of them was kept.
    InUse,
    /// The library refused to destroy it, so it is kept for the rest of the
    /// process, with everything it was made from.
    Failed(Failed),
}

impl fmt::Display for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse => f.write_str("not destroyed: an object made from it is still alive"),
            Self::Failed(failed) => write!(f, "kept: {failed}"),
        }
    }
}

/// Memory for registration: one anonymous mapping, or, for the stand-in and
/// for Miri, one allocation of the heap, zeroed either way. It is freed when
/// dropped, so a region that holds it keeps it for as long as the device may
/// reach it.
pub struct Memory {
    base: NonNull<u8>,
    len: usize,
    backing: Backing,
}

enum Backing {
    /// From `mmap`, of this many bytes.
    Mapped { mapped: usize, huge: bool },
    /// From the global allocator, with this layout.
    Heap(Layout),
}

/// The alignment of memory from the heap: a page, as a mapping has.
const PAGE: usize = 4096;

/// Linux `mmap` flag encoding an explicit 2 MiB (`2^21`) huge-page size so
/// `MAP_HUGETLB` matches `HUGE_PAGE` regardless of `default_hugepagesz`.
const MAP_HUGE_2MB: c_int = 21 << libc::MAP_HUGE_SHIFT;
const _: () = assert!((1usize << 21) == HUGE_PAGE);

/// Count of mappings kept because `munmap` returned an error.
static UNMAP_FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Memory {
    /// An anonymous mapping of at least `len` bytes, marked `MADV_DONTFORK`.
    /// It takes 2 MiB huge pages from `MAP_HUGETLB | MAP_HUGE_2MB` when `huge`
    /// is asked and the system has them free, and falls back to normal pages
    /// when 2 MiB huge pages are unavailable or `madvise` refuses them.
    pub(crate) fn map(len: usize, huge: bool) -> Result<Self, Failed> {
        Self::map_with_madvise(len, huge, |address, mapped, _is_huge| {
            // SAFETY: the range is the mapping just made, which only the local
            // `Memory` refers to; the advice changes what a child of `fork`
            // gets, never what this process reads.
            if unsafe { libc::madvise(address, mapped, libc::MADV_DONTFORK) } == 0 {
                Ok(())
            } else {
                Err(Failed::last("madvise"))
            }
        })
    }

    fn map_with_madvise(
        len: usize,
        huge: bool,
        mut advise: impl FnMut(*mut libc::c_void, usize, bool) -> Result<(), Failed>,
    ) -> Result<Self, Failed> {
        assert!(len > 0, "memory for registration has a length");
        let normal = len.next_multiple_of(PAGE);
        let tries: &[(usize, c_int, bool)] = if huge {
            &[
                (
                    len.next_multiple_of(HUGE_PAGE),
                    libc::MAP_HUGETLB | MAP_HUGE_2MB,
                    true,
                ),
                (normal, 0, false),
            ]
        } else {
            &[(normal, 0, false)]
        };
        let mut last = Failed::new("mmap", libc::ENOMEM);
        for &(mapped, flag, huge) in tries {
            // SAFETY: asks for a new private mapping where the system finds
            // room; it replaces nothing, since no address is given.
            let address = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    mapped,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | flag,
                    -1,
                    0,
                )
            };
            if address == libc::MAP_FAILED {
                last = Failed::last("mmap");
                continue;
            }
            let Some(base) = NonNull::new(address.cast::<u8>()) else {
                continue;
            };
            let memory = Self {
                base,
                len,
                backing: Backing::Mapped { mapped, huge },
            };
            match advise(address, mapped, huge) {
                Ok(()) => return Ok(memory),
                Err(err) => {
                    last = err;
                    drop(memory);
                }
            }
        }
        Err(last)
    }

    /// Number of mappings kept for process life because `munmap` failed.
    #[doc(hidden)]
    pub fn unmap_failed_count() -> u64 {
        UNMAP_FAILED.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// `len` bytes of zeroed memory from the heap, aligned to a page.
    #[cfg_attr(
        not(any(test, feature = "rdma-stand-in")),
        expect(dead_code, reason = "used only by the tests' fakes and the stand-in")
    )]
    pub(crate) fn heap(len: usize) -> Self {
        assert!(len > 0, "memory for registration has a length");
        let layout = Layout::from_size_align(len, PAGE).expect("a length below isize::MAX");
        // SAFETY: the layout's size is not zero.
        let address = unsafe { alloc::alloc_zeroed(layout) };
        let base = NonNull::new(address).unwrap_or_else(|| alloc::handle_alloc_error(layout));
        Self {
            base,
            len,
            backing: Backing::Heap(layout),
        }
    }

    /// The first byte. Only the buffers and the binding read or write
    /// through it.
    pub(crate) fn base(&self) -> NonNull<u8> {
        self.base
    }

    /// The length asked for, in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Never true: memory for registration has a length.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the memory is on huge pages.
    pub fn huge(&self) -> bool {
        matches!(self.backing, Backing::Mapped { huge: true, .. })
    }

    /// Byte `offset`, after checking that `len` bytes from there lie in this
    /// memory. The pointer keeps the memory's provenance.
    pub(crate) fn at(&self, offset: usize, len: u32) -> NonNull<u8> {
        let end = offset.checked_add(len as usize);
        assert!(
            end.is_some_and(|end| end <= self.len),
            "{len} bytes at {offset} lie outside memory of {} bytes",
            self.len
        );
        NonNull::new(self.base.as_ptr().wrapping_add(offset))
            .expect("an offset inside memory that starts above zero")
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        match self.backing {
            Backing::Mapped { mapped, .. } => {
                // SAFETY: the mapping is this value's, made by `map` with
                // this length. A region that the device may still reach holds
                // its memory and never drops it (see `Region`), so nothing
                // reaches this mapping any more.
                if unsafe { libc::munmap(self.base.as_ptr().cast(), mapped) } != 0 {
                    UNMAP_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            // SAFETY: allocated by `heap` with this layout, and freed once.
            Backing::Heap(layout) => unsafe { alloc::dealloc(self.base.as_ptr(), layout) },
        }
    }
}

// SAFETY: `Memory` owns its mapping or allocation outright; the pointer has
// no tie to the thread that made it, and `&Memory` gives out only its address
// and length.
unsafe impl Send for Memory {}
// SAFETY: as for `Send`; nothing of `&Memory` writes.
unsafe impl Sync for Memory {}

/// A region: memory registered with a protection domain.
pub trait Registered {
    /// The memory registered.
    fn memory(&self) -> &Memory;
    /// The key the device knows the region by on this side.
    fn lkey(&self) -> u32;
}

/// What a region may be used for by the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The device only reads it: send buffers.
    Read,
    /// The device writes it too: receive buffers (`IBV_ACCESS_LOCAL_WRITE`).
    LocalWrite,
}

/// Bytes of a registered region that a request names: where they start,
/// with the region's provenance, how many, and the region's key.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub(crate) at: NonNull<u8>,
    pub(crate) len: u32,
    pub(crate) lkey: u32,
}

impl Span {
    /// `len` bytes at `offset` of `region`.
    ///
    /// # Panics
    ///
    /// If the bytes do not lie inside the region's memory.
    fn of<R: Registered>(region: &R, offset: usize, len: u32) -> Self {
        Self {
            at: region.memory().at(offset, len),
            len,
            lkey: region.lkey(),
        }
    }

    /// The scatter entry the device is given.
    fn sge(self) -> IbvSge {
        IbvSge {
            addr: self.at.addr().get() as u64,
            length: self.len,
            lkey: self.lkey,
        }
    }
}

/// A receive request: a buffer of a region, or none for the drain's marker.
/// Only this crate makes one, and the borrow of the region it names lasts
/// as long as the request. A copy borrows the region as long.
#[derive(Clone, Copy)]
pub struct RecvRequest<'m> {
    wr_id: u64,
    span: Option<Span>,
    _region: PhantomData<&'m Memory>,
}

impl<'m> RecvRequest<'m> {
    /// A receive into `len` bytes at `offset` of `region`.
    pub(crate) fn buffer<R: Registered>(
        wr_id: u64,
        region: &'m R,
        offset: usize,
        len: u32,
    ) -> Self {
        Self {
            wr_id,
            span: Some(Span::of(region, offset, len)),
            _region: PhantomData,
        }
    }

    /// A receive with no scatter entry: it takes no bytes.
    pub(crate) fn marker(wr_id: u64) -> RecvRequest<'static> {
        RecvRequest {
            wr_id,
            span: None,
            _region: PhantomData,
        }
    }
}

#[cfg_attr(
    not(any(test, feature = "rdma-stand-in")),
    expect(dead_code, reason = "read only by the tests' fakes and the stand-in")
)]
impl RecvRequest<'_> {
    /// The request's identity, as its completion will carry it.
    pub(crate) fn wr_id(&self) -> u64 {
        self.wr_id
    }

    /// The bytes it names, or none for a marker.
    pub(crate) fn span(&self) -> Option<Span> {
        self.span
    }
}

/// A SEND: a buffer of a region and an immediate value, or no bytes at all
/// for the drain's marker. Only this crate makes one, and the borrow of the
/// region it names lasts as long as the request.
pub struct SendRequest<'m> {
    wr_id: u64,
    span: Option<Span>,
    immediate: Option<u32>,
    signaled: bool,
    inline: bool,
    _region: PhantomData<&'m Memory>,
}

impl<'m> SendRequest<'m> {
    /// A SEND of `len` bytes at `offset` of `region`, with an immediate
    /// value if given. An inline SEND's bytes are copied by the provider
    /// during the post.
    pub(crate) fn buffer<R: Registered>(
        wr_id: u64,
        region: &'m R,
        offset: usize,
        len: u32,
        immediate: Option<u32>,
        signaled: bool,
        inline: bool,
    ) -> Self {
        Self {
            wr_id,
            span: Some(Span::of(region, offset, len)),
            immediate,
            signaled,
            inline,
            _region: PhantomData,
        }
    }

    /// A SEND of `bytes` inline: the provider copies them during the post,
    /// so they need not be registered, and the borrow ends with the post.
    pub(crate) fn inline(
        wr_id: u64,
        bytes: &'m [u8],
        immediate: Option<u32>,
        signaled: bool,
    ) -> Self {
        let len = u32::try_from(bytes.len()).expect("an inline SEND is small");
        Self {
            wr_id,
            span: Some(Span {
                at: NonNull::from(bytes).cast(),
                len,
                lkey: 0,
            }),
            immediate,
            signaled,
            inline: true,
            _region: PhantomData,
        }
    }

    /// A signalled SEND of no bytes: the drain's marker.
    pub(crate) fn marker(wr_id: u64) -> SendRequest<'static> {
        SendRequest {
            wr_id,
            span: None,
            immediate: None,
            signaled: true,
            inline: false,
            _region: PhantomData,
        }
    }
}

#[cfg_attr(
    not(any(test, feature = "rdma-stand-in")),
    expect(dead_code, reason = "read only by the tests' fakes and the stand-in")
)]
impl SendRequest<'_> {
    /// The request's identity, as its completion will carry it.
    pub(crate) fn wr_id(&self) -> u64 {
        self.wr_id
    }

    /// The bytes it names, or none for a marker.
    pub(crate) fn span(&self) -> Option<Span> {
        self.span
    }

    /// The immediate value, in host order.
    pub(crate) fn immediate(&self) -> Option<u32> {
        self.immediate
    }

    /// Whether it completes with a completion of its own.
    pub(crate) fn signaled(&self) -> bool {
        self.signaled
    }
}

/// A post that failed part way: the requests before `posted` were posted,
/// and none from there on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostFailed {
    /// How many requests, from the first, were posted.
    pub posted: usize,
    /// The failure.
    pub failed: Failed,
}

/// A completion, as the provider wrote it.
///
/// Of a completion in error only the request's identity, the status, the
/// pair's number and the vendor's code are valid (`ibv_poll_cq(3)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Completion(IbvWc);

impl Completion {
    /// Room for a completion before a poll fills it.
    pub const EMPTY: Self = Self(IbvWc::ZERO);

    /// A completion as a stand-in makes one: `receive` for a receive's,
    /// with its byte count and immediate value; otherwise a SEND's. Never
    /// public: the buffers lend a buffer on a completion's word.
    #[cfg_attr(
        not(any(test, feature = "rdma-stand-in")),
        expect(dead_code, reason = "made only by the tests' fakes and the stand-in")
    )]
    pub(crate) fn new(
        wr_id: u64,
        status: u32,
        qp_num: u32,
        receive: bool,
        byte_len: u32,
        immediate: Option<u32>,
    ) -> Self {
        let mut wc = IbvWc::ZERO;
        wc.wr_id = wr_id;
        wc.status = status;
        wc.qp_num = qp_num;
        wc.opcode = if receive { IBV_WC_RECV } else { 0 };
        wc.byte_len = byte_len;
        if let Some(value) = immediate {
            wc.imm_data = value.to_be();
            wc.wc_flags = IBV_WC_WITH_IMM;
        }
        Self(wc)
    }

    /// The request's identity, as it was posted.
    pub fn wr_id(&self) -> u64 {
        self.0.wr_id
    }

    /// The status, `IBV_WC_SUCCESS` (0) or an error.
    pub fn status(&self) -> u32 {
        self.0.status
    }

    /// Whether the request completed without error.
    pub fn is_success(&self) -> bool {
        self.0.status == IBV_WC_SUCCESS
    }

    /// Whether the request was flushed: its pair was in the error state.
    pub fn is_flush(&self) -> bool {
        self.0.status == IBV_WC_WR_FLUSH_ERR
    }

    /// The number of the queue pair the request was posted to.
    pub fn qp_num(&self) -> u32 {
        self.0.qp_num
    }

    /// The vendor's code for an error.
    pub fn vendor_err(&self) -> u32 {
        self.0.vendor_err
    }

    /// For a successful receive, the bytes received.
    pub fn byte_len(&self) -> u32 {
        self.0.byte_len
    }

    /// For a successful receive, the immediate value, in host order.
    pub fn immediate(&self) -> Option<u32> {
        (self.0.wc_flags & IBV_WC_WITH_IMM != 0).then(|| u32::from_be(self.0.imm_data))
    }

    /// For a successful completion, whether it is a receive's.
    pub fn is_receive(&self) -> bool {
        self.0.opcode & IBV_WC_RECV != 0
    }
}

/// The depths of a queue pair's queues, and its inline limit, as asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Depths {
    /// Requests the send queue holds.
    pub send: u32,
    /// Requests the receive queue holds.
    pub recv: u32,
    /// Bytes a SEND may carry inline.
    pub inline: u32,
}

/// Where the peer's queue pair is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// InfiniBand: the peer port's local identifier.
    Lid(u16),
    /// RoCE: the peer's GID, and the index of this side's GID to send from.
    Gid {
        /// The peer's GID.
        gid: [u8; 16],
        /// This side's GID, by its index in the port's table.
        sgid_index: u8,
    },
}

/// A move of a queue pair to its next state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// From RESET to INIT, on this port, with no remote access.
    Init {
        /// The port, from 1.
        port: u8,
    },
    /// From INIT to ready to receive from the peer's pair.
    ReadyToReceive {
        /// The port, from 1.
        port: u8,
        /// The peer's queue pair number.
        remote_qp: u32,
        /// The peer's first packet number.
        remote_psn: u32,
        /// The path's MTU, as the library numbers it (`IBV_MTU_*`).
        mtu: u32,
        /// Where the peer is.
        route: Route,
        /// The receiver-not-ready timer, as the library numbers it.
        min_rnr_timer: u8,
    },
    /// From ready to receive to ready to send.
    ReadyToSend {
        /// This side's first packet number.
        psn: u32,
        /// The transport timer, 4.096 µs × 2^`timeout`.
        timeout: u8,
        /// Retries after a timeout.
        retry_count: u8,
        /// Retries while the peer is not ready, 7 for no end.
        rnr_retry: u8,
    },
    /// To the error state: every posted request completes as a flush.
    Error,
}

/// What a device says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFacts {
    /// The vendor's identifier.
    pub vendor_id: u32,
    /// The vendor's part number.
    pub vendor_part_id: u32,
    /// Its ports, numbered from 1.
    pub ports: u8,
    /// Requests a queue may hold.
    pub max_qp_wr: i32,
    /// Entries a completion queue may hold.
    pub max_cqe: i32,
    /// Whether its transport is iWARP, which the binding does not use.
    pub iwarp: bool,
}

/// What a port says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortFacts {
    /// The state, `IBV_PORT_ACTIVE` (4) when usable.
    pub state: u32,
    /// The active MTU, as the library numbers it (`IBV_MTU_*`).
    pub active_mtu: u32,
    /// The local identifier, for InfiniBand.
    pub lid: u16,
    /// The link layer.
    pub link_layer: LinkLayer,
    /// The size of its GID table.
    pub gid_table_len: u32,
}

impl PortFacts {
    /// Whether the port is active.
    pub fn active(&self) -> bool {
        self.state == IBV_PORT_ACTIVE
    }
}

/// The bytes of an MTU as the library numbers it, if it is one.
pub fn mtu_bytes(mtu: u32) -> Option<u32> {
    (IBV_MTU_256..=IBV_MTU_4096)
        .contains(&mtu)
        .then(|| 128 << mtu)
}

/// A port's link layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkLayer {
    /// InfiniBand.
    InfiniBand,
    /// Ethernet: RoCE.
    Ethernet,
    /// What an old provider says: InfiniBand by the library's convention.
    Unspecified,
}

/// One entry of a port's GID table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gid {
    /// Its index in the table.
    pub index: u32,
    /// The GID.
    pub raw: [u8; 16],
    /// Its type.
    pub kind: GidKind,
    /// The network interface it belongs to, for RoCE.
    pub ifindex: Option<u32>,
}

/// The type of a GID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GidKind {
    /// InfiniBand.
    InfiniBand,
    /// RoCE version 1.
    RoceV1,
    /// RoCE version 2.
    RoceV2,
    /// A type this binding does not know.
    Other(u32),
}

impl GidKind {
    pub(crate) fn from_raw(raw: u32) -> Self {
        match raw {
            IBV_GID_TYPE_IB => Self::InfiniBand,
            IBV_GID_TYPE_ROCE_V1 => Self::RoceV1,
            IBV_GID_TYPE_ROCE_V2 => Self::RoceV2,
            other => Self::Other(other),
        }
    }
}

/// What a queue pair says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QpFacts {
    /// Its state, as the library numbers it (`IBV_QPS_*`).
    pub state: u32,
    /// The transport timer, as set or as the provider rounded it.
    pub timeout: u8,
    /// Retries after a timeout.
    pub retry_count: u8,
    /// Retries while the peer is not ready.
    pub rnr_retry: u8,
    /// The depths and inline limit the provider granted.
    pub granted: Depths,
}

/// An asynchronous event of a device, already acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsyncEvent {
    /// The event, as the library numbers it (`IBV_EVENT_*`).
    pub kind: u32,
    /// What it concerns.
    pub about: About,
}

/// What an asynchronous event concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum About {
    /// A queue pair, by its number.
    QueuePair(u32),
    /// A completion queue.
    CompletionQueue,
    /// A port, by its number.
    Port(u8),
    /// The device, or something the binding does not make.
    Device,
}

pub(crate) mod sealed {
    /// Only this crate implements [`super::Verbs`].
    pub trait Sealed {}
}

/// The verbs, as the buffers and the links use them.
///
/// Each object is made from the ones passed in and holds them; each destroy
/// takes the object, and on failure keeps it, with everything it holds, for
/// the rest of the process ([`Kept`]).
pub trait Verbs: sealed::Sealed {
    /// An open device.
    type Context;
    /// A protection domain.
    type Pd;
    /// Memory registered with a protection domain. One whose pair could not
    /// be destroyed is held for the life of the process, from any thread,
    /// so it is `Send` and borrows nothing.
    type Region: Registered + Send + 'static;
    /// A completion channel.
    type Channel;
    /// A completion queue.
    type Cq;
    /// A reliable-connected queue pair. One that cannot be destroyed is
    /// held for the life of the process, so it is `Send` and borrows
    /// nothing.
    type Qp: Send + 'static;

    /// The names of the devices, without opening any.
    fn device_names(&self) -> Result<Vec<String>, Refused>;
    /// Opens a device by name, and checks its context.
    fn open(&self, device: &str) -> Result<Self::Context, Refused>;
    /// The device's name.
    fn device_name<'c>(&self, context: &'c Self::Context) -> &'c str;
    /// What the device says of itself.
    fn query_device(&self, context: &Self::Context) -> Result<DeviceFacts, Failed>;
    /// What a port says of itself.
    fn query_port(&self, context: &Self::Context, port: u8) -> Result<PortFacts, Failed>;
    /// The valid entries of a port's GID table.
    fn gids(&self, context: &Self::Context, port: u8) -> Result<Vec<Gid>, Failed>;
    /// The context's async descriptor, non-blocking, for `epoll`.
    fn async_fd(&self, context: &Self::Context) -> RawFd;
    /// Takes the next async event, if one is waiting, and acknowledges it.
    fn take_async_event(&self, context: &Self::Context) -> Result<Option<AsyncEvent>, Failed>;
    /// A protection domain.
    fn alloc_pd(&self, context: &Self::Context) -> Result<Self::Pd, Failed>;
    /// Memory of `len` bytes to register.
    fn memory(&self, len: usize) -> Result<Memory, Failed>;
    /// Registers `memory`; on failure it is given back.
    fn register(
        &self,
        pd: &Self::Pd,
        memory: Memory,
        access: Access,
    ) -> Result<Self::Region, (Memory, Failed)>;
    /// A completion channel, its descriptor non-blocking.
    fn create_channel(&self, context: &Self::Context) -> Result<Self::Channel, Failed>;
    /// The channel's descriptor, for `epoll`.
    fn channel_fd(&self, channel: &Self::Channel) -> RawFd;
    /// A completion queue of at least `entries`, on `channel`, checked.
    fn create_cq(
        &self,
        context: &Self::Context,
        channel: &Self::Channel,
        entries: u32,
    ) -> Result<Self::Cq, Refused>;
    /// A reliable-connected pair whose queues complete on `cq`, checked.
    fn create_qp(&self, pd: &Self::Pd, cq: &Self::Cq, depths: Depths) -> Result<Self::Qp, Refused>;
    /// The pair's number.
    fn qp_num(&self, qp: &Self::Qp) -> u32;
    /// Moves the pair to its next state.
    fn modify(&self, qp: &Self::Qp, change: &Change) -> Result<(), Failed>;
    /// What the pair says of itself.
    fn query_qp(&self, qp: &Self::Qp) -> Result<QpFacts, Failed>;
    /// Posts receives, in order.
    fn post_recv(&self, qp: &Self::Qp, requests: &[RecvRequest<'_>]) -> Result<(), PostFailed>;
    /// Posts SENDs, in order.
    fn post_send(&self, qp: &Self::Qp, requests: &[SendRequest<'_>]) -> Result<(), PostFailed>;
    /// Takes up to `out.len()` completions; how many.
    fn poll(&self, cq: &Self::Cq, out: &mut [Completion]) -> Result<usize, Failed>;
    /// Asks for an event at the next completion.
    fn arm(&self, cq: &Self::Cq) -> Result<(), Failed>;
    /// Takes the queue's next event from its channel, if one is waiting.
    fn take_cq_event(&self, cq: &Self::Cq) -> Result<bool, Refused>;
    /// Destroys a pair. The device reaches none of its buffers once this
    /// has returned `Ok`.
    fn destroy_qp(&self, qp: Self::Qp) -> Result<(), Kept>;
    /// Destroys a completion queue, its events acknowledged first.
    fn destroy_cq(&self, cq: Self::Cq) -> Result<(), Kept>;
    /// Destroys a channel.
    fn destroy_channel(&self, channel: Self::Channel) -> Result<(), Kept>;
    /// Deregisters a region and gives back its memory, which the device no
    /// longer reaches.
    fn deregister(&self, region: Self::Region) -> Result<Memory, Kept>;
    /// Frees a protection domain.
    fn dealloc_pd(&self, pd: Self::Pd) -> Result<(), Kept>;
    /// Closes a device.
    fn close(&self, context: Self::Context) -> Result<(), Kept>;
}

/// The four calls of the data path, from a context's table, checked not
/// null.
#[derive(Clone, Copy)]
pub(crate) struct Table {
    poll_cq: PollCq,
    req_notify_cq: ReqNotifyCq,
    post_send: PostSend,
    post_recv: PostRecv,
}

/// The reason a check at run time failed, given as "layout check failed:
/// <which>".
type Which = &'static str;

/// Whether `fd` is an open descriptor.
fn fd_is_open(fd: c_int) -> bool {
    // SAFETY: `F_GETFD` reads the descriptor's flags and changes nothing; on
    // a descriptor that is not open it fails with `EBADF`.
    fd >= 0 && unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1
}

/// Checks the context the library returned for `device`, and gives its
/// table of calls.
pub(crate) fn check_context(context: &IbvContext, device: *mut IbvDevice) -> Result<Table, Which> {
    if context.device != device {
        return Err("the context's device is not the device opened");
    }
    if !fd_is_open(context.async_fd) {
        return Err("the context's async descriptor is not open");
    }
    if !(1..=4096).contains(&context.num_comp_vectors) {
        return Err("the context's completion vectors are not between 1 and 4,096");
    }
    let ops = &context.ops;
    Ok(Table {
        poll_cq: ops.poll_cq.ok_or("the context's poll_cq is null")?,
        req_notify_cq: ops
            .req_notify_cq
            .ok_or("the context's req_notify_cq is null")?,
        post_send: ops.post_send.ok_or("the context's post_send is null")?,
        post_recv: ops.post_recv.ok_or("the context's post_recv is null")?,
    })
}

/// Checks a completion queue the library made on `context` and `channel`
/// for at least `entries`.
pub(crate) fn check_cq(
    cq: &IbvCq,
    context: *mut IbvContext,
    channel: *mut IbvCompChannel,
    entries: u32,
) -> Result<(), Which> {
    if cq.context != context {
        return Err("the completion queue's context is not the one given");
    }
    if cq.channel != channel {
        return Err("the completion queue's channel is not the one given");
    }
    if !u32::try_from(cq.cqe).is_ok_and(|cqe| cqe >= entries) {
        return Err("the completion queue holds fewer entries than asked");
    }
    Ok(())
}

/// Checks a queue pair the library made from `pd`, completing on `cq`.
pub(crate) fn check_qp(
    qp: &IbvQp,
    context: *mut IbvContext,
    pd: *mut IbvPd,
    cq: *mut IbvCq,
) -> Result<(), Which> {
    if qp.context != context {
        return Err("the queue pair's context is not the one given");
    }
    if qp.pd != pd {
        return Err("the queue pair's protection domain is not the one given");
    }
    if qp.send_cq != cq {
        return Err("the queue pair's send completion queue is not the one given");
    }
    if qp.recv_cq != cq {
        return Err("the queue pair's receive completion queue is not the one given");
    }
    Ok(())
}

/// Whether the capacities the provider granted cover those asked.
fn granted_covers(granted: Depths, asked: Depths) -> bool {
    granted.send >= asked.send && granted.recv >= asked.recv && granted.inline >= asked.inline
}

/// Sets `O_NONBLOCK` on `fd`.
fn set_nonblocking(fd: c_int, call: &'static str) -> Result<(), Failed> {
    // SAFETY: reads the descriptor's status flags and changes nothing.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(Failed::last(call));
    }
    // SAFETY: adds `O_NONBLOCK` to the descriptor's status flags, which only
    // makes a read that would wait fail with `EAGAIN` instead.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(Failed::last(call));
    }
    Ok(())
}

/// Keeps `parent` alive for the rest of the process: the object that held
/// it could not be destroyed and may still use it.
fn keep<T>(parent: &Arc<T>) {
    mem::forget(Arc::clone(parent));
}

/// The verbs library, as loaded for the process.
#[derive(Clone, Copy)]
pub struct LibVerbs {
    library: &'static Library,
}

impl sealed::Sealed for LibVerbs {}

impl fmt::Debug for LibVerbs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibVerbs")
            .field("fork", &self.library.fork())
            .finish_non_exhaustive()
    }
}

impl LibVerbs {
    /// The library, loaded on first use, or why it cannot be.
    pub fn load() -> Result<Self, Unavailable> {
        let library = loader::library()?;
        library.usable()?;
        Ok(Self { library })
    }

    /// The binding over a library a test loaded through a resolver of its
    /// own.
    #[cfg(test)]
    pub(crate) fn with(library: &'static Library) -> Self {
        Self { library }
    }

    fn symbols(&self) -> &'static Symbols {
        self.library.symbols()
    }

    /// Refuses once a check has failed in this process.
    fn usable(&self) -> Result<(), Refused> {
        self.library.usable().map_err(Refused::Unavailable)
    }

    /// Makes the library unusable for the rest of the process, and says why.
    fn refuse(&self, which: Which) -> Refused {
        Refused::Unavailable(self.library.refuse(which))
    }
}

/// Closes a context that `ibv_open_device` returned.
///
/// The caller closes each context once, and only when no object made from
/// it is alive.
fn close_device(symbols: &Symbols, context: NonNull<IbvContext>) -> Result<(), Failed> {
    // SAFETY: as the caller promises: the context is open, it is closed once,
    // and nothing made from it is alive.
    match unsafe { (symbols.close_device)(context.as_ptr()) } {
        0 => Ok(()),
        code => Err(Failed::new("ibv_close_device", code)),
    }
}

struct ContextInner {
    context: NonNull<IbvContext>,
    symbols: &'static Symbols,
    table: Table,
    name: String,
    async_fd: RawFd,
    iwarp: bool,
    live: bool,
}

impl ContextInner {
    fn release(&mut self) -> Result<(), Failed> {
        if !mem::take(&mut self.live) {
            return Ok(());
        }
        // Every object made from the context holds this value, so none is
        // alive: each was destroyed, or was kept and keeps this value too.
        close_device(self.symbols, self.context)
    }
}

impl Drop for ContextInner {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// A device opened through [`LibVerbs`].
pub struct Context(Arc<ContextInner>);

struct PdInner {
    pd: NonNull<IbvPd>,
    context: Arc<ContextInner>,
    live: bool,
}

impl PdInner {
    fn release(&mut self) -> Result<(), Failed> {
        if !mem::take(&mut self.live) {
            return Ok(());
        }
        // SAFETY: the domain came from `ibv_alloc_pd` and is freed once,
        // here; every region and pair made from it holds this value, so none
        // is alive.
        match unsafe { (self.context.symbols.dealloc_pd)(self.pd.as_ptr()) } {
            0 => Ok(()),
            code => {
                keep(&self.context);
                Err(Failed::new("ibv_dealloc_pd", code))
            }
        }
    }
}

impl Drop for PdInner {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// A protection domain made through [`LibVerbs`].
pub struct Pd(Arc<PdInner>);

/// Memory registered through [`LibVerbs`].
pub struct Region {
    mr: NonNull<IbvMr>,
    lkey: u32,
    memory: Option<Memory>,
    pd: Arc<PdInner>,
}

impl Region {
    /// Deregisters, and gives back the memory, which the device no longer
    /// reaches. On failure the memory stays mapped and the domain alive for
    /// the rest of the process.
    fn release(&mut self) -> Result<Option<Memory>, Failed> {
        let Some(memory) = self.memory.take() else {
            return Ok(None);
        };
        // SAFETY: the region came from `ibv_reg_mr` and is deregistered
        // once: `memory` was taken above, and only this call takes it.
        match unsafe { (self.pd.context.symbols.dereg_mr)(self.mr.as_ptr()) } {
            0 => Ok(Some(memory)),
            code => {
                mem::forget(memory);
                keep(&self.pd);
                Err(Failed::new("ibv_dereg_mr", code))
            }
        }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

impl Registered for Region {
    fn memory(&self) -> &Memory {
        self.memory
            .as_ref()
            .expect("a region holds its memory until it is deregistered")
    }

    fn lkey(&self) -> u32 {
        self.lkey
    }
}

struct ChannelInner {
    channel: NonNull<IbvCompChannel>,
    fd: RawFd,
    context: Arc<ContextInner>,
    /// Whether a completion queue was made on it.
    has_queue: AtomicBool,
    live: bool,
}

impl ChannelInner {
    fn release(&mut self) -> Result<(), Failed> {
        if !mem::take(&mut self.live) {
            return Ok(());
        }
        // SAFETY: the channel came from `ibv_create_comp_channel` and is
        // destroyed once, here; every queue on it holds this value, so none
        // is alive.
        match unsafe { (self.context.symbols.destroy_comp_channel)(self.channel.as_ptr()) } {
            0 => Ok(()),
            code => {
                keep(&self.context);
                Err(Failed::new("ibv_destroy_comp_channel", code))
            }
        }
    }
}

impl Drop for ChannelInner {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// A completion channel made through [`LibVerbs`].
pub struct Channel(Arc<ChannelInner>);

/// Completion events are acknowledged in batches of this many.
const ACK_EVERY: u32 = 64;

struct CqInner {
    cq: NonNull<IbvCq>,
    poll_cq: PollCq,
    req_notify_cq: ReqNotifyCq,
    channel: Arc<ChannelInner>,
    unacknowledged: AtomicU32,
    live: bool,
}

impl CqInner {
    fn symbols(&self) -> &'static Symbols {
        self.channel.context.symbols
    }

    fn acknowledge(&self, count: u32) {
        if count > 0 {
            // SAFETY: the queue is alive (this value holds it), and `count`
            // events of it were taken from its channel and not yet
            // acknowledged.
            unsafe { (self.symbols().ack_cq_events)(self.cq.as_ptr(), count as c_uint) };
        }
    }

    fn release(&mut self) -> Result<(), Failed> {
        if !mem::take(&mut self.live) {
            return Ok(());
        }
        self.acknowledge(self.unacknowledged.swap(0, Ordering::Relaxed));
        // SAFETY: the queue came from `ibv_create_cq` and is destroyed once,
        // here; every pair on it holds this value, so none is alive, and
        // every event taken of it was acknowledged just above.
        match unsafe { (self.symbols().destroy_cq)(self.cq.as_ptr()) } {
            0 => Ok(()),
            code => {
                keep(&self.channel);
                Err(Failed::new("ibv_destroy_cq", code))
            }
        }
    }
}

impl Drop for CqInner {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// A completion queue made through [`LibVerbs`].
pub struct Cq(Arc<CqInner>);

/// A queue pair made through [`LibVerbs`].
pub struct Qp {
    qp: NonNull<IbvQp>,
    qp_num: u32,
    post_send: PostSend,
    post_recv: PostRecv,
    pd: Arc<PdInner>,
    cq: Arc<CqInner>,
    live: bool,
}

impl Qp {
    fn release(&mut self) -> Result<(), Failed> {
        if !mem::take(&mut self.live) {
            return Ok(());
        }
        // SAFETY: the pair came from `ibv_create_qp` and is destroyed once,
        // here. Every async event taken of it was acknowledged when it was
        // taken (`take_async_event`), and those not taken are dropped by the
        // kernel at the destroy, so the call waits on nothing of this thread.
        match unsafe { (self.pd.context.symbols.destroy_qp)(self.qp.as_ptr()) } {
            0 => Ok(()),
            code => {
                keep(&self.pd);
                keep(&self.cq);
                Err(Failed::new("ibv_destroy_qp", code))
            }
        }
    }
}

impl Drop for Qp {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Destroys the object an `Arc` holds if this is the last holder.
fn destroy_last<T>(
    handle: Arc<T>,
    release: impl FnOnce(&mut T) -> Result<(), Failed>,
) -> Result<(), Kept> {
    let mut inner = Arc::try_unwrap(handle).map_err(|_| Kept::InUse)?;
    release(&mut inner).map_err(Kept::Failed)
}

// SAFETY: every verbs object is safe for access from several threads unless
// it was made under a thread domain (ibv_alloc_td(3): "By default all verbs
// objects are safe for multi-threaded access"), and this binding makes none.
// Each handle owns its object, and the fields beside the pointer are plain
// values, `Arc`s of other handles, or an atomic.
macro_rules! thread_safe {
    ($($handle:ty),*) => {
        $(
            // SAFETY: see the comment above the macro.
            unsafe impl core::marker::Send for $handle {}
            // SAFETY: see the comment above the macro.
            unsafe impl Sync for $handle {}
        )*
    };
}

thread_safe!(ContextInner, PdInner, Region, ChannelInner, CqInner, Qp);

/// Requests are chained and posted this many at a time. Eight keeps the room
/// for them on the stack to about a kilobyte, of which a post writes only
/// the requests and scatter entries it uses; the data path posts one or two
/// at a time.
const CHUNK: usize = 8;

/// How many requests of a chain of `len` at `base` were posted, from the
/// `bad_wr` a failed post returned: those before it (`ibv_post_send(3)`).
/// A `bad_wr` outside the chain counts the whole chain as posted, so that a
/// buffer the provider may hold is never taken for free.
fn failed_at<T>(base: *mut T, len: usize, bad: *mut T) -> usize {
    (0..len)
        .find(|&index| base.wrapping_add(index) == bad)
        .unwrap_or(len)
}

impl Verbs for LibVerbs {
    type Context = Context;
    type Pd = Pd;
    type Region = Region;
    type Channel = Channel;
    type Cq = Cq;
    type Qp = Qp;

    fn device_names(&self) -> Result<Vec<String>, Refused> {
        self.usable()?;
        self.library.device_names().map_err(Refused::Unavailable)
    }

    fn open(&self, device: &str) -> Result<Context, Refused> {
        self.usable()?;
        let symbols = self.symbols();
        let opened = self
            .library
            .open_device(device)
            .map_err(|error| match error {
                OpenError::Unavailable(why) => Refused::Unavailable(why),
                OpenError::NoSuchDevice => {
                    Refused::Failed(Failed::new("ibv_open_device", libc::ENODEV))
                }
                OpenError::Failed(errno) => Refused::Failed(Failed::new("ibv_open_device", errno)),
            })?;
        // SAFETY: the library returned this context and owns it until it is
        // closed. Its fields up to the mutex, the only ones `IbvContext`
        // keeps, are set when it is opened and never written after; they are
        // copied out here, and no reference into the library's memory is kept.
        let copy = unsafe { ptr::read(opened.context.as_ptr()) };
        let table = match check_context(&copy, opened.device) {
            Ok(table) => table,
            Err(which) => {
                let refused = self.refuse(which);
                // Nothing was made from the context.
                let _ = close_device(symbols, opened.context);
                return Err(refused);
            }
        };
        let inner = ContextInner {
            context: opened.context,
            symbols,
            table,
            name: device.to_owned(),
            async_fd: copy.async_fd,
            iwarp: opened.iwarp,
            live: true,
        };
        set_nonblocking(inner.async_fd, "fcntl on the async descriptor")?;
        Ok(Context(Arc::new(inner)))
    }

    fn device_name<'c>(&self, context: &'c Context) -> &'c str {
        &context.0.name
    }

    fn query_device(&self, context: &Context) -> Result<DeviceFacts, Failed> {
        let mut attr = IbvDeviceAttr::ZERO;
        // SAFETY: the context is open (the handle holds it), and `attr` is a
        // whole `ibv_device_attr` for the library to fill.
        let code = unsafe { (self.symbols().query_device)(context.0.context.as_ptr(), &mut attr) };
        if code != 0 {
            return Err(Failed::new("ibv_query_device", code));
        }
        Ok(DeviceFacts {
            vendor_id: attr.vendor_id,
            vendor_part_id: attr.vendor_part_id,
            ports: attr.phys_port_cnt,
            max_qp_wr: attr.max_qp_wr,
            max_cqe: attr.max_cqe,
            iwarp: context.0.iwarp,
        })
    }

    fn query_port(&self, context: &Context, port: u8) -> Result<PortFacts, Failed> {
        let mut attr = IbvPortAttr::ZERO;
        // SAFETY: the context is open. `attr` is a zeroed `ibv_port_attr`,
        // larger than the `_compat_ibv_port_attr` the exported call fills,
        // which is its first part, as the header's inline wrapper passes it.
        let code = unsafe {
            (self.symbols().query_port)(context.0.context.as_ptr(), port, (&raw mut attr).cast())
        };
        if code != 0 {
            return Err(Failed::new("ibv_query_port", code));
        }
        Ok(PortFacts {
            state: attr.state,
            active_mtu: attr.active_mtu,
            lid: attr.lid,
            link_layer: match attr.link_layer {
                IBV_LINK_LAYER_INFINIBAND => LinkLayer::InfiniBand,
                IBV_LINK_LAYER_ETHERNET => LinkLayer::Ethernet,
                _ => LinkLayer::Unspecified,
            },
            gid_table_len: u32::try_from(attr.gid_tbl_len).unwrap_or(0),
        })
    }

    fn gids(&self, context: &Context, port: u8) -> Result<Vec<Gid>, Failed> {
        let facts = self.query_port(context, port)?;
        let symbols = self.symbols();
        if let Some(query_gid_table) = symbols.query_gid_table {
            let ports = self.query_device(context)?.ports;
            let mut all = 0usize;
            for each in 1..=ports {
                all += self.query_port(context, each)?.gid_table_len as usize;
            }
            let mut entries = vec![IbvGidEntry::ZERO; all.max(1)];
            // SAFETY: the context is open, and `entries` has room for
            // `entries.len()` entries of the size given.
            let count = unsafe {
                query_gid_table(
                    context.0.context.as_ptr(),
                    entries.as_mut_ptr(),
                    entries.len(),
                    0,
                    size_of::<IbvGidEntry>(),
                )
            };
            let Ok(count) = usize::try_from(count) else {
                let errno = i32::try_from(-count).unwrap_or(libc::EINVAL);
                return Err(Failed::new("_ibv_query_gid_table", errno));
            };
            return Ok(entries
                .iter()
                .take(count)
                .filter(|entry| entry.port_num == u32::from(port))
                .map(|entry| Gid {
                    index: entry.gid_index,
                    raw: entry.gid.raw,
                    kind: GidKind::from_raw(entry.gid_type),
                    ifindex: (entry.ndev_ifindex != 0).then_some(entry.ndev_ifindex),
                })
                .collect());
        }
        let sysfs = Sysfs::system();
        let mut gids = Vec::new();
        for index in 0..facts.gid_table_len {
            let mut gid = IbvGid::ZERO;
            let Ok(raw_index) = c_int::try_from(index) else {
                break;
            };
            // SAFETY: the context is open, and `gid` is a whole `ibv_gid`
            // for the library to fill.
            let code = unsafe {
                (symbols.query_gid)(context.0.context.as_ptr(), port, raw_index, &mut gid)
            };
            if code != 0 || gid.raw == [0; 16] {
                continue;
            }
            let (kind, ifindex) =
                net::gid_attributes(&sysfs, &context.0.name, port, index, facts.link_layer);
            gids.push(Gid {
                index,
                raw: gid.raw,
                kind,
                ifindex,
            });
        }
        Ok(gids)
    }

    fn async_fd(&self, context: &Context) -> RawFd {
        context.0.async_fd
    }

    fn take_async_event(&self, context: &Context) -> Result<Option<AsyncEvent>, Failed> {
        let mut event = IbvAsyncEvent::ZERO;
        // SAFETY: the context is open, its async descriptor non-blocking,
        // and `event` is a whole `ibv_async_event` for the library to fill.
        if unsafe { (self.symbols().get_async_event)(context.0.context.as_ptr(), &mut event) } != 0
        {
            let failed = Failed::last("ibv_get_async_event");
            return if failed.errno == libc::EAGAIN {
                Ok(None)
            } else {
                Err(failed)
            };
        }
        let about = match event.event_type {
            IBV_EVENT_QP_FATAL
            | IBV_EVENT_QP_REQ_ERR
            | IBV_EVENT_QP_ACCESS_ERR
            | IBV_EVENT_COMM_EST
            | IBV_EVENT_SQ_DRAINED
            | IBV_EVENT_PATH_MIG
            | IBV_EVENT_PATH_MIG_ERR
            | IBV_EVENT_QP_LAST_WQE_REACHED => {
                // SAFETY: for these types the library wrote the pair's
                // pointer (`ibv_get_async_event(3)`). The pair cannot be
                // destroyed before this event is acknowledged, below, since
                // `ibv_destroy_qp` waits for that, and its number was set when
                // it was made.
                About::QueuePair(unsafe { ptr::read(&raw const (*event.element.qp).qp_num) })
            }
            IBV_EVENT_CQ_ERR => About::CompletionQueue,
            IBV_EVENT_PORT_ACTIVE
            | IBV_EVENT_PORT_ERR
            | IBV_EVENT_LID_CHANGE
            | IBV_EVENT_PKEY_CHANGE
            | IBV_EVENT_SM_CHANGE
            | IBV_EVENT_CLIENT_REREGISTER
            | IBV_EVENT_GID_CHANGE => {
                // SAFETY: for these types the library wrote the port's number
                // (`ibv_get_async_event(3)`).
                About::Port(u8::try_from(unsafe { event.element.port_num }).unwrap_or(0))
            }
            _ => About::Device,
        };
        let kind = event.event_type;
        // SAFETY: the event was taken by the call above and is acknowledged
        // once, here, by the thread that took it.
        unsafe { (self.symbols().ack_async_event)(&mut event) };
        Ok(Some(AsyncEvent { kind, about }))
    }

    fn alloc_pd(&self, context: &Context) -> Result<Pd, Failed> {
        // SAFETY: the context is open (the handle holds it).
        let pd = unsafe { (self.symbols().alloc_pd)(context.0.context.as_ptr()) };
        let pd = NonNull::new(pd).ok_or_else(|| Failed::last("ibv_alloc_pd"))?;
        Ok(Pd(Arc::new(PdInner {
            pd,
            context: Arc::clone(&context.0),
            live: true,
        })))
    }

    fn memory(&self, len: usize) -> Result<Memory, Failed> {
        // With fork support asked for, the library marks registered memory
        // `MADV_DONTFORK` page by page, which a mapping of huge pages refuses.
        Memory::map(len, self.library.fork() == Fork::NotNeeded)
    }

    fn register(
        &self,
        pd: &Pd,
        memory: Memory,
        access: Access,
    ) -> Result<Region, (Memory, Failed)> {
        let flags = match access {
            Access::Read => 0,
            Access::LocalWrite => IBV_ACCESS_LOCAL_WRITE,
        };
        // SAFETY: the domain is alive (the handle holds it), and the range is
        // `memory`'s, which the region made here holds until the device no
        // longer reaches it (`Region::release`).
        let mr = unsafe {
            (self.symbols().reg_mr)(
                pd.0.pd.as_ptr(),
                memory.base().as_ptr().cast(),
                memory.len(),
                flags,
            )
        };
        let Some(mr) = NonNull::new(mr) else {
            return Err((memory, Failed::last("ibv_reg_mr")));
        };
        // SAFETY: the region was just made; its key was set by the library
        // then and never changes.
        let lkey = unsafe { ptr::read(&raw const (*mr.as_ptr()).lkey) };
        Ok(Region {
            mr,
            lkey,
            memory: Some(memory),
            pd: Arc::clone(&pd.0),
        })
    }

    fn create_channel(&self, context: &Context) -> Result<Channel, Failed> {
        // SAFETY: the context is open (the handle holds it).
        let channel = unsafe { (self.symbols().create_comp_channel)(context.0.context.as_ptr()) };
        let channel =
            NonNull::new(channel).ok_or_else(|| Failed::last("ibv_create_comp_channel"))?;
        // SAFETY: the channel was just made, and its descriptor was set then.
        let fd = unsafe { ptr::read(&raw const (*channel.as_ptr()).fd) };
        let inner = ChannelInner {
            channel,
            fd,
            context: Arc::clone(&context.0),
            has_queue: AtomicBool::new(false),
            live: true,
        };
        set_nonblocking(fd, "fcntl on the channel's descriptor")?;
        Ok(Channel(Arc::new(inner)))
    }

    fn channel_fd(&self, channel: &Channel) -> RawFd {
        channel.0.fd
    }

    fn create_cq(&self, context: &Context, channel: &Channel, entries: u32) -> Result<Cq, Refused> {
        self.usable()?;
        let size =
            c_int::try_from(entries).map_err(|_| Failed::new("ibv_create_cq", libc::EINVAL))?;
        if !Arc::ptr_eq(&context.0, &channel.0.context) {
            return Err(Failed::new("ibv_create_cq", libc::EINVAL).into());
        }
        // One queue for each channel, so that an event names its queue.
        if channel.0.has_queue.swap(true, Ordering::AcqRel) {
            return Err(Failed::new("ibv_create_cq", libc::EBUSY).into());
        }
        // SAFETY: the context and the channel are alive (the handles hold
        // them), and the channel was made on this context (checked above).
        let cq = unsafe {
            (self.symbols().create_cq)(
                context.0.context.as_ptr(),
                size,
                ptr::null_mut(),
                channel.0.channel.as_ptr(),
                0,
            )
        };
        let Some(cq) = NonNull::new(cq) else {
            let failed = Failed::last("ibv_create_cq");
            channel.0.has_queue.store(false, Ordering::Release);
            return Err(failed.into());
        };
        let mut inner = CqInner {
            cq,
            poll_cq: context.0.table.poll_cq,
            req_notify_cq: context.0.table.req_notify_cq,
            channel: Arc::clone(&channel.0),
            unacknowledged: AtomicU32::new(0),
            live: true,
        };
        // SAFETY: the library returned this queue; its fields up to the mutex
        // were set when it was made, and are copied out here.
        let copy = unsafe { ptr::read(cq.as_ptr()) };
        if let Err(which) = check_cq(
            &copy,
            context.0.context.as_ptr(),
            channel.0.channel.as_ptr(),
            entries,
        ) {
            let refused = self.refuse(which);
            let _ = inner.release();
            return Err(refused);
        }
        Ok(Cq(Arc::new(inner)))
    }

    fn create_qp(&self, pd: &Pd, cq: &Cq, depths: Depths) -> Result<Qp, Refused> {
        self.usable()?;
        if !Arc::ptr_eq(&pd.0.context, &cq.0.channel.context) {
            return Err(Failed::new("ibv_create_qp", libc::EINVAL).into());
        }
        let mut attr = IbvQpInitAttr::ZERO;
        attr.send_cq = cq.0.cq.as_ptr();
        attr.recv_cq = cq.0.cq.as_ptr();
        attr.cap.max_send_wr = depths.send;
        attr.cap.max_recv_wr = depths.recv;
        attr.cap.max_send_sge = 1;
        attr.cap.max_recv_sge = 1;
        attr.cap.max_inline_data = depths.inline;
        attr.qp_type = IBV_QPT_RC;
        // SAFETY: the domain and the queue are alive (the handles hold them)
        // and of one context (checked above); `attr` is a whole `ibv_qp_init_attr`, which the
        // library reads and whose capacities it writes back.
        let qp = unsafe { (self.symbols().create_qp)(pd.0.pd.as_ptr(), &mut attr) };
        let qp = NonNull::new(qp).ok_or_else(|| Failed::last("ibv_create_qp"))?;
        // SAFETY: the library returned this pair; its fields up to the mutex
        // were set when it was made, and are copied out here.
        let copy = unsafe { ptr::read(qp.as_ptr()) };
        let context = &pd.0.context;
        let mut made = Qp {
            qp,
            qp_num: copy.qp_num,
            post_send: context.table.post_send,
            post_recv: context.table.post_recv,
            pd: Arc::clone(&pd.0),
            cq: Arc::clone(&cq.0),
            live: true,
        };
        let granted = Depths {
            send: attr.cap.max_send_wr,
            recv: attr.cap.max_recv_wr,
            inline: attr.cap.max_inline_data,
        };
        if let Err(which) = check_qp(
            &copy,
            context.context.as_ptr(),
            pd.0.pd.as_ptr(),
            cq.0.cq.as_ptr(),
        ) {
            let refused = self.refuse(which);
            let _ = made.release();
            return Err(refused);
        }
        // ibv_create_qp(3) grants at least what was asked; the drain's room
        // rests on it, so a pair granted less is not used.
        if !granted_covers(granted, depths) {
            let _ = made.release();
            return Err(Failed::new("ibv_create_qp", libc::ENOMEM).into());
        }
        Ok(made)
    }

    fn qp_num(&self, qp: &Qp) -> u32 {
        qp.qp_num
    }

    fn modify(&self, qp: &Qp, change: &Change) -> Result<(), Failed> {
        let mut attr = IbvQpAttr::ZERO;
        let mask = match *change {
            Change::Init { port } => {
                attr.qp_state = IBV_QPS_INIT;
                attr.port_num = port;
                IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS
            }
            Change::ReadyToReceive {
                port,
                remote_qp,
                remote_psn,
                mtu,
                route,
                min_rnr_timer,
            } => {
                attr.qp_state = IBV_QPS_RTR;
                attr.path_mtu = mtu;
                attr.dest_qp_num = remote_qp;
                attr.rq_psn = remote_psn;
                attr.min_rnr_timer = min_rnr_timer;
                attr.ah_attr.port_num = port;
                match route {
                    Route::Lid(lid) => attr.ah_attr.dlid = lid,
                    Route::Gid { gid, sgid_index } => {
                        attr.ah_attr.is_global = 1;
                        attr.ah_attr.grh.dgid = IbvGid { raw: gid };
                        attr.ah_attr.grh.sgid_index = sgid_index;
                        attr.ah_attr.grh.hop_limit = 64;
                    }
                }
                IBV_QP_STATE
                    | IBV_QP_AV
                    | IBV_QP_PATH_MTU
                    | IBV_QP_DEST_QPN
                    | IBV_QP_RQ_PSN
                    | IBV_QP_MAX_DEST_RD_ATOMIC
                    | IBV_QP_MIN_RNR_TIMER
            }
            Change::ReadyToSend {
                psn,
                timeout,
                retry_count,
                rnr_retry,
            } => {
                attr.qp_state = IBV_QPS_RTS;
                attr.sq_psn = psn;
                attr.timeout = timeout;
                attr.retry_cnt = retry_count;
                attr.rnr_retry = rnr_retry;
                IBV_QP_STATE
                    | IBV_QP_SQ_PSN
                    | IBV_QP_TIMEOUT
                    | IBV_QP_RETRY_CNT
                    | IBV_QP_RNR_RETRY
                    | IBV_QP_MAX_QP_RD_ATOMIC
            }
            Change::Error => {
                attr.qp_state = IBV_QPS_ERR;
                IBV_QP_STATE
            }
        };
        // SAFETY: the pair is alive (the handle holds it), and `attr` is a
        // whole `ibv_qp_attr` whose fields named by `mask` are set.
        match unsafe { (self.symbols().modify_qp)(qp.qp.as_ptr(), &mut attr, mask) } {
            0 => Ok(()),
            code => Err(Failed::new("ibv_modify_qp", code)),
        }
    }

    fn query_qp(&self, qp: &Qp) -> Result<QpFacts, Failed> {
        let mut attr = IbvQpAttr::ZERO;
        let mut init = IbvQpInitAttr::ZERO;
        let mask = IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_CAP;
        // SAFETY: the pair is alive, and both structures are whole, for the
        // library to fill.
        let code = unsafe { (self.symbols().query_qp)(qp.qp.as_ptr(), &mut attr, mask, &mut init) };
        if code != 0 {
            return Err(Failed::new("ibv_query_qp", code));
        }
        Ok(QpFacts {
            state: attr.qp_state,
            timeout: attr.timeout,
            retry_count: attr.retry_cnt,
            rnr_retry: attr.rnr_retry,
            granted: Depths {
                send: attr.cap.max_send_wr,
                recv: attr.cap.max_recv_wr,
                inline: attr.cap.max_inline_data,
            },
        })
    }

    fn post_recv(&self, qp: &Qp, requests: &[RecvRequest<'_>]) -> Result<(), PostFailed> {
        let mut posted = 0;
        for chunk in requests.chunks(CHUNK) {
            // Room for a chunk, of which only the entries used are written,
            // each once, through the pointers the provider is given; neither
            // array is named again, so nothing ends those pointers' use.
            let mut sges = [const { MaybeUninit::<IbvSge>::uninit() }; CHUNK];
            let mut wrs = [const { MaybeUninit::<IbvRecvWr>::uninit() }; CHUNK];
            let sge_base: *mut IbvSge = sges.as_mut_ptr().cast();
            let wr_base: *mut IbvRecvWr = wrs.as_mut_ptr().cast();
            for (index, request) in chunk.iter().enumerate() {
                let (sg_list, num_sge) = match request.span {
                    Some(span) => {
                        let sge = sge_base.wrapping_add(index);
                        super::step(1);
                        // SAFETY: `index` is below `chunk.len()`, at most
                        // `CHUNK`, so the entry is inside `sges`, which lives
                        // past the call below and is reached only through
                        // `sge_base`.
                        unsafe { sge.write(span.sge()) };
                        (sge, 1)
                    }
                    None => (ptr::null_mut(), 0),
                };
                let next = if index + 1 < chunk.len() {
                    wr_base.wrapping_add(index + 1)
                } else {
                    ptr::null_mut()
                };
                super::step(1);
                // SAFETY: as for the scatter entry: the request is inside
                // `wrs`, reached only through `wr_base`.
                unsafe {
                    wr_base.wrapping_add(index).write(IbvRecvWr {
                        wr_id: request.wr_id,
                        next,
                        sg_list,
                        num_sge,
                    });
                }
            }
            let mut bad: *mut IbvRecvWr = ptr::null_mut();
            // SAFETY: the pair is alive (the handle holds it), and the call
            // is its context's, checked at open. The chain is the first
            // `chunk.len()` requests of `wrs`, each written above through
            // `wr_base` with its scatter entry of `sges` or none, linked in
            // order and ended by a null; the provider reads them through the
            // pointers derived from `wr_base` and `sge_base`, which nothing
            // has invalidated, and both arrays outlive the call. Each entry
            // names bytes of a registered region, inside its memory
            // (`Span::of`), which `requests` borrows for the call.
            let code = unsafe { (qp.post_recv)(qp.qp.as_ptr(), wr_base, &mut bad) };
            if code != 0 {
                return Err(PostFailed {
                    posted: posted + failed_at(wr_base, chunk.len(), bad),
                    failed: Failed::new("ibv_post_recv", code),
                });
            }
            posted += chunk.len();
        }
        Ok(())
    }

    fn post_send(&self, qp: &Qp, requests: &[SendRequest<'_>]) -> Result<(), PostFailed> {
        let mut posted = 0;
        for chunk in requests.chunks(CHUNK) {
            // As for `post_recv`: only the entries used are written, through
            // the pointers the provider is given.
            let mut sges = [const { MaybeUninit::<IbvSge>::uninit() }; CHUNK];
            let mut wrs = [const { MaybeUninit::<IbvSendWr>::uninit() }; CHUNK];
            let sge_base: *mut IbvSge = sges.as_mut_ptr().cast();
            let wr_base: *mut IbvSendWr = wrs.as_mut_ptr().cast();
            for (index, request) in chunk.iter().enumerate() {
                let (sg_list, num_sge) = match request.span {
                    Some(span) => {
                        let sge = sge_base.wrapping_add(index);
                        super::step(1);
                        // SAFETY: `index` is below `chunk.len()`, at most
                        // `CHUNK`, so the entry is inside `sges`, which lives
                        // past the call below and is reached only through
                        // `sge_base`.
                        unsafe { sge.write(span.sge()) };
                        (sge, 1)
                    }
                    None => (ptr::null_mut(), 0),
                };
                let (opcode, imm_data) = match request.immediate {
                    Some(value) => (IBV_WR_SEND_WITH_IMM, value.to_be()),
                    None => (IBV_WR_SEND, 0),
                };
                let mut send_flags = 0;
                if request.signaled {
                    send_flags |= IBV_SEND_SIGNALED;
                }
                if request.inline {
                    send_flags |= IBV_SEND_INLINE;
                }
                let next = if index + 1 < chunk.len() {
                    wr_base.wrapping_add(index + 1)
                } else {
                    ptr::null_mut()
                };
                super::step(1);
                // SAFETY: as for the scatter entry: the request is inside
                // `wrs`, reached only through `wr_base`.
                unsafe {
                    wr_base.wrapping_add(index).write(IbvSendWr {
                        wr_id: request.wr_id,
                        next,
                        sg_list,
                        num_sge,
                        opcode,
                        send_flags,
                        imm_data,
                        wr: [0; 4],
                        qp_type: 0,
                        bind_mw: [0; 6],
                    });
                }
            }
            let mut bad: *mut IbvSendWr = ptr::null_mut();
            // SAFETY: as for `post_recv`. An inline SEND's bytes are copied
            // by the provider during the call, from memory `requests` borrows.
            let code = unsafe { (qp.post_send)(qp.qp.as_ptr(), wr_base, &mut bad) };
            if code != 0 {
                return Err(PostFailed {
                    posted: posted + failed_at(wr_base, chunk.len(), bad),
                    failed: Failed::new("ibv_post_send", code),
                });
            }
            posted += chunk.len();
        }
        Ok(())
    }

    fn poll(&self, cq: &Cq, out: &mut [Completion]) -> Result<usize, Failed> {
        let room = c_int::try_from(out.len()).unwrap_or(c_int::MAX);
        // SAFETY: the queue is alive (the handle holds it), and the call is
        // its context's, checked at open. `Completion` is an `ibv_wc`
        // (`repr(transparent)`), and `out` has room for `room` of them.
        let count = unsafe { (cq.0.poll_cq)(cq.0.cq.as_ptr(), room, out.as_mut_ptr().cast()) };
        usize::try_from(count).map_err(|_| Failed::new("ibv_poll_cq", -count))
    }

    fn arm(&self, cq: &Cq) -> Result<(), Failed> {
        // SAFETY: the queue is alive, and the call is its context's.
        match unsafe { (cq.0.req_notify_cq)(cq.0.cq.as_ptr(), 0) } {
            0 => Ok(()),
            code => Err(Failed::new("ibv_req_notify_cq", code)),
        }
    }

    fn take_cq_event(&self, cq: &Cq) -> Result<bool, Refused> {
        let mut which: *mut IbvCq = ptr::null_mut();
        let mut context = ptr::null_mut();
        // SAFETY: the channel is alive (the queue holds it) and its
        // descriptor non-blocking; both places are for the library to write.
        let code = unsafe {
            (self.symbols().get_cq_event)(cq.0.channel.channel.as_ptr(), &mut which, &mut context)
        };
        if code != 0 {
            let failed = Failed::last("ibv_get_cq_event");
            return if failed.errno == libc::EAGAIN {
                Ok(false)
            } else {
                Err(failed.into())
            };
        }
        if which != cq.0.cq.as_ptr() {
            return Err(self.refuse("an event of the channel names another completion queue"));
        }
        let taken = cq.0.unacknowledged.fetch_add(1, Ordering::Relaxed) + 1;
        if taken >= ACK_EVERY {
            cq.0.acknowledge(cq.0.unacknowledged.swap(0, Ordering::Relaxed));
        }
        Ok(true)
    }

    fn destroy_qp(&self, mut qp: Qp) -> Result<(), Kept> {
        qp.release().map_err(Kept::Failed)
    }

    fn destroy_cq(&self, cq: Cq) -> Result<(), Kept> {
        destroy_last(cq.0, CqInner::release)
    }

    fn destroy_channel(&self, channel: Channel) -> Result<(), Kept> {
        destroy_last(channel.0, ChannelInner::release)
    }

    fn deregister(&self, mut region: Region) -> Result<Memory, Kept> {
        match region.release() {
            Ok(Some(memory)) => Ok(memory),
            Ok(None) => unreachable!("a region is deregistered once"),
            Err(failed) => Err(Kept::Failed(failed)),
        }
    }

    fn dealloc_pd(&self, pd: Pd) -> Result<(), Kept> {
        destroy_last(pd.0, PdInner::release)
    }

    fn close(&self, context: Context) -> Result<(), Kept> {
        destroy_last(context.0, ContextInner::release)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::ffi::{c_char, c_int, c_uint};
    use core::ptr::{self, NonNull};
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use std::sync::{Arc, OnceLock};

    use super::super::loader::tests::{Fake, give};
    use super::super::loader::{Library, Unavailable};
    use super::super::steps;
    use super::super::sys::{
        CloseDevice, FreeDeviceList, GetDeviceList, GetDeviceName, IBV_FORK_UNNEEDED,
        IBV_SEND_INLINE, IBV_SEND_SIGNALED, IBV_WR_SEND, IBV_WR_SEND_WITH_IMM, IbvCompChannel,
        IbvContext, IbvContextOps, IbvCq, IbvDevice, IbvPd, IbvQp, IbvRecvWr, IbvSendWr, IbvSge,
        IbvWc, IsForkInitialized, OpenDevice,
    };
    use super::{
        ChannelInner, ContextInner, CqInner, Depths, Failed, LibVerbs, Memory, PdInner, PostFailed,
        Qp, RecvRequest, Refused, Registered, SendRequest, Table, Verbs, check_context, check_cq,
        check_qp, failed_at, granted_covers,
    };

    unsafe extern "C" fn poll_cq(_: *mut IbvCq, _: c_int, _: *mut IbvWc) -> c_int {
        panic!("never called")
    }

    unsafe extern "C" fn req_notify_cq(_: *mut IbvCq, _: c_int) -> c_int {
        panic!("never called")
    }

    unsafe extern "C" fn post_send(
        _: *mut IbvQp,
        _: *mut IbvSendWr,
        _: *mut *mut IbvSendWr,
    ) -> c_int {
        panic!("never called")
    }

    unsafe extern "C" fn post_recv(
        _: *mut IbvQp,
        _: *mut IbvRecvWr,
        _: *mut *mut IbvRecvWr,
    ) -> c_int {
        panic!("never called")
    }

    /// Distinct addresses, compared and never read.
    fn place<T>(slots: &mut [u64; 4], index: usize) -> *mut T {
        (&raw mut slots[index]).cast()
    }

    #[test]
    fn run_time_checks_refuse_a_context_that_does_not_match() {
        let open = File::open("/dev/null").expect("/dev/null");
        let mut slots = [0u64; 4];
        let device: *mut IbvDevice = place(&mut slots, 0);
        let other_device: *mut IbvDevice = place(&mut slots, 1);
        let good = || {
            let mut ops = IbvContextOps::NULL;
            ops.poll_cq = Some(poll_cq);
            ops.req_notify_cq = Some(req_notify_cq);
            ops.post_send = Some(post_send);
            ops.post_recv = Some(post_recv);
            IbvContext {
                device,
                ops,
                cmd_fd: open.as_raw_fd(),
                async_fd: open.as_raw_fd(),
                num_comp_vectors: 1,
            }
        };
        let table = check_context(&good(), device).expect("a context that matches passes");
        assert!(ptr::fn_addr_eq(table.poll_cq, poll_cq as super::PollCq));
        assert!(ptr::fn_addr_eq(
            table.post_recv,
            post_recv as super::PostRecv
        ));

        type Break = fn(&mut IbvContext);
        let broken: [(Break, &str); 9] = [
            (
                |c| c.device = ptr::null_mut(),
                "the context's device is not the device opened",
            ),
            (
                |c| c.async_fd = -1,
                "the context's async descriptor is not open",
            ),
            (
                |c| c.async_fd = 1 << 30,
                "the context's async descriptor is not open",
            ),
            (
                |c| c.num_comp_vectors = 0,
                "the context's completion vectors are not between 1 and 4,096",
            ),
            (
                |c| c.num_comp_vectors = 4097,
                "the context's completion vectors are not between 1 and 4,096",
            ),
            (|c| c.ops.poll_cq = None, "the context's poll_cq is null"),
            (
                |c| c.ops.req_notify_cq = None,
                "the context's req_notify_cq is null",
            ),
            (
                |c| c.ops.post_send = None,
                "the context's post_send is null",
            ),
            (
                |c| c.ops.post_recv = None,
                "the context's post_recv is null",
            ),
        ];
        for (each, reason) in broken {
            let mut context = good();
            each(&mut context);
            assert_eq!(check_context(&context, device).err(), Some(reason));
        }
        assert_eq!(
            check_context(&good(), other_device).err(),
            Some("the context's device is not the device opened")
        );

        let mut objects = [0u64; 4];
        let context: *mut IbvContext = place(&mut objects, 0);
        let channel: *mut IbvCompChannel = place(&mut objects, 1);
        let pd: *mut IbvPd = place(&mut objects, 2);
        let cq_at: *mut IbvCq = place(&mut objects, 3);
        let cq = |cqe| IbvCq {
            context,
            channel,
            cq_context: ptr::null_mut(),
            handle: 0,
            cqe,
        };
        assert_eq!(check_cq(&cq(372), context, channel, 372), Ok(()));
        assert_eq!(
            check_cq(&cq(511), context, channel, 372),
            Ok(()),
            "more than asked is fine"
        );
        assert_eq!(
            check_cq(&cq(371), context, channel, 372),
            Err("the completion queue holds fewer entries than asked")
        );
        assert_eq!(
            check_cq(&cq(-1), context, channel, 372),
            Err("the completion queue holds fewer entries than asked")
        );
        assert_eq!(
            check_cq(&cq(372), context.wrapping_add(1), channel, 372),
            Err("the completion queue's context is not the one given")
        );
        assert_eq!(
            check_cq(&cq(372), context, ptr::null_mut(), 372),
            Err("the completion queue's channel is not the one given")
        );

        let qp = || IbvQp {
            context,
            qp_context: ptr::null_mut(),
            pd,
            send_cq: cq_at,
            recv_cq: cq_at,
            srq: ptr::null_mut(),
            handle: 0,
            qp_num: 17,
            state: 0,
            qp_type: 2,
        };
        assert_eq!(check_qp(&qp(), context, pd, cq_at), Ok(()));
        type BreakQp = fn(&mut IbvQp);
        let broken: [(BreakQp, &str); 4] = [
            (
                |q| q.context = ptr::null_mut(),
                "the queue pair's context is not the one given",
            ),
            (
                |q| q.pd = ptr::null_mut(),
                "the queue pair's protection domain is not the one given",
            ),
            (
                |q| q.send_cq = ptr::null_mut(),
                "the queue pair's send completion queue is not the one given",
            ),
            (
                |q| q.recv_cq = ptr::null_mut(),
                "the queue pair's receive completion queue is not the one given",
            ),
        ];
        for (each, reason) in broken {
            let mut made = qp();
            each(&mut made);
            assert_eq!(check_qp(&made, context, pd, cq_at), Err(reason));
        }
    }

    thread_local! {
        static DEVICE: Cell<*mut IbvDevice> = const { Cell::new(ptr::null_mut()) };
        static ASYNC_FD: Cell<c_int> = const { Cell::new(-1) };
        static OPENED: Cell<u32> = const { Cell::new(0) };
        static CLOSED: Cell<u32> = const { Cell::new(0) };
    }

    unsafe extern "C" fn fork_unneeded() -> c_uint {
        IBV_FORK_UNNEEDED
    }

    /// A list of one device, `DEVICE`.
    unsafe extern "C" fn one_device(count: *mut c_int) -> *mut *mut IbvDevice {
        // SAFETY: the binding passes a place for the count.
        unsafe { count.write(1) };
        Box::into_raw(Box::new([DEVICE.get(), ptr::null_mut()])).cast()
    }

    unsafe extern "C" fn free_list(list: *mut *mut IbvDevice) {
        // SAFETY: made by `one_device` with `Box::into_raw` of two entries.
        drop(unsafe { Box::from_raw(list.cast::<[*mut IbvDevice; 2]>()) });
    }

    unsafe extern "C" fn device_name(_: *mut IbvDevice) -> *const c_char {
        c"fake0".as_ptr()
    }

    /// A context that matches its device and descriptor, with no `poll_cq`
    /// in its table.
    unsafe extern "C" fn open_device(device: *mut IbvDevice) -> *mut IbvContext {
        OPENED.set(OPENED.get() + 1);
        Box::into_raw(Box::new(IbvContext {
            device,
            ops: IbvContextOps::NULL,
            cmd_fd: -1,
            async_fd: ASYNC_FD.get(),
            num_comp_vectors: 1,
        }))
    }

    unsafe extern "C" fn close_device(context: *mut IbvContext) -> c_int {
        CLOSED.set(CLOSED.get() + 1);
        // SAFETY: made by `open_device` with `Box::into_raw`, closed once.
        drop(unsafe { Box::from_raw(context) });
        0
    }

    #[test]
    fn opening_a_context_that_fails_its_check_makes_rdma_unavailable() {
        let null = File::open("/dev/null").expect("/dev/null");
        ASYNC_FD.set(null.as_raw_fd());
        // Room for a device up to its name; its transport, 0, is InfiniBand.
        let mut device = [0u64; 16];
        DEVICE.set((&raw mut device).cast());
        let mut fake = Fake::new();
        give!(
            fake,
            "ibv_is_fork_initialized",
            IsForkInitialized,
            fork_unneeded
        );
        give!(fake, "ibv_get_device_list", GetDeviceList, one_device);
        give!(fake, "ibv_free_device_list", FreeDeviceList, free_list);
        give!(fake, "ibv_get_device_name", GetDeviceName, device_name);
        give!(fake, "ibv_open_device", OpenDevice, open_device);
        give!(fake, "ibv_close_device", CloseDevice, close_device);
        let library: &'static Library = Box::leak(Box::new(Library::load(&fake).expect("loads")));
        let verbs = LibVerbs::with(library);
        assert_eq!(verbs.device_names(), Ok(vec!["fake0".to_owned()]));

        let reason =
            Refused::Unavailable(Unavailable::LayoutCheck("the context's poll_cq is null"));
        assert_eq!(verbs.open("fake0").err(), Some(reason.clone()));
        assert_eq!(
            (OPENED.get(), CLOSED.get()),
            (1, 1),
            "the context that failed its check is closed"
        );
        assert_eq!(verbs.open("fake0").err(), Some(reason.clone()));
        assert_eq!(verbs.device_names().err(), Some(reason));
        assert_eq!(OPENED.get(), 1, "nothing is opened once a check has failed");
        assert_eq!(
            verbs
                .open("fake0")
                .err()
                .map(|why| why.to_string())
                .as_deref(),
            Some("layout check failed: the context's poll_cq is null")
        );
    }

    #[test]
    fn a_pair_granted_less_than_asked_is_not_used() {
        let asked = Depths {
            send: 41,
            recv: 37,
            inline: 64,
        };
        assert!(granted_covers(asked, asked));
        assert!(granted_covers(
            Depths {
                send: 64,
                recv: 64,
                inline: 220
            },
            asked
        ));
        for less in [
            Depths { send: 40, ..asked },
            Depths { recv: 36, ..asked },
            Depths { inline: 0, ..asked },
        ] {
            assert!(!granted_covers(less, asked), "{less:?}");
        }
    }

    #[test]
    fn a_failed_post_counts_the_requests_before_bad_wr() {
        let mut chain = [0u64; 8];
        let base = chain.as_mut_ptr();
        assert_eq!(failed_at(base, 8, base), 0);
        assert_eq!(failed_at(base, 8, base.wrapping_add(5)), 5);
        assert_eq!(
            failed_at(base, 8, ptr::null_mut()),
            8,
            "a bad_wr outside the chain counts all of it as posted"
        );
    }

    /// What a walking post read of one request, field by field.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Seen {
        qp: usize,
        wr_id: u64,
        num_sge: c_int,
        sge: Option<IbvSge>,
        opcode: u32,
        send_flags: c_uint,
        imm_data: u32,
        /// The fields of other kinds of request are zero.
        rest_zero: bool,
    }

    thread_local! {
        static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
        static POSTS: Cell<u32> = const { Cell::new(0) };
        /// The call, counted from 0, that fails, and the request of its
        /// chain it fails at, or `None` to fail with a `bad_wr` outside the
        /// chain.
        static FAIL: Cell<Option<(u32, Option<usize>)>> = const { Cell::new(None) };
    }

    /// Starts a case: nothing seen, no call made, and the failure asked.
    fn walking(fail: Option<(u32, Option<usize>)>) {
        SEEN.take();
        POSTS.set(0);
        FAIL.set(fail);
    }

    /// What the walking posts read since the case started.
    fn seen() -> Vec<Seen> {
        SEEN.take()
    }

    /// Walks a chain as a provider does, through the pointers it was given:
    /// each request, then its scatter entry. Records what it read, and fails
    /// where `FAIL` says. It never panics, since a panic cannot leave a
    /// function of the C ABI.
    fn walk<W>(
        qp: *mut IbvQp,
        first: *mut W,
        bad: *mut *mut W,
        read: impl Fn(&W) -> (Seen, *mut W),
    ) -> c_int {
        let call = POSTS.get();
        POSTS.set(call + 1);
        let fail = FAIL
            .get()
            .filter(|(at, _)| *at == call)
            .map(|(_, index)| index);
        let mut at = first;
        let mut index = 0;
        while !at.is_null() && index < 64 {
            if fail == Some(Some(index)) {
                // SAFETY: the binding passes a place for `bad_wr`.
                unsafe { bad.write(at) };
                return libc::ENOMEM;
            }
            // SAFETY: a request of the chain the binding built for this
            // call, which outlives it.
            let wr = unsafe { at.read() };
            let (mut seen, next) = read(&wr);
            seen.qp = qp.addr();
            SEEN.with(|seen_all| seen_all.borrow_mut().push(seen));
            at = next;
            index += 1;
        }
        if fail == Some(None) {
            return libc::ENOMEM;
        }
        0
    }

    /// The scatter entry a request names, read through its pointer.
    fn scatter(list: *mut IbvSge, count: c_int) -> Option<IbvSge> {
        // SAFETY: the entry the request just read names, of the binding's
        // array, which outlives the call.
        (count == 1 && !list.is_null()).then(|| unsafe { list.read() })
    }

    unsafe extern "C" fn walk_recv(
        qp: *mut IbvQp,
        first: *mut IbvRecvWr,
        bad: *mut *mut IbvRecvWr,
    ) -> c_int {
        walk(qp, first, bad, |wr: &IbvRecvWr| {
            let seen = Seen {
                qp: 0,
                wr_id: wr.wr_id,
                num_sge: wr.num_sge,
                sge: scatter(wr.sg_list, wr.num_sge),
                opcode: 0,
                send_flags: 0,
                imm_data: 0,
                rest_zero: true,
            };
            (seen, wr.next)
        })
    }

    unsafe extern "C" fn walk_send(
        qp: *mut IbvQp,
        first: *mut IbvSendWr,
        bad: *mut *mut IbvSendWr,
    ) -> c_int {
        walk(qp, first, bad, |wr: &IbvSendWr| {
            let seen = Seen {
                qp: 0,
                wr_id: wr.wr_id,
                num_sge: wr.num_sge,
                sge: scatter(wr.sg_list, wr.num_sge),
                opcode: wr.opcode,
                send_flags: wr.send_flags,
                imm_data: wr.imm_data,
                rest_zero: wr.wr == [0; 4] && wr.qp_type == 0 && wr.bind_mw == [0; 6],
            };
            (seen, wr.next)
        })
    }

    /// The library the walking pair's handles name; nothing is called
    /// through it.
    fn walking_library() -> &'static Library {
        static LIBRARY: OnceLock<Library> = OnceLock::new();
        LIBRARY.get_or_init(|| {
            let mut fake = Fake::new();
            give!(
                fake,
                "ibv_is_fork_initialized",
                IsForkInitialized,
                fork_unneeded
            );
            Library::load(&fake).expect("loads")
        })
    }

    /// A pair at `at` whose posts are `walk_recv` and `walk_send`, over
    /// handles that release nothing.
    fn walking_pair(at: NonNull<IbvQp>) -> Qp {
        let symbols = walking_library().symbols();
        let table = Table {
            poll_cq,
            req_notify_cq,
            post_send: walk_send,
            post_recv: walk_recv,
        };
        let context = Arc::new(ContextInner {
            context: NonNull::dangling(),
            symbols,
            table,
            name: String::new(),
            async_fd: -1,
            iwarp: false,
            live: false,
        });
        let channel = Arc::new(ChannelInner {
            channel: NonNull::dangling(),
            fd: -1,
            context: Arc::clone(&context),
            has_queue: AtomicBool::new(false),
            live: false,
        });
        let cq = Arc::new(CqInner {
            cq: NonNull::dangling(),
            poll_cq,
            req_notify_cq,
            channel,
            unacknowledged: AtomicU32::new(0),
            live: false,
        });
        let pd = Arc::new(PdInner {
            pd: NonNull::dangling(),
            context,
            live: false,
        });
        Qp {
            qp: at,
            qp_num: 1,
            post_send: walk_send,
            post_recv: walk_recv,
            pd,
            cq,
            live: false,
        }
    }

    /// A region over memory of the heap.
    struct Heap(Memory);

    const HEAP_KEY: u32 = 0x77;

    impl Registered for Heap {
        fn memory(&self) -> &Memory {
            &self.0
        }

        fn lkey(&self) -> u32 {
            HEAP_KEY
        }
    }

    /// The scatter entry of `len` bytes at `offset` of `region`.
    fn entry(region: &Heap, offset: usize, len: u32) -> Option<IbvSge> {
        Some(IbvSge {
            addr: (region.0.base().addr().get() + offset) as u64,
            length: len,
            lkey: HEAP_KEY,
        })
    }

    /// A receive of 64 bytes for `index` of `region`, or the marker at 4.
    fn receive(region: &Heap, index: u64) -> RecvRequest<'_> {
        if index == 4 {
            RecvRequest::marker(100 + index)
        } else {
            RecvRequest::buffer(100 + index, region, index as usize * 64, 64)
        }
    }

    fn received(qp: usize, region: &Heap, index: u64) -> Seen {
        let marker = index == 4;
        Seen {
            qp,
            wr_id: 100 + index,
            num_sge: if marker { 0 } else { 1 },
            sge: if marker {
                None
            } else {
                entry(region, index as usize * 64, 64)
            },
            opcode: 0,
            send_flags: 0,
            imm_data: 0,
            rest_zero: true,
        }
    }

    #[test]
    fn a_post_reaches_the_provider_through_pointers_it_may_read() {
        let mut storage = [0u64; 4];
        let at: NonNull<IbvQp> = NonNull::from(&mut storage).cast();
        let qp = walking_pair(at);
        let verbs = LibVerbs::with(walking_library());
        let region = Heap(Memory::heap(4096));

        // Twelve receives, in two calls of eight and four; the fifth is the
        // marker, with no scatter entry.
        walking(None);
        let requests: Vec<RecvRequest<'_>> = (0..12).map(|index| receive(&region, index)).collect();
        assert_eq!(verbs.post_recv(&qp, &requests), Ok(()));
        let expected: Vec<Seen> = (0..12)
            .map(|index| received(at.addr().get(), &region, index))
            .collect();
        assert_eq!(seen(), expected);
        assert_eq!(POSTS.get(), 2);

        // Nine SENDs: from a buffer and inline, with and without an
        // immediate value, asking a completion or not; the last the marker.
        walking(None);
        let inline = [0xA5u8; 48];
        let requests = [
            SendRequest::buffer(1, &region, 0, 512, Some(0x0102_0304), true, false),
            SendRequest::buffer(2, &region, 512, 64, None, false, true),
            SendRequest::inline(3, &inline, Some(7), true),
            SendRequest::inline(4, &inline[..16], None, false),
            SendRequest::buffer(5, &region, 1024, 1, None, false, false),
            SendRequest::buffer(6, &region, 2048, 2048, Some(0), false, false),
            SendRequest::inline(7, &inline, None, true),
            SendRequest::buffer(8, &region, 4000, 96, None, true, false),
            SendRequest::marker(9),
        ];
        assert_eq!(verbs.post_send(&qp, &requests), Ok(()));
        let inline_entry = |len: u32| {
            Some(IbvSge {
                addr: inline.as_ptr().addr() as u64,
                length: len,
                lkey: 0,
            })
        };
        let sent = |wr_id, sge: Option<IbvSge>, immediate: Option<u32>, send_flags| Seen {
            qp: at.addr().get(),
            wr_id,
            num_sge: c_int::from(sge.is_some()),
            sge,
            opcode: if immediate.is_some() {
                IBV_WR_SEND_WITH_IMM
            } else {
                IBV_WR_SEND
            },
            send_flags,
            imm_data: immediate.map_or(0, u32::to_be),
            rest_zero: true,
        };
        let (signaled, inlined) = (IBV_SEND_SIGNALED, IBV_SEND_INLINE);
        assert_eq!(
            seen(),
            [
                sent(1, entry(&region, 0, 512), Some(0x0102_0304), signaled),
                sent(2, entry(&region, 512, 64), None, inlined),
                sent(3, inline_entry(48), Some(7), signaled | inlined),
                sent(4, inline_entry(16), None, inlined),
                sent(5, entry(&region, 1024, 1), None, 0),
                sent(6, entry(&region, 2048, 2048), Some(0), 0),
                sent(7, inline_entry(48), None, signaled | inlined),
                sent(8, entry(&region, 4000, 96), None, signaled),
                sent(9, None, None, signaled),
            ]
        );
        assert_eq!(POSTS.get(), 2);
    }

    #[test]
    fn a_failed_post_counts_the_requests_the_provider_took() {
        let mut storage = [0u64; 4];
        let at: NonNull<IbvQp> = NonNull::from(&mut storage).cast();
        let qp = walking_pair(at);
        let verbs = LibVerbs::with(walking_library());
        let region = Heap(Memory::heap(4096));
        let twelve: Vec<RecvRequest<'_>> = (0..12).map(|index| receive(&region, index)).collect();
        let refused = |posted| PostFailed {
            posted,
            failed: Failed::new("ibv_post_recv", libc::ENOMEM),
        };
        let cases = [
            // After its first chunk of eight: the eight and the two before
            // the bad request of the second.
            ((1, Some(2)), 12, 10, 2),
            // A bad_wr outside the second chunk: all of it.
            ((1, None), 12, 12, 2),
            // In the first chunk: no second call.
            ((0, Some(3)), 12, 3, 1),
            ((0, Some(0)), 12, 0, 1),
            // A single request, its bad_wr outside the chain.
            ((0, None), 1, 1, 1),
        ];
        for (fail, len, posted, calls) in cases {
            walking(Some(fail));
            let result = verbs.post_recv(&qp, &twelve[..len]);
            assert_eq!(result, Err(refused(posted)), "{fail:?}");
            assert_eq!(seen().len(), posted, "{fail:?}");
            assert_eq!(POSTS.get(), calls, "{fail:?}");
        }

        walking(Some((1, Some(1))));
        let sends: Vec<SendRequest<'_>> = (0..10)
            .map(|index| SendRequest::buffer(index, &region, 0, 8, None, index == 9, false))
            .collect();
        assert_eq!(
            verbs.post_send(&qp, &sends),
            Err(PostFailed {
                posted: 9,
                failed: Failed::new("ibv_post_send", libc::ENOMEM),
            })
        );
        assert_eq!(seen().len(), 9);
    }

    #[test]
    fn a_post_writes_only_the_requests_and_scatter_entries_it_uses() {
        let mut storage = [0u64; 4];
        let at: NonNull<IbvQp> = NonNull::from(&mut storage).cast();
        let qp = walking_pair(at);
        let verbs = LibVerbs::with(walking_library());
        let region = Heap(Memory::heap(4096));
        let inline = [1u8; 8];

        walking(None);
        steps();
        let one = [receive(&region, 0)];
        assert_eq!(verbs.post_recv(&qp, &one), Ok(()));
        assert_eq!(steps(), 2, "a request and its scatter entry");
        let marker = [RecvRequest::marker(1)];
        assert_eq!(verbs.post_recv(&qp, &marker), Ok(()));
        assert_eq!(steps(), 1, "a request alone");
        let nine: Vec<RecvRequest<'_>> = (0..9).map(|index| receive(&region, index)).collect();
        assert_eq!(verbs.post_recv(&qp, &nine), Ok(()));
        assert_eq!(steps(), 9 + 8, "nine requests, eight scatter entries");
        let sends = [
            SendRequest::buffer(1, &region, 0, 8, None, true, false),
            SendRequest::inline(2, &inline, Some(3), false),
            SendRequest::marker(3),
        ];
        assert_eq!(verbs.post_send(&qp, &sends), Ok(()));
        assert_eq!(steps(), 3 + 2, "three requests, two scatter entries");
    }

    #[test]
    fn memory_map_requests_2mb_hugepages_falls_back_on_madvise_failure_and_unmaps_cleanly() {
        let before_unmap_failed = Memory::unmap_failed_count();

        // Standard map(len, true) succeeds on 2 MiB huge pages (if free) or normal pages
        // and unmaps cleanly on drop without incrementing `unmap_failed_count`.
        let mem = Memory::map(64 * 1024, true).expect("map with huge=true must succeed");
        assert_eq!(mem.len(), 64 * 1024);
        drop(mem);
        assert_eq!(Memory::unmap_failed_count(), before_unmap_failed);

        // Simulated madvise(EINVAL) on the first mapping attempt unmaps that mapping
        // and falls back to normal pages on the second attempt (or returns the madvise
        // error cleanly when only normal pages were tried).
        let mut calls = 0usize;
        let fallback = Memory::map_with_madvise(64 * 1024, true, |address, mapped, is_huge| {
            calls += 1;
            if is_huge {
                return Err(Failed::new("madvise", libc::EINVAL));
            }
            // SAFETY: `address..address+mapped` is the freshly mapped anonymous region.
            if unsafe { libc::madvise(address, mapped, libc::MADV_DONTFORK) } == 0 {
                Ok(())
            } else {
                Err(Failed::last("madvise"))
            }
        })
        .expect("madvise failure on huge attempt must fall back to normal pages");
        assert!(!fallback.huge());
        assert!(calls >= 1);
        drop(fallback);
        assert_eq!(Memory::unmap_failed_count(), before_unmap_failed);

        let err = Memory::map_with_madvise(64 * 1024, false, |_, _, _| {
            Err(Failed::new("madvise", libc::EINVAL))
        });
        assert!(matches!(err, Err(f) if f == Failed::new("madvise", libc::EINVAL)));
        assert_eq!(Memory::unmap_failed_count(), before_unmap_failed);
    }
}
