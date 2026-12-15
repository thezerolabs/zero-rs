//! In-process fault-injecting stand-in beneath the [`Verbs`] seam.
//!
//! Compiled only when the `rdma-stand-in` feature is enabled. It provides a
//! deterministic, seeded in-memory fabric ([`Fabric`] and its [`Verbs`] handle
//! [`StandIn`]) supporting:
//!
//! - configurable devices (none, software vendor id, hardware, iWARP, active or
//!   down ports, link layers, GID tables with interface indices, memory-lock
//!   limit, unavailable library state, and malformed contexts checked through
//!   the binding's own run-time checker);
//! - reliable-connected FIFO ordering within every queue pair, with optional
//!   seeded interleaving across distinct queue pairs on the same completion
//!   queue;
//! - exact queue depths granted as asked (failing posts past capacity with
//!   `ENOMEM` from the first excess request on), and panics on any post after a
//!   queue's drain marker, any post after a pair is destroyed, any double-post
//!   of an already-posted receive buffer, or any write to a buffer that is not
//!   posted in a live writable region;
//! - completion queues of the size asked for: a completion that finds its queue
//!   full is lost, the queue stays in error (every later poll fails with
//!   `EOVERFLOW`) and one `IBV_EVENT_CQ_ERR` is raised on the context, as on a
//!   device, so an error in the room accounting fails a test (D591);
//! - receiver-not-ready waiting (a SEND posted while the peer has no posted
//!   receive waits until the peer posts one);
//! - fault injection for errors at the n-th request, error completions, flushed
//!   receives, async events, stalls and silent peers, lying `byte_len`,
//!   per-fragment wire mutations (byte corruption, tampered credit counts,
//!   flipped sealed flag, header overrides, short SENDs of 0..47 bytes), late
//!   completions kept from destroyed pairs after slot reuse, held or lost
//!   flushes, a drain marker returned ahead of earlier flushes, synthetic
//!   completions naming another pair's `qp_num` or an old generation, and
//!   failures of `modify(Error)`, marker posts, `destroy_qp`, and `deregister`;
//! - strict teardown recording and enforcement, refusing to deregister while a
//!   pair still uses its protection domain and panicking if a registered
//!   [`Region`] is dropped without being deregistered first.
//!
//! # `unsafe` code in this module
//!
//! Compiled only under `feature = "rdma-stand-in"`:
//! 1. `copy_from_send_span` (`unsafe fn`, called once in `StandIn::post_send`):
//!    copies bytes out of a [`SendRequest`]'s span while its borrow holds.
//! 2. `write_to_recv_span` (`unsafe fn`, called once in
//!    `FabricInner::write_into_held_recv`): copies delivered bytes into a posted
//!    [`RecvRequest`]'s span inside a live `Access::LocalWrite` region before
//!    emitting its completion.
//!
//! Plus one `unsafe impl Send for PostedSpan` because `Span` stores
//! `NonNull<u8>` pointing into `Send + Sync` registered [`Memory`].

use core::ffi::c_int;
use core::ptr;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::Rng;

use super::loader::Unavailable;
use super::sys::{
    IBV_MTU_4096, IBV_PORT_ACTIVE, IBV_QPS_ERR, IBV_QPS_INIT, IBV_QPS_RTR, IBV_QPS_RTS,
    IBV_WC_SUCCESS, IBV_WC_WR_FLUSH_ERR, IbvContext, IbvContextOps, IbvCq, IbvDevice, IbvQp,
    IbvRecvWr, IbvSendWr, IbvWc,
};
use super::verbs::{
    About, Access, AsyncEvent, Change, Completion, Depths, DeviceFacts, Failed, Gid, Kept,
    LinkLayer, Memory, PortFacts, PostFailed, QpFacts, RecvRequest, Refused, Registered,
    SendRequest, Span, Verbs, check_context, sealed,
};

/// `IBV_PORT_DOWN`, a port whose link is down.
pub const PORT_DOWN: u32 = 1;

/// `IBV_MTU_1024` (1,024-byte path MTU).
pub const MTU_1024: u32 = 3;

/// `IBV_QPS_RESET`, the initial state of a newly created queue pair.
pub const QPS_RESET: u32 = 0;

/// `IBV_EVENT_CQ_ERR`, the asynchronous event of a completion queue in error
/// (an overrun).
pub const EVENT_CQ_ERR: u32 = 0;

/// `IBV_WC_LOC_LEN_ERR`, reported when a SEND arrives at a zero-byte marker receive.
pub const WC_LOC_LEN_ERR: u32 = 1;

/// `IBV_WC_REM_INV_REQ_ERR`, reported to a sender hitting a zero-byte marker receive.
pub const WC_REM_INV_REQ_ERR: u32 = 9;

/// `IBV_WC_RETRY_EXC_ERR`, reported when a peer pair is unreachable or destroyed.
pub const WC_RETRY_EXC_ERR: u32 = 12;

/// Vendor id used by the Linux software RoCE provider (`rxe`).
pub const SOFTWARE_VENDOR_ID: u32 = 0x00FF_FFFF;

/// Representative hardware vendor id for simulated hardware devices.
pub const HARDWARE_VENDOR_ID: u32 = 0x0000_02C9;

/// Wrapper making a posted receive [`Span`] `Send` inside the fabric mutex.
#[derive(Clone, Copy, Debug)]
struct PostedSpan(Span);

// SAFETY: Every `PostedSpan` refers strictly to bytes inside a registered
// `Memory` (which is itself `Send + Sync`) owned by a live `Region`, and is
// read or written only while holding the `Fabric`'s mutex and while the buffer
// remains in the `Posted` state.
unsafe impl Send for PostedSpan {}

/// Copies `span.len` bytes out of a [`SendRequest`]'s span during `post_send`.
///
/// # Safety
///
/// `span.at` must be valid for reads of `span.len` initialized bytes for the
/// duration of this call, with no concurrent mutable access.
unsafe fn copy_from_send_span(span: Span) -> Vec<u8> {
    let len = span.len as usize;
    let mut out = vec![0u8; len];
    if len > 0 {
        // SAFETY: The caller guarantees `span.at` is readable for `len`
        // initialized bytes for this call, and `out` is a freshly allocated,
        // disjoint heap buffer.
        unsafe { ptr::copy_nonoverlapping(span.at.as_ptr(), out.as_mut_ptr(), len) };
    }
    out
}

/// Writes `data` into a verified posted receive `Span`.
///
/// # Safety
///
/// `span.0.at` must point to at least `span.0.len` bytes inside a live
/// registered `Access::LocalWrite` region whose buffer is currently posted,
/// with no concurrent shared or mutable reference on the owner side.
unsafe fn write_to_recv_span(span: PostedSpan, data: &[u8]) {
    assert!(
        data.len() <= span.0.len as usize,
        "cannot write {} bytes into posted receive buffer of {} bytes",
        data.len(),
        span.0.len
    );
    if !data.is_empty() {
        let src_start = data.as_ptr().addr();
        let src_end = src_start + data.len();
        let dst_start = span.0.at.addr().get();
        let dst_end = dst_start + data.len();
        assert!(
            src_end <= dst_start || dst_end <= src_start,
            "source [{src_start:#x}..{src_end:#x}) overlaps destination [{dst_start:#x}..{dst_end:#x})"
        );
        // SAFETY: The caller verified under the fabric mutex that `span.0` lies
        // inside a live registered `Access::LocalWrite` region and is currently
        // posted with no aliasing references, and the check above guarantees
        // `data` and `span.0.at` do not overlap.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), span.0.at.as_ptr(), data.len()) };
    }
}

/// Malformed context field injected at `open` to exercise run-time layout checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadContext {
    /// `context.device` does not match the device pointer opened.
    WrongDevice,
    /// `context.async_fd` is `-1` (not open).
    ClosedAsyncFd,
    /// `context.num_comp_vectors` is `0`.
    ZeroCompVectors,
    /// `context.num_comp_vectors` exceeds `4096`.
    TooManyCompVectors,
    /// `context.ops.poll_cq` is null.
    NullPollCq,
    /// `context.ops.req_notify_cq` is null.
    NullReqNotifyCq,
    /// `context.ops.post_send` is null.
    NullPostSend,
    /// `context.ops.post_recv` is null.
    NullPostRecv,
}

unsafe extern "C" fn stub_poll_cq(_: *mut IbvCq, _: c_int, _: *mut IbvWc) -> c_int {
    panic!("stand-in context stub poll_cq is never called")
}

unsafe extern "C" fn stub_req_notify_cq(_: *mut IbvCq, _: c_int) -> c_int {
    panic!("stand-in context stub req_notify_cq is never called")
}

unsafe extern "C" fn stub_post_send(
    _: *mut IbvQp,
    _: *mut IbvSendWr,
    _: *mut *mut IbvSendWr,
) -> c_int {
    panic!("stand-in context stub post_send is never called")
}

unsafe extern "C" fn stub_post_recv(
    _: *mut IbvQp,
    _: *mut IbvRecvWr,
    _: *mut *mut IbvRecvWr,
) -> c_int {
    panic!("stand-in context stub post_recv is never called")
}

fn run_bad_context_check(bad: BadContext) -> Unavailable {
    let mut slots = [0u64; 2];
    let device: *mut IbvDevice = (&raw mut slots[0]).cast();
    let other: *mut IbvDevice = (&raw mut slots[1]).cast();
    let mut ops = IbvContextOps::NULL;
    ops.poll_cq = Some(stub_poll_cq);
    ops.req_notify_cq = Some(stub_req_notify_cq);
    ops.post_send = Some(stub_post_send);
    ops.post_recv = Some(stub_post_recv);

    // Avoid opening `/dev/null` for variants rejected before `fd_is_open` so
    // those cases run cleanly under isolated Miri runs.
    let dev_null = match bad {
        BadContext::WrongDevice | BadContext::ClosedAsyncFd => None,
        _ => Some(File::open("/dev/null").expect("open /dev/null for context check")),
    };
    let open_fd = dev_null.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let mut ctx = IbvContext {
        device,
        ops,
        cmd_fd: open_fd,
        async_fd: open_fd,
        num_comp_vectors: 1,
    };
    match bad {
        BadContext::WrongDevice => ctx.device = other,
        BadContext::ClosedAsyncFd => ctx.async_fd = -1,
        BadContext::ZeroCompVectors => ctx.num_comp_vectors = 0,
        BadContext::TooManyCompVectors => ctx.num_comp_vectors = 4097,
        BadContext::NullPollCq => ctx.ops.poll_cq = None,
        BadContext::NullReqNotifyCq => ctx.ops.req_notify_cq = None,
        BadContext::NullPostSend => ctx.ops.post_send = None,
        BadContext::NullPostRecv => ctx.ops.post_recv = None,
    }
    let err = check_context(&ctx, device)
        .err()
        .expect("bad context must fail check_context");
    Unavailable::LayoutCheck(err)
}

/// Configuration for one simulated port of a [`DeviceSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortSpec {
    /// Port state (`4` for active, [`PORT_DOWN`] for down).
    pub state: u32,
    /// Active path MTU code (e.g. [`MTU_1024`] or `5` for 4096).
    pub active_mtu: u32,
    /// InfiniBand local identifier.
    pub lid: u16,
    /// Link layer (`InfiniBand`, `Ethernet`, or `Unspecified`).
    pub link_layer: LinkLayer,
    /// Valid entries in this port's GID table.
    pub gids: Vec<Gid>,
}

impl PortSpec {
    /// Active Ethernet (RoCE) port with 1,024-byte MTU and no GIDs.
    pub fn active_roce() -> Self {
        Self {
            state: IBV_PORT_ACTIVE,
            active_mtu: MTU_1024,
            lid: 0,
            link_layer: LinkLayer::Ethernet,
            gids: Vec::new(),
        }
    }

    /// Active InfiniBand port with 4,096-byte MTU and `lid`.
    pub fn active_ib(lid: u16) -> Self {
        Self {
            state: IBV_PORT_ACTIVE,
            active_mtu: IBV_MTU_4096,
            lid,
            link_layer: LinkLayer::InfiniBand,
            gids: Vec::new(),
        }
    }

    /// Inactive (down) port.
    pub fn down(link_layer: LinkLayer) -> Self {
        Self {
            state: PORT_DOWN,
            active_mtu: MTU_1024,
            lid: 0,
            link_layer,
            gids: Vec::new(),
        }
    }

    fn facts(&self) -> PortFacts {
        PortFacts {
            state: self.state,
            active_mtu: self.active_mtu,
            lid: self.lid,
            link_layer: self.link_layer,
            gid_table_len: self.gids.len() as u32,
        }
    }
}

/// Configuration for one simulated RDMA device inside a [`Fabric`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSpec {
    /// Device name returned by `device_names`.
    pub name: String,
    /// Vendor identifier (e.g. [`HARDWARE_VENDOR_ID`] or [`SOFTWARE_VENDOR_ID`]).
    pub vendor_id: u32,
    /// Vendor part identifier.
    pub vendor_part_id: u32,
    /// Maximum work requests reported per queue.
    pub max_qp_wr: i32,
    /// Maximum completion queue entries reported.
    pub max_cqe: i32,
    /// Whether the device reports iWARP transport.
    pub iwarp: bool,
    /// Ports indexed from port number 1 (`ports[port - 1]`).
    pub ports: Vec<PortSpec>,
    /// Optional malformed context causing `open` to fail with [`Unavailable::LayoutCheck`].
    pub bad_context: Option<BadContext>,
}

impl DeviceSpec {
    /// Hardware device with one active InfiniBand port (`lid = 1`).
    pub fn hardware(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            vendor_id: HARDWARE_VENDOR_ID,
            vendor_part_id: 0x1017,
            max_qp_wr: 16_384,
            max_cqe: 65_535,
            iwarp: false,
            ports: vec![PortSpec::active_ib(1)],
            bad_context: None,
        }
    }

    /// Software RoCE device with vendor id [`SOFTWARE_VENDOR_ID`] and one active port.
    pub fn software(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            vendor_id: SOFTWARE_VENDOR_ID,
            vendor_part_id: 0,
            max_qp_wr: 16_384,
            max_cqe: 32_767,
            iwarp: false,
            ports: vec![PortSpec::active_roce()],
            bad_context: None,
        }
    }

    fn facts(&self) -> DeviceFacts {
        DeviceFacts {
            vendor_id: self.vendor_id,
            vendor_part_id: self.vendor_part_id,
            ports: self.ports.len() as u8,
            max_qp_wr: self.max_qp_wr,
            max_cqe: self.max_cqe,
            iwarp: self.iwarp,
        }
    }
}

/// Wire-level mutation applied to a delivered SEND before completing at the receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transform {
    /// XORs the byte at `offset` with `xor` (if within the delivered slice).
    CorruptByte {
        /// Byte offset inside the fragment.
        offset: usize,
        /// Non-zero bit mask to XOR.
        xor: u8,
    },
    /// Overwrites bytes starting at `offset` (truncated to fragment length).
    Overwrite {
        /// Byte offset inside the fragment.
        offset: usize,
        /// Replacement bytes.
        bytes: Vec<u8>,
    },
    /// Toggles header byte 3 bit 0 (`FLAG_SEALED`) in flight, optionally
    /// recomputing CRC-32C when clearing the flag.
    FlipSealedFlag {
        /// When `true` and the flag becomes unsealed, recomputes CRC-32C so the
        /// resulting unsealed fragment carries a valid checksum.
        recompute_crc: bool,
    },
    /// Replaces the low 30 credit bits in the immediate value while preserving
    /// its top 2 kind bits.
    SetCredits(u32),
    /// Replaces the entire optional immediate value.
    SetImmediate(Option<u32>),
    /// Truncates the delivered bytes to `len` (useful for 0..47-byte short SENDs).
    Truncate(usize),
    /// Reports a forged `byte_len` on the receive completion without reading or
    /// writing past the posted receive buffer.
    LyingByteLen(u32),
    /// Completes the receive with an error status instead of success.
    RecvError(u32),
    /// Completes the sender's SEND with an error status and moves the sender to error.
    SendError(u32),
}

/// Copy of a SEND recorded by the fabric when [`Fabric::set_record_sends`] is enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedSend {
    /// Source queue pair number.
    pub from_qp: u32,
    /// Destination queue pair number.
    pub to_qp: u32,
    /// Bytes delivered to the peer (after any [`Transform`]).
    pub bytes: Vec<u8>,
    /// Immediate value delivered on the receive completion.
    pub immediate: Option<u32>,
}

/// Teardown and resource lifecycle events recorded by the stand-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Queue pair `qp_num` destroyed.
    DestroyQp(u32),
    /// Completion queue `cq_id` destroyed.
    DestroyCq(u32),
    /// Completion channel `channel_id` destroyed.
    DestroyChannel(u32),
    /// Memory region `lkey` deregistered (its memory may now be unmapped).
    Deregister(u32),
    /// Protection domain `pd_id` deallocated.
    DeallocPd(u32),
    /// Device context closed.
    Close(String),
    /// A destroy/deregister was refused with [`Kept::InUse`].
    RefusedInUse(&'static str),
    /// A destroy/deregister failed with [`Kept::Failed`].
    RefusedFailed(&'static str),
    /// A [`Region`] was dropped while still registered (unmap before deregistration).
    UnmapBeforeDeregister(u32),
}

/// Parameters for injecting a synthetic completion directly into a completion queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionSpec {
    /// Work request id (`wr_id`).
    pub wr_id: u64,
    /// Completion status (`0` for success, `5` for flush, etc.).
    pub status: u32,
    /// Queue pair number reported in the completion.
    pub qp_num: u32,
    /// `true` for a receive completion, `false` for a SEND completion.
    pub receive: bool,
    /// Byte length reported in the completion.
    pub byte_len: u32,
    /// Optional host-order immediate value.
    pub immediate: Option<u32>,
}

/// Parameters for delivering adversarial bytes into the next posted receive buffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveSpec {
    /// Overrides the reported `byte_len` when `Some` (may exceed `FRAGMENT` or differ from bytes written).
    pub byte_len: Option<u32>,
    /// Immediate value reported on the receive completion.
    pub immediate: Option<u32>,
    /// Completion status (`0` = `IBV_WC_SUCCESS`).
    pub status: u32,
    /// Overrides `wr_id` when `Some` (for stale-generation or wrong-slot injection).
    pub override_wr_id: Option<u64>,
    /// Overrides `qp_num` when `Some` (for cross-pair completion injection).
    pub override_qp_num: Option<u32>,
}

/// Fault knobs shared across the [`Fabric`].
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Interleave completions across distinct queue pairs using the fabric's RNG
    /// (RC FIFO order within each pair is always preserved).
    pub interleave_pairs: bool,
    /// Fail `post_recv` at the request that would bring the pair's posted receives
    /// to this count.
    pub recv_fails_at: Option<usize>,
    /// Fail `post_send` at this index within a call.
    pub send_fails_at: Option<usize>,
    /// Fail `modify(_, Change::Error)`.
    pub error_fails: bool,
    /// Fail posting the receive drain marker.
    pub recv_marker_fails: bool,
    /// Fail posting the SEND drain marker.
    pub send_marker_fails: bool,
    /// Never emit flush completions for pairs in the error state.
    pub lose_flushes: bool,
    /// Hold flush completions in a side queue until released via [`Fabric::release_flushes`].
    pub hold_flushes: bool,
    /// Drop the first `N` receive flushes of each pair moving into error.
    pub lose_recv_flushes: usize,
    /// Emit drain marker flush completions ahead of earlier data flushes on the same pair.
    pub marker_ahead_of_flush: bool,
    /// When a pair is destroyed, hold its unpolled / unflushed completions aside so
    /// [`Fabric::release_stale_completions`] can deliver them after a new pair takes its slot.
    pub keep_destroyed_completions: bool,
    /// Fail `destroy_qp` with [`Kept::Failed`].
    pub destroy_fails: bool,
    /// Fail `deregister` with [`Kept::Failed`].
    pub dereg_fails: bool,
    /// Next post holds every request, then returns `Err` with `posted = requests.len()`.
    pub post_unknown: bool,
    /// Next post holds no request, yet returns `Err` with `posted = requests.len()`.
    pub post_lost: bool,
    /// Reported `byte_len` override applied once to the next delivered receive.
    pub next_lying_byte_len: Option<u32>,
    /// Transition a pair `(qp_num, nth_request)` into the error state on its n-th
    /// posted work request (1-based).
    pub error_at_request: Option<(u32, u64)>,
    /// Hold all completions across all CQs when `true`.
    pub stall_all: bool,
    /// Panic if a [`Region`] is dropped without being deregistered first (default `true`).
    pub strict_unmap: bool,
}

impl Faults {
    fn initial() -> Self {
        Self {
            strict_unmap: true,
            ..Self::default()
        }
    }
}

struct HeldRecv {
    wr_id: u64,
    span: Option<PostedSpan>,
}

struct PendingSend {
    wr_id: u64,
    bytes: Option<Vec<u8>>,
    immediate: Option<u32>,
    signaled: bool,
}

struct RawInbound {
    bytes: Vec<u8>,
    spec: ReceiveSpec,
}

struct RegionEntry {
    pd_id: u32,
    base: usize,
    len: usize,
    access: Access,
    registered: bool,
}

struct ContextEntry {
    device_index: usize,
    async_events: VecDeque<AsyncEvent>,
}

struct PdEntry {
    ctx_id: u32,
    deallocated: bool,
}

struct ChannelEntry {
    ctx_id: u32,
    destroyed: bool,
    bell: Option<Arc<crate::Doorbell>>,
}

struct CqEntry {
    ctx_id: u32,
    channel_id: u32,
    entries: u32,
    destroyed: bool,
    armed: bool,
    pending_events: u64,
    acknowledged_events: u64,
    bell: Option<Arc<crate::Doorbell>>,
    /// Per-QP FIFO queues preserving RC order within every queue pair.
    per_qp: BTreeMap<u32, VecDeque<Completion>>,
    /// Arrival-order log used when `interleave_pairs` is `false`.
    fifo_order: VecDeque<u32>,
    /// Optional priority QP drained first when non-empty.
    priority_qp: Option<u32>,
    /// Synthetic completions injected directly without writing any buffer.
    injected: VecDeque<Completion>,
    /// Stale completions held back from destroyed QPs until released.
    delayed_stale: VecDeque<Completion>,
    /// Set once a completion arrived while the queue already held `entries`:
    /// as on a device, the queue is then in error, polls fail, and one
    /// `IBV_EVENT_CQ_ERR` is raised on the context.
    overrun: bool,
    /// Whether the `IBV_EVENT_CQ_ERR` of an overrun has been raised yet.
    overrun_reported: bool,
}

impl CqEntry {
    fn new(ctx_id: u32, channel_id: u32, entries: u32, bell: Option<Arc<crate::Doorbell>>) -> Self {
        Self {
            ctx_id,
            channel_id,
            entries,
            destroyed: false,
            armed: false,
            pending_events: 0,
            acknowledged_events: 0,
            bell,
            per_qp: BTreeMap::new(),
            fifo_order: VecDeque::new(),
            priority_qp: None,
            injected: VecDeque::new(),
            delayed_stale: VecDeque::new(),
            overrun: false,
            overrun_reported: false,
        }
    }

    /// Completions the queue holds now (held-back stale ones are not in it yet).
    fn held(&self) -> usize {
        self.per_qp.values().map(VecDeque::len).sum::<usize>() + self.injected.len()
    }

    /// Whether `completion` finds no room: the queue is full or already in
    /// error. The completion is then lost, as a device loses it.
    fn overruns(&mut self) -> bool {
        if self.overrun || self.held() >= self.entries as usize {
            self.overrun = true;
            return true;
        }
        false
    }

    fn push_qp(&mut self, qp_num: u32, completion: Completion) {
        if self.overruns() {
            return;
        }
        self.per_qp.entry(qp_num).or_default().push_back(completion);
        self.fifo_order.push_back(qp_num);
        self.notify_if_armed();
    }

    fn push_qp_front(&mut self, qp_num: u32, completion: Completion) {
        if self.overruns() {
            return;
        }
        self.per_qp
            .entry(qp_num)
            .or_default()
            .push_front(completion);
        self.fifo_order.push_front(qp_num);
        self.notify_if_armed();
    }

    fn push_injected(&mut self, completion: Completion) {
        if self.overruns() {
            return;
        }
        self.injected.push_back(completion);
        self.notify_if_armed();
    }

    fn notify_if_armed(&mut self) {
        if self.armed {
            self.armed = false;
            self.pending_events += 1;
            if let Some(bell) = &self.bell {
                bell.ring();
            }
        }
    }

    fn pop_next(&mut self, interleave: bool, rng: &mut Rng) -> Option<Completion> {
        if let Some(comp) = self.injected.pop_front() {
            return Some(comp);
        }
        if let Some(prio) = self.priority_qp
            && let Some(queue) = self.per_qp.get_mut(&prio)
            && let Some(comp) = queue.pop_front()
        {
            if let Some(pos) = self.fifo_order.iter().position(|&q| q == prio) {
                self.fifo_order.remove(pos);
            }
            return Some(comp);
        }
        if interleave {
            let active: Vec<u32> = self
                .per_qp
                .iter()
                .filter_map(|(&qp, q)| (!q.is_empty()).then_some(qp))
                .collect();
            if active.is_empty() {
                return None;
            }
            let chosen = active[rng.below(active.len() as u64) as usize];
            let comp = self
                .per_qp
                .get_mut(&chosen)
                .expect("active qp present")
                .pop_front();
            if let Some(pos) = self.fifo_order.iter().position(|&q| q == chosen) {
                self.fifo_order.remove(pos);
            }
            return comp;
        }
        while let Some(qp_num) = self.fifo_order.pop_front() {
            if let Some(queue) = self.per_qp.get_mut(&qp_num)
                && let Some(comp) = queue.pop_front()
            {
                return Some(comp);
            }
        }
        None
    }
}

struct QpEntry {
    pd_id: u32,
    cq_id: u32,
    depths: Depths,
    state: u32,
    timeout: u8,
    retry_count: u8,
    rnr_retry: u8,
    peer: Option<u32>,
    recv: VecDeque<HeldRecv>,
    send: VecDeque<PendingSend>,
    pending_raw: VecDeque<RawInbound>,
    held_flushes: VecDeque<Completion>,
    transforms: VecDeque<Transform>,
    recv_marker: bool,
    send_marker: bool,
    destroyed: bool,
    stalled: bool,
    peer_never_answers: bool,
    requests_posted: u64,
    recv_flushes_dropped: usize,
}

impl QpEntry {
    fn new(pd_id: u32, cq_id: u32, depths: Depths) -> Self {
        Self {
            pd_id,
            cq_id,
            depths,
            state: QPS_RESET,
            timeout: 0,
            retry_count: 0,
            rnr_retry: 0,
            peer: None,
            recv: VecDeque::new(),
            send: VecDeque::new(),
            pending_raw: VecDeque::new(),
            held_flushes: VecDeque::new(),
            transforms: VecDeque::new(),
            recv_marker: false,
            send_marker: false,
            destroyed: false,
            stalled: false,
            peer_never_answers: false,
            requests_posted: 0,
            recv_flushes_dropped: 0,
        }
    }
}

struct FabricInner {
    rng: Rng,
    devices: Vec<DeviceSpec>,
    unavailable: Option<Unavailable>,
    memlock_limit_kib: Option<u64>,
    faults: Faults,
    record_sends: bool,
    recorded_sends: Vec<RecordedSend>,
    events: Vec<Event>,
    contexts: Vec<ContextEntry>,
    pds: Vec<PdEntry>,
    channels: Vec<ChannelEntry>,
    cqs: Vec<CqEntry>,
    qps: Vec<QpEntry>,
    regions: BTreeMap<u32, RegionEntry>,
    next_lkey: Option<u32>,
    /// Currently posted receive buffer address ranges `(start, end)` to reject
    /// double-posting and verify every write hits a posted buffer.
    posted_ranges: BTreeSet<(usize, usize)>,
    /// Memory backing regions whose deregistration was refused or failed, held
    /// directly without `Region`'s `Arc` back-reference so dropping the fabric
    /// leaves no reference cycle.
    kept_memories: Vec<Memory>,
    /// Queue pairs held alive after a failed destroy.
    kept_qps: Vec<Qp>,
}

impl FabricInner {
    fn new(seed: u64, devices: Vec<DeviceSpec>) -> Self {
        Self {
            rng: Rng::new(seed),
            devices,
            unavailable: None,
            memlock_limit_kib: None,
            faults: Faults::initial(),
            record_sends: false,
            recorded_sends: Vec::new(),
            events: Vec::new(),
            contexts: Vec::new(),
            pds: Vec::new(),
            channels: Vec::new(),
            cqs: Vec::new(),
            qps: Vec::new(),
            regions: BTreeMap::new(),
            next_lkey: Some(1),
            posted_ranges: BTreeSet::new(),
            kept_memories: Vec::new(),
            kept_qps: Vec::new(),
        }
    }

    fn verify_span(&self, pd_id: u32, span: Span, need_write: bool) -> (usize, usize) {
        let reg = self
            .regions
            .get(&span.lkey)
            .unwrap_or_else(|| panic!("request references unknown region lkey {}", span.lkey));
        assert!(
            reg.registered,
            "request references deregistered region lkey {}",
            span.lkey
        );
        assert_eq!(
            reg.pd_id, pd_id,
            "request region lkey {} belongs to another protection domain",
            span.lkey
        );
        if need_write {
            assert_eq!(
                reg.access,
                Access::LocalWrite,
                "receive request targets read-only region lkey {}",
                span.lkey
            );
        }
        let start = span.at.addr().get();
        let end = start
            .checked_add(span.len as usize)
            .expect("span end overflows address space");
        let reg_end = reg
            .base
            .checked_add(reg.len)
            .expect("region end overflows address space");
        assert!(
            start >= reg.base && end <= reg_end,
            "span [{start:#x}..{end:#x}) lies outside region [{:#x}..{reg_end:#x})",
            reg.base
        );
        (start, end)
    }

    fn assert_no_overlap(&self, start: usize, end: usize) {
        if start == end {
            return;
        }
        for &(s, e) in &self.posted_ranges {
            if start < e && s < end {
                panic!(
                    "receive buffer [{start:#x}..{end:#x}) overlaps already-posted [{s:#x}..{e:#x})"
                );
            }
        }
    }

    fn remove_posted_range(&mut self, span: Span) {
        let start = span.at.addr().get();
        let end = start + span.len as usize;
        if start < end {
            let existed = self.posted_ranges.remove(&(start, end));
            assert!(
                existed,
                "receive buffer [{start:#x}..{end:#x}) was not posted"
            );
        }
    }

    fn release_recv_ranges(&mut self, qp_num: u32) {
        let held: Vec<Span> = self.qps[qp_num as usize - 1]
            .recv
            .iter()
            .filter_map(|r| r.span.map(|s| s.0))
            .collect();
        for span in held {
            self.remove_posted_range(span);
        }
    }

    fn write_into_held_recv(&mut self, qp_num: u32, held: &HeldRecv, data: &[u8]) {
        let qp = &self.qps[qp_num as usize - 1];
        assert!(
            !qp.destroyed,
            "cannot write into receive buffer of destroyed pair {qp_num}"
        );
        let pd_id = qp.pd_id;
        let posted = held
            .span
            .expect("cannot write bytes into a zero-byte receive marker");
        let _ = self.verify_span(pd_id, posted.0, true);
        self.remove_posted_range(posted.0);
        // SAFETY: `verify_span` confirmed `posted.0` lies in a live registered
        // `Access::LocalWrite` region (whose `Region::drop` clears `registered`
        // before freeing `Memory`), and `remove_posted_range` confirmed the
        // buffer was posted and not yet completed, flushed, or destroyed.
        unsafe { write_to_recv_span(posted, data) };
    }

    fn advance_inbound(&mut self, to_qp: u32) {
        loop {
            let ready = {
                let to = &self.qps[to_qp as usize - 1];
                !to.destroyed
                    && !to.stalled
                    && to.state != IBV_QPS_ERR
                    && !to.pending_raw.is_empty()
                    && to.recv.front().is_some_and(|r| r.span.is_some())
            };
            if !ready {
                break;
            }
            let raw = self.qps[to_qp as usize - 1]
                .pending_raw
                .pop_front()
                .expect("raw inbound present");
            let delivered = self.deliver_raw_now(to_qp, &raw.bytes, raw.spec);
            debug_assert!(delivered);
        }
        let senders: Vec<u32> = self
            .qps
            .iter()
            .enumerate()
            .filter_map(|(i, qp)| (qp.peer == Some(to_qp)).then_some(i as u32 + 1))
            .collect();
        for sender in senders {
            self.advance_pair(sender);
        }
    }

    fn deliver_raw_now(&mut self, qp_num: u32, bytes: &[u8], spec: ReceiveSpec) -> bool {
        let Some(qp) = qp_num
            .checked_sub(1)
            .and_then(|i| self.qps.get_mut(i as usize))
        else {
            return false;
        };
        if qp.destroyed || qp.recv.front().is_none_or(|r| r.span.is_none()) {
            return false;
        }
        let cq_id = qp.cq_id;
        let held = qp.recv.pop_front().expect("posted receive present");
        let room = held.span.expect("non-marker receive").0.len as usize;
        if spec.status == IBV_WC_SUCCESS {
            let copy_len = bytes.len().min(room);
            self.write_into_held_recv(qp_num, &held, &bytes[..copy_len]);
        } else if let Some(posted) = held.span {
            self.remove_posted_range(posted.0);
        }
        let wr_id = spec.override_wr_id.unwrap_or(held.wr_id);
        let reported_qp = spec.override_qp_num.unwrap_or(qp_num);
        let byte_len = spec.byte_len.unwrap_or(bytes.len() as u32);
        let completion = Completion::new(
            wr_id,
            spec.status,
            reported_qp,
            true,
            byte_len,
            spec.immediate,
        );
        self.cqs[cq_id as usize - 1].push_qp(qp_num, completion);
        true
    }

    fn advance_pair(&mut self, from_qp: u32) {
        loop {
            let (to_qp, from_cq) = {
                let from = &self.qps[from_qp as usize - 1];
                if from.destroyed
                    || from.stalled
                    || from.peer_never_answers
                    || from.state != IBV_QPS_RTS
                {
                    break;
                }
                if from.send.front().is_none_or(|s| s.bytes.is_none()) {
                    break;
                }
                let Some(peer) = from.peer else {
                    break;
                };
                (peer, from.cq_id)
            };

            let Some(to) = to_qp.checked_sub(1).and_then(|i| self.qps.get(i as usize)) else {
                break;
            };
            if to.destroyed || to.state == IBV_QPS_ERR {
                let sent = self.qps[from_qp as usize - 1]
                    .send
                    .pop_front()
                    .expect("pending send present");
                self.qps[from_qp as usize - 1].state = IBV_QPS_ERR;
                self.cqs[from_cq as usize - 1].push_qp(
                    from_qp,
                    Completion::new(sent.wr_id, WC_RETRY_EXC_ERR, from_qp, false, 0, None),
                );
                break;
            }
            if to.state != IBV_QPS_RTR && to.state != IBV_QPS_RTS {
                break;
            }
            if to.stalled || to.recv.is_empty() {
                // Receiver-not-ready: SEND stays queued until peer posts a receive.
                break;
            }
            let to_cq = to.cq_id;
            let hit_marker = to.recv.front().is_some_and(|r| r.span.is_none());
            if hit_marker {
                let marker = self.qps[to_qp as usize - 1]
                    .recv
                    .pop_front()
                    .expect("marker present");
                let sent = self.qps[from_qp as usize - 1]
                    .send
                    .pop_front()
                    .expect("send present");
                self.qps[from_qp as usize - 1].state = IBV_QPS_ERR;
                self.cqs[to_cq as usize - 1].push_qp(
                    to_qp,
                    Completion::new(marker.wr_id, WC_LOC_LEN_ERR, to_qp, true, 0, None),
                );
                self.cqs[from_cq as usize - 1].push_qp(
                    from_qp,
                    Completion::new(sent.wr_id, WC_REM_INV_REQ_ERR, from_qp, false, 0, None),
                );
                break;
            }

            let sent = self.qps[from_qp as usize - 1]
                .send
                .pop_front()
                .expect("send present");
            let held = self.qps[to_qp as usize - 1]
                .recv
                .pop_front()
                .expect("recv present");
            let mut data = sent.bytes.expect("data send");
            let mut immediate = sent.immediate;
            let mut recv_status = IBV_WC_SUCCESS;
            let mut send_status = IBV_WC_SUCCESS;
            let mut reported_len = self.faults.next_lying_byte_len.take();

            let transform = self.qps[from_qp as usize - 1]
                .transforms
                .pop_front()
                .or_else(|| self.qps[to_qp as usize - 1].transforms.pop_front());
            if let Some(t) = transform {
                apply_transform(
                    t,
                    &mut data,
                    &mut immediate,
                    &mut reported_len,
                    &mut recv_status,
                    &mut send_status,
                );
            }

            let room = held.span.expect("non-marker recv").0.len as usize;
            if recv_status == IBV_WC_SUCCESS && send_status == IBV_WC_SUCCESS {
                let copy_len = data.len().min(room);
                self.write_into_held_recv(to_qp, &held, &data[..copy_len]);
                if self.record_sends {
                    self.recorded_sends.push(RecordedSend {
                        from_qp,
                        to_qp,
                        bytes: data[..copy_len].to_vec(),
                        immediate,
                    });
                }
                let byte_len = reported_len.unwrap_or(copy_len as u32);
                self.cqs[to_cq as usize - 1].push_qp(
                    to_qp,
                    Completion::new(held.wr_id, IBV_WC_SUCCESS, to_qp, true, byte_len, immediate),
                );
            } else if recv_status != IBV_WC_SUCCESS {
                if let Some(posted) = held.span {
                    self.remove_posted_range(posted.0);
                }
                self.cqs[to_cq as usize - 1].push_qp(
                    to_qp,
                    Completion::new(held.wr_id, recv_status, to_qp, true, 0, None),
                );
            } else {
                // Sender failed before delivery reached the peer: leave the peer's receive posted.
                self.qps[to_qp as usize - 1].recv.push_front(held);
            }

            if send_status != IBV_WC_SUCCESS {
                self.qps[from_qp as usize - 1].state = IBV_QPS_ERR;
                self.cqs[from_cq as usize - 1].push_qp(
                    from_qp,
                    Completion::new(sent.wr_id, send_status, from_qp, false, 0, None),
                );
                break;
            }
            if sent.signaled {
                self.cqs[from_cq as usize - 1].push_qp(
                    from_qp,
                    Completion::new(sent.wr_id, IBV_WC_SUCCESS, from_qp, false, 0, None),
                );
            }
        }
    }

    fn flush_error_qps(&mut self) {
        if self.faults.lose_flushes {
            return;
        }
        let hold = self.faults.hold_flushes;
        let lose_recv = self.faults.lose_recv_flushes;
        let marker_first = self.faults.marker_ahead_of_flush;

        let count = self.qps.len();
        for idx in 0..count {
            let qp_num = idx as u32 + 1;
            let (is_err, cq_id) = {
                let qp = &self.qps[idx];
                (qp.state == IBV_QPS_ERR && !qp.destroyed, qp.cq_id)
            };
            if !is_err {
                continue;
            }
            let recv_items = core::mem::take(&mut self.qps[idx].recv);
            let send_items = core::mem::take(&mut self.qps[idx].send);
            if recv_items.is_empty() && send_items.is_empty() {
                continue;
            }
            let mut markers = Vec::new();
            let mut data_flushes = Vec::new();

            for item in recv_items {
                if let Some(posted) = item.span {
                    self.remove_posted_range(posted.0);
                    if self.qps[idx].recv_flushes_dropped < lose_recv {
                        self.qps[idx].recv_flushes_dropped += 1;
                        continue;
                    }
                    data_flushes.push(Completion::new(
                        item.wr_id,
                        IBV_WC_WR_FLUSH_ERR,
                        qp_num,
                        true,
                        0,
                        None,
                    ));
                } else {
                    let comp =
                        Completion::new(item.wr_id, IBV_WC_WR_FLUSH_ERR, qp_num, true, 0, None);
                    if marker_first {
                        markers.push(comp);
                    } else {
                        data_flushes.push(comp);
                    }
                }
            }

            for item in send_items {
                let comp = Completion::new(item.wr_id, IBV_WC_WR_FLUSH_ERR, qp_num, false, 0, None);
                if item.bytes.is_none() && marker_first {
                    markers.push(comp);
                } else {
                    data_flushes.push(comp);
                }
            }

            if hold {
                let held = &mut self.qps[idx].held_flushes;
                for comp in markers.into_iter().rev() {
                    held.push_front(comp);
                }
                held.extend(data_flushes);
            } else {
                let cq = &mut self.cqs[cq_id as usize - 1];
                for comp in markers.into_iter().rev() {
                    cq.push_qp_front(qp_num, comp);
                }
                for comp in data_flushes {
                    cq.push_qp(qp_num, comp);
                }
            }
        }
    }

    fn note_request_and_maybe_error(&mut self, qp_num: u32) {
        let qp = &mut self.qps[qp_num as usize - 1];
        qp.requests_posted += 1;
        if self.faults.error_at_request == Some((qp_num, qp.requests_posted)) {
            qp.state = IBV_QPS_ERR;
        }
    }
}

fn apply_transform(
    transform: Transform,
    data: &mut Vec<u8>,
    immediate: &mut Option<u32>,
    reported_len: &mut Option<u32>,
    recv_status: &mut u32,
    send_status: &mut u32,
) {
    match transform {
        Transform::CorruptByte { offset, xor } => {
            if let Some(slot) = data.get_mut(offset) {
                *slot ^= xor;
            }
        }
        Transform::Overwrite { offset, bytes } => {
            if offset < data.len() {
                let take = bytes.len().min(data.len() - offset);
                data[offset..offset + take].copy_from_slice(&bytes[..take]);
            }
        }
        Transform::FlipSealedFlag { recompute_crc } => {
            if data.len() >= super::frame::HEADER_LEN {
                data[3] ^= super::frame::FLAG_SEALED;
                if recompute_crc && (data[3] & super::frame::FLAG_SEALED) == 0 {
                    let hdr: [u8; super::frame::HEADER_LEN] = data[..super::frame::HEADER_LEN]
                        .try_into()
                        .expect("header length checked");
                    let imm = immediate.unwrap_or(0);
                    let payload_len =
                        u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as usize;
                    let end = super::frame::HEADER_LEN
                        .saturating_add(payload_len)
                        .min(data.len());
                    let crc =
                        super::frame::fragment_crc(&hdr, imm, &data[super::frame::HEADER_LEN..end]);
                    data[28..32].copy_from_slice(&crc.to_le_bytes());
                }
            }
        }
        Transform::SetCredits(credits) => {
            if let Some(raw) = *immediate {
                let kind_bits = raw & !super::frame::CREDIT_MASK;
                *immediate = Some(kind_bits | (credits & super::frame::CREDIT_MASK));
            }
        }
        Transform::SetImmediate(imm) => *immediate = imm,
        Transform::Truncate(len) => {
            data.truncate(len);
        }
        Transform::LyingByteLen(len) => *reported_len = Some(len),
        Transform::RecvError(status) => *recv_status = status,
        Transform::SendError(status) => *send_status = status,
    }
}

/// Shared simulated RDMA fabric linking any number of [`StandIn`] handles and
/// queue pairs inside the current process.
#[derive(Clone)]
pub struct Fabric {
    inner: Arc<Mutex<FabricInner>>,
}

impl Fabric {
    /// Creates a fabric with one default hardware device (`"sim0"`).
    pub fn new(seed: u64) -> Self {
        Self::with_devices(seed, vec![DeviceSpec::hardware("sim0")])
    }

    /// Creates a fabric reporting `devices` (which may be empty).
    pub fn with_devices(seed: u64, devices: Vec<DeviceSpec>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FabricInner::new(seed, devices))),
        }
    }

    /// Creates a fabric whose library is permanently [`Unavailable`].
    pub fn unavailable(reason: Unavailable) -> Self {
        let mut inner = FabricInner::new(0, Vec::new());
        inner.unavailable = Some(reason);
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    /// Returns a [`Verbs`] implementation backed by this fabric.
    pub fn stand_in(&self) -> StandIn {
        StandIn {
            inner: Arc::clone(&self.inner),
        }
    }

    fn lock(&self) -> MutexGuard<'_, FabricInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Mutates the fabric's [`Faults`].
    pub fn with_faults<R>(&self, f: impl FnOnce(&mut Faults) -> R) -> R {
        f(&mut self.lock().faults)
    }

    /// Sets the simulated memory-lock limit in KiB (`None` for unlimited).
    pub fn set_memlock_limit_kib(&self, limit: Option<u64>) {
        self.lock().memlock_limit_kib = limit;
    }

    /// Returns the simulated memory-lock limit in KiB.
    pub fn memlock_limit_kib(&self) -> Option<u64> {
        self.lock().memlock_limit_kib
    }

    /// Enables or disables recording every delivered SEND.
    pub fn set_record_sends(&self, enabled: bool) {
        self.lock().record_sends = enabled;
    }

    /// Returns a snapshot of recorded SENDs.
    pub fn recorded_sends(&self) -> Vec<RecordedSend> {
        self.lock().recorded_sends.clone()
    }

    /// Returns all lifecycle/teardown [`Event`]s recorded so far, in order.
    pub fn events(&self) -> Vec<Event> {
        self.lock().events.clone()
    }

    /// Number of currently registered regions whose memory has not been released.
    pub fn mapped_regions(&self) -> usize {
        self.lock()
            .regions
            .values()
            .filter(|r| r.registered)
            .count()
    }

    /// Number of currently posted receive buffers across the whole fabric.
    pub fn posted_receive_count(&self) -> usize {
        self.lock().posted_ranges.len()
    }

    /// Number of `(posted_recv, pending_send)` currently held by `qp_num`.
    pub fn qp_held(&self, qp_num: u32) -> (usize, usize) {
        let inner = self.lock();
        let qp = &inner.qps[qp_num as usize - 1];
        (qp.recv.len(), qp.send.len())
    }

    /// Queues a wire [`Transform`] to apply to the next SEND involving `qp_num`.
    pub fn push_transform(&self, qp_num: u32, transform: Transform) {
        self.lock().qps[qp_num as usize - 1]
            .transforms
            .push_back(transform);
    }

    /// Stalls or unstalls a single queue pair (delivering waiting SENDs when unstalled).
    pub fn set_qp_stalled(&self, qp_num: u32, stalled: bool) {
        let mut inner = self.lock();
        inner.qps[qp_num as usize - 1].stalled = stalled;
        if !stalled {
            inner.advance_inbound(qp_num);
            inner.advance_pair(qp_num);
        }
    }

    /// Configures a queue pair to behave as if its peer never answers.
    pub fn set_peer_never_answers(&self, qp_num: u32, silent: bool) {
        let mut inner = self.lock();
        inner.qps[qp_num as usize - 1].peer_never_answers = silent;
        if !silent {
            inner.advance_pair(qp_num);
        }
    }

    /// Gives `qp_num` polling priority on its completion queue (`None` clears it).
    pub fn set_priority_qp(&self, cq: &Cq, qp_num: Option<u32>) {
        self.lock().cqs[cq.id as usize - 1].priority_qp = qp_num;
    }

    /// Puts `qp_num` into the error state and queues flushes according to [`Faults`].
    pub fn fail_qp(&self, qp_num: u32) {
        let mut inner = self.lock();
        if let Some(qp) = qp_num
            .checked_sub(1)
            .and_then(|i| inner.qps.get_mut(i as usize))
            && !qp.destroyed
        {
            qp.state = IBV_QPS_ERR;
        }
        inner.flush_error_qps();
    }

    /// Enqueues an asynchronous event for `context`.
    pub fn inject_async_event(&self, context: &Context, event: AsyncEvent) {
        self.lock().contexts[context.id as usize - 1]
            .async_events
            .push_back(event);
    }

    /// Injects a synthetic completion directly into `cq` without writing any buffer.
    pub fn inject_completion(&self, cq: &Cq, spec: CompletionSpec) {
        let comp = Completion::new(
            spec.wr_id,
            spec.status,
            spec.qp_num,
            spec.receive,
            spec.byte_len,
            spec.immediate,
        );
        self.lock().cqs[cq.id as usize - 1].push_injected(comp);
    }

    /// Returns the `wr_id` of the oldest posted data receive buffer on `qp_num`,
    /// or `None` if `qp_num` is invalid, destroyed, empty, or starts with a marker.
    pub fn front_recv_wr_id(&self, qp_num: u32) -> Option<u64> {
        let inner = self.lock();
        let qp = qp_num
            .checked_sub(1)
            .and_then(|i| inner.qps.get(i as usize))?;
        if qp.destroyed {
            return None;
        }
        qp.recv
            .front()
            .filter(|r| r.span.is_some())
            .map(|r| r.wr_id)
    }

    /// Immediately writes `bytes` into the oldest posted receive buffer of
    /// `qp_num` and emits its completion according to `spec`.
    ///
    /// Returns `false` (writing nothing) if `qp_num` has no posted data receive buffer.
    pub fn inject_receive(&self, qp_num: u32, bytes: &[u8], spec: ReceiveSpec) -> bool {
        self.lock().deliver_raw_now(qp_num, bytes, spec)
    }

    /// Queues an inbound SEND for `qp_num`, delivering it immediately if a
    /// receive buffer is posted or waiting (receiver-not-ready) until one is
    /// reposted.
    pub fn queue_inbound(&self, qp_num: u32, bytes: Vec<u8>, spec: ReceiveSpec) {
        let mut inner = self.lock();
        inner.qps[qp_num as usize - 1]
            .pending_raw
            .push_back(RawInbound { bytes, spec });
        inner.advance_inbound(qp_num);
    }

    /// Releases previously held flush completions for `qp_num` into its completion queue.
    pub fn release_flushes(&self, qp_num: u32) -> usize {
        let mut inner = self.lock();
        let Some(idx) = qp_num
            .checked_sub(1)
            .map(|i| i as usize)
            .filter(|&i| i < inner.qps.len())
        else {
            return 0;
        };
        let cq_id = inner.qps[idx].cq_id;
        let held = core::mem::take(&mut inner.qps[idx].held_flushes);
        let count = held.len();
        let cq = &mut inner.cqs[cq_id as usize - 1];
        for comp in held {
            cq.push_qp(qp_num, comp);
        }
        count
    }

    /// Releases delayed completions saved from destroyed pairs into their
    /// completion queues (simulating late completions arriving after slot reuse).
    pub fn release_stale_completions(&self) -> usize {
        let mut inner = self.lock();
        let mut total = 0;
        for cq in &mut inner.cqs {
            if cq.destroyed {
                continue;
            }
            while let Some(comp) = cq.delayed_stale.pop_front() {
                cq.push_injected(comp);
                total += 1;
            }
        }
        total
    }

    /// Number of acknowledged completion events recorded on `cq`.
    pub fn acknowledged_cq_events(&self, cq: &Cq) -> u64 {
        self.lock().cqs[cq.id as usize - 1].acknowledged_events
    }

    /// Capacity (in entries) configured when `cq` was created.
    pub fn cq_capacity(&self, cq: &Cq) -> u32 {
        self.lock().cqs[cq.id as usize - 1].entries
    }

    /// Whether a completion found `cq` full, leaving it in error.
    pub fn cq_overrun(&self, cq: &Cq) -> bool {
        self.lock().cqs[cq.id as usize - 1].overrun
    }
}

/// [`Verbs`] implementation connected to a [`Fabric`].
#[derive(Clone)]
pub struct StandIn {
    inner: Arc<Mutex<FabricInner>>,
}

impl StandIn {
    fn lock(&self) -> MutexGuard<'_, FabricInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns a handle to the underlying [`Fabric`] for configuring faults.
    pub fn fabric(&self) -> Fabric {
        Fabric {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl sealed::Sealed for StandIn {}

/// An open simulated device context.
#[derive(Debug)]
pub struct Context {
    id: u32,
    name: String,
}

/// A simulated protection domain.
#[derive(Debug)]
pub struct Pd {
    id: u32,
    ctx_id: u32,
}

/// A simulated registered memory region.
///
/// Dropping a `Region` without calling `Verbs::deregister` first records
/// [`Event::UnmapBeforeDeregister`] and panics when `Faults::strict_unmap` is set.
pub struct Region {
    inner: Arc<Mutex<FabricInner>>,
    pd_id: u32,
    lkey: u32,
    memory: Option<Memory>,
    deregistered: bool,
    kept: bool,
}

impl Registered for Region {
    fn memory(&self) -> &Memory {
        self.memory
            .as_ref()
            .expect("a registered region owns its memory until deregistered")
    }

    fn lkey(&self) -> u32 {
        self.lkey
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        if !self.deregistered && !self.kept {
            let strict = {
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = inner.regions.get_mut(&self.lkey) {
                    entry.registered = false;
                }
                inner.events.push(Event::UnmapBeforeDeregister(self.lkey));
                inner.faults.strict_unmap
            };
            if strict && !std::thread::panicking() {
                panic!(
                    "memory of region {} cannot be unmapped before deregistration",
                    self.lkey
                );
            }
        }
    }
}

/// A simulated completion channel.
#[derive(Debug)]
pub struct Channel {
    id: u32,
    ctx_id: u32,
}

/// A simulated completion queue.
#[derive(Debug)]
pub struct Cq {
    id: u32,
    ctx_id: u32,
}

/// A simulated reliable-connected queue pair.
#[derive(Debug)]
pub struct Qp {
    qp_num: u32,
    pd_id: u32,
    cq_id: u32,
}

impl Verbs for StandIn {
    type Context = Context;
    type Pd = Pd;
    type Region = Region;
    type Channel = Channel;
    type Cq = Cq;
    type Qp = Qp;

    fn device_names(&self) -> Result<Vec<String>, Refused> {
        let inner = self.lock();
        if let Some(why) = &inner.unavailable {
            return Err(Refused::Unavailable(why.clone()));
        }
        Ok(inner.devices.iter().map(|d| d.name.clone()).collect())
    }

    fn open(&self, device: &str) -> Result<Context, Refused> {
        let mut inner = self.lock();
        if let Some(why) = &inner.unavailable {
            return Err(Refused::Unavailable(why.clone()));
        }
        let Some(idx) = inner.devices.iter().position(|d| d.name == device) else {
            return Err(Refused::Failed(Failed::new(
                "ibv_open_device",
                libc::ENODEV,
            )));
        };
        if let Some(bad) = inner.devices[idx].bad_context {
            let why = run_bad_context_check(bad);
            inner.unavailable = Some(why.clone());
            return Err(Refused::Unavailable(why));
        }
        inner.contexts.push(ContextEntry {
            device_index: idx,
            async_events: VecDeque::new(),
        });
        Ok(Context {
            id: inner.contexts.len() as u32,
            name: device.to_owned(),
        })
    }

    fn device_name<'c>(&self, context: &'c Context) -> &'c str {
        &context.name
    }

    fn query_device(&self, context: &Context) -> Result<DeviceFacts, Failed> {
        let inner = self.lock();
        let entry = &inner.contexts[context.id as usize - 1];
        Ok(inner.devices[entry.device_index].facts())
    }

    fn query_port(&self, context: &Context, port: u8) -> Result<PortFacts, Failed> {
        let inner = self.lock();
        let entry = &inner.contexts[context.id as usize - 1];
        let dev = &inner.devices[entry.device_index];
        let idx = usize::from(port)
            .checked_sub(1)
            .ok_or_else(|| Failed::new("ibv_query_port", libc::EINVAL))?;
        dev.ports
            .get(idx)
            .map(PortSpec::facts)
            .ok_or_else(|| Failed::new("ibv_query_port", libc::EINVAL))
    }

    fn gids(&self, context: &Context, port: u8) -> Result<Vec<Gid>, Failed> {
        let inner = self.lock();
        let entry = &inner.contexts[context.id as usize - 1];
        let dev = &inner.devices[entry.device_index];
        let idx = usize::from(port)
            .checked_sub(1)
            .ok_or_else(|| Failed::new("ibv_query_gid", libc::EINVAL))?;
        dev.ports
            .get(idx)
            .map(|p| p.gids.clone())
            .ok_or_else(|| Failed::new("ibv_query_gid", libc::EINVAL))
    }

    fn async_fd(&self, _: &Context) -> RawFd {
        -1
    }

    fn take_async_event(&self, context: &Context) -> Result<Option<AsyncEvent>, Failed> {
        Ok(self.lock().contexts[context.id as usize - 1]
            .async_events
            .pop_front())
    }

    fn alloc_pd(&self, context: &Context) -> Result<Pd, Failed> {
        let mut inner = self.lock();
        inner.pds.push(PdEntry {
            ctx_id: context.id,
            deallocated: false,
        });
        Ok(Pd {
            id: inner.pds.len() as u32,
            ctx_id: context.id,
        })
    }

    fn memory(&self, len: usize) -> Result<Memory, Failed> {
        Ok(Memory::heap(len))
    }

    fn register(
        &self,
        pd: &Pd,
        memory: Memory,
        access: Access,
    ) -> Result<Region, (Memory, Failed)> {
        let mut inner = self.lock();
        let Some(lkey) = inner.next_lkey else {
            return Err((memory, Failed::new("ibv_reg_mr", libc::ENOMEM)));
        };
        // Never wrap to 0, which is reserved as the inline SEND sentinel.
        inner.next_lkey = lkey.checked_add(1);
        inner.regions.insert(
            lkey,
            RegionEntry {
                pd_id: pd.id,
                base: memory.base().addr().get(),
                len: memory.len(),
                access,
                registered: true,
            },
        );
        Ok(Region {
            inner: Arc::clone(&self.inner),
            pd_id: pd.id,
            lkey,
            memory: Some(memory),
            deregistered: false,
            kept: false,
        })
    }

    fn create_channel(&self, context: &Context) -> Result<Channel, Failed> {
        let mut inner = self.lock();
        inner.channels.push(ChannelEntry {
            ctx_id: context.id,
            destroyed: false,
            bell: crate::Doorbell::standalone(),
        });
        Ok(Channel {
            id: inner.channels.len() as u32,
            ctx_id: context.id,
        })
    }

    fn channel_fd(&self, channel: &Channel) -> RawFd {
        #[cfg(target_os = "linux")]
        {
            let inner = self.lock();
            inner
                .channels
                .get(channel.id.saturating_sub(1) as usize)
                .filter(|c| !c.destroyed)
                .and_then(|c| c.bell.as_ref().map(|b| b.fd()))
                .unwrap_or(-1)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = channel;
            -1
        }
    }

    fn create_cq(&self, context: &Context, channel: &Channel, entries: u32) -> Result<Cq, Refused> {
        if channel.ctx_id != context.id {
            return Err(Refused::Failed(Failed::new("ibv_create_cq", libc::EINVAL)));
        }
        let mut inner = self.lock();
        if inner
            .cqs
            .iter()
            .any(|cq| !cq.destroyed && cq.channel_id == channel.id)
        {
            return Err(Refused::Failed(Failed::new("ibv_create_cq", libc::EBUSY)));
        }
        let bell = inner
            .channels
            .get(channel.id.saturating_sub(1) as usize)
            .and_then(|c| c.bell.clone());
        inner
            .cqs
            .push(CqEntry::new(context.id, channel.id, entries, bell));
        Ok(Cq {
            id: inner.cqs.len() as u32,
            ctx_id: context.id,
        })
    }

    fn create_qp(&self, pd: &Pd, cq: &Cq, depths: Depths) -> Result<Qp, Refused> {
        if pd.ctx_id != cq.ctx_id {
            return Err(Refused::Failed(Failed::new("ibv_create_qp", libc::EINVAL)));
        }
        let mut inner = self.lock();
        // Grant the exact depths asked for — never round up.
        inner.qps.push(QpEntry::new(pd.id, cq.id, depths));
        Ok(Qp {
            qp_num: inner.qps.len() as u32,
            pd_id: pd.id,
            cq_id: cq.id,
        })
    }

    fn qp_num(&self, qp: &Qp) -> u32 {
        qp.qp_num
    }

    fn modify(&self, qp: &Qp, change: &Change) -> Result<(), Failed> {
        let mut inner = self.lock();
        if matches!(change, Change::Error) && inner.faults.error_fails {
            return Err(Failed::new("ibv_modify_qp", libc::EIO));
        }
        let entry = &mut inner.qps[qp.qp_num as usize - 1];
        assert!(
            !entry.destroyed,
            "cannot modify destroyed pair {}",
            qp.qp_num
        );
        match *change {
            Change::Init { port } => {
                if port == 0 {
                    return Err(Failed::new("ibv_modify_qp", libc::EINVAL));
                }
                entry.state = IBV_QPS_INIT;
            }
            Change::ReadyToReceive { remote_qp, .. } => {
                entry.peer = Some(remote_qp);
                entry.state = IBV_QPS_RTR;
                let num = qp.qp_num;
                inner.advance_inbound(num);
            }
            Change::ReadyToSend {
                timeout,
                retry_count,
                rnr_retry,
                ..
            } => {
                entry.timeout = timeout;
                entry.retry_count = retry_count;
                entry.rnr_retry = rnr_retry;
                entry.state = IBV_QPS_RTS;
                let num = qp.qp_num;
                inner.advance_pair(num);
                inner.advance_inbound(num);
            }
            Change::Error => {
                entry.state = IBV_QPS_ERR;
                inner.flush_error_qps();
            }
        }
        Ok(())
    }

    fn query_qp(&self, qp: &Qp) -> Result<QpFacts, Failed> {
        let inner = self.lock();
        let entry = &inner.qps[qp.qp_num as usize - 1];
        Ok(QpFacts {
            state: entry.state,
            timeout: entry.timeout,
            retry_count: entry.retry_count,
            rnr_retry: entry.rnr_retry,
            granted: entry.depths,
        })
    }

    fn post_recv(&self, qp: &Qp, requests: &[RecvRequest<'_>]) -> Result<(), PostFailed> {
        let mut inner = self.lock();
        assert!(
            !inner.qps[qp.qp_num as usize - 1].destroyed,
            "a receive posted after pair {} was destroyed",
            qp.qp_num
        );
        let lost = core::mem::take(&mut inner.faults.post_lost);
        if lost {
            return Err(PostFailed {
                posted: requests.len(),
                failed: Failed::new("ibv_post_recv", libc::ENOMEM),
            });
        }
        let unknown = core::mem::take(&mut inner.faults.post_unknown);
        let fails_at = inner.faults.recv_fails_at;
        let marker_fails = inner.faults.recv_marker_fails;

        for (index, request) in requests.iter().enumerate() {
            let (recv_marker, recv_len, room) = {
                let entry = &inner.qps[qp.qp_num as usize - 1];
                (
                    entry.recv_marker,
                    entry.recv.len(),
                    entry.depths.recv as usize,
                )
            };
            assert!(
                !recv_marker,
                "a receive posted after the receive marker on pair {}",
                qp.qp_num
            );
            let is_marker = request.span().is_none();
            if fails_at == Some(recv_len) || recv_len == room || (is_marker && marker_fails) {
                if index > 0 {
                    if inner.qps[qp.qp_num as usize - 1].state == IBV_QPS_ERR {
                        inner.flush_error_qps();
                    } else {
                        inner.advance_inbound(qp.qp_num);
                    }
                }
                return Err(PostFailed {
                    posted: index,
                    failed: Failed::new("ibv_post_recv", libc::ENOMEM),
                });
            }
            let posted_span = request.span().map(|span| {
                let (start, end) = inner.verify_span(qp.pd_id, span, true);
                inner.assert_no_overlap(start, end);
                if start < end {
                    inner.posted_ranges.insert((start, end));
                }
                PostedSpan(span)
            });
            let entry = &mut inner.qps[qp.qp_num as usize - 1];
            entry.recv_marker = is_marker;
            entry.recv.push_back(HeldRecv {
                wr_id: request.wr_id(),
                span: posted_span,
            });
            inner.note_request_and_maybe_error(qp.qp_num);
        }

        if inner.qps[qp.qp_num as usize - 1].state == IBV_QPS_ERR {
            inner.flush_error_qps();
        } else {
            inner.advance_inbound(qp.qp_num);
        }

        if unknown {
            return Err(PostFailed {
                posted: requests.len(),
                failed: Failed::new("ibv_post_recv", libc::ENOMEM),
            });
        }
        Ok(())
    }

    fn post_send(&self, qp: &Qp, requests: &[SendRequest<'_>]) -> Result<(), PostFailed> {
        let mut inner = self.lock();
        assert!(
            !inner.qps[qp.qp_num as usize - 1].destroyed,
            "a SEND posted after pair {} was destroyed",
            qp.qp_num
        );
        let lost = core::mem::take(&mut inner.faults.post_lost);
        if lost {
            return Err(PostFailed {
                posted: requests.len(),
                failed: Failed::new("ibv_post_send", libc::ENOMEM),
            });
        }
        let unknown = core::mem::take(&mut inner.faults.post_unknown);
        let fails_at = inner.faults.send_fails_at;
        let marker_fails = inner.faults.send_marker_fails;

        for (index, request) in requests.iter().enumerate() {
            let (send_marker, send_len, depths) = {
                let entry = &inner.qps[qp.qp_num as usize - 1];
                (entry.send_marker, entry.send.len(), entry.depths)
            };
            assert!(
                !send_marker,
                "a SEND posted after the SEND marker on pair {}",
                qp.qp_num
            );
            let is_marker = request.span().is_none();
            if fails_at == Some(index)
                || send_len == depths.send as usize
                || (is_marker && marker_fails)
            {
                return Err(PostFailed {
                    posted: index,
                    failed: Failed::new("ibv_post_send", libc::ENOMEM),
                });
            }
            let bytes = match request.span() {
                None => None,
                Some(span) => {
                    if span.lkey == 0 {
                        if span.len > depths.inline {
                            return Err(PostFailed {
                                posted: index,
                                failed: Failed::new("ibv_post_send", libc::EMSGSIZE),
                            });
                        }
                    } else {
                        let _ = inner.verify_span(qp.pd_id, span, false);
                    }
                    // SAFETY: `span` is borrowed by `request` for the duration
                    // of `post_send` (either an inline slice or a verified span
                    // inside a live registered region) and holds `span.len`
                    // initialized bytes with no concurrent mutable access.
                    Some(unsafe { copy_from_send_span(span) })
                }
            };
            let entry = &mut inner.qps[qp.qp_num as usize - 1];
            entry.send_marker = is_marker;
            entry.send.push_back(PendingSend {
                wr_id: request.wr_id(),
                bytes,
                immediate: request.immediate(),
                signaled: request.signaled(),
            });
            inner.note_request_and_maybe_error(qp.qp_num);
            if inner.qps[qp.qp_num as usize - 1].state == IBV_QPS_ERR {
                inner.flush_error_qps();
            } else {
                inner.advance_pair(qp.qp_num);
            }
        }

        if unknown {
            return Err(PostFailed {
                posted: requests.len(),
                failed: Failed::new("ibv_post_send", libc::ENOMEM),
            });
        }
        Ok(())
    }

    fn poll(&self, cq: &Cq, out: &mut [Completion]) -> Result<usize, Failed> {
        let mut inner = self.lock();
        if inner.faults.stall_all {
            return Ok(0);
        }
        inner.flush_error_qps();
        let interleave = inner.faults.interleave_pairs;
        let FabricInner {
            cqs, rng, contexts, ..
        } = &mut *inner;
        let queue = &mut cqs[cq.id as usize - 1];
        if queue.overrun {
            if !queue.overrun_reported {
                queue.overrun_reported = true;
                contexts[queue.ctx_id as usize - 1]
                    .async_events
                    .push_back(AsyncEvent {
                        kind: EVENT_CQ_ERR,
                        about: About::CompletionQueue,
                    });
            }
            return Err(Failed::new("ibv_poll_cq", libc::EOVERFLOW));
        }
        let mut taken = 0;
        for slot in out.iter_mut() {
            let Some(comp) = queue.pop_next(interleave, rng) else {
                break;
            };
            *slot = comp;
            taken += 1;
        }
        Ok(taken)
    }

    fn arm(&self, cq: &Cq) -> Result<(), Failed> {
        self.lock().cqs[cq.id as usize - 1].armed = true;
        Ok(())
    }

    fn take_cq_event(&self, cq: &Cq) -> Result<bool, Refused> {
        let mut inner = self.lock();
        let entry = &mut inner.cqs[cq.id as usize - 1];
        if entry.pending_events > 0 {
            entry.pending_events -= 1;
            entry.acknowledged_events += 1;
            if entry.pending_events == 0
                && let Some(bell) = &entry.bell
            {
                bell.drain();
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn destroy_qp(&self, qp: Qp) -> Result<(), Kept> {
        let mut inner = self.lock();
        if inner.faults.destroy_fails {
            inner.events.push(Event::RefusedFailed("ibv_destroy_qp"));
            inner.kept_qps.push(qp);
            return Err(Kept::Failed(Failed::new("ibv_destroy_qp", libc::EBUSY)));
        }
        let qp_num = qp.qp_num;
        let cq_id = qp.cq_id;
        inner.events.push(Event::DestroyQp(qp_num));
        inner.release_recv_ranges(qp_num);

        let keep_stale = inner.faults.keep_destroyed_completions;
        let entry = &mut inner.qps[qp_num as usize - 1];
        entry.destroyed = true;
        let leftover_recv = core::mem::take(&mut entry.recv);
        let leftover_send = core::mem::take(&mut entry.send);
        let held_flushes = core::mem::take(&mut entry.held_flushes);
        entry.pending_raw.clear();

        if keep_stale {
            let cq = &mut inner.cqs[cq_id as usize - 1];
            if let Some(existing) = cq.per_qp.remove(&qp_num) {
                cq.delayed_stale.extend(existing);
            }
            cq.fifo_order.retain(|&q| q != qp_num);
            cq.delayed_stale.extend(held_flushes);
            for r in leftover_recv {
                cq.delayed_stale.push_back(Completion::new(
                    r.wr_id,
                    IBV_WC_WR_FLUSH_ERR,
                    qp_num,
                    true,
                    0,
                    None,
                ));
            }
            for s in leftover_send {
                cq.delayed_stale.push_back(Completion::new(
                    s.wr_id,
                    IBV_WC_WR_FLUSH_ERR,
                    qp_num,
                    false,
                    0,
                    None,
                ));
            }
        }
        Ok(())
    }

    fn destroy_cq(&self, cq: Cq) -> Result<(), Kept> {
        let mut inner = self.lock();
        if inner
            .qps
            .iter()
            .any(|qp| !qp.destroyed && qp.cq_id == cq.id)
        {
            inner.events.push(Event::RefusedInUse("ibv_destroy_cq"));
            return Err(Kept::InUse);
        }
        let entry = &mut inner.cqs[cq.id as usize - 1];
        entry.acknowledged_events += entry.pending_events;
        entry.pending_events = 0;
        if let Some(bell) = &entry.bell {
            bell.drain();
        }
        entry.destroyed = true;
        inner.events.push(Event::DestroyCq(cq.id));
        Ok(())
    }

    fn destroy_channel(&self, channel: Channel) -> Result<(), Kept> {
        let mut inner = self.lock();
        if inner
            .cqs
            .iter()
            .any(|cq| !cq.destroyed && cq.channel_id == channel.id)
        {
            inner
                .events
                .push(Event::RefusedInUse("ibv_destroy_comp_channel"));
            return Err(Kept::InUse);
        }
        inner.channels[channel.id as usize - 1].destroyed = true;
        inner.events.push(Event::DestroyChannel(channel.id));
        Ok(())
    }

    fn deregister(&self, mut region: Region) -> Result<Memory, Kept> {
        let mut inner = self.lock();
        if inner
            .qps
            .iter()
            .any(|qp| !qp.destroyed && qp.pd_id == region.pd_id)
        {
            inner.events.push(Event::RefusedInUse("ibv_dereg_mr"));
            region.kept = true;
            if let Some(memory) = region.memory.take() {
                inner.kept_memories.push(memory);
            }
            return Err(Kept::InUse);
        }
        if inner.faults.dereg_fails {
            inner.events.push(Event::RefusedFailed("ibv_dereg_mr"));
            region.kept = true;
            if let Some(memory) = region.memory.take() {
                inner.kept_memories.push(memory);
            }
            return Err(Kept::Failed(Failed::new("ibv_dereg_mr", libc::EBUSY)));
        }
        if let Some(entry) = inner.regions.get_mut(&region.lkey) {
            entry.registered = false;
        }
        inner.events.push(Event::Deregister(region.lkey));
        region.deregistered = true;
        Ok(region
            .memory
            .take()
            .expect("registered region owns its memory"))
    }

    fn dealloc_pd(&self, pd: Pd) -> Result<(), Kept> {
        let mut inner = self.lock();
        let in_use = inner
            .qps
            .iter()
            .any(|qp| !qp.destroyed && qp.pd_id == pd.id)
            || inner
                .regions
                .values()
                .any(|reg| reg.registered && reg.pd_id == pd.id);
        if in_use {
            inner.events.push(Event::RefusedInUse("ibv_dealloc_pd"));
            return Err(Kept::InUse);
        }
        inner.pds[pd.id as usize - 1].deallocated = true;
        inner.events.push(Event::DeallocPd(pd.id));
        Ok(())
    }

    fn close(&self, context: Context) -> Result<(), Kept> {
        let mut inner = self.lock();
        let in_use = inner
            .pds
            .iter()
            .any(|pd| !pd.deallocated && pd.ctx_id == context.id)
            || inner
                .channels
                .iter()
                .any(|ch| !ch.destroyed && ch.ctx_id == context.id)
            || inner
                .cqs
                .iter()
                .any(|cq| !cq.destroyed && cq.ctx_id == context.id);
        if in_use {
            inner.events.push(Event::RefusedInUse("ibv_close_device"));
            return Err(Kept::InUse);
        }
        inner.events.push(Event::Close(context.name));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{self, AssertUnwindSafe};
    use std::time::{Duration, Instant};

    use super::super::buffers::{
        BOUND, Drained, FRAGMENT, Outcome, Owner, Peer, Shape, State, WorkId, check_memlock,
        self_test,
    };
    use super::super::frame::{
        Cursor, FrameError, Header, Immediate, Kind, Lane, MIN_MESSAGE_LEN, Parsed, Reader,
        RecordingSeal, SENDER_AT, VERSION, Writer,
    };
    use super::super::sys::{
        IBV_EVENT_CQ_ERR, IBV_EVENT_QP_FATAL, IBV_MTU_1024, IBV_QPS_RESET, IBV_WC_LOC_LEN_ERR,
        IBV_WC_RETRY_EXC_ERR,
    };
    use super::super::verbs::{About, GidKind, Route};
    use super::*;

    const SMALL: Shape = Shape {
        recv: 4,
        send: 4,
        inline: 64,
    };

    fn make_message(sender: u16, len: usize, fill: u8) -> Vec<u8> {
        assert!(len >= MIN_MESSAGE_LEN);
        let mut msg = vec![fill; len];
        msg[SENDER_AT..SENDER_AT + 2].copy_from_slice(&sender.to_le_bytes());
        msg
    }

    fn connect_pair(
        a: &Owner<StandIn>,
        slot_a: u16,
        qp_a: u32,
        b: &Owner<StandIn>,
        slot_b: u16,
        qp_b: u32,
    ) {
        a.connect(
            slot_a,
            1,
            10,
            Peer {
                qp_num: qp_b,
                psn: 20,
                mtu: MTU_1024,
                route: Route::Lid(1),
            },
        )
        .unwrap();
        b.connect(
            slot_b,
            1,
            20,
            Peer {
                qp_num: qp_a,
                psn: 10,
                mtu: MTU_1024,
                route: Route::Lid(1),
            },
        )
        .unwrap();
    }

    fn drain_all_completions(owner: &mut Owner<StandIn>) -> (usize, usize, usize, usize) {
        let (mut filled, mut freed, mut markers, mut stale) = (0, 0, 0, 0);
        while let Some((_, outcome)) = owner.poll().unwrap() {
            match outcome {
                Outcome::Filled(loan) => {
                    filled += 1;
                    drop(loan);
                }
                Outcome::Freed(n) => freed += n,
                Outcome::Marker => markers += 1,
                Outcome::Stale => stale += 1,
            }
        }
        (filled, freed, markers, stale)
    }

    #[test]
    fn local_constants_match_header_values() {
        assert_eq!(MTU_1024, IBV_MTU_1024);
        assert_eq!(QPS_RESET, IBV_QPS_RESET);
        assert_eq!(EVENT_CQ_ERR, IBV_EVENT_CQ_ERR);
        assert_eq!(WC_LOC_LEN_ERR, IBV_WC_LOC_LEN_ERR);
        assert_eq!(WC_RETRY_EXC_ERR, IBV_WC_RETRY_EXC_ERR);
    }

    #[test]
    fn a_completion_queue_one_entry_short_overflows_into_an_error() {
        let fabric = Fabric::new(1);
        let v = fabric.stand_in();
        let ctx = v.open("sim0").unwrap();
        let ch = v.create_channel(&ctx).unwrap();
        // Room for three: the fourth completion finds the queue full.
        let cq = v.create_cq(&ctx, &ch, 3).unwrap();
        let spec = |wr_id| CompletionSpec {
            wr_id,
            status: 0,
            qp_num: 1,
            receive: true,
            byte_len: 8,
            immediate: None,
        };
        for wr_id in 0..3 {
            fabric.inject_completion(&cq, spec(wr_id));
        }
        assert!(!fabric.cq_overrun(&cq));
        fabric.inject_completion(&cq, spec(3));
        assert!(fabric.cq_overrun(&cq));
        let mut out = [Completion::EMPTY; 8];
        assert!(v.poll(&cq, &mut out).is_err());
        assert_eq!(
            v.take_async_event(&ctx).unwrap(),
            Some(AsyncEvent {
                kind: EVENT_CQ_ERR,
                about: About::CompletionQueue,
            })
        );
        // The queue stays in error, and the event is raised once.
        assert!(v.poll(&cq, &mut out).is_err());
        assert_eq!(v.take_async_event(&ctx).unwrap(), None);
    }

    #[test]
    fn self_test_passes_over_the_stand_in() {
        let fabric = Fabric::new(1);
        self_test(
            fabric.stand_in(),
            "sim0",
            1,
            Route::Lid(1),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(fabric.mapped_regions(), 0);
        assert_eq!(fabric.posted_receive_count(), 0);
    }

    #[test]
    fn a_lying_length_ends_the_session_and_reads_nothing_outside_the_buffer() {
        const SESSION: u32 = 0x1020_3040;
        const PEER: u16 = 3;
        const MAX_MSG: usize = 128;

        let fabric = Fabric::new(7);
        let mut sender = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let s_slot = sender.add_slot(SMALL).unwrap();
        let r_slot = receiver.add_slot(SMALL).unwrap();
        let sp = sender.create_pair(s_slot).unwrap();
        let rp = receiver.create_pair(r_slot).unwrap();
        connect_pair(&sender, s_slot, sp.qp_num, &receiver, r_slot, rp.qp_num);
        assert_eq!(receiver.post_receives(r_slot), Ok(4));

        // 1. byte_len above FRAGMENT: Owner refuses to lend the buffer and frees it.
        fabric.push_transform(sp.qp_num, Transform::LyingByteLen(FRAGMENT + 1));
        let mut writer = Writer::new(SESSION, Lane::Protocol, false);
        let mut scratch = [0u8; 64];
        let w = writer.write_credit_only(&mut scratch, 1, None).unwrap();
        sender
            .post_small(s_slot, &scratch[..w.len as usize], Some(w.immediate))
            .unwrap();
        let (comp, outcome) = receiver.poll().unwrap().expect("completion arrived");
        assert!(comp.is_success());
        assert_eq!(comp.byte_len(), FRAGMENT + 1);
        assert!(matches!(outcome, Outcome::Stale));
        drop(outcome);
        assert_eq!(receiver.stats().stale_completions, 1);
        assert_eq!(receiver.post_receives(r_slot), Ok(1));

        // Direct reader check on byte_len > FRAGMENT also ends the session.
        let mut r0 = Reader::new(SESSION, Lane::Protocol, false, PEER, MAX_MSG);
        let oversized = vec![0u8; FRAGMENT as usize + 1];
        assert_eq!(
            r0.read(&oversized, Some(w.immediate), None),
            Err(FrameError::FragmentTooLong {
                len: FRAGMENT as usize + 1,
                max: FRAGMENT as usize,
            })
        );
        assert!(r0.is_ended());

        // 2. Header payload_len exceeding byte_len - overhead (with valid buffer bounds).
        let imm_data = Immediate::new(Kind::Data, 4).pack();
        let bad_hdr = Header {
            version: VERSION,
            kind: Kind::Data.as_u8(),
            lane: Lane::Protocol.as_u8(),
            flags: 0,
            session_low: SESSION,
            send_number: 0,
            first_message: 0,
            payload_len: 100,
            crc: 0,
        }
        .encode();
        assert!(fabric.inject_receive(
            rp.qp_num,
            &bad_hdr,
            ReceiveSpec {
                immediate: Some(imm_data),
                ..ReceiveSpec::default()
            }
        ));
        let mut r1 = Reader::new(SESSION, Lane::Protocol, false, PEER, MAX_MSG);
        {
            let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
                panic!("expected Filled");
            };
            assert_eq!(loan.bytes().len(), 32);
            assert_eq!(
                r1.read(loan.bytes(), loan.immediate(), None),
                Err(FrameError::PayloadTooLong {
                    payload_len: 100,
                    available: 0,
                })
            );
            assert!(r1.is_ended());
            assert_eq!(r1.credits(), 0);
            loan.repost().unwrap();
        }

        // 3. Message length above max_message.
        let mut w_big = Writer::new(SESSION, Lane::Protocol, false);
        let too_big = ((MAX_MSG + 1) as u32).to_le_bytes();
        let wb = w_big
            .write_fragment(Kind::Data, 0, &too_big, 5, &mut scratch, None)
            .unwrap();
        assert!(fabric.inject_receive(
            rp.qp_num,
            &scratch[..wb.len as usize],
            ReceiveSpec {
                immediate: Some(wb.immediate),
                ..ReceiveSpec::default()
            }
        ));
        let mut r2 = Reader::new(SESSION, Lane::Protocol, false, PEER, MAX_MSG);
        {
            let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
                panic!("expected Filled");
            };
            assert_eq!(
                r2.read(loan.bytes(), loan.immediate(), None),
                Err(FrameError::MessageTooLarge {
                    len: (MAX_MSG + 1) as u32,
                    max: MAX_MSG,
                })
            );
            assert!(r2.is_ended());
            assert_eq!(r2.credits(), 0);
            loan.repost().unwrap();
        }

        // 4. Message length of 0.
        let mut w_zero = Writer::new(SESSION, Lane::Protocol, false);
        let zero = 0u32.to_le_bytes();
        let wz = w_zero
            .write_fragment(Kind::Data, 0, &zero, 6, &mut scratch, None)
            .unwrap();
        assert!(fabric.inject_receive(
            rp.qp_num,
            &scratch[..wz.len as usize],
            ReceiveSpec {
                immediate: Some(wz.immediate),
                ..ReceiveSpec::default()
            }
        ));
        let mut r3 = Reader::new(SESSION, Lane::Protocol, false, PEER, MAX_MSG);
        {
            let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
                panic!("expected Filled");
            };
            assert_eq!(
                r3.read(loan.bytes(), loan.immediate(), None),
                Err(FrameError::ZeroMessageLength)
            );
            assert!(r3.is_ended());
            assert_eq!(r3.credits(), 0);
            loan.repost().unwrap();
        }
    }

    #[test]
    fn a_peer_that_keeps_sending_while_a_buffer_is_read_never_changes_it() {
        let fabric = Fabric::new(11);
        let mut sender = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let s_slot = sender.add_slot(SMALL).unwrap();
        let r_slot = receiver.add_slot(SMALL).unwrap();
        let sp = sender.create_pair(s_slot).unwrap();
        let rp = receiver.create_pair(r_slot).unwrap();
        connect_pair(&sender, s_slot, sp.qp_num, &receiver, r_slot, rp.qp_num);
        assert_eq!(receiver.post_receives(r_slot), Ok(4));

        let first_payload = [0xA5u8; 48];
        sender
            .post_small(s_slot, &first_payload, Some(0x10))
            .unwrap();

        // Hold the loan on the first completed buffer while the peer floods all
        // remaining posted receive buffers AND sends past its credits.
        let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled loan");
        };
        let snapshot = loan.bytes().to_vec();
        assert_eq!(snapshot, first_payload);

        // Peer sends 6 more fragments (only 3 receive buffers remain posted; 3 wait via RNR).
        for i in 1u8..=6 {
            let flood = [i.wrapping_mul(0x11); 48];
            sender
                .post_small(s_slot, &flood, Some(u32::from(i)))
                .unwrap();
        }
        // Extra raw inbound burst directly past credits too.
        fabric.queue_inbound(
            rp.qp_num,
            vec![0xFF; 64],
            ReceiveSpec {
                immediate: Some(99),
                ..ReceiveSpec::default()
            },
        );

        // The loaned buffer's bytes are completely unchanged while the loan lives.
        assert_eq!(loan.bytes(), snapshot.as_slice());
        let (_recv_left, send_waiting) = fabric.qp_held(sp.qp_num);
        assert_eq!(send_waiting, 3);

        // Only after reposting does a waiting SEND move into that buffer.
        assert_eq!(loan.repost(), Ok(true));
        let mut received = Vec::new();
        for _ in 0..7 {
            let (_, Outcome::Filled(next)) = receiver.poll().unwrap().unwrap() else {
                panic!("expected next Filled");
            };
            received.push(next.immediate().unwrap());
            assert_eq!(next.repost(), Ok(true));
        }
        assert_eq!(received.len(), 7);
    }

    #[test]
    fn a_stale_completion_is_dropped_and_never_lent() {
        let fabric = Fabric::new(22);
        fabric.with_faults(|f| f.keep_destroyed_completions = true);
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();

        let p1 = owner.create_pair(slot).unwrap();
        assert_eq!(owner.post_receives(slot), Ok(4));
        // Close and drain past the bound without polling flushes so the stand-in
        // saves the destroyed pair's completions aside.
        fabric.with_faults(|f| f.lose_flushes = true);
        owner.close(slot);
        let handed = Instant::now();
        owner.hand_over(slot, p1.generation, handed).unwrap();
        let drained = owner.drain(handed + BOUND);
        assert_eq!(drained.destroyed, 1);

        // Empty poll releases CQ room record (as mlx5 does) so generation 2 can take the slot.
        assert!(owner.poll().unwrap().is_none());
        fabric.with_faults(|f| f.lose_flushes = false);
        let p2 = owner.create_pair(slot).unwrap();
        assert_eq!(p2.generation, 2);
        assert_eq!(owner.post_receives(slot), Ok(4));

        // Release the destroyed pair's held completions after generation 2 took its buffers.
        let released = fabric.release_stale_completions();
        assert!(released >= 4);

        // Also inject a synthetic completion claiming generation 2's wr_id on generation 1's qp_num.
        fabric.inject_completion(
            owner.cq(),
            CompletionSpec {
                wr_id: WorkId {
                    generation: p2.generation,
                    slot,
                    buffer: 0,
                }
                .pack(),
                status: IBV_WC_SUCCESS,
                qp_num: p1.qp_num,
                receive: true,
                byte_len: 32,
                immediate: Some(0),
            },
        );

        let (filled, freed, markers, stale) = drain_all_completions(&mut owner);
        assert_eq!(filled, 0);
        assert_eq!(freed, 0);
        assert_eq!(markers, 0);
        assert_eq!(stale, released + 1);
        assert_eq!(owner.stats().stale_completions, (released + 1) as u64);
        // Every receive buffer of generation 2 remains Posted to generation 2.
        for buf in 0..SMALL.recv {
            assert_eq!(owner.state(slot, buf), State::Posted(p2));
        }
    }

    #[test]
    fn a_new_session_at_once_after_a_clean_down_reuses_only_free_buffers() {
        let fabric = Fabric::new(34);
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();
        let p1 = owner.create_pair(slot).unwrap();
        assert_eq!(owner.post_receives(slot), Ok(4));
        assert!(fabric.inject_receive(p1.qp_num, &[0u8; 32], ReceiveSpec::default()));
        // Poll and drop buffer 0's loan -> buffer 0 is Free, buffers 1..4 are Posted(p1).
        let (_, Outcome::Filled(loan)) = owner.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        drop(loan);
        assert_eq!(owner.state(slot, 0), State::Free);

        // Close p1 with flushes held back, hand it over, and start p2 immediately in the same slot.
        fabric.with_faults(|f| f.hold_flushes = true);
        owner.close(slot);
        let handed = Instant::now();
        owner.hand_over(slot, p1.generation, handed).unwrap();

        let p2 = owner.create_pair(slot).unwrap();
        assert_eq!(p2.generation, 2);
        // Only the 1 Free buffer (buffer 0) is posted to p2; buffers 1..4 stay Posted(p1).
        assert_eq!(owner.post_receives(slot), Ok(1));
        assert_eq!(owner.state(slot, 0), State::Posted(p2));
        for buf in 1..SMALL.recv {
            assert_eq!(owner.state(slot, buf), State::Posted(p1));
        }

        // Now release p1's flushes cleanly and drain p1; buffers 1..4 become Free and join p2.
        fabric.with_faults(|f| f.hold_flushes = false);
        assert!(fabric.release_flushes(p1.qp_num) >= 5);
        let (filled, freed, markers, stale) = drain_all_completions(&mut owner);
        assert_eq!((filled, freed, markers, stale), (0, 3, 2, 0));
        assert_eq!(owner.drain(handed).destroyed, 1);
        assert_eq!(owner.post_receives(slot), Ok(3));
        for buf in 0..SMALL.recv {
            assert_eq!(owner.state(slot, buf), State::Posted(p2));
        }
    }

    #[test]
    fn a_drain_that_never_completes_ends_within_a_second() {
        // Virtual clock check: drain waits strictly for hand_over + BOUND (1 s).
        {
            let fabric = Fabric::new(44);
            fabric.with_faults(|f| f.lose_flushes = true);
            let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
            let slot = owner.add_slot(SMALL).unwrap();
            let pair = owner.create_pair(slot).unwrap();
            assert_eq!(owner.post_receives(slot), Ok(4));
            owner.close(slot);
            let handed = Instant::now();
            owner.hand_over(slot, pair.generation, handed).unwrap();
            assert_eq!(drain_all_completions(&mut owner), (0, 0, 0, 0));

            let bound = handed + BOUND;
            let waiting = Drained {
                destroyed: 0,
                waiting: 1,
                next: Some(bound),
            };
            assert_eq!(owner.drain(handed), waiting);
            assert_eq!(owner.drain(bound - Duration::from_nanos(1)), waiting);
            let done = owner.drain(bound);
            assert_eq!(done.destroyed, 1);
            assert_eq!(done.waiting, 0);
            assert_eq!(owner.stats().past_bound_recv, 4);
            for buf in 0..SMALL.recv {
                assert_eq!(owner.state(slot, buf), State::Free);
            }
        }

        // Owner::stop ends at the 1 s bound when flushes never arrive.
        {
            let fabric = Fabric::new(45);
            fabric.with_faults(|f| f.lose_flushes = true);
            let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
            let slot = owner.add_slot(SMALL).unwrap();
            let _pair = owner.create_pair(slot).unwrap();
            assert_eq!(owner.post_receives(slot), Ok(4));
            let started = Instant::now();
            let stats = owner.stop();
            let took = started.elapsed();
            assert!(took >= BOUND, "stopped before bound: {took:?}");
            assert!(took < 5 * BOUND, "waited far past bound: {took:?}");
            assert_eq!(stats.past_bound_recv, 4);
            assert_eq!(fabric.mapped_regions(), 0);
        }
    }

    #[test]
    fn teardown_runs_in_one_order() {
        let fabric = Fabric::new(55);
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();
        let pair = owner.create_pair(slot).unwrap();
        assert_eq!(owner.post_receives(slot), Ok(4));
        let stats = owner.stop();
        assert_eq!(stats.held_out, 0);
        assert_eq!(stats.destroy_failed, 0);
        assert_eq!(stats.dereg_failed, 0);
        assert_eq!(fabric.mapped_regions(), 0);

        assert_eq!(
            fabric.events(),
            vec![
                Event::DestroyQp(pair.qp_num),
                Event::DestroyCq(1),
                Event::DestroyChannel(1),
                Event::Deregister(1),
                Event::Deregister(2),
                Event::DeallocPd(1),
                Event::Close("sim0".to_owned()),
            ]
        );
    }

    #[test]
    fn unmap_before_deregistration_is_refused() {
        // 1. Deregistering while a QP still exists on the PD is refused (`InUse`) and stays mapped.
        let fabric = Fabric::new(56);
        let v = fabric.stand_in();
        let ctx = v.open("sim0").unwrap();
        let pd = v.alloc_pd(&ctx).unwrap();
        let ch = v.create_channel(&ctx).unwrap();
        let cq = v.create_cq(&ctx, &ch, 16).unwrap();
        let qp = v
            .create_qp(
                &pd,
                &cq,
                Depths {
                    send: 4,
                    recv: 4,
                    inline: 64,
                },
            )
            .unwrap();
        let mem = v.memory(FRAGMENT as usize).unwrap();
        let Ok(reg) = v.register(&pd, mem, Access::LocalWrite) else {
            panic!("register failed");
        };
        assert_eq!(fabric.mapped_regions(), 1);
        assert_eq!(v.deregister(reg).err(), Some(Kept::InUse));
        assert_eq!(fabric.mapped_regions(), 1);
        assert!(
            fabric
                .events()
                .contains(&Event::RefusedInUse("ibv_dereg_mr"))
        );
        v.destroy_qp(qp).unwrap();
        v.destroy_cq(cq).unwrap();
        v.destroy_channel(ch).unwrap();
        // PD still cannot be deallocated because the kept region remains registered.
        assert_eq!(v.dealloc_pd(pd), Err(Kept::InUse));
        assert_eq!(v.close(ctx), Err(Kept::InUse));

        // 2. Dropping a Region directly without calling deregister panics.
        let fabric2 = Fabric::new(57);
        let v2 = fabric2.stand_in();
        let ctx2 = v2.open("sim0").unwrap();
        let pd2 = v2.alloc_pd(&ctx2).unwrap();
        let mem2 = v2.memory(FRAGMENT as usize).unwrap();
        let Ok(reg2) = v2.register(&pd2, mem2, Access::LocalWrite) else {
            panic!("register failed");
        };
        let panicked = panic::catch_unwind(AssertUnwindSafe(move || drop(reg2))).is_err();
        assert!(panicked);
        assert!(fabric2.events().contains(&Event::UnmapBeforeDeregister(1)));

        // 3. Failed deregistration via Owner keeps mapping alive and counts `dereg_failed`.
        let fabric3 = Fabric::new(58);
        fabric3.with_faults(|f| f.dereg_fails = true);
        let mut owner = Owner::open(fabric3.stand_in(), "sim0", 1).unwrap();
        let _slot = owner.add_slot(SMALL).unwrap();
        let stats = owner.stop();
        assert_eq!(stats.dereg_failed, 2);
        assert_eq!(fabric3.mapped_regions(), 2);
    }

    #[test]
    fn send_buffers_are_freed_only_by_their_own_generation() {
        let fabric = Fabric::new(66);
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();

        // Generation 1 posts a send buffer (index 4 = SMALL.recv), held unconnected.
        let p1 = owner.create_pair(slot).unwrap();
        let mut w1 = owner.writer(slot).unwrap();
        w1.bytes_mut()[..32].fill(0x11);
        w1.post(32, Some(1)).unwrap();
        assert_eq!(owner.state(slot, SMALL.recv), State::Posted(p1));

        // Close & drain generation 1 past the bound with stale completions kept.
        fabric.with_faults(|f| {
            f.lose_flushes = true;
            f.keep_destroyed_completions = true;
        });
        owner.close(slot);
        let handed = Instant::now();
        owner.hand_over(slot, p1.generation, handed).unwrap();
        assert_eq!(owner.drain(handed + BOUND).destroyed, 1);
        assert_eq!(owner.state(slot, SMALL.recv), State::Free);
        assert!(owner.poll().unwrap().is_none());

        // Generation 2 posts the same send buffer index.
        fabric.with_faults(|f| f.lose_flushes = false);
        let p2 = owner.create_pair(slot).unwrap();
        let mut w2 = owner.writer(slot).unwrap();
        w2.bytes_mut()[..32].fill(0x22);
        w2.post(32, Some(2)).unwrap();
        assert_eq!(owner.state(slot, SMALL.recv), State::Posted(p2));

        // Release generation 1's late send flush AND inject a success completion naming gen 1
        // and another naming gen 2 with gen 1's qp_num. None may free gen 2's send buffer.
        let _ = fabric.release_stale_completions();
        fabric.inject_completion(
            owner.cq(),
            CompletionSpec {
                wr_id: WorkId {
                    generation: p1.generation,
                    slot,
                    buffer: SMALL.recv,
                }
                .pack(),
                status: IBV_WC_SUCCESS,
                qp_num: p1.qp_num,
                receive: false,
                byte_len: 0,
                immediate: None,
            },
        );
        fabric.inject_completion(
            owner.cq(),
            CompletionSpec {
                wr_id: WorkId {
                    generation: p2.generation,
                    slot,
                    buffer: SMALL.recv,
                }
                .pack(),
                status: IBV_WC_SUCCESS,
                qp_num: p1.qp_num,
                receive: false,
                byte_len: 0,
                immediate: None,
            },
        );
        let (_, freed, _, stale) = drain_all_completions(&mut owner);
        assert_eq!(freed, 0);
        assert!(stale >= 2);
        assert_eq!(owner.state(slot, SMALL.recv), State::Posted(p2));

        // Only a completion matching generation 2 AND p2.qp_num frees the send buffer.
        fabric.inject_completion(
            owner.cq(),
            CompletionSpec {
                wr_id: WorkId {
                    generation: p2.generation,
                    slot,
                    buffer: SMALL.recv,
                }
                .pack(),
                status: IBV_WC_SUCCESS,
                qp_num: p2.qp_num,
                receive: false,
                byte_len: 0,
                immediate: None,
            },
        );
        let (_, freed, _, _) = drain_all_completions(&mut owner);
        assert_eq!(freed, 1);
        assert_eq!(owner.state(slot, SMALL.recv), State::Free);
    }

    #[test]
    fn a_marker_ahead_of_a_flush_takes_the_bound_path() {
        let fabric = Fabric::new(77);
        fabric.with_faults(|f| f.marker_ahead_of_flush = true);
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();
        let pair = owner.create_pair(slot).unwrap();
        assert_eq!(owner.post_receives(slot), Ok(4));

        owner.close(slot);
        let handed = Instant::now();
        owner.hand_over(slot, pair.generation, handed).unwrap();

        // Both markers arrive ahead of the 4 data receive flushes.
        let mut markers = 0;
        while markers < 2 {
            let (_, outcome) = owner.poll().unwrap().expect("marker completion");
            assert!(matches!(outcome, Outcome::Marker));
            markers += 1;
        }
        // Draining now destroys the pair and counts all 4 still-posted receives as past bound.
        let drained = owner.drain(handed);
        assert_eq!(drained.destroyed, 1);
        assert_eq!(owner.stats().past_bound_recv, 4);
        for buf in 0..SMALL.recv {
            assert_eq!(owner.state(slot, buf), State::Free);
        }
        // The 4 delayed data flushes that follow are dropped as stale.
        let (_, freed, _, stale) = drain_all_completions(&mut owner);
        assert_eq!(freed, 0);
        assert_eq!(stale, 4);
    }

    #[test]
    fn exact_depths_and_post_after_marker_or_destroy_panics() {
        let fabric = Fabric::new(88);
        let v = fabric.stand_in();
        let ctx = v.open("sim0").unwrap();
        let pd = v.alloc_pd(&ctx).unwrap();
        let ch = v.create_channel(&ctx).unwrap();
        let cq = v.create_cq(&ctx, &ch, 32).unwrap();
        let depths = Depths {
            send: 2,
            recv: 2,
            inline: 32,
        };
        let qp = v.create_qp(&pd, &cq, depths).unwrap();
        assert_eq!(v.query_qp(&qp).unwrap().granted, depths);

        let mem = v.memory(3 * FRAGMENT as usize).unwrap();
        let Ok(reg) = v.register(&pd, mem, Access::LocalWrite) else {
            panic!("register failed");
        };
        let r0 = RecvRequest::buffer(1, &reg, 0, FRAGMENT);
        let r1 = RecvRequest::buffer(2, &reg, FRAGMENT as usize, FRAGMENT);
        let r2 = RecvRequest::buffer(3, &reg, 2 * FRAGMENT as usize, FRAGMENT);
        let err = v.post_recv(&qp, &[r0, r1, r2]).unwrap_err();
        assert_eq!(err.posted, 2);
        assert_eq!(err.failed.errno(), libc::ENOMEM);

        // SEND exact depth enforcement.
        let s0 = SendRequest::inline(10, b"a", None, true);
        let s1 = SendRequest::inline(11, b"b", None, true);
        let s2 = SendRequest::inline(12, b"c", None, true);
        let serr = v.post_send(&qp, &[s0, s1, s2]).unwrap_err();
        assert_eq!(serr.posted, 2);
        assert_eq!(serr.failed.errno(), libc::ENOMEM);

        // Flush them and test panics after markers.
        v.modify(&qp, &Change::Error).unwrap();
        let mut buf = [Completion::EMPTY; 8];
        assert_eq!(v.poll(&cq, &mut buf).unwrap(), 4);

        v.post_recv(&qp, &[RecvRequest::marker(99)]).unwrap();
        assert!(
            panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = v.post_recv(&qp, &[r0]);
            }))
            .is_err()
        );

        v.post_send(&qp, &[SendRequest::marker(100)]).unwrap();
        assert!(
            panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = v.post_send(&qp, &[SendRequest::inline(101, b"x", None, true)]);
            }))
            .is_err()
        );

        let ghost = Qp {
            qp_num: qp.qp_num,
            pd_id: qp.pd_id,
            cq_id: qp.cq_id,
        };
        v.destroy_qp(qp).unwrap();
        assert!(
            panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = v.post_recv(&ghost, &[r0]);
            }))
            .is_err()
        );
        assert!(
            panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = v.post_send(&ghost, &[SendRequest::inline(102, b"y", None, true)]);
            }))
            .is_err()
        );
        v.destroy_cq(cq).unwrap();
        v.destroy_channel(ch).unwrap();
        let _mem = v.deregister(reg).unwrap();
        v.dealloc_pd(pd).unwrap();
        v.close(ctx).unwrap();
    }

    #[test]
    fn interleaved_completions_preserve_rc_order_per_pair() {
        let fabric = Fabric::new(99);
        fabric.with_faults(|f| f.interleave_pairs = true);
        let mut sender = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let s_proto = sender.add_slot(SMALL).unwrap();
        let s_bulk = sender.add_slot(SMALL).unwrap();
        let r_proto = receiver.add_slot(SMALL).unwrap();
        let r_bulk = receiver.add_slot(SMALL).unwrap();
        let sp0 = sender.create_pair(s_proto).unwrap();
        let sp1 = sender.create_pair(s_bulk).unwrap();
        let rp0 = receiver.create_pair(r_proto).unwrap();
        let rp1 = receiver.create_pair(r_bulk).unwrap();
        connect_pair(&sender, s_proto, sp0.qp_num, &receiver, r_proto, rp0.qp_num);
        connect_pair(&sender, s_bulk, sp1.qp_num, &receiver, r_bulk, rp1.qp_num);
        receiver.post_receives(r_proto).unwrap();
        receiver.post_receives(r_bulk).unwrap();

        for i in 0u32..4 {
            sender
                .post_small(s_bulk, &[0xB0; 16], Some(100 + i))
                .unwrap();
            sender.post_small(s_proto, &[0xA0; 16], Some(i)).unwrap();
        }
        let mut proto_seq = Vec::new();
        let mut bulk_seq = Vec::new();
        while let Some((_, Outcome::Filled(loan))) = receiver.poll().unwrap() {
            let imm = loan.immediate().unwrap();
            if loan.posting().slot == r_proto {
                proto_seq.push(imm);
            } else {
                bulk_seq.push(imm);
            }
        }
        assert_eq!(proto_seq, vec![0, 1, 2, 3]);
        assert_eq!(bulk_seq, vec![100, 101, 102, 103]);

        // Priority QP delivers protocol ahead of bulk even when bulk was posted first.
        receiver.post_receives(r_proto).unwrap();
        receiver.post_receives(r_bulk).unwrap();
        fabric.with_faults(|f| f.interleave_pairs = false);
        fabric.set_priority_qp(receiver.cq(), Some(rp0.qp_num));
        sender.post_small(s_bulk, &[1; 16], Some(200)).unwrap();
        sender.post_small(s_proto, &[2; 16], Some(201)).unwrap();
        let (_, Outcome::Filled(first)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        assert_eq!(first.immediate(), Some(201));
    }

    #[test]
    fn wire_faults_and_short_sends_across_stand_in() {
        let fabric = Fabric::new(101);
        fabric.set_record_sends(true);
        let mut sender = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let s_slot = sender.add_slot(SMALL).unwrap();
        let r_slot = receiver.add_slot(SMALL).unwrap();
        let sp = sender.create_pair(s_slot).unwrap();
        let rp = receiver.create_pair(r_slot).unwrap();
        connect_pair(&sender, s_slot, sp.qp_num, &receiver, r_slot, rp.qp_num);
        receiver.post_receives(r_slot).unwrap();

        // Short SENDs of 0..=47 bytes under each of the 4 kinds fail on sealed reader.
        for len in 0..=47usize {
            let kind = Kind::ALL[len % 4];
            let imm = Immediate::new(kind, len as u32).pack();
            let payload = vec![0x5a; len];
            sender.post_small(s_slot, &payload, Some(imm)).unwrap();
            let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
                panic!("expected Filled");
            };
            let mut r = Reader::new(1, Lane::Protocol, true, 0, 1024);
            let mut seal = RecordingSeal::with_default_epoch(7);
            assert_eq!(
                r.read(loan.bytes(), loan.immediate(), Some(&mut seal)),
                Err(FrameError::TooShort { len, min: 48 })
            );
            loan.repost().unwrap();
            let _ = drain_all_completions(&mut sender);
        }

        // Tampered credit count in flight fails Seal::open.
        let mut w = Writer::new(9, Lane::Protocol, true);
        let mut ss = RecordingSeal::with_default_epoch(42);
        let mut rs = RecordingSeal::with_default_epoch(42);
        let mut buf = [0u8; 64];
        let wr = w.write_credit_only(&mut buf, 10, Some(&mut ss)).unwrap();
        fabric.push_transform(sp.qp_num, Transform::SetCredits(11));
        sender
            .post_small(s_slot, &buf[..wr.len as usize], Some(wr.immediate))
            .unwrap();
        let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        let mut r = Reader::new(9, Lane::Protocol, true, 0, 1024);
        assert_eq!(
            r.read(loan.bytes(), loan.immediate(), Some(&mut rs)),
            Err(FrameError::SealRefused)
        );
        loan.repost().unwrap();

        // Flipped sealed flag with recomputed CRC fails a sealed session with SealedFlagMismatch.
        let mut w2 = Writer::new(9, Lane::Protocol, true);
        let mut ss2 = RecordingSeal::with_default_epoch(42);
        let mut rs2 = RecordingSeal::with_default_epoch(42);
        let wr2 = w2.write_credit_only(&mut buf, 1, Some(&mut ss2)).unwrap();
        fabric.push_transform(
            sp.qp_num,
            Transform::FlipSealedFlag {
                recompute_crc: true,
            },
        );
        sender
            .post_small(s_slot, &buf[..wr2.len as usize], Some(wr2.immediate))
            .unwrap();
        let (_, Outcome::Filled(loan2)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        let mut r2 = Reader::new(9, Lane::Protocol, true, 0, 1024);
        assert_eq!(
            r2.read(loan2.bytes(), loan2.immediate(), Some(&mut rs2)),
            Err(FrameError::SealedFlagMismatch {
                session_sealed: true,
                fragment_sealed: false,
            })
        );
        loan2.repost().unwrap();

        // Failed post via stand-in closes writer so its SEND number is never reused.
        fabric.with_faults(|f| f.send_fails_at = Some(0));
        let mut w3 = Writer::new(9, Lane::Control, true);
        let mut ss3 = RecordingSeal::new(7, 64);
        let wr3 = w3.write_credit_only(&mut buf, 1, Some(&mut ss3)).unwrap();
        let res = w3.record_post(sender.post_small(
            s_slot,
            &buf[..wr3.len as usize],
            Some(wr3.immediate),
        ));
        assert!(res.is_err());
        assert!(w3.is_closed());
        assert_eq!(ss3.sealed_pairs(), &[(0, 0)]);
        assert!(!fabric.recorded_sends().is_empty());
    }

    #[test]
    fn device_catalog_memlock_async_events_and_miri_safe_bad_contexts() {
        // Empty catalog.
        let empty = Fabric::with_devices(0, Vec::new());
        assert!(empty.stand_in().device_names().unwrap().is_empty());
        assert!(empty.stand_in().open("missing").is_err());

        // Unavailable library.
        let unavail = Fabric::unavailable(Unavailable::NoLibrary("missing".to_owned()));
        assert!(matches!(
            unavail.stand_in().device_names(),
            Err(Refused::Unavailable(Unavailable::NoLibrary(_)))
        ));

        // Software + hardware + GIDs + memlock limit + async event + error_at_request + stall.
        let mut sw = DeviceSpec::software("rxe7");
        sw.ports[0].gids.push(Gid {
            index: 0,
            raw: [0xfe; 16],
            kind: GidKind::RoceV2,
            ifindex: Some(7),
        });
        let mut hw = DeviceSpec::hardware("mlx7");
        hw.ports.push(PortSpec::down(LinkLayer::Ethernet));
        let fabric = Fabric::with_devices(5, vec![sw, hw]);
        fabric.set_memlock_limit_kib(Some(1024));
        assert!(check_memlock(2, fabric.memlock_limit_kib()).is_err());

        let v = fabric.stand_in();
        assert_eq!(v.device_names().unwrap(), vec!["rxe7", "mlx7"]);
        let sw_ctx = v.open("rxe7").unwrap();
        assert_eq!(
            v.query_device(&sw_ctx).unwrap().vendor_id,
            SOFTWARE_VENDOR_ID
        );
        assert_eq!(v.gids(&sw_ctx, 1).unwrap().len(), 1);
        let ev = AsyncEvent {
            kind: IBV_EVENT_QP_FATAL,
            about: About::QueuePair(1),
        };
        fabric.inject_async_event(&sw_ctx, ev);
        assert_eq!(v.take_async_event(&sw_ctx).unwrap(), Some(ev));
        assert_eq!(v.take_async_event(&sw_ctx).unwrap(), None);
        v.close(sw_ctx).unwrap();

        let hw_ctx = v.open("mlx7").unwrap();
        assert!(v.query_port(&hw_ctx, 1).unwrap().active());
        assert!(!v.query_port(&hw_ctx, 2).unwrap().active());
        v.close(hw_ctx).unwrap();

        // Miri-safe bad contexts (rejected before `fcntl`).
        for bad in [BadContext::WrongDevice, BadContext::ClosedAsyncFd] {
            let mut spec = DeviceSpec::hardware("bad0");
            spec.bad_context = Some(bad);
            let f = Fabric::with_devices(0, vec![spec]);
            assert!(matches!(
                f.stand_in().open("bad0"),
                Err(Refused::Unavailable(Unavailable::LayoutCheck(_)))
            ));
            // Subsequent open stays unavailable.
            assert!(matches!(
                f.stand_in().device_names(),
                Err(Refused::Unavailable(Unavailable::LayoutCheck(_)))
            ));
        }

        // Valid end-to-end message round-trip with recording seal.
        let mut sender = Owner::open(fabric.stand_in(), "mlx7", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "mlx7", 1).unwrap();
        let s_slot = sender.add_slot(SMALL).unwrap();
        let r_slot = receiver.add_slot(SMALL).unwrap();
        let sp = sender.create_pair(s_slot).unwrap();
        let rp = receiver.create_pair(r_slot).unwrap();
        connect_pair(&sender, s_slot, sp.qp_num, &receiver, r_slot, rp.qp_num);
        receiver.post_receives(r_slot).unwrap();
        let msg = make_message(4, 28, 0x33);
        let mut w = Writer::new(0x99, Lane::Protocol, true);
        let mut r = Reader::new(0x99, Lane::Protocol, true, 4, 1024);
        let mut ss = RecordingSeal::with_default_epoch(123);
        let mut rs = RecordingSeal::with_default_epoch(123);
        let mut c = Cursor::default();
        let mut wr_buf = sender.writer(s_slot).unwrap();
        let written = w
            .write_data(
                core::slice::from_ref(&msg),
                &mut c,
                wr_buf.bytes_mut(),
                2,
                Some(&mut ss),
            )
            .unwrap();
        wr_buf.post(written.len, Some(written.immediate)).unwrap();

        // CQ arming & event acknowledgement.
        receiver.verbs().arm(receiver.cq()).unwrap();
        assert!(!receiver.verbs().take_cq_event(receiver.cq()).unwrap());
        let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        let parsed = r
            .read(loan.bytes(), loan.immediate(), Some(&mut rs))
            .unwrap();
        assert_eq!(
            parsed,
            Parsed::Data {
                send_number: 0,
                first_message: 0,
                credits: 2,
                messages: vec![msg],
            }
        );
        loan.repost().unwrap();
        // Stall & error_at_request fault checks.
        assert_eq!(fabric.cq_capacity(receiver.cq()), 372);
        fabric.with_faults(|f| f.error_at_request = Some((sp.qp_num, 2)));
        sender.post_small(s_slot, &[0u8; 8], None).unwrap();
        assert_eq!(
            sender
                .verbs()
                .query_qp(sender.open_qp(s_slot).unwrap())
                .unwrap()
                .state,
            IBV_QPS_ERR
        );
    }

    #[test]
    fn stall_silent_peer_error_completions_and_drain_failures_are_modeled() {
        // Stall, silent peer, wire corruption, overwrite, truncate, recv/send error completions.
        let fabric = Fabric::new(121);
        let mut sender = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let mut receiver = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let s_slot = sender.add_slot(SMALL).unwrap();
        let r_slot = receiver.add_slot(SMALL).unwrap();
        let sp = sender.create_pair(s_slot).unwrap();
        let rp = receiver.create_pair(r_slot).unwrap();
        connect_pair(&sender, s_slot, sp.qp_num, &receiver, r_slot, rp.qp_num);
        receiver.post_receives(r_slot).unwrap();

        // Peer never answers: SEND stays queued until cleared.
        fabric.set_peer_never_answers(sp.qp_num, true);
        sender.post_small(s_slot, &[1, 2, 3, 4], Some(1)).unwrap();
        assert!(receiver.poll().unwrap().is_none());
        assert_eq!(fabric.qp_held(sp.qp_num).1, 1);

        // Global CQ stall hides completions even after peer resumes.
        fabric.with_faults(|f| f.stall_all = true);
        fabric.set_peer_never_answers(sp.qp_num, false);
        assert!(receiver.poll().unwrap().is_none());
        fabric.with_faults(|f| f.stall_all = false);
        let (_, Outcome::Filled(loan)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled after unstall");
        };
        assert_eq!(loan.bytes(), &[1, 2, 3, 4]);
        loan.repost().unwrap();
        let _ = drain_all_completions(&mut sender);

        // CorruptByte, Overwrite, Truncate, and RecvError transforms.
        fabric.push_transform(
            sp.qp_num,
            Transform::CorruptByte {
                offset: 1,
                xor: 0xFF,
            },
        );
        sender
            .post_small(s_slot, &[0x10, 0x20, 0x30], Some(2))
            .unwrap();
        let (_, Outcome::Filled(l)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        assert_eq!(l.bytes(), &[0x10, 0xDF, 0x30]);
        l.repost().unwrap();

        fabric.push_transform(
            sp.qp_num,
            Transform::Overwrite {
                offset: 0,
                bytes: vec![0xAA, 0xBB],
            },
        );
        sender.post_small(s_slot, &[0, 0, 0], Some(3)).unwrap();
        let (_, Outcome::Filled(l)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        assert_eq!(l.bytes(), &[0xAA, 0xBB, 0]);
        l.repost().unwrap();

        fabric.push_transform(sp.qp_num, Transform::Truncate(2));
        sender.post_small(s_slot, &[9, 8, 7, 6], Some(4)).unwrap();
        let (_, Outcome::Filled(l)) = receiver.poll().unwrap().unwrap() else {
            panic!("expected Filled");
        };
        assert_eq!(l.bytes(), &[9, 8]);
        l.repost().unwrap();

        fabric.push_transform(sp.qp_num, Transform::RecvError(WC_LOC_LEN_ERR));
        sender.post_small(s_slot, &[5, 5], Some(5)).unwrap();
        let (comp, outcome) = receiver.poll().unwrap().unwrap();
        assert_eq!(comp.status(), WC_LOC_LEN_ERR);
        assert!(matches!(outcome, Outcome::Freed(1)));
        drop(outcome);
        receiver.post_receives(r_slot).unwrap();
        let _ = drain_all_completions(&mut sender);

        // SendError moves sender to error state and emits error completion.
        fabric.push_transform(sp.qp_num, Transform::SendError(WC_RETRY_EXC_ERR));
        sender.post_small(s_slot, &[6, 6], Some(6)).unwrap();
        let (scomp, _) = sender.poll().unwrap().unwrap();
        assert_eq!(scomp.status(), WC_RETRY_EXC_ERR);

        // Fail receiver via fail_qp -> flushes posted receives.
        fabric.fail_qp(rp.qp_num);
        let (_, freed, _, _) = drain_all_completions(&mut receiver);
        assert!(freed >= 1);

        // Failed modify(Error) and failed marker posts take the bound path at once.
        let f2 = Fabric::new(122);
        f2.with_faults(|f| {
            f.error_fails = true;
            f.recv_marker_fails = true;
        });
        let mut o2 = Owner::open(f2.stand_in(), "sim0", 1).unwrap();
        let sl = o2.add_slot(SMALL).unwrap();
        let p = o2.create_pair(sl).unwrap();
        o2.post_receives(sl).unwrap();
        o2.close(sl);
        let now = Instant::now();
        o2.hand_over(sl, p.generation, now).unwrap();
        assert_eq!(o2.drain(now).destroyed, 1);
        assert_eq!(o2.stats().drain_failed, 1);
        assert_eq!(o2.stats().marker_post_failed, 1);
        assert_eq!(o2.stats().past_bound_recv, 4);

        // Failed destroy_qp keeps pair and marks slot dead.
        let f3 = Fabric::new(123);
        f3.with_faults(|f| f.destroy_fails = true);
        let mut o3 = Owner::open(f3.stand_in(), "sim0", 1).unwrap();
        let sl3 = o3.add_slot(SMALL).unwrap();
        let p3 = o3.create_pair(sl3).unwrap();
        o3.post_receives(sl3).unwrap();
        o3.close(sl3);
        o3.hand_over(sl3, p3.generation, now).unwrap();
        let _ = drain_all_completions(&mut o3);
        assert_eq!(o3.drain(now).destroyed, 1);
        assert_eq!(o3.stats().destroy_failed, 1);
        assert_eq!(o3.create_pair(sl3), Err(Refused::DeadSlot { slot: sl3 }));
        let _ = o3.stop();
    }

    #[test]
    fn bad_context_fields_past_fd_check_fail_open() {
        for bad in [
            BadContext::ZeroCompVectors,
            BadContext::TooManyCompVectors,
            BadContext::NullPollCq,
            BadContext::NullReqNotifyCq,
            BadContext::NullPostSend,
            BadContext::NullPostRecv,
        ] {
            let mut spec = DeviceSpec::hardware("bad0");
            spec.bad_context = Some(bad);
            let f = Fabric::with_devices(0, vec![spec]);
            assert!(matches!(
                f.stand_in().open("bad0"),
                Err(Refused::Unavailable(Unavailable::LayoutCheck(_)))
            ));
        }
    }

    #[test]
    fn dropping_an_unregistered_region_prevents_subsequent_writes() {
        let fabric = Fabric::new(201);
        fabric.with_faults(|f| f.strict_unmap = false);
        let v = fabric.stand_in();
        let ctx = v.open("sim0").unwrap();
        let pd = v.alloc_pd(&ctx).unwrap();
        let ch = v.create_channel(&ctx).unwrap();
        let cq = v.create_cq(&ctx, &ch, 16).unwrap();
        let qp = v
            .create_qp(
                &pd,
                &cq,
                Depths {
                    send: 2,
                    recv: 2,
                    inline: 64,
                },
            )
            .unwrap();
        let mem = v.memory(FRAGMENT as usize).unwrap();
        let Ok(reg) = v.register(&pd, mem, Access::LocalWrite) else {
            panic!("register failed");
        };
        let req = RecvRequest::buffer(1, &reg, 0, FRAGMENT);
        v.post_recv(&qp, &[req]).unwrap();
        assert_eq!(fabric.mapped_regions(), 1);

        // Drop the region without deregistering while a receive is still posted into it.
        drop(reg);
        assert_eq!(fabric.mapped_regions(), 0);
        assert!(fabric.events().contains(&Event::UnmapBeforeDeregister(1)));

        // Delivering into that receive must panic at verify_span before writing freed memory.
        let panicked = panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = fabric.inject_receive(v.qp_num(&qp), &[0xAB; 16], ReceiveSpec::default());
        }))
        .is_err();
        assert!(panicked);

        v.destroy_qp(qp).unwrap();
        v.destroy_cq(cq).unwrap();
        v.destroy_channel(ch).unwrap();
        v.dealloc_pd(pd).unwrap();
        v.close(ctx).unwrap();
    }

    #[test]
    fn zero_qp_num_does_not_underflow() {
        let fabric = Fabric::new(202);
        assert_eq!(
            fabric.stand_in().open("missing").err(),
            Some(Refused::Failed(Failed::new(
                "ibv_open_device",
                libc::ENODEV
            )))
        );
        assert!(!fabric.inject_receive(0, &[1, 2, 3], ReceiveSpec::default()));
        assert_eq!(fabric.front_recv_wr_id(0), None);
        assert_eq!(fabric.release_flushes(0), 0);
        fabric.fail_qp(0);

        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();
        let pair = owner.create_pair(slot).unwrap();
        owner
            .connect(
                slot,
                1,
                10,
                Peer {
                    qp_num: 0,
                    psn: 20,
                    mtu: MTU_1024,
                    route: Route::Lid(1),
                },
            )
            .unwrap();
        owner.post_small(slot, &[0x55; 16], Some(7)).unwrap();
        assert_eq!(fabric.qp_held(pair.qp_num).1, 1);
    }

    #[test]
    fn partial_post_recv_failure_advances_waiting_inbound_send() {
        let fabric = Fabric::new(203);
        let v = fabric.stand_in();
        let ctx = v.open("sim0").unwrap();
        let pd = v.alloc_pd(&ctx).unwrap();
        let ch = v.create_channel(&ctx).unwrap();
        let cq = v.create_cq(&ctx, &ch, 16).unwrap();
        let qp = v
            .create_qp(
                &pd,
                &cq,
                Depths {
                    send: 2,
                    recv: 4,
                    inline: 64,
                },
            )
            .unwrap();
        let qp_num = v.qp_num(&qp);
        let mem = v.memory(2 * FRAGMENT as usize).unwrap();
        let Ok(reg) = v.register(&pd, mem, Access::LocalWrite) else {
            panic!("register failed");
        };

        // Queue an inbound send before any receive is posted (waits in RNR).
        fabric.queue_inbound(
            qp_num,
            vec![0xCD; 24],
            ReceiveSpec {
                immediate: Some(42),
                ..ReceiveSpec::default()
            },
        );
        let mut out = [Completion::EMPTY; 4];
        assert_eq!(v.poll(&cq, &mut out).unwrap(), 0);

        // Fail at the second receive in a 2-request batch: the first still advances inbound.
        fabric.with_faults(|f| f.recv_fails_at = Some(1));
        let r0 = RecvRequest::buffer(10, &reg, 0, FRAGMENT);
        let r1 = RecvRequest::buffer(11, &reg, FRAGMENT as usize, FRAGMENT);
        let err = v.post_recv(&qp, &[r0, r1]).unwrap_err();
        assert_eq!(err.posted, 1);
        assert_eq!(v.poll(&cq, &mut out).unwrap(), 1);
        assert_eq!(out[0].wr_id(), 10);
        assert_eq!(out[0].byte_len(), 24);
        assert_eq!(out[0].immediate(), Some(42));

        v.destroy_qp(qp).unwrap();
        v.destroy_cq(cq).unwrap();
        v.destroy_channel(ch).unwrap();
        let _mem = v.deregister(reg).unwrap();
        v.dealloc_pd(pd).unwrap();
        v.close(ctx).unwrap();
    }

    #[test]
    fn held_flushes_keep_later_markers_ahead_of_data_flushes() {
        let fabric = Fabric::new(204);
        fabric.with_faults(|f| {
            f.hold_flushes = true;
            f.marker_ahead_of_flush = true;
        });
        let mut owner = Owner::open(fabric.stand_in(), "sim0", 1).unwrap();
        let slot = owner.add_slot(SMALL).unwrap();
        let pair = owner.create_pair(slot).unwrap();
        owner.post_receives(slot).unwrap();
        owner.close(slot);
        let handed = Instant::now();
        owner.hand_over(slot, pair.generation, handed).unwrap();
        fabric.with_faults(|f| f.hold_flushes = false);
        assert_eq!(fabric.release_flushes(pair.qp_num), 6);

        assert!(matches!(owner.poll().unwrap().unwrap().1, Outcome::Marker));
        assert!(matches!(owner.poll().unwrap().unwrap().1, Outcome::Marker));
        assert_eq!(owner.drain(handed).destroyed, 1);
        assert_eq!(owner.stats().past_bound_recv, 4);
    }
}
