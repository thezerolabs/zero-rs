//! RDMA transport layer above the verbs binding (`zero-rs-io::rdma`).
//!
//! Compiled only on Linux with glibc, matching `zero-rs-io::rdma`. Contains
//! zero `unsafe` code (enforced crate-wide by `#![forbid(unsafe_code)]`).
//!
//! - [`control`]: node-level kind-5 control frames (`Offer`, `Accept`, `No`,
//!   `Switch`, `Down`, `Ping`, `Pong`), connection-binding probe payloads, and
//!   per-tag traffic-lane classification shared between TCP and RDMA.
//! - [`select`]: configuration types, structured failure causes and counters,
//!   election-timeout-bounded transport timer choice, exponential per-peer
//!   backoff, device and GID selection, and setup latency guard evaluation.
//! - [`wait`]: waiting policies (event, spin-then-event, busy), message-free
//!   wake-up signal, standard arm-poll-wait-ack completion cycle, async event
//!   draining, and top-level unwind guard.
//! - [`session`]: forward-only atomic session hand-over state word, per-session
//!   receive lock and lane gates, [`Inbound`](crate::Inbound) gate-closing
//!   wrapper, three bounded class queues (with per-partition round-robin on
//!   bulk), single-poster [`PeerSender`], and [`Node`] completion poller.

//! - [`layer`]: runtime coordinator spawning the optional `zr-rdma` poller
//!   thread, running startup selection and self-test, driving the offerer-only
//!   latency guard, and bridging [`Node`] and [`PeerSender`] into `TcpLinks`.

pub mod control;
pub mod layer;
pub mod select;
pub mod session;
pub mod wait;

pub use control::{
    AcceptFrame, ControlError, ControlFrame, Decoded, KIND_RDMA, KIND_VERSION, LaneEndpoint,
    NoReason, OfferFrame, PROBE_PAYLOAD_LEN, ProbePayload, Sealing, class_of, message_lane,
    message_partition,
};
pub use layer::{GUARD_PING_PAYLOAD_LEN, RdmaProvider, RdmaTestConfig};
pub use select::{
    BACKOFF_INITIAL, BACKOFF_MAX, BACKOFF_RESET_UPTIME, Backoff, CREDIT_STALL_TIMEOUT, Cause,
    DeviceRejected, GUARD_SAMPLES, GuardMeasurement, HANDOVER_BOUND, PeerState, PeerStats,
    REPEAT_INTERVAL, RdmaConfig, RdmaCounters, RdmaMode, RdmaPoll, RdmaStats, SETUP_TIMEOUT,
    SelectedDevice, choose_timeout, evaluate_guard, local_sealing, select_device,
    timeout_worst_case_ns,
};
pub use session::{
    AskWord, AtomicCounters, BatchDelivery, ClassLimits, ClassQueues, CloseResult,
    DirectLanePoster, DirectPostOutcome, Direction, Entropy, HandoverState, InboundWrap, KeyParams,
    Node, NodeConfig, PeerGates, PeerSender, PeerShared, PendingFragment, QueuedMessage, RdmaKeys,
    ResendError, SessionHandle, SessionSpec, SessionState, TcpWriteBatch, Transport, WireItem,
    encode_tcp_message, parse_tcp_wire,
};
pub use wait::{DEFAULT_POLL, WaitPolicy, Wake, arm_and_wait, drain_async_events, run_guarded};
