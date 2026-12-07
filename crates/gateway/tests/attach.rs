//! Tests for the gateway's default attach and input-pause seams on `Backend`,
//! `Dispatch`, `Carrier`, and `ConnState`.

#![forbid(unsafe_code)]

use bytes::Bytes;
use zero_rs_gateway::carrier::{
    ATTACHED_MAX_BATCH, ATTACHED_MAX_BATCH_FRAME, ATTACHED_MAX_FRAME, AttachedLimits,
};
use zero_rs_gateway::{
    Backend, Carrier, Checks, ConnInfo, ConnState, Connection, Dispatch, Gateway, Limits, Message,
    Outbound, RequestId, Transport,
};
use zr_core::{
    BlobRef, IdemDeriver, IdemDomain, IdemKey, Nanos, PartitionId, Refusal, RefusalCode,
    RoutingSeed, Timestamp,
};

const SEED: [u8; 16] = *b"attach gate seed";

#[derive(Default)]
struct DefaultBackend;

impl Backend for DefaultBackend {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        IdemDeriver::new(RoutingSeed::from_bytes(SEED)).derive(domain, input)
    }

    fn route(&mut self, _conn: u64, _message: Message) -> Result<(), Refusal> {
        Ok(())
    }

    fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {}

    fn store_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _data: Bytes,
    ) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _blob: BlobRef,
    ) -> Result<(), Refusal> {
        Ok(())
    }
}

struct AttachBackend {
    supports: bool,
    partitions: Option<u32>,
    calls: Vec<(u64, PartitionId)>,
    next_error: Option<Refusal>,
}

impl Backend for AttachBackend {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        IdemDeriver::new(RoutingSeed::from_bytes(SEED)).derive(domain, input)
    }

    fn route(&mut self, _conn: u64, _message: Message) -> Result<(), Refusal> {
        Ok(())
    }

    fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {}

    fn store_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _data: Bytes,
    ) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _blob: BlobRef,
    ) -> Result<(), Refusal> {
        Ok(())
    }

    fn attach(&mut self, conn: u64, partition: PartitionId) -> Result<(), Refusal> {
        self.calls.push((conn, partition));
        match self.next_error.take() {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn partitions(&self) -> Option<u32> {
        self.partitions
    }

    fn supports_attach(&self) -> bool {
        self.supports
    }
}

struct DummyCarrier;

impl Carrier for DummyCarrier {
    fn drive(&mut self, _conn: &mut dyn Connection, _gateway: &mut dyn Dispatch, _now: Nanos) {}
    fn deliver(
        &mut self,
        _conn: &mut dyn Connection,
        _gateway: &mut dyn Dispatch,
        _out: Outbound,
        _now: Nanos,
    ) {
    }
    fn next_timeout(&self) -> Option<Nanos> {
        None
    }
    fn is_done(&self) -> bool {
        false
    }
}

#[test]
fn default_attach_and_pause_hooks_are_inert() {
    let limits = AttachedLimits::default();
    assert_eq!(limits.max_frame, ATTACHED_MAX_FRAME);
    assert_eq!(limits.max_blob_frame, 0);
    assert_eq!(limits.max_batch_frame, ATTACHED_MAX_BATCH_FRAME);
    assert_eq!(limits.max_batch, ATTACHED_MAX_BATCH);

    let carrier = DummyCarrier;
    assert_eq!(carrier.pending_attach(), None);

    let mut gw = Gateway::new(DefaultBackend, Checks::new(), Limits::default());
    gw.set_time(1, Timestamp(1));
    let mut state = ConnState::new(ConnInfo::memory(7));
    assert!(state.is_pristine());
    let mut d = gw.conn(&mut state);
    assert!(!d.supports_attach());
    assert_eq!(d.partitions(), None);
    assert!(!d.input_paused());
    d.frame_decoded(64);
    assert_eq!(d.attach(0).unwrap_err().code, RefusalCode::Unsupported);
    assert_eq!(gw.stats().backend, 1);
}

#[test]
fn gateway_forwards_attach_enforces_pristine_and_transport_and_updates_id() {
    let backend = AttachBackend {
        supports: true,
        partitions: Some(8),
        calls: Vec::new(),
        next_error: None,
    };
    let mut gw = Gateway::new(backend, Checks::new(), Limits::default());
    gw.set_time(10, Timestamp(10));

    // Pristine TCP connection succeeds and reflects `ConnState::set_id`.
    let mut state = ConnState::new(ConnInfo::memory(11));
    assert!(state.is_pristine());
    state.set_id(42);
    assert_eq!(state.id(), 42);
    {
        let mut d = gw.conn(&mut state);
        assert!(d.supports_attach());
        assert_eq!(d.partitions(), Some(8));
        assert_eq!(d.attach(3), Ok(()));
    }
    assert_eq!(gw.backend().calls, vec![(42, 3)]);

    // Backend refusal increments `stats.backend`.
    gw.backend_mut().next_error = Some(Refusal::overloaded(5));
    {
        let mut d = gw.conn(&mut state);
        assert_eq!(d.attach(3).unwrap_err().code, RefusalCode::Overloaded);
    }
    assert_eq!(gw.stats().backend, 1);

    // After a request, `is_pristine()` is false and `attach` fails BadMessage
    // without calling the backend.
    {
        let mut d = gw.conn(&mut state);
        d.submit(Message::query(1, "get", "k", "")).unwrap();
    }
    assert!(!state.is_pristine());
    let before_calls = gw.backend().calls.len();
    {
        let mut d = gw.conn(&mut state);
        assert_eq!(d.attach(3).unwrap_err().code, RefusalCode::BadMessage);
    }
    assert_eq!(gw.backend().calls.len(), before_calls);
    assert_eq!(gw.stats().bookkeeping, 1);

    // QUIC connections are refused Unsupported before touching the backend.
    let mut quic_info = ConnInfo::memory(12);
    quic_info.transport = Transport::Quic;
    let mut quic = ConnState::new(quic_info);
    assert!(quic.is_pristine());
    {
        let mut d = gw.conn(&mut quic);
        assert_eq!(d.attach(0).unwrap_err().code, RefusalCode::Unsupported);
    }
    assert_eq!(gw.backend().calls.len(), before_calls);

    // Closed connections are neither pristine nor attachable.
    let mut closed = ConnState::new(ConnInfo::memory(13));
    gw.closed(&mut closed);
    assert!(!closed.is_pristine());
    {
        let mut d = gw.conn(&mut closed);
        assert_eq!(d.attach(0).unwrap_err().code, RefusalCode::BadMessage);
    }
    assert_eq!(gw.backend().calls.len(), before_calls);
}
