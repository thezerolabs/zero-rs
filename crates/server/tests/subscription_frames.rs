//! What a connection of the native protocol keeps in memory for its
//! subscriptions, and what of that the server's budget is charged.
//!
//! This binary counts the bytes in use through its global allocator, so it
//! holds a single test: another running beside it would move the count.

use bytes::Bytes;
use zr_base::alloc::Counting;
use zr_core::{BlobRef, Lsn, Nanos, PartitionId, Position, Refusal};
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Backend, Budget, Carrier, Checks, ConnInfo, ConnState, Gateway, Kind, Limits, Message,
    Outbound, Reply, RequestId, StreamId,
};
use zr_wire::{PREFACE, WireCarrier, WireConfig, frame};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

const S: StreamId = StreamId::SINGLE;
const NOW: Nanos = 1_000_000_000_000;

/// How many subscriptions the connection makes: as many as it may hold.
const SUBSCRIPTIONS: usize = 1024;

/// The payload each subscribe carries: the largest a message may.
const PAYLOAD: usize = 1 << 20;

/// The request id of the first subscribe. A frame writes its request id in
/// as few bytes as the number needs, and from here every id of the test
/// needs two, so every frame is as long as the first and no buffer on the
/// way has to grow again after it.
const FIRST_REQUEST: RequestId = 1_000;

/// A backend that takes every message and keeps none of it, as a partition
/// does once it has acted on a subscribe.
#[derive(Default)]
struct LetsGo {
    subscribes: usize,
}

impl Backend for LetsGo {
    fn partition_of(&self, _: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _: u64, message: Message) -> Result<(), Refusal> {
        if message.kind == Kind::Subscribe {
            self.subscribes += 1;
        }
        Ok(())
    }

    fn drop_subscription(&mut self, _: u64, _: RequestId, _: Bytes) {}

    fn store_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: Bytes) -> Result<(), Refusal> {
        Ok(())
    }

    fn load_blob(&mut self, _: u64, _: RequestId, _: Bytes, _: BlobRef) -> Result<(), Refusal> {
        Ok(())
    }
}

#[test]
fn subscribes_with_large_payloads_leave_their_keys_charged_and_their_frames_freed() {
    let budget = Budget::new(1 << 30);
    let mut gateway = Gateway::new(LetsGo::default(), Checks::new(), Limits::default())
        .with_budget(budget.clone());
    let mut state = ConnState::new(ConnInfo::memory(1));
    let mut carrier = WireCarrier::new(WireConfig::default());
    let (mut client, mut server) = MemConn::pair_single();
    // Room for a whole frame at a time.
    client.set_window(2 * PAYLOAD);
    client.write_all(S, &PREFACE);
    carrier.drive(&mut server, &mut gateway.conn(&mut state), NOW);

    let payload = Bytes::from(vec![0x5a; PAYLOAD]);
    let mut frame = Vec::new();
    let mut keys = 0;
    // What was in use and charged once the first subscription was in place,
    // when every buffer on the way had grown to hold a frame.
    let mut settled = None;
    for n in 0..SUBSCRIPTIONS {
        let request = FIRST_REQUEST + n as RequestId;
        let key = format!("room-{n:04}");
        keys += key.len();
        let mut subscribe = Message::subscribe(request, key);
        subscribe.payload = payload.clone();
        frame.clear();
        frame::put_message(&mut frame, &subscribe, usize::MAX).unwrap();
        drop(subscribe);
        client.write_all(S, &frame);
        carrier.drive(&mut server, &mut gateway.conn(&mut state), NOW);
        assert_eq!(gateway.backend().subscribes, n + 1, "subscribe {n}");

        // The subscribe is answered and the client reads the answer, so
        // nothing waits anywhere but the subscription itself.
        let mut out = Outbound {
            request,
            reply: Reply::Subscribed {
                mark: zr_core::Mark::whole(Position {
                    partition: 0,
                    lsn: Lsn(1),
                }),
            },
            promised: None,
        };
        assert!(gateway.outgoing(&mut state, &mut out));
        carrier.deliver(&mut server, &mut gateway.conn(&mut state), out, NOW);
        let (answer, _) = client.read_available(S).expect("read failed");
        assert!(!answer.is_empty(), "subscribe {n} was not answered");
        carrier.drive(&mut server, &mut gateway.conn(&mut state), NOW);
        // Nobody here waits on the client's events, so they are taken off
        // its end and do not pile up in the count.
        client.events();

        let Some((in_use, charged, first_key)) = settled else {
            settled = Some((ALLOCATOR.bytes(), budget.used(), keys));
            continue;
        };
        // Each subscription may keep its key and a little beside it, never
        // the megabyte it arrived in. The budget counts what is kept.
        let grown = ALLOCATOR.bytes().saturating_sub(in_use);
        let counted = budget.used() - charged;
        assert!(
            grown < PAYLOAD && counted == keys - first_key,
            "after {} subscribes with a payload of {PAYLOAD} bytes each, {grown} more bytes are \
             in use and the budget counts {counted} more, for keys of {} bytes",
            n + 1,
            keys - first_key
        );
    }
    assert_eq!(state.subscriptions(), SUBSCRIPTIONS);
    assert_eq!(carrier.subscriptions(), SUBSCRIPTIONS);
    assert_eq!(budget.used(), keys);

    // When the connection closes the budget has all of it back.
    gateway.closed(&mut state);
    drop(carrier);
    drop(state);
    assert_eq!(budget.used(), 0);
}
