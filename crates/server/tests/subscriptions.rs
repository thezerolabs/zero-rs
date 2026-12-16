//! One connection of the native protocol with everything behind it, on the
//! test's own thread: the carrier, the gateway, an edge port of a runtime
//! and the engines of its partitions, wired as an edge of the server wires
//! them. Each test compares what the carrier, the gateway and the engines
//! hold for the connection's subscriptions.

use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_core::{
    App, BlobRef, CodecError, Log, Nanos, PartitionId, Refusal, RefusalCode, SnapshotStore,
    StoreError,
};
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Backend, Carrier, Checks, ConnInfo, ConnState, Gateway, Kind, Limits, Message, Outbound, Reply,
    RequestId, StreamId,
};
use zr_runtime::{EdgeEvent, EdgePort, Handle, Origin, Outcome, Runtime, RuntimeError, Storage};
use zr_testkit::ledger::Command;
use zr_testkit::{Ledger, MemLog};
use zr_wire::frame::{self, Direction, FrameDecoder};
use zr_wire::{ClientEvent, PREFACE, WireCarrier, WireConfig};

const S: StreamId = StreamId::SINGLE;

/// The time the carrier is given. No test here waits for a timer.
const NOW: Nanos = 1_000_000_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// The gateway's backend as a server makes it: an edge port of the runtime.
struct Port(EdgePort<Ledger>);

fn bad(error: CodecError) -> Refusal {
    Refusal::new(RefusalCode::BadMessage, error.0)
}

impl Backend for Port {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.0.partition_of(key)
    }

    fn partition_rule(&self) -> zr_core::PartitionRule {
        self.0.partition_rule()
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        self.0.derive_idem(domain, input)
    }

    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        let Message {
            kind,
            request,
            name,
            key,
            payload,
            idem,
            after,
            principal,
            tenant,
            ..
        } = message;
        let name = std::str::from_utf8(&name).unwrap_or("");
        match kind {
            Kind::Command => {
                let command = Ledger.decode_command(name, &payload).map_err(bad)?;
                let origin = Origin::new(key, principal, tenant);
                self.0.command(conn, request, origin, idem, command)
            }
            Kind::Query => {
                let query = Ledger.decode_query(name, &payload).map_err(bad)?;
                let origin = Origin::new(key, principal, tenant);
                self.0.query(
                    conn,
                    request,
                    origin,
                    after.map(|at| at.position().lsn),
                    query,
                )
            }
            Kind::Signal => self.0.signal(conn, request, key, payload),
            Kind::Subscribe => match after {
                Some(at) => self.0.subscribe_after(conn, request, key, at.mark()),
                None => self.0.subscribe(conn, request, key),
            },
            Kind::Unsubscribe => self.0.unsubscribe(conn, request, key),
            Kind::WaitDurable | Kind::Boundaries => Err(bad(CodecError::unsupported())),
            _ => Err(bad(CodecError::unsupported())),
        }
    }

    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes) {
        let _sent_now = self.0.drop_subscription(conn, request, key);
    }

    fn store_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.0.store_blob_for(conn, request, tenant, data)
    }

    fn load_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.0.load_blob_for(conn, request, tenant, blob)
    }
}

/// What an event from the port becomes on its way to the connection.
enum Delivery {
    /// A reply or an item, to pass through the gateway.
    Out(Outbound),
    /// A subscription the engine ended.
    Ended(RequestId, Refusal),
}

fn encoded(encode: impl FnOnce(&mut Vec<u8>)) -> Bytes {
    let mut out = Vec::new();
    encode(&mut out);
    Bytes::from(out)
}

/// Turns an event from the port into what is delivered, as the server does.
fn delivery(event: EdgeEvent<Ledger>) -> Delivery {
    let (_, request) = event.target();
    let reply = match event {
        EdgeEvent::Outcome { outcome, .. } => match outcome {
            Outcome::Accepted {
                position, reply, ..
            } => Reply::Accepted {
                position,
                body: encoded(|out| Ledger.encode_client_reply(&reply, out)),
            },
            Outcome::Rejected(rejection) => Reply::Rejected {
                body: encoded(|out| Ledger.encode_rejection(&rejection, out)),
            },
            Outcome::Answer { position, answer } => Reply::Answer {
                position,
                body: encoded(|out| Ledger.encode_answer(&answer, out)),
            },
            Outcome::Signalled => Reply::Signalled,
            Outcome::Subscribed { mark } => Reply::Subscribed { mark },
            Outcome::Unsubscribed => Reply::Unsubscribed,
            Outcome::Push { key, place, body } => Reply::Push {
                topic: key,
                place,
                body,
            },
            Outcome::Lagged { key, position } => Reply::Lagged {
                topic: key,
                position,
            },
            Outcome::Ended { refusal, .. } => return Delivery::Ended(request, *refusal),
            Outcome::Durable {
                incarnation,
                position,
            } => Reply::Durable {
                incarnation,
                position,
            },
            Outcome::Boundaries(boundaries) => Reply::Boundaries { boundaries },
            Outcome::ReplyErased { position } => Reply::ReplyErased { position },
            Outcome::Refused(refusal) => Reply::Refused(refusal),
            other => panic!("unexpected outcome: {other:?}"),
        },
        EdgeEvent::BlobStored { result, .. } => match result {
            Ok(blob) => Reply::BlobStored { blob },
            Err(refusal) => Reply::Refused(refusal),
        },
        EdgeEvent::Blob { result, .. } => match result {
            Ok((blob, body)) => Reply::Blob { blob, body },
            Err(refusal) => Reply::Refused(refusal),
        },
    };
    Delivery::Out(Outbound::new(request, reply))
}

/// Requests in flight and subscriptions, as one part counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    in_flight: usize,
    subscriptions: usize,
}

fn counts(in_flight: usize, subscriptions: usize) -> Counts {
    Counts {
        in_flight,
        subscriptions,
    }
}

/// A connection of the native protocol: the client's end in the test's
/// hands, and behind the server's end the carrier, the gateway and a port.
struct Wired {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Gateway<Port>,
    state: ConnState,
    /// Decodes what the server sends.
    decoder: FrameDecoder,
    handle: Handle<Ledger>,
}

impl Wired {
    fn new(runtime: &Runtime<Ledger>, limits: Limits, config: WireConfig) -> Wired {
        let port = runtime.edge(|| {}).unwrap();
        let (client, server) = MemConn::pair_single();
        let decoder = FrameDecoder::new(Direction::ToClient, config.limits());
        let mut wired = Wired {
            client,
            server,
            carrier: WireCarrier::new(config),
            gateway: Gateway::new(Port(port), Checks::new(), limits),
            state: ConnState::new(ConnInfo::memory(1)),
            decoder,
            handle: runtime.handle(),
        };
        wired.write(&PREFACE);
        wired
    }

    fn drive(&mut self) {
        self.carrier.drive(
            &mut self.server,
            &mut self.gateway.conn(&mut self.state),
            NOW,
        );
        self.gateway.backend_mut().0.flush();
    }

    /// Writes bytes from the client and lets the carrier act on them.
    fn write(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.drive();
    }

    /// Sends a message from the client.
    fn send(&mut self, message: &Message) {
        let mut bytes = Vec::new();
        frame::put_message(&mut bytes, message, usize::MAX).unwrap();
        self.write(&bytes);
    }

    /// Waits for `n` events from the port and hands them back as they came,
    /// without passing them on.
    fn take(&mut self, n: usize) -> Vec<EdgeEvent<Ledger>> {
        let deadline = Instant::now() + PATIENCE;
        let mut events = Vec::new();
        while events.len() < n {
            match self.gateway.backend_mut().0.poll() {
                Some(event) => events.push(event),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "only {} of {n} events came",
                        events.len()
                    );
                    std::thread::yield_now();
                }
            }
        }
        events
    }

    /// Passes an event from the port on as the server does: a reply or an
    /// item through the gateway to the carrier, the end of a subscription
    /// through the gateway's own door for it.
    fn pass(&mut self, event: EdgeEvent<Ledger>) {
        let out = match delivery(event) {
            Delivery::Ended(request, refusal) => {
                self.gateway.ended(&mut self.state, request, refusal)
            }
            Delivery::Out(mut out) => self
                .gateway
                .outgoing(&mut self.state, &mut out)
                .then_some(out),
        };
        if let Some(out) = out {
            self.carrier.deliver(
                &mut self.server,
                &mut self.gateway.conn(&mut self.state),
                out,
                NOW,
            );
        }
    }

    /// Passes on what the port has until no request waits for its answer
    /// and no drop waits to be sent.
    fn settle(&mut self) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.gateway.backend_mut().0.poll() {
                Some(event) => self.pass(event),
                None => {
                    let port = &self.gateway.backend().0;
                    if port.outstanding() == 0 && port.undropped() == 0 {
                        return;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "{} requests were never answered",
                        port.outstanding()
                    );
                    std::thread::yield_now();
                }
            }
        }
    }

    /// Reads and decodes what the server has sent the client so far.
    fn read(&mut self) -> Vec<Outbound> {
        let mut seen = Vec::new();
        loop {
            self.drive();
            let (bytes, _) = self.client.read_available(S).expect("read failed");
            if bytes.is_empty() {
                return seen;
            }
            let mut input = &bytes[..];
            while let Some(got) = self.decoder.decode(&mut input).expect("a bad frame") {
                match ClientEvent::parse(got).expect("a bad body") {
                    ClientEvent::Outbound(out) => seen.push(out),
                    other => panic!("expected a reply, got {other:?}"),
                }
            }
        }
    }

    /// Sends a message, waits for everything it sets off and returns what
    /// the client was sent.
    fn ask(&mut self, message: &Message) -> Vec<Outbound> {
        self.send(message);
        self.settle();
        self.read()
    }

    fn carrier_counts(&self) -> Counts {
        counts(self.carrier.in_flight(), self.carrier.subscriptions())
    }

    fn gateway_counts(&self) -> Counts {
        counts(self.state.in_flight(), self.state.subscriptions())
    }

    /// The subscriptions the engines of every partition hold, as they last
    /// published the count.
    fn engine_subscriptions(&self) -> usize {
        (0..self.handle.partitions())
            .map(|partition| {
                self.handle
                    .stats(partition)
                    .wait()
                    .expect("the partition's counters")
                    .subscriptions
            })
            .sum()
    }

    /// Waits for the engines to hold `want` subscriptions, for as long as
    /// `patience` allows, and says how many they hold then. A drop is not
    /// answered, so its effect shows only when its partition publishes.
    fn engines_settle_at(&mut self, want: usize, patience: Duration) -> usize {
        let deadline = Instant::now() + patience;
        loop {
            let held = self.engine_subscriptions();
            if held == want || Instant::now() >= deadline {
                return held;
            }
            // A drop that found its queue full is sent again by a poll.
            if let Some(event) = self.gateway.backend_mut().0.poll() {
                self.pass(event);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until the engines hold `want` subscriptions.
    fn engines_come_to_hold(&mut self, want: usize) {
        let held = self.engines_settle_at(want, PATIENCE);
        assert_eq!(held, want, "the subscriptions the engines hold");
    }

    /// Closes the connection as the server does when its socket is gone.
    fn close(&mut self) {
        self.gateway.closed(&mut self.state);
        self.gateway.backend_mut().0.flush();
    }

    /// Sends a subscribe and waits for the engine's answer to it, which is
    /// handed back without being passed on. Hands back nothing if the
    /// subscribe was refused before it reached an engine.
    fn subscribe(&mut self, message: &Message) -> Option<EdgeEvent<Ledger>> {
        let waiting = self.state.in_flight();
        self.send(message);
        (self.state.in_flight() > waiting).then(|| self.take(1).pop().unwrap())
    }

    /// Lets everything on its way arrive, then requires that the engines
    /// hold the subscriptions the gateway and the carrier count and no
    /// other, and none once the connection has closed. Returns what the
    /// client was sent.
    fn nobody_holds_what_another_forgot(&mut self) -> Vec<Outbound> {
        self.settle();
        let replies = self.read();
        let (carrier, gateway) = (self.carrier_counts(), self.gateway_counts());
        let held = self.engines_settle_at(gateway.subscriptions, Duration::from_secs(2));
        self.close();
        let left = self.engines_settle_at(0, Duration::from_secs(2));
        assert!(
            held == gateway.subscriptions && left == 0,
            "the engines held {held} subscriptions for a connection whose gateway counted {}, \
             and {left} once it had closed",
            gateway.subscriptions
        );
        assert_eq!(carrier.subscriptions, gateway.subscriptions);
        replies
    }
}

/// How many of `replies` refuse `request` as a message that breaks the
/// protocol.
fn bad_messages(replies: &[Outbound], request: RequestId) -> usize {
    replies
        .iter()
        .filter(|out| {
            out.request == request
                && matches!(&out.reply, Reply::Refused(refusal) if refusal.code == RefusalCode::BadMessage)
        })
        .count()
}

/// Storage in memory whose logs the test can hold up and break.
struct Breakable {
    logs: Vec<MemLog>,
}

impl Storage for Breakable {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.logs[partition as usize].reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zr_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zr_runtime::RunBook) -> zr_runtime::RunEntry,
    ) -> Result<Option<zr_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

/// A runtime of two partitions in memory, and the logs of both.
fn breakable() -> (Runtime<Ledger>, Vec<MemLog>) {
    breakable_of(2)
}

/// A runtime of `partitions` partitions in memory, and the log of each.
fn breakable_of(partitions: u32) -> (Runtime<Ledger>, Vec<MemLog>) {
    let logs: Vec<MemLog> = (0..partitions).map(|_| MemLog::new()).collect();
    let runtime = Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(Breakable { logs: logs.clone() })
        .start()
        .unwrap();
    (runtime, logs)
}

/// The `n`th key that the runtime routes to `partition`.
fn key_on(handle: &Handle<Ledger>, partition: PartitionId, n: usize) -> String {
    (0..)
        .map(|i| format!("room-{i}"))
        .filter(|key| handle.partition_of(key.as_bytes()) == partition)
        .nth(n)
        .unwrap()
}

/// Stops a partition: its log fails the append of a deposit, and the engine
/// refuses everything from then on.
fn stop(handle: &Handle<Ledger>, log: &MemLog, key: &str) {
    log.fail_next_appends(1);
    match handle.command(key.to_owned(), Command::Deposit(1)).wait() {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped),
        other => panic!("expected the deposit to be refused, got {other:?}"),
    }
}

fn refused_with(replies: &[Outbound], request: RequestId, code: RefusalCode) -> bool {
    matches!(
        replies,
        [Outbound { request: r, reply: Reply::Refused(refusal), .. }]
            if *r == request && refusal.code == code
    )
}

#[test]
fn ten_thousand_rounds_of_a_subscribe_and_a_query_under_one_id_plant_nothing_beyond_the_cap() {
    const CAP: usize = 8;
    const ROUNDS: usize = 10_000;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .unwrap();
    let limits = Limits {
        max_subscriptions: CAP,
        ..Limits::default()
    };
    let config = WireConfig {
        max_subscriptions: CAP,
        ..WireConfig::default()
    };
    let mut wired = Wired::new(&runtime, limits, config);
    for round in 0..ROUNDS {
        // A new key each round: the engine knows a subscription by its key
        // and by who asked, so each of these would be one more.
        wired.ask(&Message::subscribe(7, format!("room-{round}")));
        wired.ask(&Message::query(7, "balance", "alice", ""));
    }
    let (carrier, gateway) = (wired.carrier_counts(), wired.gateway_counts());
    let held = wired.engine_subscriptions();
    wired.close();
    let left = wired.engines_settle_at(0, Duration::from_secs(2));
    assert!(
        held <= CAP && left == 0,
        "the engines held {held} subscriptions for a connection that may have {CAP}, and \
         {left} once it had closed; its carrier counted {carrier:?} and its gateway {gateway:?}"
    );
    // What the three held was the same all along.
    assert_eq!(carrier, gateway);
    assert_eq!(gateway.subscriptions, held);
    runtime.shutdown();
}

#[test]
fn a_request_id_used_twice_does_not_lose_a_slot_or_plant_a_subscription() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .unwrap();
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    // Once its subscription has ended an id names nothing: a query under it
    // reaches the engine and is answered, and takes no slot for good.
    fn free(wired: &mut Wired, id: RequestId) {
        let replies = wired.ask(&Message::query(id, "balance", "alice", ""));
        assert!(
            matches!(
                replies[..],
                [Outbound {
                    request,
                    reply: Reply::Answer { .. },
                    ..
                }] if request == id
            ),
            "{id}: {replies:?}"
        );
        assert_eq!(wired.carrier_counts(), counts(0, 0));
        assert_eq!(wired.gateway_counts(), counts(0, 0));
    }

    // The same id is subscribed twice before either is answered. The second
    // is refused at once and takes no slot. The refusal is under the id, so
    // it ends the subscription the first is making, everywhere.
    wired.send(&Message::subscribe(1, "t"));
    wired.send(&Message::subscribe(1, "t"));
    assert_eq!(wired.carrier_counts(), counts(1, 0));
    assert_eq!(wired.gateway_counts(), counts(1, 0));
    assert!(refused_with(&wired.read(), 1, RefusalCode::BadMessage));
    // The first is answered all the same, which frees its slot and plants
    // nothing.
    wired.settle();
    assert!(matches!(
        wired.read()[..],
        [Outbound {
            request: 1,
            reply: Reply::Subscribed { .. },
            ..
        }]
    ));
    assert_eq!(wired.carrier_counts(), counts(0, 0));
    assert_eq!(wired.gateway_counts(), counts(0, 0));
    wired.engines_come_to_hold(0);
    free(&mut wired, 1);

    // A query, a command, a signal, and a blob to store and one to load,
    // each under the id of an open subscription of its own: each is refused,
    // reaches no engine, and ends the subscription everywhere, the engine
    // told. The id is free afterwards.
    let mut id = 1;
    for kind in 0..5 {
        id += 1;
        let replies = wired.ask(&Message::subscribe(id, "t"));
        assert!(matches!(
            replies[..],
            [Outbound {
                reply: Reply::Subscribed { .. },
                ..
            }]
        ));
        assert_eq!(wired.carrier_counts(), counts(0, 1));
        assert_eq!(wired.gateway_counts(), counts(0, 1));
        wired.engines_come_to_hold(1);
        match kind {
            0 => wired.send(&Message::query(id, "balance", "alice", "")),
            1 => wired.send(&Message::command(id, "deposit", "alice", "5")),
            2 => wired.send(&Message::signal(id, "typing", "t", "")),
            3 => {
                let mut store = Vec::new();
                frame::put_store_blob(&mut store, id, b"", b"blob", usize::MAX).unwrap();
                wired.write(&store);
            }
            _ => {
                let mut load = Vec::new();
                let blob = BlobRef {
                    hash: [7; 32],
                    len: 4,
                };
                frame::put_load_blob(&mut load, id, b"", &blob).unwrap();
                wired.write(&load);
            }
        }
        wired.settle();
        assert!(
            refused_with(&wired.read(), id, RefusalCode::BadMessage),
            "{kind}"
        );
        assert_eq!(wired.carrier_counts(), counts(0, 0), "{kind}");
        assert_eq!(wired.gateway_counts(), counts(0, 0), "{kind}");
        wired.engines_come_to_hold(0);
        free(&mut wired, id);
    }

    // A subscription works, and its unsubscribe is the one message that may
    // carry its id.
    id += 1;
    let replies = wired.ask(&Message::subscribe(id, "t"));
    assert!(matches!(
        replies[..],
        [Outbound {
            reply: Reply::Subscribed { .. },
            ..
        }]
    ));
    let handle = runtime.handle();
    assert!(matches!(
        handle.command("t", Command::Deposit(3)).wait(),
        Outcome::Accepted { .. }
    ));
    let item = wired.take(1).pop().unwrap();
    wired.pass(item);
    assert!(matches!(
        wired.read()[..],
        [Outbound {
            reply: Reply::Push { .. },
            ..
        }]
    ));
    let replies = wired.ask(&Message::unsubscribe(id, "t"));
    assert!(matches!(
        replies[..],
        [Outbound {
            reply: Reply::Unsubscribed,
            ..
        }]
    ));
    assert_eq!(wired.carrier_counts(), counts(0, 0));
    assert_eq!(wired.gateway_counts(), counts(0, 0));
    assert_eq!(wired.engine_subscriptions(), 0);

    // Once the subscription is over its id is free again.
    free(&mut wired, id);
    runtime.shutdown();
}

#[test]
fn a_hundred_subscriptions_ended_by_a_partition_that_stops_leave_the_carrier_and_the_gateway_agreeing()
 {
    let (runtime, logs) = breakable();
    let handle = runtime.handle();
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    // A hundred subscriptions on the partition that will stop, three on the
    // one that will not.
    let mut subscribed = 0;
    for n in 0..100 {
        let key = key_on(&handle, 0, n);
        subscribed += wired.ask(&Message::subscribe(1 + n as u64, key)).len();
    }
    for n in 0..3 {
        let key = key_on(&handle, 1, n);
        subscribed += wired.ask(&Message::subscribe(201 + n as u64, key)).len();
    }
    assert_eq!(subscribed, 103);
    assert_eq!(wired.carrier_counts(), counts(0, 103));
    assert_eq!(wired.gateway_counts(), counts(0, 103));
    assert_eq!(wired.engine_subscriptions(), 103);

    // Five queries are answered by the partition that keeps running, and
    // their answers wait in the port while the other partition stops.
    let healthy = key_on(&handle, 1, 0);
    for request in 301..=305 {
        wired.send(&Message::query(request, "balance", healthy.clone(), ""));
    }
    let answers = wired.take(5);
    stop(&handle, &logs[0], &key_on(&handle, 0, 0));
    for notice in wired.take(100) {
        wired.pass(notice);
        // Step by step the two agree: a subscription ended by the server
        // answers no request.
        assert_eq!(wired.carrier_counts(), wired.gateway_counts());
    }
    assert_eq!(wired.gateway_counts(), counts(5, 3));
    assert_eq!(wired.carrier_counts(), counts(5, 3));
    for answer in answers {
        wired.pass(answer);
    }
    assert_eq!(wired.gateway_counts(), counts(0, 3));
    assert_eq!(wired.carrier_counts(), counts(0, 3));
    assert_eq!(wired.engine_subscriptions(), 3);

    // The client was told of each end once, and had its five answers.
    let replies = wired.read();
    let mut ended: Vec<RequestId> = replies
        .iter()
        .filter_map(|out| match &out.reply {
            Reply::Refused(refusal) if refusal.code == RefusalCode::Stopped => Some(out.request),
            _ => None,
        })
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, (1..=100).collect::<Vec<RequestId>>());
    assert_eq!(replies.len(), 105);

    wired.close();
    wired.engines_come_to_hold(0);
    runtime.shutdown();
}

#[test]
fn a_subscription_the_engine_ends_while_its_unsubscribe_is_on_the_way_is_ended_once() {
    let (runtime, logs) = breakable();
    let handle = runtime.handle();
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    let key = key_on(&handle, 0, 0);
    wired.ask(&Message::subscribe(1, key.clone()));
    assert_eq!(wired.engine_subscriptions(), 1);

    // The partition stops, and its notice for the subscription waits in the
    // port while the client, which has not heard, unsubscribes. The engine
    // refuses that, as it refuses everything now.
    stop(&handle, &logs[0], &key);
    wired.send(&Message::unsubscribe(1, key.clone()));
    assert_eq!(wired.carrier_counts(), counts(1, 1));
    assert_eq!(wired.gateway_counts(), counts(1, 1));
    for event in wired.take(2) {
        wired.pass(event);
    }
    // The client hears once that it is over: the answer to its unsubscribe.
    let replies = wired.read();
    assert!(
        refused_with(&replies, 1, RefusalCode::Stopped),
        "{replies:?}"
    );
    assert_eq!(wired.engine_subscriptions(), 0);
    assert_eq!(wired.gateway_counts(), counts(0, 0));
    assert_eq!(wired.carrier_counts(), counts(0, 0));
    runtime.shutdown();
}

#[test]
fn an_unsubscribe_refused_because_its_partition_stopped_leaves_no_subscription_anywhere() {
    let (runtime, logs) = breakable();
    let handle = runtime.handle();
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    let key = key_on(&handle, 0, 0);
    wired.ask(&Message::subscribe(1, key.clone()));
    assert_eq!(wired.engine_subscriptions(), 1);

    // A deposit is on its way to the disk, which will fail it. The engine
    // takes the unsubscribe meanwhile, and holds its answer behind the
    // deposit.
    logs[0].hold(true);
    logs[0].fail_next_appends(1);
    let deposit = handle.command(key.clone(), Command::Deposit(1));
    wired.send(&Message::unsubscribe(1, key.clone()));
    wired.engines_come_to_hold(0);
    assert_eq!(wired.gateway_counts(), counts(1, 1));

    // The disk fails, the engine stops, and the answer it held becomes a
    // refusal. No notice follows: the engine let the subscription go when
    // it took the unsubscribe.
    logs[0].hold(false);
    match deposit.wait() {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped),
        other => panic!("expected the deposit to be refused, got {other:?}"),
    }
    wired.settle();
    let replies = wired.read();
    assert!(
        refused_with(&replies, 1, RefusalCode::Stopped),
        "{replies:?}"
    );
    // The engine holds nothing, so neither may the gateway or the carrier:
    // nothing would ever end what they kept.
    assert_eq!(wired.engine_subscriptions(), 0);
    assert_eq!(wired.gateway_counts(), counts(0, 0));
    assert_eq!(wired.carrier_counts(), counts(0, 0));
    runtime.shutdown();
}

#[test]
fn a_refusal_for_an_earlier_request_under_the_same_id_plants_no_subscription_the_gateway_forgot() {
    let (runtime, logs) = breakable();
    let handle = runtime.handle();
    let stopped = key_on(&handle, 0, 0);
    let healthy = key_on(&handle, 1, 0);
    stop(&handle, &logs[0], &stopped);

    // The refusal comes first: a command to the stopped partition is
    // refused, and before the edge has passed that on the client subscribes
    // under the same id, on the partition that runs. A subscribe under an
    // id that has been used is refused at once, so no engine answers it.
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    wired.send(&Message::command(9, "deposit", stopped.clone(), "5"));
    let refused = wired.take(1).pop().unwrap();
    let subscribed = wired.subscribe(&Message::subscribe(9, healthy.clone()));
    assert!(subscribed.is_none());
    wired.pass(refused);
    wired.settle();
    // Whatever the client was told, nobody holds a subscription that
    // another has forgotten, and none outlives the connection.
    assert_eq!(
        wired.carrier_counts().subscriptions,
        wired.gateway_counts().subscriptions
    );
    let held = wired.gateway_counts().subscriptions;
    wired.engines_come_to_hold(held);
    wired.close();
    wired.engines_come_to_hold(0);

    // The refusal has been passed on before the client subscribes under
    // the id. Nothing waits under it then, and it has been used all the
    // same.
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());
    wired.send(&Message::command(9, "deposit", stopped, "5"));
    let refused = wired.take(1).pop().unwrap();
    wired.pass(refused);
    let subscribed = wired.subscribe(&Message::subscribe(9, healthy));
    assert!(subscribed.is_none());
    wired.settle();
    assert_eq!(
        wired.carrier_counts().subscriptions,
        wired.gateway_counts().subscriptions
    );
    let held = wired.gateway_counts().subscriptions;
    wired.engines_come_to_hold(held);
    wired.close();
    wired.engines_come_to_hold(0);
    runtime.shutdown();
}

/// Three partitions for a client that subscribes under an id it has used:
/// the first has stopped and refuses what it is sent, the second holds a
/// subscription and stops later, the third runs on. Returns a key on each.
fn one_stopped_of_three(runtime: &Runtime<Ledger>, logs: &[MemLog]) -> (String, String, String) {
    let handle = runtime.handle();
    let stopped = key_on(&handle, 0, 0);
    stop(&handle, &logs[0], &stopped);
    (stopped, key_on(&handle, 1, 0), key_on(&handle, 2, 0))
}

/// What a client that uses the id of a request that waits does next, in
/// both tests of it. `late` is the answer to that request, a refusal that
/// has not been passed on yet. The client subscribes under the id on the
/// partition that will stop, the partition stops, and its notice for the
/// subscription waits in the port while the refusal is passed on and the
/// client subscribes under the id a last time, on the partition that runs.
/// Then the notice arrives.
fn subscribe_twice_more_under(
    wired: &mut Wired,
    runtime: &Runtime<Ledger>,
    log: &MemLog,
    late: EdgeEvent<Ledger>,
    stopping: &str,
    running: &str,
) {
    if let Some(subscribed) = wired.subscribe(&Message::subscribe(9, stopping.to_owned())) {
        wired.pass(subscribed);
    }
    // Every subscription an engine holds now is on the partition that
    // stops, and each is ended with a notice.
    let planted = wired.engine_subscriptions();
    stop(&runtime.handle(), log, stopping);
    let notices = wired.take(planted);
    wired.pass(late);
    if let Some(subscribed) = wired.subscribe(&Message::subscribe(9, running.to_owned())) {
        wired.pass(subscribed);
    }
    for notice in notices {
        wired.pass(notice);
    }
}

#[test]
fn a_subscribe_under_the_id_of_an_unsubscribe_that_waits_plants_nothing_the_gateway_forgot() {
    let (runtime, logs) = breakable_of(3);
    let (stopped, stopping, running) = one_stopped_of_three(&runtime, &logs);
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());

    // A subscribe and its unsubscribe go to the partition that has stopped,
    // which refuses both. The first refusal is passed on and ends the
    // subscription, and the answer to the unsubscribe is still to come.
    wired.send(&Message::subscribe(9, stopped.clone()));
    wired.send(&Message::unsubscribe(9, stopped));
    let mut refusals = wired.take(2);
    let unsubscribe_refused = refusals.pop().unwrap();
    wired.pass(refusals.pop().unwrap());
    assert_eq!(wired.gateway_counts(), counts(1, 0));
    assert_eq!(wired.carrier_counts(), counts(1, 0));

    subscribe_twice_more_under(
        &mut wired,
        &runtime,
        &logs[1],
        unsubscribe_refused,
        &stopping,
        &running,
    );
    let replies = wired.nobody_holds_what_another_forgot();
    // Neither of the later subscribes was taken: the id had been used.
    assert_eq!(bad_messages(&replies, 9), 2, "{replies:?}");
    runtime.shutdown();
}

#[test]
fn a_subscribe_under_the_id_of_a_request_that_waits_plants_nothing_the_gateway_forgot() {
    let (runtime, logs) = breakable_of(3);
    let (stopped, stopping, running) = one_stopped_of_three(&runtime, &logs);
    let mut wired = Wired::new(&runtime, Limits::default(), WireConfig::default());

    // A command goes to the partition that has stopped, and its refusal is
    // not passed on yet.
    wired.send(&Message::command(9, "deposit", stopped, "5"));
    let command_refused = wired.take(1).pop().unwrap();
    assert_eq!(wired.gateway_counts(), counts(1, 0));

    subscribe_twice_more_under(
        &mut wired,
        &runtime,
        &logs[1],
        command_refused,
        &stopping,
        &running,
    );
    let replies = wired.nobody_holds_what_another_forgot();
    // Neither subscribe was taken: the id had been used.
    assert_eq!(bad_messages(&replies, 9), 2, "{replies:?}");
    runtime.shutdown();
}
