//! An edge port's share of the blob queue, and a tenant's part of it: the
//! blob jobs of a port, and of one tenant on it, are held by the rule and
//! the arithmetic that hold its requests in a partition's queue, in places
//! and in the bytes of the blobs that wait, so that one tenant cannot fill
//! the queue for every other, through one port or more.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{EdgeEvent, EdgePort, Runtime};
use zr_core::{BlobRef, BlobStore, BlobWriteId, RefusalCode, StoreError};
use zr_testkit::ledger::Ledger;

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

/// A gate that the blob store's writes wait at until it is opened.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl Gate {
    fn pass(&self) {
        let mut state = self.state.lock().unwrap();
        state.1 += 1;
        self.changed.notify_all();
        while !state.0 {
            state = self.changed.wait(state).unwrap();
        }
    }

    fn open(&self) {
        self.state.lock().unwrap().0 = true;
        self.changed.notify_all();
    }

    /// Closes the gate again, with no write held at it.
    fn close(&self) {
        *self.state.lock().unwrap() = (false, 0);
    }

    /// Waits until `writes` writes have come to the gate.
    fn wait_held(&self, writes: usize) {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, LONG, |state| state.1 < writes)
            .unwrap();
        assert!(
            state.1 >= writes,
            "{} of {writes} writes came to the gate",
            state.1
        );
    }
}

/// Opens the gate when it is dropped, so that a test that fails with a
/// write held at the gate does not leave the worker waiting there.
struct OpenAtEnd(Arc<Gate>);

impl Drop for OpenAtEnd {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// A blob store whose writes wait at a gate.
struct Gated {
    inner: Box<dyn BlobStore>,
    gate: Arc<Gate>,
}

impl BlobStore for Gated {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.inner.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        self.gate.pass();
        self.inner.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.inner.finish(id)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.inner.abort(id)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains(blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read(blob, offset, buf)
    }

    fn share(&self) -> Option<Box<dyn BlobStore>> {
        Some(Box::new(Gated {
            inner: self.inner.share()?,
            gate: self.gate.clone(),
        }))
    }
}

/// The refusal of a job past its tenant's part.
const PART: &str = "the tenant has its whole part of this edge's share of the blob queue in use";

/// The refusal of a job past the port's share.
const SHARE: &str = "this edge has its whole share of the blob queue in use";

/// The refusal of a blob past its tenant's part of the bytes.
const PART_BYTES: &str =
    "the tenant has its whole part of this edge's share of the blob queue's bytes in use";

/// The same for the requests that name no tenant.
const NO_TENANT_BYTES: &str = "the requests that name no tenant have their whole part of this edge's share of the blob queue's bytes in use";

/// The refusal of a blob past its tenant's part of the bytes that may wait
/// in the blob queue, over every edge port.
const TENANT_BYTES_EVERYWHERE: &str =
    "the tenant has its whole part of the blob queue's bytes in use, over every edge";

/// The same for the blobs that name no tenant.
const NO_TENANT_BYTES_EVERYWHERE: &str = "the requests that name no tenant have their whole part of the blob queue's bytes in use, over every edge";

/// Stores blobs for `tenant` through `port` until one is refused, and
/// returns how many were queued. The refusal must be for the tenant's part.
fn flood(port: &mut EdgePort<Ledger>, tenant: &'static [u8], next: &mut u64) -> usize {
    flood_until(port, tenant, next, PART)
}

/// The same, with the refusal's detail `detail`.
fn flood_until(
    port: &mut EdgePort<Ledger>,
    tenant: &'static [u8],
    next: &mut u64,
    detail: &str,
) -> usize {
    let mut queued = 0;
    loop {
        assert!(queued <= 64, "the tenant was never turned away");
        *next += 1;
        let stored = port.store_blob_for(
            1,
            *next,
            Bytes::from_static(tenant),
            Bytes::from(next.to_le_bytes().to_vec()),
        );
        match stored {
            Ok(()) => queued += 1,
            Err(refusal) => {
                assert_eq!(refusal.code, RefusalCode::Overloaded);
                assert_eq!(refusal.detail, detail);
                return queued;
            }
        }
    }
}

/// Stores blobs for `tenant` through `port` until one is refused, after at
/// most `most` are queued, and returns how many were queued and the refusal.
fn fill(
    port: &mut EdgePort<Ledger>,
    tenant: &'static [u8],
    next: &mut u64,
    most: usize,
) -> (usize, zr_core::Refusal) {
    let mut queued = 0;
    loop {
        assert!(queued <= most, "the port was never turned away");
        *next += 1;
        let stored = port.store_blob_for(
            1,
            *next,
            Bytes::from_static(tenant),
            Bytes::from(next.to_le_bytes().to_vec()),
        );
        match stored {
            Ok(()) => queued += 1,
            Err(refusal) => return (queued, refusal),
        }
    }
}

/// Holds the one worker at the gate with a job of `port`'s for tenant x,
/// so that the jobs that follow stay in the queue.
fn hold_worker(port: &mut EdgePort<Ledger>, gate: &Gate, next: &mut u64) {
    hold_worker_for(port, gate, next, b"x");
}

/// The same, with a job of `tenant`'s.
fn hold_worker_for(
    port: &mut EdgePort<Ledger>,
    gate: &Gate,
    next: &mut u64,
    tenant: &'static [u8],
) {
    gate.close();
    *next += 1;
    port.store_blob_for(
        1,
        *next,
        Bytes::from_static(tenant),
        Bytes::from_static(b"held"),
    )
    .unwrap();
    gate.wait_held(1);
}

/// Reads `count` answers from `port`, each a blob stored.
fn stored(port: &mut EdgePort<Ledger>, count: usize) {
    let mut stored = 0;
    let deadline = Instant::now() + LONG;
    while stored < count {
        assert!(Instant::now() < deadline, "the blobs were never stored");
        match port.poll() {
            Some(EdgeEvent::BlobStored { result, .. }) => {
                result.expect("stored");
                stored += 1;
            }
            Some(_) => panic!("the port was answered with something other than a stored blob"),
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

#[test]
fn one_tenant_that_floods_the_blob_queue_through_two_ports_leaves_another_tenant_room() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 1;
            cfg.blob_queue = 64;
        })
        .start()
        .unwrap();
    // With two ports each has (64 - 64 / 8) / 3 = 18 places of the blob
    // queue, as of a partition's queue of 64, and a tenant alone half that.
    let mut first = runtime.edge(|| {}).unwrap();
    let mut second = runtime.edge(|| {}).unwrap();
    let _open = OpenAtEnd(gate.clone());
    let mut next = 0;
    hold_worker(&mut first, &gate, &mut next);

    // Tenant a takes its part on each port; tenant b then finds half of
    // what a leaves of the first port's share.
    assert_eq!(flood(&mut first, b"a", &mut next), 9);
    assert_eq!(flood(&mut second, b"a", &mut next), 9);
    assert_eq!(flood(&mut first, b"b", &mut next), 4);
    assert_eq!((first.tenant_refused(), second.tenant_refused()), (2, 1));

    gate.open();
    stored(&mut first, 1 + 9 + 4);
    stored(&mut second, 9);

    // Once the queue has drained, tenant a has its part again.
    hold_worker(&mut first, &gate, &mut next);
    assert_eq!(flood(&mut first, b"a", &mut next), 9);
    gate.open();
    stored(&mut first, 1 + 9);
    drop((first, second));
    runtime.shutdown();
}

#[test]
fn an_edge_port_is_held_to_its_share_of_the_blob_queue() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 1;
            cfg.blob_queue = 16;
        })
        .start()
        .unwrap();
    // One port has (16 - 16 / 8) / 2 = 7 places of the blob queue while a
    // blob job of the embedding program's is waiting. Its jobs name no
    // tenant, and it has carried none, so the share alone bounds them.
    let mut port = runtime.edge(|| {}).unwrap();
    let handle = runtime.handle();
    let _open = OpenAtEnd(gate.clone());
    let mut next = 0;
    for round in 0..2 {
        hold_worker_for(&mut port, &gate, &mut next, b"");
        let waiting = handle.store_blob(Bytes::from_static(b"waiting"));
        assert!(
            !waiting.is_ready(),
            "round {round}: the embedding program's first blob was refused"
        );
        assert_eq!(
            flood_until(&mut port, b"", &mut next, SHARE),
            7,
            "round {round}"
        );
        assert_eq!(
            (port.share_refused(), port.tenant_refused()),
            (round + 1, 0),
            "round {round}"
        );
        // The queue has room past the port's share: another blob of the
        // embedding program's is taken, and waits with the others.
        let own = handle.store_blob(Bytes::from_static(b"own"));
        assert!(
            !own.is_ready(),
            "round {round}: the embedding program was refused"
        );
        gate.open();
        stored(&mut port, 1 + 7);
        for (label, call) in [("first", waiting), ("second", own)] {
            let Ok(stored_own) = call.wait_timeout(LONG) else {
                panic!("round {round}: the embedding program's {label} blob was never stored");
            };
            assert!(stored_own.is_ok(), "round {round} {label}: {stored_own:?}");
        }
    }
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_lone_port_that_carries_no_tenants_is_held_by_the_blob_queue_alone() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| cfg.blob_workers = 1)
        .start()
        .unwrap();
    // The default blob queue, which held a lone port's jobs alone in 0.2.0.
    assert_eq!(runtime.config().blob_queue, 1_024);
    let mut port = runtime.edge(|| {}).unwrap();
    let _open = OpenAtEnd(gate.clone());
    let mut next = 0;

    // One port, no tenant seen and no blob job of the embedding program's:
    // its jobs are held by the queue alone, and the one past the 1,024 is
    // refused by the full queue, with no share or part named.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let (queued, refusal) = fill(&mut port, b"", &mut next, 1_024);
    assert_eq!(queued, 1_024, "refused with {refusal:?}");
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Overloaded, "")
    );
    assert_eq!((port.share_refused(), port.tenant_refused()), (0, 0));

    // A second port made while they wait: the queue is full, so its job is
    // refused with no detail; and the first port, now past its share for
    // two ports, (1,024 - 1,024 / 8) / 3 = 298, is refused at its share.
    let mut second = runtime.edge(|| {}).unwrap();
    let (queued, refusal) = fill(&mut second, b"", &mut next, 0);
    assert_eq!((queued, refusal.detail.as_str()), (0, ""));
    let (queued, refusal) = fill(&mut port, b"", &mut next, 0);
    assert_eq!((queued, refusal.detail.as_str()), (0, SHARE));
    gate.open();
    stored(&mut port, 1 + 1_024);

    // Once they are taken, each of the two ports has its share.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    for (at, port) in [&mut port, &mut second].into_iter().enumerate() {
        let (queued, refusal) = fill(port, b"", &mut next, 298);
        assert_eq!((queued, refusal.detail.as_str()), (298, SHARE), "port {at}");
    }
    gate.open();
    stored(&mut port, 1 + 298);
    stored(&mut second, 298);
    drop((port, second));
    runtime.shutdown();
}

#[test]
fn a_lone_port_regains_the_queue_less_a_reserve_once_the_embedding_programs_blob_jobs_leave() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| cfg.blob_workers = 1)
        .start()
        .unwrap();
    assert_eq!(runtime.config().blob_queue, 1_024);
    let mut port = runtime.edge(|| {}).unwrap();
    let handle = runtime.handle();
    let _open = OpenAtEnd(gate.clone());
    let mut next = 0;

    // The embedding program stores one blob and the worker finishes it.
    gate.open();
    let first = handle.store_blob(Bytes::from_static(b"first"));
    assert!(matches!(first.wait_timeout(LONG), Ok(Ok(_))));

    // With no job of the embedding program's waiting, the lone port is not
    // stuck at its share of 448: it may use the queue less the eighth kept
    // in reserve (1,024 - 128 = 896).
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let (queued, refusal) = fill(&mut port, b"", &mut next, 896);
    assert_eq!(queued, 896, "refused with {refusal:?}");
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Overloaded, SHARE)
    );
    assert_eq!((port.share_refused(), port.tenant_refused()), (1, 0));

    // Even with the port at its whole 896 places, the embedding program's
    // next blob job enters the reserve rather than hitting a full queue.
    let own = handle.store_blob(Bytes::from_static(b"own"));
    assert!(
        !own.is_ready(),
        "the embedding program's next job was refused"
    );
    let (queued, refusal) = fill(&mut port, b"", &mut next, 0);
    assert_eq!((queued, refusal.detail.as_str()), (0, SHARE));
    gate.open();
    stored(&mut port, 1 + 896);
    assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));

    // While a job of the embedding program's is waiting, the port is held
    // to its share of (1,024 - 128) / 2 = 448.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let waiting = handle.store_blob(Bytes::from_static(b"waiting"));
    assert!(!waiting.is_ready());
    let (queued, refusal) = fill(&mut port, b"", &mut next, 448);
    assert_eq!(queued, 448, "refused with {refusal:?}");
    assert_eq!(refusal.detail, SHARE);
    gate.open();
    stored(&mut port, 1 + 448);
    assert!(matches!(waiting.wait_timeout(LONG), Ok(Ok(_))));

    // Once that job leaves the queue, the lone port regains 896 places.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let (queued, refusal) = fill(&mut port, b"", &mut next, 896);
    assert_eq!(queued, 896, "refused with {refusal:?}");
    assert_eq!(refusal.detail, SHARE);
    gate.open();
    stored(&mut port, 1 + 896);
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_lone_port_keeps_a_reserve_after_an_embedded_blob_hits_a_full_queue() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 1;
            cfg.blob_queue = 16;
        })
        .start()
        .unwrap();
    let mut port = runtime.edge(|| {}).unwrap();
    let handle = runtime.handle();
    let _open = OpenAtEnd(gate.clone());
    let mut next = 0;

    // Before the embedding program has sent anything, the lone port fills
    // all 16 places; the embedding program's first call meets the full
    // queue, which marks that it uses the queue without leaving a phantom
    // waiting count behind.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let (queued, refusal) = fill(&mut port, b"", &mut next, 16);
    assert_eq!((queued, refusal.detail.as_str()), (16, ""));
    let Ok(first) = handle
        .store_blob(Bytes::from_static(b"first"))
        .wait_timeout(LONG)
    else {
        panic!("the embedding program's first blob was never answered");
    };
    assert_eq!(first.unwrap_err().code, RefusalCode::Overloaded);
    gate.open();
    stored(&mut port, 1 + 16);

    // Next round: the lone port is held to 16 - 2 = 14 (not 16, and not 7),
    // so the embedding program's retry enters the reserve.
    hold_worker_for(&mut port, &gate, &mut next, b"");
    let (queued, refusal) = fill(&mut port, b"", &mut next, 14);
    assert_eq!((queued, refusal.detail.as_str()), (14, SHARE));
    let retry = handle.store_blob(Bytes::from_static(b"retry"));
    assert!(!retry.is_ready(), "the retry hit a full queue");
    gate.open();
    stored(&mut port, 1 + 14);
    assert!(matches!(retry.wait_timeout(LONG), Ok(Ok(_))));
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_tenant_that_sends_four_blobs_of_the_largest_size_leaves_another_tenant_on_its_port_room() {
    const LARGEST: usize = 1024;
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = 4;
            cfg.blob_queue = 64;
            cfg.max_blob = LARGEST as u64;
        })
        .start()
        .unwrap();
    // With four workers 4 x 1,024 bytes may wait. One port has
    // (4,096 - 4,096 / 8) / 2 = 1,792 of them, and a tenant alone half that,
    // 896, as a port has of a partition's queue of 4,096 places; a blob
    // larger than a tenant's part counts as the part. The queue's 64 places
    // bound nothing here.
    let mut port = runtime.edge(|| {}).unwrap();
    let handle = runtime.handle();
    let _open = OpenAtEnd(gate.clone());
    // The embedding program's blobs hold the four workers at the gate, so
    // that the port's blobs wait in the queue.
    gate.close();
    let own: Vec<_> = (0..4)
        .map(|_| handle.store_blob(Bytes::from_static(b"held")))
        .collect();
    gate.wait_held(4);
    let mut next = 0;
    let mut send = |port: &mut EdgePort<Ledger>, tenant: &'static [u8], bytes: usize| {
        next += 1;
        port.store_blob_for(
            1,
            next,
            Bytes::from_static(tenant),
            Bytes::from(vec![7; bytes]),
        )
    };

    // Tenant a sends four blobs of the largest size, as many as the bytes
    // that may wait. Tenant b then finds half of what a leaves of the
    // port's share: (1,792 - 896) / 2 = 448 bytes.
    let a: Vec<_> = (0..4).map(|_| send(&mut port, b"a", LARGEST)).collect();
    let b = send(&mut port, b"b", 448);
    assert!(b.is_ok(), "tenant b was refused: {b:?}");
    assert!(a[0].is_ok(), "tenant a was refused: {:?}", a[0]);
    for refused in &a[1..] {
        let refusal = refused.as_ref().unwrap_err();
        assert_eq!(
            (refusal.code, refusal.detail.as_str()),
            (RefusalCode::Overloaded, PART_BYTES)
        );
    }
    let refusal = send(&mut port, b"b", 1).unwrap_err();
    assert_eq!(refusal.detail, PART_BYTES);
    // Requests that name no tenant count as one more tenant, now that the
    // port carries tenants: (1,792 - 1,344) / 2 = 224 bytes.
    let none = send(&mut port, b"", 224);
    assert!(none.is_ok(), "{none:?}");
    let refusal = send(&mut port, b"", 1).unwrap_err();
    assert_eq!(refusal.detail, NO_TENANT_BYTES);
    // A blob over the limit is refused as too large, not as overloaded.
    let refusal = send(&mut port, b"a", LARGEST + 1).unwrap_err();
    assert_eq!(refusal.code, RefusalCode::TooLarge);
    assert_eq!((port.share_refused(), port.tenant_refused()), (0, 5));

    gate.open();
    stored(&mut port, 3);
    for own in own {
        let Ok(stored_own) = own.wait_timeout(LONG) else {
            panic!("the embedding program's blob was never stored");
        };
        assert!(stored_own.is_ok(), "{stored_own:?}");
    }
    // Once the queue has drained, tenant a's largest blob is taken again.
    let again = send(&mut port, b"a", LARGEST);
    assert!(again.is_ok(), "{again:?}");
    stored(&mut port, 1);
    drop(port);
    runtime.shutdown();
}

#[test]
fn a_blob_over_the_largest_size_is_refused_as_too_large_before_any_bound_is_looked_at() {
    const LARGEST: usize = 1024;
    // Two servers: with a tenant at its part of a port's share of the blob
    // queue, and with a tenant at its most in flight.
    for in_flight in [None, std::num::NonZeroUsize::new(3)] {
        let gate = Arc::new(Gate::default());
        let runtime = Runtime::builder(Ledger)
            .memory()
            .blobs(Gated {
                inner: Box::new(zr_blob::MemBlobStore::new()),
                gate: gate.clone(),
            })
            .configure(|cfg| {
                cfg.blob_workers = 1;
                cfg.blob_queue = 64;
                cfg.max_blob = LARGEST as u64;
                cfg.tenant_in_flight = in_flight;
            })
            .start()
            .unwrap();
        let mut port = runtime.edge(|| {}).unwrap();
        let _open = OpenAtEnd(gate.clone());
        let mut next = 0;
        hold_worker(&mut port, &gate, &mut next);
        let why = match in_flight {
            // One port has (64 - 64 / 8) / 2 = 28 places of the blob queue,
            // and a tenant alone 14.
            None => {
                assert_eq!(flood(&mut port, b"a", &mut next), 14);
                "with the tenant at its part of the port's share"
            }
            Some(_) => {
                let detail = "the tenant has 3 requests waiting on this edge, the most one edge takes for one tenant";
                assert_eq!(flood_until(&mut port, b"a", &mut next, detail), 3);
                "with the tenant at its most in flight"
            }
        };
        next += 1;
        let refusal = port
            .store_blob_for(
                1,
                next,
                Bytes::from_static(b"a"),
                Bytes::from(vec![7; LARGEST + 1]),
            )
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.retry_after_ms),
            (RefusalCode::TooLarge, 0),
            "a blob to store, {why}: {refusal:?}"
        );
        next += 1;
        let too_long = BlobRef {
            hash: [7; 32],
            len: LARGEST as u64 + 1,
        };
        let refusal = port
            .load_blob_for(1, next, Bytes::from_static(b"a"), too_long)
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.retry_after_ms),
            (RefusalCode::TooLarge, 0),
            "a blob to load, {why}: {refusal:?}"
        );
        assert_eq!(
            (port.share_refused(), port.tenant_refused()),
            (0, 1),
            "{why}"
        );
        gate.open();
        drop(port);
        runtime.shutdown();
    }
}

/// Stores a blob of `bytes` bytes for `tenant` through `port`, under the
/// request id after `next`.
fn send(
    port: &mut EdgePort<Ledger>,
    next: &mut u64,
    tenant: &'static [u8],
    bytes: usize,
) -> Result<(), zr_core::Refusal> {
    *next += 1;
    port.store_blob_for(
        1,
        *next,
        Bytes::from_static(tenant),
        Bytes::from(vec![7; bytes]),
    )
}

/// A runtime with `workers` blob workers, blobs of at most `largest` bytes
/// and a blob store whose writes wait at `gate`.
fn gated(gate: &Arc<Gate>, workers: usize, largest: usize) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .blobs(Gated {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
        })
        .configure(|cfg| {
            cfg.blob_workers = workers;
            cfg.blob_queue = 64;
            cfg.max_blob = largest as u64;
        })
        .start()
        .unwrap()
}

/// Holds every one of the `workers` blob workers at the gate with a blob of
/// the embedding program's, so that the ports' blobs wait in the queue, and
/// gives the calls that wait for them.
fn hold_workers(
    runtime: &Runtime<Ledger>,
    gate: &Gate,
    workers: usize,
) -> Vec<zero_rs_runtime::Call<Result<BlobRef, zr_core::Refusal>>> {
    gate.close();
    let handle = runtime.handle();
    let own: Vec<_> = (0..workers)
        .map(|_| handle.store_blob(Bytes::from_static(b"held")))
        .collect();
    gate.wait_held(workers);
    own
}

#[test]
fn one_tenant_cannot_fill_the_bytes_that_may_wait_through_more_ports_than_workers() {
    const LARGEST: usize = 1024;
    let gate = Arc::new(Gate::default());
    // Two workers, and three ports. Once the ports carry tenants at least
    // three blobs of the largest size may wait: 3 x 1,024 bytes.
    let runtime = gated(&gate, 2, LARGEST);
    let mut ports: Vec<_> = (0..3).map(|_| runtime.edge(|| {}).unwrap()).collect();
    let _open = OpenAtEnd(gate.clone());
    let own = hold_workers(&runtime, &gate, 2);
    let mut next = 0;

    // Tenant a sends a blob of the largest size through each port. Over
    // every port a tenant holds at most half of what the others leave of
    // the bytes that may wait: the first is taken, the others are refused.
    let a: Vec<_> = ports
        .iter_mut()
        .map(|port| send(port, &mut next, b"a", LARGEST))
        .collect();
    assert!(a[0].is_ok(), "tenant a was refused: {:?}", a[0]);
    for refused in &a[1..] {
        let refusal = refused.as_ref().unwrap_err();
        assert_eq!(
            (refusal.code, refusal.detail.as_str()),
            (RefusalCode::Overloaded, TENANT_BYTES_EVERYWHERE)
        );
    }
    // Tenant b then finds half of what a leaves: (3,072 - 1,024) / 2 = 1,024
    // bytes, and not one more.
    let b = send(&mut ports[1], &mut next, b"b", LARGEST);
    assert!(b.is_ok(), "tenant b was refused: {b:?}");
    let refusal = send(&mut ports[2], &mut next, b"b", 1).unwrap_err();
    assert_eq!(refusal.detail, TENANT_BYTES_EVERYWHERE);
    let refused: Vec<_> = ports.iter().map(|port| port.tenant_refused()).collect();
    assert_eq!(refused, [0, 1, 2]);

    // Once the workers have taken them, tenant a's count is back to none.
    gate.open();
    stored(&mut ports[0], 1);
    stored(&mut ports[1], 1);
    for own in own {
        assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
    }
    let own = hold_workers(&runtime, &gate, 2);
    assert!(send(&mut ports[2], &mut next, b"a", LARGEST).is_ok());
    gate.open();
    stored(&mut ports[2], 1);
    for own in own {
        assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
    }
    drop(ports);
    runtime.shutdown();
}

#[test]
fn with_one_worker_a_tenants_blob_of_the_largest_size_leaves_another_tenant_room() {
    const LARGEST: usize = 1024;
    let gate = Arc::new(Gate::default());
    // One worker. Once the ports carry tenants, three times the largest
    // blob may wait, so that a tenant, which holds at most half of what the
    // others leave, can still have a blob of the largest size wait.
    let runtime = gated(&gate, 1, LARGEST);
    let mut ports: Vec<_> = (0..2).map(|_| runtime.edge(|| {}).unwrap()).collect();
    let _open = OpenAtEnd(gate.clone());
    let own = hold_workers(&runtime, &gate, 1);
    let mut next = 0;
    let first = send(&mut ports[0], &mut next, b"a", LARGEST);
    assert!(first.is_ok(), "{first:?}");
    let refusal = send(&mut ports[1], &mut next, b"a", LARGEST).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Overloaded, TENANT_BYTES_EVERYWHERE)
    );
    // Tenant b finds (3,072 - 1,024) / 2 = 1,024 bytes.
    let b = send(&mut ports[1], &mut next, b"b", LARGEST);
    assert!(b.is_ok(), "tenant b was refused: {b:?}");
    gate.open();
    stored(&mut ports[0], 1);
    stored(&mut ports[1], 1);
    for own in own {
        assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
    }
    drop(ports);
    runtime.shutdown();
}

#[test]
fn with_one_or_two_workers_another_tenants_blob_of_the_largest_size_is_served() {
    const LARGEST: usize = 1024;
    for workers in [1, 2] {
        let gate = Arc::new(Gate::default());
        let runtime = gated(&gate, workers, LARGEST);
        let mut ports: Vec<_> = (0..2).map(|_| runtime.edge(|| {}).unwrap()).collect();
        let _open = OpenAtEnd(gate.clone());
        let own = hold_workers(&runtime, &gate, workers);
        let mut next = 0;
        // Tenant a has a blob of the largest size wait; tenant b, which
        // holds at most half of what a leaves of the bytes that may wait,
        // still has one of the largest size wait beside it.
        let a = send(&mut ports[0], &mut next, b"a", LARGEST);
        assert!(a.is_ok(), "{workers} workers, tenant a: {a:?}");
        let b = send(&mut ports[1], &mut next, b"b", LARGEST);
        assert!(b.is_ok(), "{workers} workers, tenant b was refused: {b:?}");
        gate.open();
        stored(&mut ports[0], 1);
        stored(&mut ports[1], 1);
        for own in own {
            assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
        }
        drop(ports);
        runtime.shutdown();
    }
}

#[test]
fn a_server_that_carries_no_tenants_lets_one_blob_of_the_largest_size_wait_for_each_worker() {
    const LARGEST: usize = 1024;
    for workers in [1, 4] {
        let gate = Arc::new(Gate::default());
        let runtime = gated(&gate, workers, LARGEST);
        let mut port = runtime.edge(|| {}).unwrap();
        let _open = OpenAtEnd(gate.clone());
        let own = hold_workers(&runtime, &gate, workers);
        let mut next = 0;
        // Blobs that name no tenant, through a port that has carried none,
        // are held by the bytes that may wait alone: one blob of the
        // largest size for each worker. One byte more is refused as
        // overloaded, with no part of anything named.
        for sent in 0..workers {
            let queued = send(&mut port, &mut next, b"", LARGEST);
            assert!(queued.is_ok(), "{workers} workers, blob {sent}: {queued:?}");
        }
        let refusal = send(&mut port, &mut next, b"", 1).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.detail.as_str()),
            (RefusalCode::Overloaded, ""),
            "{workers} workers"
        );
        assert_eq!(
            (port.share_refused(), port.tenant_refused()),
            (0, 0),
            "{workers} workers"
        );
        gate.open();
        stored(&mut port, workers);
        for own in own {
            assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
        }
        drop(port);
        runtime.shutdown();
    }
}

#[test]
fn once_a_tenant_is_seen_the_blobs_that_name_no_tenant_are_held_as_one_tenant_over_every_port() {
    const LARGEST: usize = 1024;
    let gate = Arc::new(Gate::default());
    let runtime = gated(&gate, 4, LARGEST);
    let mut plain = runtime.edge(|| {}).unwrap();
    let mut tenants = runtime.edge(|| {}).unwrap();
    let _open = OpenAtEnd(gate.clone());
    let own = hold_workers(&runtime, &gate, 4);
    let mut next = 0;

    // With no tenant seen yet, the blobs that name none take all the bytes
    // that may wait: 4 x 1,024.
    for sent in 0..4 {
        let queued = send(&mut plain, &mut next, b"", LARGEST);
        assert!(queued.is_ok(), "blob {sent}: {queued:?}");
    }
    // A tenant that comes now finds no byte left, and is refused as
    // overloaded until the workers take those blobs, which were let in
    // before any tenant was seen.
    let refusal = send(&mut tenants, &mut next, b"a", 1).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Overloaded, "")
    );
    gate.open();
    stored(&mut plain, 4);
    for own in own {
        assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
    }

    // From then on the blobs that name no tenant are one tenant, over every
    // port, even one that has carried no tenant: they hold at most half of
    // what the others leave, two blobs of the largest size of the four.
    let own = hold_workers(&runtime, &gate, 4);
    for sent in 0..2 {
        let queued = send(&mut plain, &mut next, b"", LARGEST);
        assert!(
            queued.is_ok(),
            "blob {sent} once a tenant was seen: {queued:?}"
        );
    }
    let refusal = send(&mut plain, &mut next, b"", LARGEST).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Overloaded, NO_TENANT_BYTES_EVERYWHERE)
    );
    assert_eq!((plain.share_refused(), plain.tenant_refused()), (0, 1));
    // Tenant a finds half of what they leave: (4,096 - 2,048) / 2 bytes, a
    // blob of the largest size.
    let a = send(&mut tenants, &mut next, b"a", LARGEST);
    assert!(a.is_ok(), "tenant a was refused: {a:?}");
    gate.open();
    stored(&mut plain, 2);
    stored(&mut tenants, 1);
    for own in own {
        assert!(matches!(own.wait_timeout(LONG), Ok(Ok(_))));
    }
    drop((plain, tenants));
    runtime.shutdown();
}
