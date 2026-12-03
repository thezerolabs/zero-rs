//! An edge port's share of the blob queue, and a tenant's part of it: the
//! blob jobs of a port, and of one tenant on it, are held by the rule and
//! the arithmetic that hold its requests in a partition's queue, so that one
//! tenant cannot fill the queue for every other, through one port or more.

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

    /// Waits until a write has come to the gate.
    fn wait_held(&self) {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, LONG, |state| state.1 == 0)
            .unwrap();
        assert!(state.1 > 0, "no write came to the gate");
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
}

/// Stores blobs for `tenant` through `port` until one is refused, and
/// returns how many were queued. The refusal must be for the tenant's part.
fn flood(port: &mut EdgePort<Ledger>, tenant: &'static [u8], next: &mut u64) -> usize {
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
                assert_eq!(
                    refusal.detail,
                    "the tenant has its whole part of this edge's share of the blob queue in use"
                );
                return queued;
            }
        }
    }
}

/// Holds the one worker at the gate with a job of `port`'s, so that the
/// jobs that follow stay in the queue.
fn hold_worker(port: &mut EdgePort<Ledger>, gate: &Gate, next: &mut u64) {
    gate.close();
    *next += 1;
    port.store_blob_for(
        1,
        *next,
        Bytes::from_static(b"x"),
        Bytes::from_static(b"held"),
    )
    .unwrap();
    gate.wait_held();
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
