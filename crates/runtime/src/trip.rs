//! For this crate's tests only: a way to make a partition's thread panic at
//! a named place outside the guard around its turns, and the tests of what
//! then becomes of its callers.

use std::sync::{Arc, Mutex};

use zr_core::{App, PartitionId};

use crate::shared::Shared;

/// Where a partition's thread can be made to panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// As it starts to deal with a panic of the application.
    AfterPanic,
    /// On its way to sleep, with nothing to do.
    Sleep,
    /// As it starts to wind down.
    WindDown,
}

/// The partitions that are to panic, and where. A runtime is named by the
/// address of what its threads share.
static ARMED: Mutex<Vec<(usize, PartitionId, Place)>> = Mutex::new(Vec::new());

fn armed() -> std::sync::MutexGuard<'static, Vec<(usize, PartitionId, Place)>> {
    ARMED.lock().unwrap_or_else(|e| e.into_inner())
}

fn name<A: App>(shared: &Arc<Shared<A>>) -> usize {
    Arc::as_ptr(shared) as *const () as usize
}

/// Takes its entry back when it is dropped, so that a test that ends early
/// leaves nothing armed for a runtime that comes to live at the same
/// address.
pub(crate) struct Armed(usize, PartitionId, Place);

impl Drop for Armed {
    fn drop(&mut self) {
        armed().retain(|entry| *entry != (self.0, self.1, self.2));
    }
}

/// Makes the thread of `partition` panic the next time it is at `place`.
pub(crate) fn arm<A: App>(shared: &Arc<Shared<A>>, partition: PartitionId, place: Place) -> Armed {
    let entry = (name(shared), partition, place);
    armed().push(entry);
    Armed(entry.0, entry.1, entry.2)
}

/// Called by a partition's thread at `place`: panics, once, if it was armed
/// to.
pub(crate) fn at<A: App>(shared: &Arc<Shared<A>>, partition: PartitionId, place: Place) {
    let entry = (name(shared), partition, place);
    let mut armed = armed();
    let Some(found) = armed.iter().position(|a| *a == entry) else {
        return;
    };
    armed.swap_remove(found);
    drop(armed);
    panic!("tripped at {place:?}");
}

mod tests {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use zr_core::{
        App, ApplyCtx, CodecError, DecideCtx, PartitionId, QueryCtx, Refusal, RefusalCode,
    };
    use zr_io::{Faults, SimClock, SimDisk};

    use super::{Place, arm};
    use crate::shared::Shared;
    use crate::{
        DirStorage, EdgeEvent, EdgePort, GroupConfig, Inbound, Origin, Outcome, PeerLinks,
        ReplicaConfig, Runtime,
    };

    /// Far longer than anything here takes when it works.
    const LONG: Duration = Duration::from_secs(20);
    /// Long enough for a thread to do what it is waited for, and short
    /// enough to wait out when it never does.
    const SOON: Duration = Duration::from_secs(5);

    /// The command [`Jumpy`] waits with until its gate is opened.
    const WAIT: u64 = 99;
    /// The command [`Jumpy`] cannot decide.
    const UNDECIDED: u64 = 13;

    /// Holds up whoever waits at it until it is opened, and counts them.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        waiting: AtomicUsize,
    }

    impl Gate {
        fn wait(&self) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + LONG;
            let mut open = self.open.lock().unwrap();
            while !*open && Instant::now() < deadline {
                open = self.opened.wait_timeout(open, LONG).unwrap().0;
            }
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// An application that adds up what it is sent, and waits or fails
    /// where its commands tell it to.
    struct Jumpy {
        gate: Arc<Gate>,
    }

    impl App for Jumpy {
        type Command = u64;
        type Query = ();
        type Fact = u64;
        type Reply = u64;
        type Answer = u64;
        type Rejection = ();
        type State = u64;

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            state: &u64,
            command: &u64,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<u64, ()> {
            if *command == WAIT {
                self.gate.wait();
            }
            assert!(*command != UNDECIDED, "thirteen cannot be decided");
            facts.push(*command);
            Ok(state + command)
        }

        fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
            *state += fact;
        }

        fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, _ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<u64>, CodecError> {
            bytes
                .try_into()
                .map(|b| zr_core::DecodeOutcome::Value(u64::from_le_bytes(b)))
                .map_err(|_| CodecError::new("not eight bytes"))
        }

        fn encode_reply(&self, reply: &u64, _ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<u64>, CodecError> {
            self.decode_fact(bytes, ctx)
        }
    }

    /// A disk in memory whose writes take no time.
    fn disk() -> SimDisk {
        let disk = SimDisk::new(1, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        disk
    }

    /// A runtime of one partition that takes one request a turn, so that
    /// what is sent while its thread is held up stays in its queue.
    fn single(gate: &Arc<Gate>) -> Runtime<Jumpy> {
        Runtime::builder(Jumpy { gate: gate.clone() })
            .partitions(1)
            .configure(|cfg| cfg.intake_burst = 1)
            .storage(DirStorage::new(disk().dir("data")))
            .start()
            .unwrap()
    }

    /// The links of a group of one: there is no one to send to.
    struct NoPeers;

    impl PeerLinks for NoPeers {
        fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
            Ok(())
        }

        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }

        fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
            false
        }

        fn stop(&self) {}
    }

    /// Timers for a group that forms quickly.
    fn quick(c: &mut ReplicaConfig) {
        c.heartbeat = 20_000_000;
        c.election_timeout = 300_000_000;
        c.request_timeout = 50_000_000;
    }

    /// The same as a group of one replica, which is the primary of its
    /// partition with its engine up.
    fn group_of_one(gate: &Arc<Gate>) -> Runtime<Jumpy> {
        let mut cfg = GroupConfig::new(7, 0, 1, zr_core::RoutingSeed::NONE);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Jumpy { gate: gate.clone() })
            .partitions(1)
            .configure(|cfg| cfg.intake_burst = 1)
            .storage(DirStorage::new(disk().dir("node")))
            .group(cfg, Arc::new(NoPeers))
            .start()
            .unwrap();
        let handle = runtime.handle();
        let deadline = Instant::now() + LONG;
        while !matches!(handle.command("a", 1).wait(), Outcome::Accepted { .. }) {
            assert!(
                Instant::now() < deadline,
                "the partition never took a command"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        runtime
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + SOON;
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The reason partition 0 gives for having stopped, once it has.
    fn stopped(shared: &Shared<Jumpy>) -> Option<String> {
        let part = &shared.parts[0];
        if !part.stopped.load(Ordering::SeqCst) {
            return None;
        }
        Some(part.reason.lock().unwrap().clone().unwrap_or_default())
    }

    /// What came out of a port for connection 1: request and outcome.
    type Seen = Vec<(u64, Outcome<Jumpy>)>;

    /// Polls `port` until every one of `requests` has an answer, and adds
    /// what came out to `seen`.
    fn until_answered(port: &mut EdgePort<Jumpy>, seen: &mut Seen, requests: &[u64]) {
        let deadline = Instant::now() + SOON;
        loop {
            let missing: Vec<u64> = requests
                .iter()
                .copied()
                .filter(|r| !seen.iter().any(|(s, o)| s == r && o.is_answer()))
                .collect();
            if missing.is_empty() {
                return;
            }
            match port.poll() {
                Some(EdgeEvent::Outcome {
                    request, outcome, ..
                }) => seen.push((request, outcome)),
                Some(_) => panic!("no blob was asked for"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "no answer to requests {missing:?}; so far {seen:?}"
                    );
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
    }

    /// The answers `seen` holds for `request`.
    fn answers(seen: &Seen, request: u64) -> Vec<&Outcome<Jumpy>> {
        seen.iter()
            .filter(|(r, outcome)| *r == request && outcome.is_answer())
            .map(|(_, outcome)| outcome)
            .collect()
    }

    fn refused(outcome: &Outcome<Jumpy>, code: RefusalCode) -> bool {
        outcome.refusal().is_some_and(|r| r.code == code)
    }

    /// Sends requests to a partition whose thread has failed, numbered from
    /// `first` on, until one is refused at the door, and checks that every
    /// one of them is told that the partition stopped, and `why`.
    ///
    /// A thread that gives up says so where health reads it before it
    /// closes its queue, so a sender who has seen the one may still get
    /// past the other. Its request is then refused by the thread as it
    /// empties the queue, once, in the same words as the door uses.
    fn told_at_the_door_in_the_end(
        port: &mut EdgePort<Jumpy>,
        seen: &mut Seen,
        first: u64,
        why: &str,
    ) {
        let told = |refusal: &Refusal| {
            assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
            assert!(refusal.detail.contains(why), "{refusal:?}");
        };
        let deadline = Instant::now() + SOON;
        let mut request = first;
        loop {
            match port.command(1, request, Origin::key("a"), None, 1) {
                // Refused at the door: the queue is closed.
                Err(refusal) => return told(&refusal),
                Ok(()) => {
                    until_answered(port, seen, &[request]);
                    let given = answers(seen, request);
                    assert_eq!(given.len(), 1, "{seen:?}");
                    let refusal = given[0]
                        .refusal()
                        .unwrap_or_else(|| panic!("a stopped partition decided: {seen:?}"));
                    told(refusal);
                }
            }
            assert!(
                Instant::now() < deadline,
                "the partition's queue was never closed; so far {seen:?}"
            );
            request += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Checks that nothing more comes out of `port` and that it waits for
    /// nothing.
    fn nothing_more(port: &mut EdgePort<Jumpy>, seen: &Seen) {
        std::thread::sleep(Duration::from_millis(20));
        assert!(port.poll().is_none(), "{seen:?}");
        assert_eq!(port.outstanding(), 0, "{seen:?}");
    }

    /// The application panics while it decides a request, and the thread
    /// panics again as it starts to deal with that, with two more requests
    /// in its queue.
    fn a_second_panic_leaves_no_caller_waiting(runtime: Runtime<Jumpy>, gate: &Gate) {
        let shared = runtime.shared.clone();
        let _armed = arm(&shared, 0, Place::AfterPanic);
        let mut port = runtime.edge(|| {}).unwrap();
        let mut seen = Seen::new();
        let waiting = gate.waiting.load(Ordering::SeqCst);
        // The thread is held up in the first request while the others are
        // queued behind it.
        port.command(1, 1, Origin::key("a"), None, WAIT).unwrap();
        port.flush();
        wait_for("the application to be held up", || {
            gate.waiting.load(Ordering::SeqCst) > waiting
        });
        port.command(1, 2, Origin::key("a"), None, UNDECIDED)
            .unwrap();
        for request in [3, 4] {
            port.command(1, request, Origin::key("a"), None, 1).unwrap();
        }
        assert_eq!(port.outstanding(), 4);
        gate.open();

        until_answered(&mut port, &mut seen, &[1, 2, 3, 4]);
        // Every request has one answer. The first was decided before the
        // thread failed: it is accepted if its record was durable by then,
        // and otherwise its caller is told that the partition stopped. The
        // second is the one the application panicked in. The last two were
        // never looked at.
        for request in [1, 2, 3, 4] {
            assert_eq!(answers(&seen, request).len(), 1, "{seen:?}");
        }
        let first = answers(&seen, 1)[0];
        assert!(
            matches!(first, Outcome::Accepted { .. }) || refused(first, RefusalCode::Stopped),
            "{seen:?}"
        );
        assert!(answers(&seen, 2)[0].refusal().is_some(), "{seen:?}");
        for request in [3, 4] {
            assert!(
                refused(answers(&seen, request)[0], RefusalCode::Stopped),
                "{seen:?}"
            );
        }
        let reason = stopped(&shared).expect("health says that the partition stopped");
        assert!(reason.contains("tripped at AfterPanic"), "{reason}");
        assert_eq!(runtime.health().stopped.len(), 1);
        // Its counters are still there to read, as they were when it failed.
        assert!(runtime.handle().stats(0).wait().is_ok());

        // Whoever comes later is told the same, at the door once the queue
        // is closed.
        told_at_the_door_in_the_end(&mut port, &mut seen, 5, "tripped at AfterPanic");
        nothing_more(&mut port, &seen);
        runtime.shutdown();
    }

    /// The thread panics on its way to sleep.
    fn a_panic_on_the_way_to_sleep_leaves_no_caller_waiting(runtime: Runtime<Jumpy>) {
        let shared = runtime.shared.clone();
        let mut port = runtime.edge(|| {}).unwrap();
        let mut seen = Seen::new();
        let _armed = arm(&shared, 0, Place::Sleep);
        // The request wakes the thread if it sleeps. Once it has nothing
        // more to do it goes back to sleep, and fails on the way, whether
        // or not the answer has gone out by then.
        let sent = port.command(1, 1, Origin::key("a"), None, 1);
        port.flush();
        wait_for("health to say that the partition stopped", || {
            stopped(&shared).is_some()
        });
        let reason = stopped(&shared).unwrap();
        assert!(reason.contains("tripped at Sleep"), "{reason}");
        match sent {
            Ok(()) => {
                until_answered(&mut port, &mut seen, &[1]);
                let first = answers(&seen, 1);
                assert_eq!(first.len(), 1, "{seen:?}");
                assert!(
                    matches!(first[0], Outcome::Accepted { .. })
                        || refused(first[0], RefusalCode::Stopped),
                    "{seen:?}"
                );
            }
            // The thread had failed before the request got to its queue.
            Err(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}"),
        }

        // Health says that the partition stopped before its queue is
        // closed, so the next request may still get into the queue. It is
        // told the same either way.
        told_at_the_door_in_the_end(&mut port, &mut seen, 2, "tripped at Sleep");
        nothing_more(&mut port, &seen);
        runtime.shutdown();
    }

    /// The thread panics as it starts to wind down, with two requests in
    /// its queue.
    fn a_panic_while_winding_down_leaves_no_caller_waiting(runtime: Runtime<Jumpy>, gate: &Gate) {
        let shared = runtime.shared.clone();
        let mut port = runtime.edge(|| {}).unwrap();
        let mut seen = Seen::new();
        let waiting = gate.waiting.load(Ordering::SeqCst);
        port.command(1, 1, Origin::key("a"), None, WAIT).unwrap();
        port.flush();
        wait_for("the application to be held up", || {
            gate.waiting.load(Ordering::SeqCst) > waiting
        });
        for request in [2, 3] {
            port.command(1, request, Origin::key("a"), None, 1).unwrap();
        }
        let _armed = arm(&shared, 0, Place::WindDown);
        // The runtime shuts down while the thread is held up: it finds the
        // two requests in its queue as it winds down.
        let stopper = std::thread::spawn(move || runtime.shutdown());
        wait_for("the shutdown to begin", || {
            shared.shutdown.load(Ordering::SeqCst)
        });
        gate.open();

        until_answered(&mut port, &mut seen, &[1, 2, 3]);
        for request in [1, 2, 3] {
            assert_eq!(answers(&seen, request).len(), 1, "{seen:?}");
        }
        for request in [2, 3] {
            assert!(answers(&seen, request)[0].refusal().is_some(), "{seen:?}");
        }
        stopper.join().unwrap();
        let reason = stopped(&shared).expect("health says that the partition stopped");
        assert!(reason.contains("tripped at WindDown"), "{reason}");
        nothing_more(&mut port, &seen);
    }

    #[test]
    fn a_partition_thread_that_panics_while_it_deals_with_a_panic_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_second_panic_leaves_no_caller_waiting(single(&gate), &gate);
    }

    #[test]
    fn a_partition_thread_that_panics_on_its_way_to_sleep_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_panic_on_the_way_to_sleep_leaves_no_caller_waiting(single(&gate));
    }

    #[test]
    fn a_partition_thread_that_panics_while_it_winds_down_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_panic_while_winding_down_leaves_no_caller_waiting(single(&gate), &gate);
    }

    #[test]
    fn a_replica_thread_that_panics_while_it_deals_with_a_panic_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_second_panic_leaves_no_caller_waiting(group_of_one(&gate), &gate);
    }

    #[test]
    fn a_replica_thread_that_panics_on_its_way_to_sleep_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_panic_on_the_way_to_sleep_leaves_no_caller_waiting(group_of_one(&gate));
    }

    #[test]
    fn a_replica_thread_that_panics_while_it_winds_down_leaves_no_caller_waiting() {
        let gate = Arc::new(Gate::default());
        a_panic_while_winding_down_leaves_no_caller_waiting(group_of_one(&gate), &gate);
    }
}
