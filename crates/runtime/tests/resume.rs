//! Subscriptions that resume from a position: what was published after it
//! comes first, read from the log on a follower thread, then the live items,
//! with nothing left out and nothing twice.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{DirStorage, EdgeEvent, EdgePort, Handle, Outcome, Runtime, Subscription};
use zr_core::{Lsn, Position, RefusalCode};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const LONG: Duration = Duration::from_secs(60);

fn accepted(outcome: Outcome<Ledger>) -> (Position, u64) {
    match outcome {
        Outcome::Accepted {
            position,
            reply: Balance(balance),
            ..
        } => (position, balance),
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

fn answer(outcome: Outcome<Ledger>) -> (Position, u64) {
    match outcome {
        Outcome::Answer {
            position,
            answer: Answer(n),
        } => (position, n),
        other => panic!("expected an answer, got {other:?}"),
    }
}

fn refused(outcome: Option<Outcome<Ledger>>) -> RefusalCode {
    match outcome {
        Some(Outcome::Refused(refusal)) => refusal.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn at(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn account(k: u64) -> String {
    format!("account-{k}")
}

/// A disk in memory that outlives the runtimes opened on it.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn subscriptions(handle: &Handle<Ledger>) -> usize {
    handle.stats(0).wait().unwrap().subscriptions
}

/// Deposits `amounts` into `key`, a few at a time, and returns the position
/// of each.
fn deposit(handle: &Handle<Ledger>, key: &str, amounts: impl Iterator<Item = u64>) -> Vec<u64> {
    let mut positions = Vec::new();
    let mut calls = VecDeque::new();
    for amount in amounts {
        calls.push_back(handle.command(key, Command::Deposit(amount)));
        if calls.len() == 64 {
            for call in calls.drain(..) {
                positions.push(accepted(call.wait()).0.lsn.0);
            }
        }
    }
    for call in calls.drain(..) {
        positions.push(accepted(call.wait()).0.lsn.0);
    }
    positions
}

/// The first `count` items a subscription gets, after its `Subscribed`,
/// which must say `after`.
fn items(subscription: &mut Subscription<Ledger>, after: u64, count: usize) -> Vec<(u64, String)> {
    match subscription.recv_timeout(LONG) {
        Ok(Some(Outcome::Subscribed { mark })) => assert_eq!(mark.position(), at(after)),
        other => panic!("expected the subscription to be in place, got {other:?}"),
    }
    let mut items = Vec::new();
    while items.len() < count {
        match subscription.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, body, .. })) => {
                items.push((place.lsn().0, String::from_utf8(body.to_vec()).unwrap()))
            }
            other => panic!(
                "expected an item, got {other:?} after {} items",
                items.len()
            ),
        }
    }
    items
}

/// What one subscriber got.
struct Followed {
    /// The position its first subscription started after.
    after: u64,
    /// The items, in the order they came.
    items: Vec<(u64, String)>,
    /// How many times it lagged and resumed after the last item it had.
    lagged: u32,
}

/// Reads a subscription to `key` until it has the item at the last position
/// written for the key, once `last` says which that is. A subscription that
/// lags is made again, after the last item it got, as a client would.
fn follow(
    handle: Handle<Ledger>,
    key: String,
    mut subscription: Subscription<Ledger>,
    last: Arc<AtomicU64>,
) -> Followed {
    let deadline = Instant::now() + LONG;
    let mut after = None;
    let mut items: Vec<(u64, String)> = Vec::new();
    let mut lagged = 0;
    loop {
        let seen = items.last().map(|item| item.0).or(after);
        let end = last.load(Ordering::SeqCst);
        if end != 0 && seen.is_some_and(|seen| seen >= end) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{key} has {} items, up to {seen:?} of {end}",
            items.len()
        );
        match subscription.recv_timeout(Duration::from_millis(20)) {
            Err(_) => continue,
            Ok(Some(Outcome::Subscribed { mark })) => match seen {
                None => after = Some(mark.lsn().0),
                // One made again after a lag starts where the last left off.
                Some(seen) => assert_eq!(mark.lsn().0, seen),
            },
            Ok(Some(Outcome::Push { place, body, .. })) => {
                let position = place.position();
                let seen = seen.expect("an item comes after the subscription is in place");
                assert!(
                    position.lsn.0 > seen,
                    "{key}: an item at {} after one at {seen}",
                    position.lsn.0
                );
                items.push((position.lsn.0, String::from_utf8(body.to_vec()).unwrap()));
            }
            Ok(Some(Outcome::Lagged { .. })) => {
                lagged += 1;
                let from = seen.expect("a lag comes after the subscription is in place");
                subscription = handle.subscribe_after(key.clone(), at(from));
            }
            Ok(other) => panic!("{key}: unexpected {other:?}"),
        }
    }
    Followed {
        after: after.unwrap(),
        items,
        lagged,
    }
}

#[test]
fn subscribers_that_resume_get_every_item_after_their_position_once_and_in_order() {
    const COMMANDS: u64 = 50_000;
    const KEYS: u64 = 10;
    const WRITERS: u64 = 10;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.subscription_buffer = 1 << 16)
        .start()
        .unwrap();
    let handle = runtime.handle();

    // Every writer goes round all the keys, so that each key is written to
    // until the end.
    let count = Arc::new(AtomicU64::new(0));
    let newest = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let (handle, count, newest) = (handle.clone(), count.clone(), newest.clone());
            std::thread::spawn(move || {
                let mut written = Vec::new();
                let mut calls = VecDeque::new();
                let each = COMMANDS / WRITERS;
                for i in 0..each {
                    let k = (w + i) % KEYS;
                    let amount = w * 1_000_000 + i + 1;
                    let call = handle.command(account(k), Command::Deposit(amount));
                    calls.push_back((k, amount, call));
                    if calls.len() == 32 || i + 1 == each {
                        for (k, amount, call) in calls.drain(..) {
                            let lsn = accepted(call.wait()).0.lsn.0;
                            written.push((k, lsn, amount));
                            newest.fetch_max(lsn, Ordering::SeqCst);
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
                written
            })
        })
        .collect();

    // Halfway through, subscribers from the first position, from the
    // middle, from the newest position written and from now.
    wait_for("half the commands", || {
        count.load(Ordering::SeqCst) >= COMMANDS / 2
    });
    let last: Vec<Arc<AtomicU64>> = (0..KEYS).map(|_| Arc::new(AtomicU64::new(0))).collect();
    let mut followers = Vec::new();
    for k in 0..KEYS {
        let newest = newest.load(Ordering::SeqCst);
        for from in [Some(1), Some(COMMANDS / 2), Some(newest), None] {
            let subscription = match from {
                Some(lsn) => handle.subscribe_after(account(k), at(lsn)),
                None => handle.subscribe(account(k)),
            };
            let (handle, last) = (handle.clone(), last[k as usize].clone());
            let follower =
                std::thread::spawn(move || follow(handle, account(k), subscription, last));
            followers.push((k, from, follower));
        }
    }

    let mut written: Vec<Vec<(u64, u64)>> = vec![Vec::new(); KEYS as usize];
    for writer in writers {
        for (k, lsn, amount) in writer.join().unwrap() {
            written[k as usize].push((lsn, amount));
        }
    }
    for (k, list) in written.iter_mut().enumerate() {
        list.sort_unstable();
        last[k].store(list.last().unwrap().0, Ordering::SeqCst);
    }
    let positions: usize = written.iter().map(Vec::len).sum();
    assert_eq!(positions as u64, COMMANDS);

    for (k, from, follower) in followers {
        let followed = follower.join().unwrap();
        if let Some(from) = from {
            assert_eq!(followed.after, from);
        }
        let expected: Vec<(u64, String)> = written[k as usize]
            .iter()
            .filter(|(lsn, _)| *lsn > followed.after)
            .map(|&(lsn, amount)| (lsn, format!("deposited {amount}")))
            .collect();
        assert_eq!(
            followed.items.len(),
            expected.len(),
            "account-{k} from {from:?}, which lagged {} times",
            followed.lagged
        );
        assert!(
            followed.items == expected,
            "account-{k} from {from:?} got other items than were published"
        );
        // What it got adds up to the balance, with what came before.
        let (_, balance) = answer(handle.query(account(k), Query::Balance).wait());
        let before: u64 = written[k as usize]
            .iter()
            .filter(|(lsn, _)| *lsn <= followed.after)
            .map(|w| w.1)
            .sum();
        let got: u64 = followed
            .items
            .iter()
            .map(|(_, body)| body["deposited ".len()..].parse::<u64>().unwrap())
            .sum();
        assert_eq!(before + got, balance, "account-{k} from {from:?}");
    }
    wait_for("every subscription to go", || subscriptions(&handle) == 0);
    runtime.shutdown();
}

#[test]
fn a_resume_reads_its_history_from_the_files_of_the_log() {
    let disk = disk();
    let runtime = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("data")).segment_size(16 << 10))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut alice = Vec::new();
    let mut calls = VecDeque::new();
    for n in 1..=3_000u64 {
        let key = if n % 3 == 0 { "alice" } else { "bob" };
        calls.push_back((key, n, handle.command(key, Command::Deposit(n))));
        if calls.len() == 64 || n == 3_000 {
            for (key, n, call) in calls.drain(..) {
                let lsn = accepted(call.wait()).0.lsn.0;
                if key == "alice" {
                    alice.push((lsn, format!("deposited {n}")));
                }
            }
        }
    }
    let segments = disk.dir("data").subdir("p0000").unwrap();
    let segments = segments.subdir("log").unwrap().list().unwrap();
    assert!(segments.len() > 3, "{segments:?}");

    // From the start, from the middle, and from the last item: with nothing
    // written meanwhile, each catches up without falling behind.
    let middle = alice[alice.len() / 2].0;
    let newest = alice.last().unwrap().0;
    for from in [0, 1, middle, newest - 1] {
        let mut subscription = handle.subscribe_after("alice", at(from));
        let expected: Vec<_> = alice
            .iter()
            .filter(|(lsn, _)| *lsn > from)
            .cloned()
            .collect();
        let got = items(&mut subscription, from, expected.len());
        assert!(
            got == expected,
            "from {from}, the items are not the ones published"
        );
        // Then what is published from now on, and nothing in between.
        let lsn = deposit(&handle, "alice", std::iter::once(7))[0];
        match subscription.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, body, .. })) => {
                assert_eq!(
                    (place.position(), &body[..]),
                    (at(lsn), &b"deposited 7"[..])
                )
            }
            other => panic!("expected the live item, got {other:?}"),
        }
        alice.push((lsn, "deposited 7".to_string()));
    }
    runtime.shutdown();
}

#[test]
fn a_position_the_log_has_released_ends_the_subscription_at_once_with_lagged() {
    let disk = disk();
    let runtime = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("data")).segment_size(16 << 10))
        .configure(|cfg| cfg.snapshot_every = 200)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut newest = 0;
    for k in 0..7 {
        let positions = deposit(&handle, &account(k), 1..=430);
        newest = newest.max(*positions.last().unwrap());
    }
    let log = disk.dir("data").subdir("p0000").unwrap();
    let log = log.subdir("log").unwrap();
    wait_for("the start of the log to be released", || {
        !log.list()
            .unwrap()
            .iter()
            .any(|name| name == "0000000001.seg")
    });

    let mut released = handle.subscribe_after(account(3), at(1));
    match released.recv() {
        Some(Outcome::Subscribed { mark }) => assert_eq!(mark.position(), at(1)),
        other => panic!("expected the subscription to be in place, got {other:?}"),
    }
    // At once, and at the first position the log still holds.
    let first = match released.recv() {
        Some(Outcome::Lagged { key, position }) => {
            assert_eq!(&key[..], account(3).as_bytes());
            position.lsn.0
        }
        other => panic!("expected to be told it lagged, got {other:?}"),
    };
    assert!(first > 2 && first <= newest, "{first} of {newest}");
    assert!(released.recv().is_none());
    assert!(released.is_ended());
    assert_eq!(subscriptions(&handle), 0, "nothing is left behind");

    // The way back: read the state, and subscribe after its position.
    let (position, balance) = answer(handle.query(account(3), Query::Balance).wait());
    assert!(position.lsn.0 >= first);
    let mut again = handle.subscribe_after(account(3), position);
    assert!(
        matches!(again.recv(), Some(Outcome::Subscribed { mark }) if mark.position() == position)
    );
    let (_, after) = accepted(handle.command(account(3), Command::Deposit(5)).wait());
    assert_eq!(after, balance + 5);
    match again.recv_timeout(LONG) {
        Ok(Some(Outcome::Push { body, .. })) => assert_eq!(&body[..], b"deposited 5"),
        other => panic!("expected the live item, got {other:?}"),
    }
    assert_eq!(subscriptions(&handle), 1);
    drop(again);
    wait_for("the subscription to go", || subscriptions(&handle) == 0);
    runtime.shutdown();
}

#[test]
fn a_subscriber_that_goes_stops_its_catch_up() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.subscription_buffer = 8)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let positions = deposit(&handle, "alice", 1..=2_000);

    // A subscriber that reads nothing holds its catch-up up, and the items
    // published meanwhile are held for it.
    let mut slow = handle.subscribe_after("alice", at(0));
    assert!(matches!(slow.recv(), Some(Outcome::Subscribed { .. })));
    std::thread::sleep(Duration::from_millis(50));
    deposit(&handle, "alice", 1..=10);
    assert_eq!(subscriptions(&handle), 1);

    drop(slow);
    wait_for("the catch-up to stop", || subscriptions(&handle) == 0);

    // Another one that reads gets all of it.
    let from = positions[1_989];
    let mut reader = handle.subscribe_after("alice", at(from));
    let got = items(&mut reader, from, 20);
    let expected: Vec<_> = (1_991..=2_000)
        .chain(1..=10)
        .map(|n| format!("deposited {n}"))
        .collect();
    let bodies: Vec<_> = got.iter().map(|item| item.1.clone()).collect();
    assert_eq!(bodies, expected);
    assert!(reader.recv_timeout(Duration::from_millis(50)).is_err());
    runtime.shutdown();
}

#[test]
fn a_position_from_another_partition_or_not_yet_reached_is_refused() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key = (0..)
        .map(|i| format!("probe-{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == 1)
        .unwrap();
    let (position, _) = accepted(handle.command(key.as_str(), Command::Deposit(1)).wait());
    assert_eq!(position.partition, 1);

    let mut elsewhere = handle.subscribe_after(key.as_str(), at(position.lsn.0));
    assert_eq!(refused(elsewhere.recv()), RefusalCode::BadMessage);
    assert!(elsewhere.recv().is_none());

    let ahead = Position {
        partition: 1,
        lsn: Lsn(position.lsn.0 + 1),
    };
    let mut early = handle.subscribe_after(key.as_str(), ahead);
    assert_eq!(refused(early.recv()), RefusalCode::BadMessage);
    assert!(early.recv().is_none());
    assert_eq!(handle.stats(1).wait().unwrap().subscriptions, 0);

    // The position itself is fine: there is nothing after it yet.
    let mut here = handle.subscribe_after(key.as_str(), position);
    assert!(
        matches!(here.recv(), Some(Outcome::Subscribed { mark }) if mark.position() == position)
    );
    runtime.shutdown();
}

fn outcome_of(event: EdgeEvent<Ledger>) -> (u64, u64, Outcome<Ledger>) {
    match event {
        EdgeEvent::Outcome {
            conn,
            request,
            outcome,
        } => (conn, request, outcome),
        _ => panic!("expected an outcome"),
    }
}

/// The next outcome the port has, waiting for it.
fn next(port: &mut EdgePort<Ledger>) -> (u64, u64, Outcome<Ledger>) {
    let deadline = Instant::now() + LONG;
    loop {
        if let Some(event) = port.poll() {
            return outcome_of(event);
        }
        assert!(Instant::now() < deadline, "nothing came");
        std::thread::sleep(Duration::from_micros(200));
    }
}

#[test]
fn an_edge_subscriber_gets_its_history_before_live_items_and_can_end_it_at_any_point() {
    // Room for 125 items, of which the history may take 62: the 20 items
    // published while it is read always find room when they follow.
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.edge_queue = 256)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut positions = deposit(&handle, "alice", 1..=500);
    let mut port = runtime.edge(|| {}).unwrap();
    let alice = || Bytes::from_static(b"alice");

    // The history is more than the port has room for, and items published
    // meanwhile come after it.
    port.subscribe_after(1, 100, alice(), at(0)).unwrap();
    assert!(
        matches!(next(&mut port), (1, 100, Outcome::Subscribed { mark }) if mark.position() == at(0))
    );
    let mut got = Vec::new();
    for _ in 0..10 {
        match next(&mut port) {
            (1, 100, Outcome::Push { place, body, .. }) => got.push((place.lsn().0, body)),
            (conn, request, other) => panic!("unexpected {other:?} for {conn}/{request}"),
        }
    }
    positions.extend(deposit(&handle, "alice", 501..=520));
    while got.len() < 520 {
        match next(&mut port) {
            (1, 100, Outcome::Push { place, body, .. }) => got.push((place.lsn().0, body)),
            (conn, request, other) => panic!("unexpected {other:?} for {conn}/{request}"),
        }
    }
    let expected: Vec<(u64, Bytes)> = positions
        .iter()
        .zip(1..)
        .map(|(&lsn, n)| (lsn, Bytes::from(format!("deposited {n}"))))
        .collect();
    assert!(
        got == expected,
        "the items came out of order or not once each"
    );
    assert_eq!(subscriptions(&handle), 1);

    // An unsubscribe in the middle of the history is answered after the
    // last item handed out, and nothing comes after the answer. The port is
    // flushed, as an edge does at the end of each turn of its loop, so that
    // a partition at rest is woken for the unsubscribe; and it is read again
    // only once the catch-up has ended. Until then no more of the history
    // goes out than the port has room for, however late the partition comes
    // to the unsubscribe, so the catch-up can only have ended because of it.
    port.subscribe_after(2, 200, alice(), at(0)).unwrap();
    assert!(matches!(
        next(&mut port),
        (2, 200, Outcome::Subscribed { .. })
    ));
    assert!(matches!(next(&mut port), (2, 200, Outcome::Push { .. })));
    // Counted in what the partition publishes, so that the wait below is for
    // this catch-up to end.
    wait_for("the catch-up to be counted", || subscriptions(&handle) == 2);
    port.unsubscribe(2, 200, alice()).unwrap();
    port.flush();
    // Sent at once, not kept at the port until it is read.
    assert_eq!(port.undropped(), 0);
    wait_for("the unsubscribed catch-up to stop", || {
        subscriptions(&handle) == 1
    });
    let mut items = 1;
    loop {
        match next(&mut port) {
            (2, 200, Outcome::Push { body, .. }) => {
                items += 1;
                assert_eq!(body, Bytes::from(format!("deposited {items}")));
            }
            (2, 200, Outcome::Unsubscribed) => break,
            (conn, request, other) => panic!("unexpected {other:?} for {conn}/{request}"),
        }
    }
    assert!(items < 520, "{items} items");
    std::thread::sleep(Duration::from_millis(20));
    assert!(port.poll().is_none(), "nothing after the answer");
    assert_eq!(subscriptions(&handle), 1);

    // A connection that goes in the middle of the history leaves nothing.
    port.subscribe_after(3, 300, alice(), at(0)).unwrap();
    assert!(matches!(
        next(&mut port),
        (3, 300, Outcome::Subscribed { .. })
    ));
    assert!(port.drop_subscription(3, 300, alice()));
    wait_for("the dropped catch-up to stop", || {
        subscriptions(&handle) == 1
    });
    // What it was handed before it stopped is still in the port.
    while let Some(event) = port.poll() {
        assert!(matches!(outcome_of(event), (3, 300, Outcome::Push { .. })));
    }

    // And so does a port that is dropped in the middle of one.
    port.subscribe_after(4, 400, alice(), at(0)).unwrap();
    assert!(matches!(
        next(&mut port),
        (4, 400, Outcome::Subscribed { .. })
    ));
    drop(port);
    wait_for("the catch-up of the dropped port to stop", || {
        subscriptions(&handle) == 1
    });
    // The live subscription goes the next time something is published.
    accepted(handle.command("alice", Command::Deposit(1)).wait());
    wait_for("the live subscription to go", || {
        subscriptions(&handle) == 0
    });
    runtime.shutdown();
}

#[test]
fn a_runtime_shuts_down_while_a_subscriber_does_not_read_its_history() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.subscription_buffer = 8)
        .start()
        .unwrap();
    let handle = runtime.handle();
    deposit(&handle, "alice", 1..=1_000);
    let mut stuck = handle.subscribe_after("alice", at(0));
    assert!(matches!(stuck.recv(), Some(Outcome::Subscribed { .. })));
    std::thread::sleep(Duration::from_millis(20));
    runtime.shutdown();
    let mut items = 0;
    loop {
        match stuck.recv() {
            Some(Outcome::Push { body, .. }) => {
                items += 1;
                assert_eq!(body, Bytes::from(format!("deposited {items}")));
            }
            Some(Outcome::Ended { refusal, .. }) => {
                assert_eq!(refusal.code, RefusalCode::ShuttingDown);
                break;
            }
            other => panic!("expected the end of the subscription, got {other:?}"),
        }
    }
    assert!(items < 1_000, "{items} items");
    assert!(stuck.recv().is_none());
}

#[derive(Clone, Copy)]
struct MultiFact;

impl zr_core::App for MultiFact {
    type Command = Vec<(u8, bool)>;
    type Query = ();
    type Fact = (u8, bool);
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: zr_core::PartitionId) -> Self::State {}

    fn decide(
        &self,
        _state: &Self::State,
        command: &Self::Command,
        _ctx: &zr_core::DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        facts.extend_from_slice(command);
        Ok(())
    }

    fn apply(
        &self,
        _state: &mut Self::State,
        _fact: &Self::Fact,
        _ctx: &mut zr_core::ApplyCtx<'_>,
    ) {
    }

    fn query(
        &self,
        _state: &Self::State,
        _query: &Self::Query,
        _ctx: &zr_core::QueryCtx<'_>,
    ) -> Self::Answer {
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut zr_core::Publish<'_>) {
        if fact.1 {
            out.push(key, &[fact.0]);
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(fact.0);
        out.push(u8::from(fact.1));
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Fact>, zr_core::CodecError> {
        if bytes.len() != 2 {
            return Err(zr_core::CodecError::new("expected 2 bytes"));
        }
        Ok(zr_core::DecodeOutcome::Value((bytes[0], bytes[1] != 0)))
    }

    fn encode_reply(&self, _reply: &Self::Reply, _ctx: &zr_core::CodecCtx<'_>, _out: &mut Vec<u8>) {
    }

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Reply>, zr_core::CodecError> {
        Ok(zr_core::DecodeOutcome::Value(()))
    }
}

#[test]
fn a_resume_after_a_fact_after_a_restart_gets_the_rest_of_the_record() {
    let disk = disk();
    let rt1 = Runtime::builder(MultiFact)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();
    let h1 = rt1.handle();
    let mut sub = h1.subscribe("room");
    assert!(matches!(
        sub.recv_timeout(LONG),
        Ok(Some(Outcome::Subscribed { .. }))
    ));
    let _ = h1
        .command(
            "room",
            vec![(b'a', true), (b'b', false), (b'c', true), (b'd', true)],
        )
        .wait();
    let first = sub.recv_timeout(LONG).unwrap().unwrap();
    let Outcome::Push { place, body, .. } = first else {
        panic!("expected first push, got {first:?}");
    };
    assert_eq!(
        (place.lsn(), place.fact(), &body[..]),
        (Lsn(1), zr_core::Fact::index(0), &b"a"[..])
    );
    let mark_after_first = sub.follow().mark().expect("mark updated by first push");
    assert_eq!(mark_after_first.place, place);
    drop(sub);
    rt1.shutdown();

    let rt2 = Runtime::builder(MultiFact)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();
    let h2 = rt2.handle();
    let mut resumed = h2.subscribe_after("room", mark_after_first);
    match resumed.recv_timeout(LONG) {
        Ok(Some(Outcome::Subscribed { mark })) => assert_eq!(mark.place, mark_after_first.place),
        other => panic!("expected Subscribed, got {other:?}"),
    }
    let mut got = Vec::new();
    for _ in 0..2 {
        match resumed.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, body, .. })) => {
                got.push((place.lsn().0, place.fact(), body[0]));
            }
            other => panic!("expected Push, got {other:?}"),
        }
    }
    assert_eq!(
        got,
        vec![
            (1, zr_core::Fact::index(2), b'c'),
            (1, zr_core::Fact::index(3), b'd'),
        ]
    );
    assert_eq!(
        resumed.follow().mark().unwrap().place,
        zr_core::Place::index(at(1), 3)
    );
    rt2.shutdown();
}

#[test]
fn subscription_follow_tracks_mark_and_lagged_rule() {
    let rt = Runtime::builder(Ledger).memory().start().unwrap();
    let handle = rt.handle();
    let mut sub = handle.subscribe("alice");
    let run = match sub.recv_timeout(LONG) {
        Ok(Some(Outcome::Subscribed { mark })) => {
            assert_eq!(mark.place, zr_core::Place::whole(at(0)));
            assert!(mark.run.is_some());
            mark.run
        }
        other => panic!("expected Subscribed, got {other:?}"),
    };
    assert_eq!(
        sub.follow().mark(),
        Some(zr_core::Mark::new(zr_core::Place::whole(at(0)), run))
    );
    assert_eq!(sub.follow().lagged(at(0)), zr_core::Next::ReadState(at(0)));

    deposit(&handle, "alice", std::iter::once(5));
    assert!(matches!(
        sub.recv_timeout(LONG),
        Ok(Some(Outcome::Push { .. }))
    ));
    assert_eq!(
        sub.follow().lagged(at(2)),
        zr_core::Next::ResumeAfter(zr_core::Mark::new(zr_core::Place::index(at(1), 0), run))
    );
    rt.shutdown();
}
