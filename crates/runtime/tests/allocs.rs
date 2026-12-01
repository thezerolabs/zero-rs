//! A command allocates nothing once the runtime and the calling thread are
//! warm (DX0101). The allocator counts for the whole process, so this binary
//! holds this one test only.

use std::collections::VecDeque;

use zero_rs_runtime::{Call, Handle, Outcome, Runtime};
use zr_base::alloc::Counting;
use zr_testkit::ledger::{Command, Ledger};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// How many commands the caller keeps on their way.
const DEPTH: usize = 64;

/// Sends `count` deposits over `keys`, keeping [`DEPTH`] on their way, and
/// waits for them all.
fn run(
    handle: &Handle<Ledger>,
    keys: &[String],
    waiting: &mut VecDeque<Call<Outcome<Ledger>>>,
    count: usize,
) {
    for i in 0..count {
        if waiting.len() == DEPTH {
            let outcome = waiting.pop_front().expect("a call is waiting").wait();
            assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
        }
        let key = keys[i % keys.len()].as_str();
        waiting.push_back(handle.command(key, Command::Deposit(1)));
    }
    while let Some(call) = waiting.pop_front() {
        let outcome = call.wait();
        assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
    }
}

#[test]
fn a_command_allocates_nothing_once_the_runtime_is_warm() {
    const COMMANDS: usize = 50_000;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime starts");
    let handle = runtime.handle();
    let keys: Vec<String> = (0..64).map(|i| format!("k{i}")).collect();
    let mut waiting = VecDeque::with_capacity(DEPTH);
    run(&handle, &keys, &mut waiting, 20_000);
    ALLOCATOR.start();
    run(&handle, &keys, &mut waiting, COMMANDS);
    let allocations = ALLOCATOR.stop();
    // What is left is not per command: the log rolling onto a new segment,
    // a snapshot now and then.
    assert!(
        allocations < COMMANDS as u64 / 100,
        "{allocations} allocations for {COMMANDS} commands"
    );
    drop(handle);
    runtime.shutdown();
}
