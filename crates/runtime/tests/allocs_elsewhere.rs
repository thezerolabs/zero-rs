//! A command whose call is waited on by another thread than the one that
//! made it allocates nothing once the runtime and both threads are warm. The
//! allocator counts for the whole process, so this binary holds this one
//! test only.

use std::sync::mpsc::sync_channel;

use zero_rs_runtime::{Call, Outcome, Runtime};
use zr_base::alloc::Counting;
use zr_testkit::ledger::{Command, Ledger};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// How many calls can be on their way to the thread that waits on them. The
/// channel between the two threads is made with room for this many, so it
/// allocates nothing for each call. With the call the waiting thread holds
/// and the one the making thread holds while the channel is full, at most 64
/// calls are on their way at once: as many slots as a thread keeps for its
/// next calls. A thread with more calls on their way makes new slots for the
/// rest each time they all end before it makes the next.
const DEPTH: usize = 62;

/// What the thread that makes the calls sends to the one that waits on them.
enum Sent {
    Call(Call<Outcome<Ledger>>),
    /// Answered once every call sent before it has been waited on.
    Mark,
}

#[test]
fn a_command_waited_on_by_another_thread_allocates_nothing_once_warm() {
    const COMMANDS: usize = 50_000;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime starts");
    let handle = runtime.handle();
    let keys: Vec<String> = (0..64).map(|i| format!("k{i}")).collect();
    let (send, receive) = sync_channel::<Sent>(DEPTH);
    let (marked, mark) = sync_channel::<()>(1);
    let waiter = std::thread::spawn(move || {
        for sent in receive {
            match sent {
                Sent::Call(call) => {
                    let outcome = call.wait();
                    assert!(matches!(outcome, Outcome::Accepted { .. }), "{outcome:?}");
                }
                Sent::Mark => marked.send(()).expect("the maker waits for the mark"),
            }
        }
    });
    // Makes `count` deposits over `keys` for the other thread to wait on,
    // and returns once it has waited on them all.
    let run = |count: usize| {
        for i in 0..count {
            let key = keys[i % keys.len()].as_str();
            let call = handle.command(key, Command::Deposit(1));
            send.send(Sent::Call(call)).expect("the waiter is there");
        }
        send.send(Sent::Mark).expect("the waiter is there");
        mark.recv().expect("the waiter answers the mark");
    };
    run(20_000);
    ALLOCATOR.start();
    run(COMMANDS);
    let allocations = ALLOCATOR.stop();
    drop(send);
    waiter.join().expect("the waiter ends");
    // What is left is not per command: the log rolling onto a new segment,
    // a snapshot now and then.
    assert!(
        allocations < COMMANDS as u64 / 100,
        "{allocations} allocations for {COMMANDS} commands"
    );
    drop(handle);
    runtime.shutdown();
}
