//! The network run counts every command it sends, and each is carried out
//! once, however many are on their way and however they are framed.

use std::time::Duration;

use zero_rs_bench::{Load, network};
use zr_runtime::{Outcome, Runtime};
use zr_server::{Protocol, Server};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Query};

#[test]
fn every_command_counted_was_carried_out_once_however_it_was_sent() {
    const KEYS: u64 = 7;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = 2)
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let mut deposits = 0;
    // One at a time as before, many on their way one to a frame, batches
    // smaller than the depth, as large as it, and asked larger.
    for (depth, batch) in [(1, 0), (8, 0), (16, 4), (64, 64), (4, 9)] {
        let run = format!("depth {depth}, batch {batch}");
        let load = Load::deposits(KEYS);
        let report = network(addr, 2, &load, Duration::from_millis(200), depth, batch);
        assert!(report.ops > 0, "{run}: {report}");
        assert_eq!(report.failed, 0, "{run}: {report}");
        assert!(report.refused.is_empty(), "{run}: {report}");
        // Each command is a deposit of 1.
        deposits += report.ops;
        let balances: u64 = (0..KEYS)
            .map(
                |account| match handle.query(format!("k{account}"), Query::Balance).wait() {
                    Outcome::Answer {
                        answer: Answer(balance),
                        ..
                    } => balance,
                    other => panic!("k{account}: {other:?}"),
                },
            )
            .sum();
        assert_eq!(balances, deposits, "{run}");
    }
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}
