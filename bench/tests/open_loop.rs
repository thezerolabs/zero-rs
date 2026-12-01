//! The open loop sends every command of its schedule once, however many
//! threads it deals them to (D245).

use std::time::Duration;

use zero_rs_bench::{Load, open_loop};
use zr_runtime::{Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Query};

#[test]
fn every_command_is_sent_once_however_many_threads_send() {
    for senders in [1, 3] {
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .start()
            .expect("the runtime did not start");
        let handle = runtime.handle();
        // 2,000 a second for half a second: commands 1 to 1,000, each a
        // deposit of 1 on account `k{n % 7}`.
        let load = Load::deposits(7);
        let report = open_loop(&handle, 2_000, &load, Duration::from_millis(500), senders);
        assert_eq!(report.ops, 1_000, "{senders} threads");
        assert_eq!(report.failed, 0, "{senders} threads");
        for account in 0..7u64 {
            let expected = (1..=1_000u64).filter(|n| n % 7 == account).count() as u64;
            match handle.query(format!("k{account}"), Query::Balance).wait() {
                Outcome::Answer {
                    answer: Answer(balance),
                    ..
                } => assert_eq!(balance, expected, "k{account}, {senders} threads"),
                other => panic!("k{account}: {other:?}"),
            }
        }
    }
}
