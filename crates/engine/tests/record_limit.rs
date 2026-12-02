//! A record longer than the log's format can hold is refused `TooLarge`, in
//! a debug build as in a release build: writing it neither panics nor cuts a
//! length short. The test holds about 512 MiB at once, the fact and the
//! record it would go in.

use std::sync::Arc;

use zr_core::{IdemKey, Lsn, Position, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

#[test]
fn a_command_whose_fact_is_longer_than_any_record_is_refused_too_large() {
    let log = MemLog::new();
    let mut e: Engine<Ledger, u64, ()> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    // The fact encodes to 2^28 bytes, so its length does not fit in the four
    // bytes the record has for it, and the record is longer than any.
    e.command(
        1,
        &Caller::key(b"a"),
        Some(IdemKey(4)),
        Command::Pad((1 << 28) - 1),
    );
    let (token, outcome) = e.next_outcome().expect("the command is answered at once");
    assert_eq!(token, 1);
    let refusal = outcome.refusal().expect("the command is refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    assert!(e.next_outcome().is_none());
    assert_eq!(e.assigned(), Lsn(0), "nothing was recorded");
    assert!(e.is_idle());

    // The key was not used up, and the engine carries on.
    e.command(2, &Caller::key(b"a"), Some(IdemKey(4)), Command::Deposit(5));
    let mut out = Vec::new();
    for _ in 0..1000 {
        e.tick();
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        if e.is_idle() {
            break;
        }
    }
    assert_eq!(
        out,
        vec![(
            2,
            Outcome::Accepted {
                position: Position {
                    partition: 0,
                    lsn: Lsn(1),
                },
                reply: Balance(5),
                duplicate: false,
            }
        )]
    );
}
