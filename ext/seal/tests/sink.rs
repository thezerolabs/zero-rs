//! A sink given the key ring exports the facts as they were before sealing.

mod common;

use std::collections::BTreeMap;

use common::{Fact, Ledger};
use zero_rs_seal::{Algorithm, KeyRing, NONCE_LEN, OpeningSink, Sealed};
use zr_core::{
    App, CodecCtx, Committed, Lsn, PartitionId, Position, Sink, SinkError, SinkEvent, Timestamp,
};

const KEY_A: [u8; 32] = [0xA1; 32];
const KEY_B: [u8; 32] = [0xB2; 32];
const SEED: [u8; NONCE_LEN] = [0x5E; NONCE_LEN];

/// One record as a sink was given it: its place, time and key, and its
/// facts' bytes.
type Record = (PartitionId, Lsn, Timestamp, Vec<u8>, Vec<Vec<u8>>);

/// A sink that keeps what it is given.
#[derive(Default)]
struct Recording {
    records: Vec<Record>,
    positions: BTreeMap<PartitionId, Lsn>,
    events: Vec<SinkEvent>,
}

impl Sink for Recording {
    fn name(&self) -> &str {
        "recording"
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.positions.get(&partition).copied().unwrap_or(Lsn(0)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        for record in batch {
            self.records.push((
                record.partition,
                record.lsn,
                record.at,
                record.key.to_vec(),
                record.facts.iter().map(|fact| fact.to_vec()).collect(),
            ));
            self.positions.insert(record.partition, record.lsn);
        }
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.events.push(event.clone());
        Ok(())
    }
}

fn facts() -> Vec<Vec<Fact>> {
    vec![
        vec![Fact::Deposited {
            amount: 5,
            note: b"first".to_vec(),
        }],
        vec![
            Fact::Marked(7),
            Fact::Deposited {
                amount: 1 << 40,
                note: Vec::new(),
            },
        ],
        Vec::new(),
        vec![Fact::Marked(0)],
    ]
}

/// Each record's facts as `app` encodes them for the positions [`batch`] gives them.
fn encoded<A: App<Fact = Fact>>(app: &A) -> Vec<Vec<Vec<u8>>> {
    facts()
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let ctx = CodecCtx::new(
                3,
                b"account-9",
                Position {
                    partition: 3,
                    lsn: Lsn(10 + i as u64),
                },
            );
            let fact_count = record.len() as u32;
            record
                .iter()
                .enumerate()
                .map(|(fi, fact)| {
                    let mut out = Vec::new();
                    let fact_ctx = ctx.with_fact_position(fi as u32, fact_count);
                    app.encode_fact(fact, &fact_ctx, &mut out);
                    out
                })
                .collect()
        })
        .collect()
}

/// A batch of records of partition 3 from position 10 on, each with the
/// facts given.
fn batch(records: &[Vec<Vec<u8>>]) -> Vec<Committed<'_>> {
    records
        .iter()
        .enumerate()
        .map(|(i, facts)| {
            Committed::new(
                3,
                Lsn(10 + i as u64),
                Timestamp(1_000 + i as u64),
                b"account-9",
                facts.iter().map(Vec::as_slice).collect(),
            )
        })
        .collect()
}

#[test]
fn a_sink_given_the_key_ring_exports_the_facts_as_they_were_before_sealing() {
    for algorithm in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
        let keys = KeyRing::new(1, algorithm, &KEY_A).unwrap();
        let app = Sealed::new(Ledger::new(), keys.clone(), SEED);
        let plain = encoded(&Ledger::new());
        let sealed = encoded(&app);
        assert_ne!(sealed, plain, "the facts are stored sealed");

        let mut sink = OpeningSink::new(Recording::default(), keys);
        assert_eq!(sink.name(), "recording");
        assert_eq!(sink.position(3).unwrap(), Lsn(0));
        sink.deliver(&batch(&sealed)).unwrap();
        assert_eq!(sink.position(3).unwrap(), Lsn(13));

        let exported = &sink.inner().records;
        assert_eq!(exported.len(), plain.len());
        for (i, (record, facts)) in exported.iter().zip(&plain).enumerate() {
            assert_eq!(
                record,
                &(
                    3,
                    Lsn(10 + i as u64),
                    Timestamp(1_000 + i as u64),
                    b"account-9".to_vec(),
                    facts.clone()
                ),
                "{algorithm:?}, record {i}"
            );
        }
    }
}

#[test]
fn facts_sealed_under_an_older_key_still_in_the_ring_are_opened() {
    let old = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let sealed_old = encoded(&Sealed::new(Ledger::new(), old.clone(), SEED));
    let mut rotated = old;
    rotated
        .rotate(2, Algorithm::ChaCha20Poly1305, &KEY_B)
        .unwrap();
    let sealed_new = encoded(&Sealed::new(Ledger::new(), rotated.clone(), SEED));

    let mut sink = OpeningSink::new(Recording::default(), rotated);
    sink.deliver(&batch(&sealed_old)).unwrap();
    sink.deliver(&batch(&sealed_new)).unwrap();
    let plain = encoded(&Ledger::new());
    let exported: Vec<_> = sink
        .inner()
        .records
        .iter()
        .map(|record| record.4.clone())
        .collect();
    let mut want = plain.clone();
    want.extend(plain);
    assert_eq!(exported, want);
}

#[test]
fn a_fact_that_never_opens_is_refused_each_time_with_its_position_and_a_count() {
    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let sealed = encoded(&Sealed::new(Ledger::new(), keys, SEED));
    // The key was rotated out of the ring the sink was given: the first
    // fact never opens, and the follower gives the sink the same batch
    // again and again.
    let other = KeyRing::new(2, Algorithm::Aes256Gcm, &KEY_B).unwrap();
    let mut sink = OpeningSink::new(Recording::default(), other);
    for time in 1..=3u64 {
        // What the runtime's health shows for the sink after each try.
        let error = sink.deliver(&batch(&sealed)).unwrap_err();
        assert!(
            error
                .0
                .contains("fact 0 of the record at position 10 of partition 3"),
            "{error}"
        );
        assert!(
            error.0.contains(&format!("batches refused so far: {time}")),
            "{error}"
        );
        // Never skipped: nothing is handed on, and the sink's position
        // stays before the fact.
        assert!(sink.inner().records.is_empty());
        assert_eq!(sink.position(3).unwrap(), Lsn(0));
    }
}

#[test]
fn a_fact_that_does_not_open_stops_the_batch_and_nothing_is_exported() {
    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let sealed = encoded(&Sealed::new(Ledger::new(), keys.clone(), SEED));

    // A ring without the key: nothing opens.
    let other = KeyRing::new(2, Algorithm::Aes256Gcm, &KEY_B).unwrap();
    let mut sink = OpeningSink::new(Recording::default(), other);
    let error = sink.deliver(&batch(&sealed)).unwrap_err();
    assert!(error.0.contains("partition 3"), "{error}");
    assert!(sink.inner().records.is_empty());
    assert_eq!(sink.position(3).unwrap(), Lsn(0));

    // One damaged fact in the last record: not even the records before it
    // are exported, and the facts are never handed on as they are.
    let mut damaged = sealed.clone();
    let last = damaged.last_mut().unwrap();
    let byte = last[0].len() - 1;
    last[0][byte] ^= 1;
    let mut sink = OpeningSink::new(Recording::default(), keys.clone());
    let error = sink.deliver(&batch(&damaged)).unwrap_err();
    assert!(error.0.contains("position 13"), "{error}");
    assert!(sink.inner().records.is_empty());

    // Facts that were never sealed do not open either.
    let plain = encoded(&Ledger::new());
    let mut sink = OpeningSink::new(Recording::default(), keys);
    assert!(sink.deliver(&batch(&plain)).is_err());
    assert!(sink.inner().records.is_empty());
}

#[test]
fn opening_sink_forwards_lifecycle_events() {
    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let mut sink = OpeningSink::new(Recording::default(), keys);
    let event = SinkEvent::ReseedRequired {
        partition: 2,
        held: Lsn(4),
        first: Lsn(12),
        snapshot: Lsn(16),
    };
    sink.event(&event).unwrap();
    assert_eq!(sink.inner().events, vec![event]);
}

#[test]
fn opening_sink_refuses_tampered_context_and_opens_mixed_v1_and_v2_facts() {
    use zero_rs_seal::Kind;

    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_A).unwrap();
    let app = Sealed::new(Ledger::new(), keys.clone(), SEED);
    let sealed = encoded(&app);
    let plain = encoded(&Ledger::new());

    // Tampered partition refuses the batch and exports nothing.
    let wrong_partition = [Committed::new(
        4,
        Lsn(10),
        Timestamp(1_000),
        b"account-9",
        sealed[0].iter().map(Vec::as_slice).collect(),
    )];
    let mut sink = OpeningSink::new(Recording::default(), keys.clone());
    assert!(sink.deliver(&wrong_partition).is_err());
    assert!(sink.inner().records.is_empty());

    // Tampered LSN refuses the batch and exports nothing.
    let wrong_lsn = [Committed::new(
        3,
        Lsn(11),
        Timestamp(1_000),
        b"account-9",
        sealed[0].iter().map(Vec::as_slice).collect(),
    )];
    let mut sink = OpeningSink::new(Recording::default(), keys.clone());
    assert!(sink.deliver(&wrong_lsn).is_err());
    assert!(sink.inner().records.is_empty());

    // Tampered routing key refuses the batch and exports nothing.
    let wrong_key = [Committed::new(
        3,
        Lsn(10),
        Timestamp(1_000),
        b"account-8",
        sealed[0].iter().map(Vec::as_slice).collect(),
    )];
    let mut sink = OpeningSink::new(Recording::default(), keys.clone());
    assert!(sink.deliver(&wrong_key).is_err());
    assert!(sink.inner().records.is_empty());

    // Mixed batch: a legacy version-1 sealed fact followed by a version-2 fact both open.
    let mut v1_fact = Vec::new();
    app.seal(Kind::Fact, &plain[0][0], &mut v1_fact).unwrap();
    let mixed = [
        Committed::new(
            3,
            Lsn(10),
            Timestamp(1_000),
            b"account-9",
            vec![v1_fact.as_slice()],
        ),
        Committed::new(
            3,
            Lsn(11),
            Timestamp(1_001),
            b"account-9",
            sealed[1].iter().map(Vec::as_slice).collect(),
        ),
    ];
    let mut sink = OpeningSink::new(Recording::default(), keys.clone());
    sink.deliver(&mixed).unwrap();
    assert_eq!(sink.inner().records.len(), 2);
    assert_eq!(sink.inner().records[0].4, plain[0]);
    assert_eq!(sink.inner().records[1].4, plain[1]);

    // Tombstoned key at q > p is refused cleanly with the erasure position.
    let mut tombstoned = keys;
    tombstoned
        .rotate(2, Algorithm::ChaCha20Poly1305, &KEY_B)
        .unwrap();
    tombstoned
        .tombstone(
            1,
            Position {
                partition: 3,
                lsn: Lsn(20),
            },
        )
        .unwrap();
    let mut sink = OpeningSink::new(Recording::default(), tombstoned);
    let err = sink.deliver(&batch(&sealed)).unwrap_err();
    assert!(err.0.contains("erased at partition 3 lsn 20"), "{err}");
    assert!(sink.inner().records.is_empty());
}
