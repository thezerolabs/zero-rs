//! What an application's encoders are handed: a buffer that holds nothing
//! else. Each fact is encoded into an empty buffer that the engine then
//! appends to the record, and a snapshot into an empty buffer that the engine
//! then puts its own header in front of. So an encoder written as if its
//! buffer were empty is right, and whatever an encoder does to the buffer it
//! is handed, it reaches no byte of the record or of the snapshot outside its
//! own.
//!
//! A snapshot whose counts or lengths are in another form than the shortest
//! is refused with the reason, as a record is.

use std::sync::{Arc, Mutex};

use zr_base::crc32c;
use zr_core::record::RecordView;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
    Position, QueryCtx, SnapshotCtx, Timestamp,
};
use zr_testkit::MemLog;

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, EngineError, Outcome};

/// The time the engine is given: none of its eight bytes is zero.
const NOW: u64 = 0x0102_0304_0506_0708;

/// A fact, and how [`Framed`] encodes it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fact {
    /// Its tag and its eight bytes, appended.
    Plain(u64),
    /// Its tag, its eight bytes and 56 bytes of zeros: long enough that a
    /// header of 32 bytes written at index 0 of the record ends inside it.
    Wide(u64),
    /// Eight bytes of length, then its tag and its eight bytes. The encoder
    /// is written for an empty buffer: it patches the length in at index 0.
    Patched(u64),
    /// A header of 32 bytes (a name, the length and a checksum of what
    /// follows, and eight bytes kept), then its tag and its eight bytes. The
    /// encoder is written for an empty buffer: it patches the whole header in
    /// at index 0.
    Headed(u64),
    /// Its tag and its eight bytes, after the encoder has written the group
    /// record's flag, 4, over every byte it was handed.
    Overwrites(u64),
}

const PLAIN: u8 = 1;
const WIDE: u8 = 2;
const PATCHED: u8 = 3;
const HEADED: u8 = 4;
const OVERWRITES: u8 = 5;
const NAME: &[u8; 8] = b"HEADED\0\0";

/// How [`Framed`] writes its snapshot: its length (eight bytes), then each
/// fact of the state as its length (four bytes) and its encoding.
#[derive(Clone, Copy, Debug)]
enum Snap {
    /// Appends, and patches its length in where it began.
    Appends,
    /// Clears the buffer first.
    Clears,
    /// Takes 20 bytes off the end of the buffer first.
    Cuts,
    /// Written for an empty buffer: patches its length in at index 0.
    Patches,
}

/// An application whose state is the facts applied, in order, and whose
/// encoders are written as if each buffer they were handed were empty. It
/// notes how long each buffer was when it was handed over.
struct Framed {
    snap: Snap,
    handed: Mutex<Vec<(&'static str, usize)>>,
}

impl Framed {
    fn new(snap: Snap) -> Framed {
        Framed {
            snap,
            handed: Mutex::new(Vec::new()),
        }
    }

    fn handed(&self, what: &'static str, out: &[u8]) {
        self.handed.lock().unwrap().push((what, out.len()));
    }
}

/// A fact as [`Framed`] encodes it into an empty buffer.
fn encoded(fact: &Fact) -> Vec<u8> {
    let mut out = Vec::new();
    let ctx = CodecCtx::new(
        0,
        b"",
        Position {
            partition: 0,
            lsn: Lsn::ZERO,
        },
    );
    Framed::new(Snap::Appends).encode_fact(fact, &ctx, &mut out);
    out
}

impl App for Framed {
    type Command = Vec<Fact>;
    type Query = ();
    type Fact = Fact;
    type Reply = u64;
    type Answer = ();
    type Rejection = ();
    type State = Vec<Fact>;

    fn init(&self, _partition: PartitionId) -> Vec<Fact> {
        Vec::new()
    }

    fn decide(
        &self,
        _state: &Vec<Fact>,
        command: &Vec<Fact>,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, ()> {
        facts.extend(command.iter().cloned());
        Ok(command.len() as u64)
    }

    fn apply(&self, state: &mut Vec<Fact>, fact: &Fact, _ctx: &mut ApplyCtx<'_>) {
        state.push(fact.clone());
    }

    fn query(&self, _state: &Vec<Fact>, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.handed("fact", out);
        match *fact {
            Fact::Plain(v) => {
                out.push(PLAIN);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Fact::Wide(v) => {
                out.push(WIDE);
                out.extend_from_slice(&v.to_le_bytes());
                out.extend_from_slice(&[0; 56]);
            }
            Fact::Patched(v) => {
                out.extend_from_slice(&[0; 8]);
                out.push(PATCHED);
                out.extend_from_slice(&v.to_le_bytes());
                // Written for an empty buffer: the length goes at index 0.
                out[..8].copy_from_slice(&9u64.to_le_bytes());
            }
            Fact::Headed(v) => {
                out.extend_from_slice(&[0; 32]);
                let mut body = vec![HEADED];
                body.extend_from_slice(&v.to_le_bytes());
                out.extend_from_slice(&body);
                let mut header = [0u8; 32];
                header[..8].copy_from_slice(NAME);
                header[8..16].copy_from_slice(&(body.len() as u64).to_le_bytes());
                header[16..24].copy_from_slice(&u64::from(crc32c(&body)).to_le_bytes());
                // Written for an empty buffer: the header goes at index 0.
                out[..32].copy_from_slice(&header);
            }
            Fact::Overwrites(v) => {
                for byte in out.iter_mut() {
                    *byte = 4;
                }
                out.push(OVERWRITES);
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let value = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        let bad = || CodecError::new(format!("not a fact: {bytes:?}"));
        let fact = match bytes.len() {
            9 if bytes[0] == PLAIN => Fact::Plain(value(&bytes[1..])),
            9 if bytes[0] == OVERWRITES => Fact::Overwrites(value(&bytes[1..])),
            65 if bytes[0] == WIDE && bytes[9..].iter().all(|b| *b == 0) => {
                Fact::Wide(value(&bytes[1..9]))
            }
            17 if value(&bytes[..8]) == 9 && bytes[8] == PATCHED => {
                Fact::Patched(value(&bytes[9..]))
            }
            41 if &bytes[..8] == NAME
                && value(&bytes[8..16]) == 9
                && value(&bytes[16..24]) == u64::from(crc32c(&bytes[32..]))
                && bytes[32] == HEADED =>
            {
                Fact::Headed(value(&bytes[33..]))
            }
            _ => return Err(bad()),
        };
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.handed("reply", out);
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn snapshot(&self, state: &Vec<Fact>, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        self.handed("snapshot", out);
        match self.snap {
            Snap::Clears => out.clear(),
            Snap::Cuts => out.truncate(out.len().saturating_sub(20)),
            Snap::Appends | Snap::Patches => {}
        }
        let start = out.len();
        out.extend_from_slice(&[0; 8]);
        for fact in state {
            let bytes = encoded(fact);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        let len = ((out.len() - start) as u64).to_le_bytes();
        match self.snap {
            // Written for an empty buffer: the length goes at index 0.
            Snap::Patches => out[..8].copy_from_slice(&len),
            _ => out[start..start + 8].copy_from_slice(&len),
        }
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Vec<Fact>, CodecError> {
        let bad = || CodecError::new("not a snapshot of this application");
        let (len, mut rest) = bytes.split_first_chunk::<8>().ok_or_else(bad)?;
        if u64::from_le_bytes(*len) != bytes.len() as u64 {
            return Err(bad());
        }
        let cctx = CodecCtx::new(ctx.partition, b"", ctx.position);
        let mut state = Vec::new();
        while let Some((len, tail)) = rest.split_first_chunk::<4>() {
            let (fact, tail) = tail
                .split_at_checked(u32::from_le_bytes(*len) as usize)
                .ok_or_else(bad)?;
            match self.decode_fact(fact, &cctx)? {
                DecodeOutcome::Value(fact) => state.push(fact),
                _ => return Err(bad()),
            }
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(bad());
        }
        Ok(state)
    }
}

type E = Engine<Framed, u64, ()>;

fn open(app: &Arc<Framed>, log: &MemLog) -> E {
    let mut e = Engine::open(
        app.clone(),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .expect("the log reads to its end");
    e.set_time(Timestamp(NOW));
    e
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut E) -> Vec<(u64, Outcome<Framed>)> {
    let mut out = Vec::new();
    for _ in 0..1000 {
        e.tick();
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        if e.is_idle() {
            break;
        }
    }
    out
}

fn accepted(lsn: u64, reply: u64) -> Outcome<Framed> {
    Outcome::Accepted {
        position: Position {
            partition: 0,
            lsn: Lsn(lsn),
        },
        reply,
        duplicate: false,
    }
}

/// Sends `facts` as one command under the key `a`, with `idem` if given, and
/// checks that it is accepted, that its record reads back with the time, the
/// key, the idempotency key and the reply it was written with and exactly the
/// facts as each encoder writes them into an empty buffer, and that the log
/// replays to the same state. Returns the record.
fn whole(app: &Arc<Framed>, idem: Option<IdemKey>, facts: &[Fact]) -> Vec<u8> {
    let log = MemLog::new();
    let mut e = open(app, &log);
    e.command(1, &Caller::key(b"a"), idem, facts.to_vec());
    assert_eq!(settle(&mut e), vec![(1, accepted(1, facts.len() as u64))]);
    assert_eq!(e.state(), &facts.to_vec());

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 1);
    let record = payloads[0].clone();
    let view = RecordView::parse(&record).expect("the record reads back");
    assert_eq!(view.at, Timestamp(NOW), "the time is as written");
    assert_eq!(view.key, b"a", "the key is as written");
    assert_eq!(view.idem, idem, "the idempotency key is as written");
    assert_eq!(view.timer, None);
    assert_eq!(view.body, None, "the record is not a group record");
    if idem.is_some() {
        assert_eq!(view.reply, (facts.len() as u64).to_le_bytes());
    }
    let stored: Vec<Vec<u8>> = view.facts().map(<[u8]>::to_vec).collect();
    let written: Vec<Vec<u8>> = facts.iter().map(encoded).collect();
    assert_eq!(stored, written, "each fact is as its encoder wrote it");

    let again = open(app, &log);
    assert_eq!(
        again.state(),
        e.state(),
        "the log replays to the same state"
    );
    assert_eq!(again.core().applied(), Lsn(1));
    record
}

#[test]
fn an_encoder_written_for_an_empty_buffer_that_patches_its_length_at_index_0_leaves_the_record_whole()
 {
    let app = Arc::new(Framed::new(Snap::Appends));
    whole(
        &app,
        Some(IdemKey(9)),
        &[Fact::Plain(1), Fact::Patched(2), Fact::Plain(3)],
    );
    whole(&app, None, &[Fact::Patched(4)]);
}

/// The header of the second fact, written at index 0 of the record, would
/// reach over the record's time, key, reply and count and into the first
/// fact, and end before the four bytes kept for the second fact's length.
#[test]
fn a_frame_header_patched_in_at_index_0_leaves_every_earlier_fact_whole() {
    let app = Arc::new(Framed::new(Snap::Appends));
    whole(&app, None, &[Fact::Wide(1), Fact::Headed(2)]);
    whole(
        &app,
        None,
        &[
            Fact::Plain(1),
            Fact::Wide(2),
            Fact::Headed(3),
            Fact::Plain(4),
        ],
    );
}

/// The record's head is its version and its flags. An encoder that writes
/// the group record's flag over every byte it is handed has nothing to write
/// over.
#[test]
fn an_encoder_that_writes_over_every_byte_it_is_handed_cannot_change_the_records_head() {
    let app = Arc::new(Framed::new(Snap::Appends));
    let record = whole(
        &app,
        Some(IdemKey(7)),
        &[Fact::Plain(1), Fact::Overwrites(2), Fact::Overwrites(3)],
    );
    assert_eq!(
        record[..2],
        [2, 1],
        "version 2, for a key with its scope, and the flag of an idempotency key alone"
    );
    let record = whole(&app, None, &[Fact::Overwrites(4)]);
    assert_eq!(record[..2], [1, 0], "version 1 and no flag");
}

#[test]
fn each_fact_encoder_the_reply_encoder_and_the_snapshot_are_handed_an_empty_buffer() {
    let app = Arc::new(Framed::new(Snap::Appends));
    let log = MemLog::new();
    let mut e = open(&app, &log);
    e.command(
        1,
        &Caller::key(b"a"),
        Some(IdemKey(1)),
        vec![Fact::Plain(1), Fact::Wide(2), Fact::Plain(3)],
    );
    e.command(2, &Caller::key(b"b"), None, vec![Fact::Plain(4)]);
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 3)), (2, accepted(2, 1))]
    );
    let mut snapshot = vec![0xEE; 100];
    assert!(e.core().snapshot(&mut snapshot));

    let handed = app.handed.lock().unwrap().clone();
    assert_eq!(
        handed,
        [
            ("reply", 0),
            ("fact", 0),
            ("fact", 0),
            ("fact", 0),
            ("fact", 0),
            ("snapshot", 0),
        ]
    );
}

/// Commits three commands, one of them with an idempotency key, and takes a
/// snapshot with an application that writes it as `snap` says. The snapshot
/// must carry the engine's header for this partition and position, and
/// restore the same state and the same command remembered.
fn snapshot_is_whole(snap: Snap) {
    let app = Arc::new(Framed::new(snap));
    let log = MemLog::new();
    let mut e = open(&app, &log);
    e.command(
        1,
        &Caller::key(b"a"),
        Some(IdemKey(5)),
        vec![Fact::Plain(1)],
    );
    e.command(
        2,
        &Caller::key(b"a"),
        None,
        vec![Fact::Wide(2), Fact::Plain(3)],
    );
    e.command(3, &Caller::key(b"b"), None, vec![Fact::Plain(4)]);
    assert_eq!(
        settle(&mut e),
        vec![
            (1, accepted(1, 1)),
            (2, accepted(2, 2)),
            (3, accepted(3, 1))
        ]
    );

    let mut bytes = vec![0xEE; 10];
    assert!(e.core().snapshot(&mut bytes), "{snap:?}");
    assert_eq!(&bytes[..6], b"ZRSNAP", "{snap:?}: the engine's own header");
    assert_eq!(bytes[8..12], 0u32.to_le_bytes(), "{snap:?}: the partition");
    assert_eq!(bytes[12..20], 3u64.to_le_bytes(), "{snap:?}: the position");
    assert_eq!(bytes[20..28], NOW.to_le_bytes(), "{snap:?}: the time");

    let cfg = EngineConfig::default();
    let restored = match Core::restore(
        app.clone(),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(3),
        &bytes,
    ) {
        Ok(core) => core,
        Err(e) => panic!("{snap:?}: the snapshot does not restore: {e}"),
    };
    assert_eq!(restored.state(), e.state(), "{snap:?}");
    assert_eq!(restored.applied(), Lsn(3), "{snap:?}");
    assert_eq!(restored.remembered(), 1, "{snap:?}");
}

#[test]
fn a_snapshot_that_appends_is_whole() {
    snapshot_is_whole(Snap::Appends);
}

#[test]
fn a_snapshot_that_clears_the_buffer_it_is_handed_is_whole() {
    snapshot_is_whole(Snap::Clears);
}

#[test]
fn a_snapshot_that_cuts_the_buffer_it_is_handed_is_whole() {
    snapshot_is_whole(Snap::Cuts);
}

#[test]
fn a_snapshot_written_for_an_empty_buffer_that_patches_its_length_at_index_0_is_whole() {
    snapshot_is_whole(Snap::Patches);
}

/// A snapshot of an empty partition at position 0 whose count of commands
/// remembered is written as `count`, with no timers after it, and its
/// checksum made good.
fn snapshot_with_count(count: &[u8]) -> Vec<u8> {
    let core = Core::new(Arc::new(Framed::new(Snap::Appends)), 0, 16, 1 << 16);
    let mut bytes = Vec::new();
    assert!(core.snapshot(&mut bytes));
    let app = u64::from_le_bytes(bytes[28..36].try_into().unwrap()) as usize;
    let at = 36 + app;
    assert_eq!(
        bytes.len(),
        at + 2 + 4,
        "two counts of zero and the checksum"
    );
    let mut out = bytes[..at].to_vec();
    out.extend_from_slice(count);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Why a snapshot is refused.
fn refused(bytes: &[u8]) -> String {
    match Core::restore(
        Arc::new(Framed::new(Snap::Appends)),
        0,
        16,
        1 << 16,
        Lsn(0),
        bytes,
    ) {
        Ok(_) => panic!("the snapshot was taken"),
        Err(EngineError::Snapshot(why)) => why,
        Err(other) => panic!("refused for another reason: {other}"),
    }
}

#[test]
fn a_snapshot_whose_counts_are_in_their_shortest_form_restores() {
    let bytes = snapshot_with_count(&[0, 0]);
    let restored = Core::restore(
        Arc::new(Framed::new(Snap::Appends)),
        0,
        16,
        1 << 16,
        Lsn(0),
        &bytes,
    );
    assert!(restored.is_ok());
}

#[test]
fn a_snapshot_count_in_a_longer_form_than_its_shortest_is_refused_as_such() {
    // Zero in two bytes, then no timers.
    let why = refused(&snapshot_with_count(&[0x80, 0x00, 0]));
    assert!(why.contains("shortest"), "{why}");
}

#[test]
fn a_snapshot_count_past_64_bits_is_refused_as_such() {
    let mut count = vec![0xFF; 9];
    count.push(0x02);
    count.push(0);
    let why = refused(&snapshot_with_count(&count));
    assert!(why.contains("past 64 bits"), "{why}");
}

#[test]
fn a_snapshot_count_cut_short_is_refused_as_ending_early() {
    let why = refused(&snapshot_with_count(&[0x80]));
    assert!(why.contains("ends early"), "{why}");
}
