//! `fuzz_record_wal`: the payload of a log record, [`zr_core::record`],
//! and the files of the log, [`zr_wal`].
//!
//! Records: arbitrary bytes are parsed, and whatever parses must write
//! back to bytes that parse to the same record and write the same bytes
//! again, while one byte short or one byte over must not parse; a group
//! record and a system record (flag bits 2 and 3) are written back through
//! their own writers. A record built from the input, an application's or a
//! system record, must read back as it was, and one cut short must not.
//!
//! The segment format, through the decoders that the log's `fuzzing`
//! feature opens to this crate (D469): segment and batch headers of each of
//! the three formats must read as the format documents them, a segment
//! header damaged in up to four bytes in a row must be refused, as its
//! CRC-32C always shows such damage, and a batch the log writes must read
//! back. A batch header of format 3 must be one under the secret it was
//! sealed with and under no secret that seals it otherwise, and a header of
//! one format is never one of another. A batch header that a crash tore, at
//! a sector boundary or inside the header, must be taken for a torn write
//! and never for damage, under the conditions the format gives for it.
//!
//! Whole logs on a simulated disk: logs written through the log and then
//! damaged, and logs whose files are built from the input, of any of the
//! formats, with sound checksums around whatever fields it chooses. A log that opens must read
//! back as consecutive positions from its first to its last, through
//! replay and through its readers, take an append at the next position,
//! and open again with the append in it. When nothing done to the files
//! could have forged a checksum, every record that reads back is the one
//! written at its position, and a log nothing was done to must open and
//! read back whole. Superblocks are built, opened, written and opened again
//! the same way: two files of one copy each, whole, damaged, of the other
//! file's parity, with bytes this build does not understand, of a later
//! version or of an earlier format, and a group area or none. A refused open
//! must leave the files as they were, the area carried for later fields must
//! be kept, and a write, given a group area or not, may be cut by a crash
//! after any of its calls, under each way a crash treats what was not synced.

use std::io::ErrorKind;
use std::sync::Arc;

use zr_base::chain::siphash24;
use zr_base::crc::crc32c_append;
use zr_base::{batch_chain_hash, crc32c};
use zr_core::record::{
    RecordView, RecordWriter, SYSTEM_KEY_MAX, put_group_record, put_incarnation_record,
    put_system_record, put_var,
};
use zr_core::{IdemKey, Log, LogError, Lsn, Records, Timestamp};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_wal::fuzzing::{self, FramePeek, SegmentHeader};
use zr_wal::{GROUP_AREA_MAX, LogSecret, Superblock, SuperblockState, Wal, WalConfig};

use crate::input::{Input, Script};
use crate::work::{self, Linear, counted};

/// Time in nanoseconds allowed for each byte of simulated WAL data constructed
/// from a short input in [`damaged_log`] and [`built_log`], beyond the base
/// per-input-byte budget (`D462`). Calibrated to 10x the measured Linux
/// `--release` peak of `488.5 ns/built_byte` at `8,192` bytes, rounded up.
const TIME_BUILT: Linear = Linear {
    base: 0,
    per_unit: 5_000,
};

/// What opening a log, reading it, appending to it and opening it again
/// may allocate, for each byte of input and of the log's files.
const LOG_ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 16,
};

/// What parsing a single record payload may allocate: zero on valid records
/// (zero-copy borrow) and at most a constant-size error message on refusal.
const RECORD_PARSE_ALLOCATIONS: Linear = Linear {
    base: 16,
    per_unit: 0,
};

/// Offset of the scope length varint in a version-2 record (version, flags,
/// 8-byte timestamp, 16-byte idempotency key).
const SCOPE_AT: usize = 2 + 8 + 16;

/// Boundary raw scope lengths exercising 1-, 2-, and 3-byte varints and the
/// default 512-byte engine scope limit.
const RAW_SCOPE_LENS: [usize; 10] = [0, 1, 2, 127, 128, 511, 512, 513, 16_383, 16_384];

/// Boundary `(tenant, principal)` lengths encoded as
/// `varint(len(tenant)) || tenant || principal`, including the default 512-byte
/// maximum (`2 + 255 + 255`) and one byte over (`2 + 255 + 256`).
const STRUCTURED_SCOPE_LENS: [(usize, usize); 8] = [
    (0, 0),
    (1, 0),
    (0, 1),
    (127, 0),
    (128, 0),
    (128, 128),
    (255, 255),
    (255, 256),
];

/// The size of the segments of the logs here: the smallest the log takes,
/// so that a few batches fill one.
const SEGMENT: u64 = 4096;

/// The sizes a segment built here may say it has besides [`SEGMENT`]: too
/// small, bigger, and much bigger than any file here.
const SIZES: [u64; 4] = [4095, 4608, 8192, 1 << 40];

/// The longest file built here.
const MAX_FILE: u64 = 16 << 10;

/// The unit in which the disk tears a write.
const SECTOR: u64 = 512;

/// The format numbers the log knows, oldest first.
const FORMATS: [u8; 4] = [1, 2, 3, 5];

/// The magic of a segment header and of a batch header, for each format
/// from the first.
const SEGMENT_MAGIC: [[u8; 8]; 4] = [
    *b"ZRWAL\0\0\x01",
    *b"ZRWAL\0\0\x02",
    *b"ZRWAL\0\0\x03",
    *b"ZRWAL\0\0\x05",
];
const FRAME_MAGIC: [[u8; 4]; 4] = [*b"ZRB1", *b"ZRB2", *b"ZRB3", *b"ZRB3"];

/// The second half of the key that the batch headers of format 3 (and format 5
/// kind 0) are sealed under; the first half is the log's secret.
const SEAL_KEY: [u8; 8] = *b"ZRB3seal";

/// The second half of the key that the batch headers of format 5 kind 1 are
/// sealed under, and the key for its per-segment batch magic.
const SEAL_KEY_V5: [u8; 8] = *b"ZRB5seal";
const MAGIC_KEY_V5: [u8; 8] = *b"ZRB5magc";

/// The secret the logs here are created with. Any would do: the input can
/// read none of it, and it writes the segments it builds under whichever
/// secret it likes.
const SECRET: u64 = 0x0b5e_55ed_5ec2_e700;
const CLOSED_MAGIC: [u8; 8] = *b"ZRWALC\0\x01";
const SUPERBLOCK_MAGIC: [u8; 8] = *b"ZRSUP\0\0\x04";

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 10 {
        0 => record_bytes(input.rest()),
        1 => record_value(&mut input),
        2 => segment_header(&mut input),
        3 => batch_header(&mut input),
        4 => batch(&mut input),
        5 => body(&mut input),
        6 => superblock(&mut input),
        7 => damaged_log(&mut input, data.len()),
        8 => built_log(&mut input, data.len()),
        _ => scoped_record(&mut input),
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// Writes the CRC-32C of all but the last four bytes of `b` into them.
fn seal(b: &mut [u8]) {
    let at = b.len() - 4;
    let crc = crc32c(&b[..at]);
    b[at..].copy_from_slice(&crc.to_le_bytes());
}

/// The number of a format, 1, 2, 3 or 5, as the input chooses.
fn format(input: &mut Input<'_>) -> u8 {
    FORMATS[usize::from(input.byte()) % FORMATS.len()]
}

/// Where the magics of the format numbered `format` are.
fn magic_of(format: u8) -> usize {
    match format {
        1 => 0,
        2 => 1,
        3 => 2,
        5 => 3,
        _ => panic!("unknown format {format}"),
    }
}

/// What the last four bytes of a batch header hold for the bytes before
/// them, `covered`: their CRC-32C in formats 1 and 2, and in format 3 the
/// low 32 bits of their SipHash-2-4 under the log's secret followed by
/// [`SEAL_KEY`].
fn frame_check(covered: &[u8], format: u8, secret: u64) -> u32 {
    if format < 3 {
        return crc32c(covered);
    }
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&SEAL_KEY);
    siphash24(&key, covered) as u32
}

fn frame_magic_v5(secret: u64, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&MAGIC_KEY_V5);
    let raw = siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

fn frame_check_v5(tail: &[u8], secret: u64, seq: u64) -> u32 {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&SEAL_KEY_V5);
    let mut msg = [0u8; 8 + 44];
    msg[..8].copy_from_slice(&seq.to_le_bytes());
    msg[8..].copy_from_slice(tail);
    siphash24(&key, &msg) as u32
}

/// Writes into the seal/magic bytes of the batch header `h` for `format` and `kind`.
fn seal_frame(h: &mut [u8], format: u8, kind: u8, secret: u64, seq: u64) {
    if format == 5 && kind == 1 {
        let magic = frame_magic_v5(secret, seq);
        h[44..48].copy_from_slice(&magic);
        let check = frame_check_v5(&h[4..48], secret, seq);
        h[0..4].copy_from_slice(&check.to_le_bytes());
    } else {
        h[..4].copy_from_slice(&FRAME_MAGIC[magic_of(format)]);
        let at = h.len() - 4;
        let check = frame_check(&h[..at], format, secret);
        h[at..].copy_from_slice(&check.to_le_bytes());
    }
}

// Records.

fn encode_scope(tenant: &[u8], principal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + tenant.len() + principal.len());
    put_var(&mut out, tenant.len() as u64);
    out.extend_from_slice(tenant);
    out.extend_from_slice(principal);
    out
}

fn parse_bounded(bytes: &[u8]) -> Result<RecordView<'_>, zr_core::CodecError> {
    let (parsed, allocations) = counted(|| RecordView::parse(bytes));
    RECORD_PARSE_ALLOCATIONS.check("record parse allocations", allocations, bytes.len() as u64);
    if parsed.is_ok() {
        assert_eq!(allocations, 0, "valid record parse must not allocate");
    }
    parsed
}

fn assert_refused_bounded(bytes: &[u8], what: &str) {
    assert!(parse_bounded(bytes).is_err(), "{what}");
}

fn record_bytes(bytes: &[u8]) {
    let Ok(view) = parse_bounded(bytes) else {
        return;
    };
    assert_eq!(
        view.scope.is_some(),
        bytes[0] == 2,
        "scope presence must match record version 2"
    );
    if view.scope.is_some() {
        assert!(
            view.idem.is_some(),
            "a version-2 record must hold an idempotency key"
        );
    }
    assert!(
        RecordView::parse(&bytes[..bytes.len() - 1]).is_err(),
        "a record one byte short parses"
    );
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(
        RecordView::parse(&longer).is_err(),
        "a record one byte over parses"
    );
    let once = write_record(&view);
    assert_eq!(once, bytes, "one record, two encodings");
    let again = RecordView::parse(&once).expect("a written record reads back");
    same_record(&view, &again);
    assert_eq!(write_record(&again), once, "one record, two encodings");
}

fn write_record(view: &RecordView<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(body) = view.body {
        put_group_record(&mut out, view.at, body).expect("a group record read is written");
        return out;
    }
    if let Some(system) = &view.system {
        let entries: Vec<(&[u8], Timestamp)> = system.entries().collect();
        put_system_record(&mut out, view.at, system.kind(), &entries)
            .expect("a system record read is written");
        return out;
    }
    if let Some(inc) = view.incarnation {
        put_incarnation_record(&mut out, view.at, inc)
            .expect("an incarnation record read is written");
        return out;
    }
    let mut writer = match (view.idem, view.scope) {
        (Some(idem), Some(scope)) => RecordWriter::begin_scoped(
            &mut out,
            view.at,
            Some((idem, scope)),
            view.timer,
            view.key,
            view.reply,
        ),
        _ => RecordWriter::begin(
            &mut out, view.at, view.idem, view.timer, view.key, view.reply,
        ),
    };
    for fact in view.facts() {
        writer.fact(|out| out.extend_from_slice(fact));
    }
    assert_eq!(writer.finish(), view.fact_count());
    out
}

fn same_record(a: &RecordView<'_>, b: &RecordView<'_>) {
    assert_eq!(
        (a.at, a.idem, a.scope, a.timer, a.key, a.reply),
        (b.at, b.idem, b.scope, b.timer, b.key, b.reply)
    );
    assert_eq!(a.fact_count(), b.fact_count());
    assert!(a.facts().eq(b.facts()), "the facts differ");
    assert_eq!(a.body, b.body, "the group bodies differ");
    assert_eq!(system_of(a), system_of(b), "the system bodies differ");
    assert_eq!(
        a.incarnation, b.incarnation,
        "the incarnation bodies differ"
    );
}

/// An entry of a system record: its key and its end.
type Entry<'a> = (&'a [u8], Timestamp);

/// The kind and the entries of a system record, if it is one.
fn system_of<'a>(v: &RecordView<'a>) -> Option<(u8, Vec<Entry<'a>>)> {
    v.system.map(|s| (s.kind(), s.entries().collect()))
}

/// Builds a system record from the input, which must read back as it was
/// built.
fn system_value(input: &mut Input<'_>, at: Timestamp) -> Vec<u8> {
    let kind = input.byte().max(1);
    let entries: Vec<(&[u8], Timestamp)> = (0..1 + input.byte() % 8)
        .map(|_| {
            let key = input.piece();
            let key = if key.is_empty() {
                &b"k"[..]
            } else {
                &key[..key.len().min(SYSTEM_KEY_MAX)]
            };
            (key, Timestamp(input.u64()))
        })
        .collect();
    let mut out = Vec::new();
    put_system_record(&mut out, at, kind, &entries).expect("a system record built here is written");
    let view = RecordView::parse(&out).expect("a system record built here reads back");
    let body = view.system.expect("a system record reads back as one");
    assert_eq!((view.at, body.kind()), (at, kind));
    assert!(
        body.entries().eq(entries.iter().copied()),
        "the entries differ"
    );
    assert!(view.key.is_empty() && view.fact_count() == 0 && view.body.is_none());
    out
}

fn record_value(input: &mut Input<'_>) {
    let at = Timestamp(input.u64());
    let how = input.byte();
    let idem =
        (how & 1 != 0).then(|| IdemKey(u128::from(input.u64()) | u128::from(input.u64()) << 64));
    let timer = (how & 2 != 0).then(|| input.u64());
    let out = if how & 16 != 0 {
        system_value(input, at)
    } else {
        let scope = (how & 32 != 0 && idem.is_some()).then(|| input.piece());
        let key = input.piece();
        let reply = input.piece();
        let facts: Vec<&[u8]> = (0..input.byte() % 8).map(|_| input.piece()).collect();
        let mut out = Vec::new();
        let mut writer = match (idem, scope) {
            (Some(k), Some(scope)) => {
                RecordWriter::begin_scoped(&mut out, at, Some((k, scope)), timer, key, reply)
            }
            _ => RecordWriter::begin(&mut out, at, idem, timer, key, reply),
        };
        for fact in &facts {
            writer.fact(|out| out.extend_from_slice(fact));
        }
        writer.finish();
        assert_eq!(out[0], if scope.is_some() { 2 } else { 1 });
        let view = RecordView::parse(&out).expect("a record built here reads back");
        assert_eq!(
            (
                view.at, view.idem, view.scope, view.timer, view.key, view.reply
            ),
            (at, idem, scope, timer, key, reply)
        );
        assert!(view.facts().eq(facts.iter().copied()), "the facts differ");
        assert!(
            view.system.is_none(),
            "an application's record reads as a system record"
        );
        out
    };
    record_bytes(&out);
    let mut damaged = out.clone();
    match (how >> 2) % 4 {
        0 => return,
        1 => {
            damaged.truncate(input.below(out.len()));
            assert!(
                RecordView::parse(&damaged).is_err(),
                "a record cut short parses"
            );
        }
        2 => {
            let at = input.below(out.len());
            damaged[at] ^= input.byte() | 1;
        }
        _ => {
            let at = input.below(out.len() + 1);
            damaged.splice(at..at, input.piece().iter().copied());
        }
    }
    record_bytes(&damaged);
}

/// Builds a version-2 scoped record with structured or boundary scopes, checks
/// v1/v2 canonical round-trip invariants, and exercises malformed scope and
/// header mutations under bounded allocation checks.
fn scoped_record(input: &mut Input<'_>) {
    let at = Timestamp(input.u64());
    let how = input.byte();
    let idem = IdemKey(u128::from(input.u64()) | u128::from(input.u64()) << 64);
    let timer = (how & 0x80 != 0).then(|| input.u64());
    let scope = match how & 0x03 {
        0 => {
            let tenant = input.piece();
            let principal = input.piece();
            encode_scope(tenant, principal)
        }
        1 => {
            let (t_len, p_len) =
                STRUCTURED_SCOPE_LENS[usize::from(input.byte()) % STRUCTURED_SCOPE_LENS.len()];
            let seed = input.byte();
            let tenant: Vec<u8> = (0..t_len).map(|i| seed.wrapping_add(i as u8)).collect();
            let principal: Vec<u8> = (0..p_len)
                .map(|i| seed.wrapping_mul(3).wrapping_add(i as u8))
                .collect();
            encode_scope(&tenant, &principal)
        }
        2 => input.piece().to_vec(),
        _ => {
            let len = RAW_SCOPE_LENS[usize::from(input.byte()) % RAW_SCOPE_LENS.len()];
            let seed = input.byte();
            (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
        }
    };
    let key = input.piece();
    let reply = input.piece();
    let facts: Vec<&[u8]> = (0..input.byte() % 6).map(|_| input.piece()).collect();

    let mut v2 = Vec::new();
    let mut writer =
        RecordWriter::begin_scoped(&mut v2, at, Some((idem, &scope)), timer, key, reply);
    for fact in &facts {
        writer.fact(|out| out.extend_from_slice(fact));
    }
    writer.finish();
    assert_eq!(v2[0], 2, "scoped keyed record must be version 2");
    let view = parse_bounded(&v2).expect("a scoped version-2 record built here reads back");
    assert_eq!(
        (
            view.at, view.idem, view.scope, view.timer, view.key, view.reply
        ),
        (at, Some(idem), Some(&scope[..]), timer, key, reply)
    );
    assert!(view.facts().eq(facts.iter().copied()), "the facts differ");
    assert!(view.body.is_none() && view.system.is_none());
    record_bytes(&v2);

    // Matching version-1 record without a scope must encode canonically as v1.
    let mut v1 = Vec::new();
    let mut writer = RecordWriter::begin(&mut v1, at, Some(idem), timer, key, reply);
    for fact in &facts {
        writer.fact(|out| out.extend_from_slice(fact));
    }
    writer.finish();
    assert_eq!(v1[0], 1, "unscoped keyed record must be version 1");
    record_bytes(&v1);

    // `begin_scoped` without an idempotency key writes the exact v1 bytes of `begin`.
    let mut bare_a = Vec::new();
    let mut bare_b = Vec::new();
    RecordWriter::begin(&mut bare_a, at, None, timer, key, reply).finish();
    RecordWriter::begin_scoped(&mut bare_b, at, None, timer, key, reply).finish();
    assert_eq!(bare_a, bare_b);
    assert_eq!(bare_a[0], 1);

    let mut scope_var = Vec::new();
    put_var(&mut scope_var, scope.len() as u64);
    let tail_start = SCOPE_AT + scope_var.len();
    let after_scope = tail_start + scope.len();

    match ((how >> 2) & 0x1f) % 9 {
        0 => {
            // Truncated scope length varint (unfinished continuation bytes).
            let cont = 1 + usize::from(input.byte() % 9);
            let mut bad = v2[..SCOPE_AT].to_vec();
            bad.resize(SCOPE_AT + cont, 0x80);
            assert_refused_bounded(&bad, "truncated scope length varint parsed");
        }
        1 => {
            // Truncated scope payload and scope lengths reaching past the end.
            if !scope.is_empty() {
                let cut = tail_start + input.below(scope.len());
                assert_refused_bounded(&v2[..cut], "record truncated inside scope parsed");
            }
            let mut past = v2[..SCOPE_AT].to_vec();
            put_var(&mut past, (v2.len() - tail_start + 1) as u64);
            past.extend_from_slice(&v2[tail_start..]);
            assert_refused_bounded(&past, "scope length past end of record parsed");

            let mut max_len = v2[..SCOPE_AT].to_vec();
            put_var(&mut max_len, u64::MAX);
            max_len.extend_from_slice(&v2[tail_start..]);
            assert_refused_bounded(&max_len, "u64::MAX scope length parsed");
        }
        2 => {
            // Non-shortest (overlong) scope length varint: pad with trailing 0x00.
            if scope_var.len() < 10 {
                let mut overlong = v2[..SCOPE_AT].to_vec();
                let mut padded = scope_var.clone();
                if let Some(last) = padded.last_mut() {
                    *last |= 0x80;
                }
                padded.push(0x00);
                overlong.extend_from_slice(&padded);
                overlong.extend_from_slice(&v2[tail_start..]);
                assert_refused_bounded(&overlong, "overlong scope length varint parsed");
            }
            let mut zero_two = v2[..SCOPE_AT].to_vec();
            zero_two.extend_from_slice(&[0x80, 0x00]);
            zero_two.extend_from_slice(&v2[after_scope..]);
            assert_refused_bounded(&zero_two, "two-byte zero scope length parsed");
        }
        3 => {
            // Scope length varint past 64 bits.
            for bad_var in [
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02][..],
                &[0x80; 10][..],
            ] {
                let mut bad = v2[..SCOPE_AT].to_vec();
                bad.extend_from_slice(bad_var);
                bad.extend_from_slice(&v2[tail_start..]);
                assert_refused_bounded(&bad, "past-64-bit scope length parsed");
            }
        }
        4 => {
            // Version 2 without the idempotency flag, including group and system records.
            bare_a[0] = 2;
            assert_refused_bounded(&bare_a, "version-2 record without idempotency key parsed");

            let mut group = Vec::new();
            put_group_record(&mut group, at, b"m").expect("group record");
            group[0] = 2;
            assert_refused_bounded(&group, "version-2 group record parsed");

            let mut sys = Vec::new();
            put_system_record(&mut sys, at, 1, &[(b"k", Timestamp(1))]).expect("system record");
            sys[0] = 2;
            assert_refused_bounded(&sys, "version-2 system record parsed");
        }
        5 => {
            // Unknown flag bits set on a version-2 record.
            let bit = 1u8 << (4 + (input.byte() % 4));
            let mut bad = v2.clone();
            bad[1] |= bit;
            assert_refused_bounded(&bad, "version-2 record with unknown flag parsed");
        }
        6 => {
            // Unknown version bytes and truncated idempotency key.
            for ver in [0u8, 3, 127, 255] {
                let mut bad = v2.clone();
                bad[0] = ver;
                assert_refused_bounded(&bad, "record with unknown version parsed");
            }
            let cut = 10 + input.below(16);
            assert_refused_bounded(
                &v2[..cut],
                "version-2 record cut inside idempotency key parsed",
            );
        }
        7 => {
            // Trailing byte(s) after the final fact.
            let extra = input.piece();
            let mut bad = v2.clone();
            if extra.is_empty() {
                bad.push(0x00);
            } else {
                bad.extend_from_slice(extra);
            }
            assert_refused_bounded(&bad, "version-2 record with trailing bytes parsed");
        }
        _ => {
            // Swapping version byte or arbitrary mutation must never panic and,
            // if it happens to form a valid record, must round-trip canonically.
            let mut swapped = v2.clone();
            swapped[0] = 1;
            record_bytes(&swapped);

            let mut swapped_v1 = v1.clone();
            swapped_v1[0] = 2;
            record_bytes(&swapped_v1);

            let mut mutated = v2;
            let pos = input.below(mutated.len());
            mutated[pos] ^= input.byte() | 1;
            record_bytes(&mutated);
        }
    }
}

// Segment headers.

fn encode_segment_header(h: &SegmentHeader) -> Vec<u8> {
    let mut b = vec![0u8; fuzzing::SEGMENT_HEADER];
    b[..8].copy_from_slice(&SEGMENT_MAGIC[magic_of(h.format)]);
    b[8..16].copy_from_slice(&h.seq.to_le_bytes());
    b[16..24].copy_from_slice(&h.first.to_le_bytes());
    b[24..32].copy_from_slice(&h.size.to_le_bytes());
    b[32..40].copy_from_slice(&h.cluster_id.to_le_bytes());
    b[40..48].copy_from_slice(&h.prev_chain_hash.to_le_bytes());
    b[48..56].copy_from_slice(&h.secret.to_le_bytes());
    if h.format == 5 {
        b[56] = h.kind;
    }
    seal(&mut b);
    b
}

/// Where the bytes of a segment header that the format numbered `format`
/// gives no meaning start: they end at 60, where the header's checksum is.
fn free_from(format: u8) -> usize {
    match format {
        1 => 32,
        2 => 48,
        3 => 56,
        _ => 57,
    }
}

fn segment_header(input: &mut Input<'_>) {
    if input.bool() {
        segment_header_bytes(input.rest());
        return;
    }
    let format = format(input);
    let kind = if format == 5 { input.byte() % 2 } else { 0 };
    let header = SegmentHeader {
        format,
        seq: input.u64(),
        first: input.u64(),
        size: input.u64(),
        cluster_id: if format >= 2 { input.u64() } else { 0 },
        prev_chain_hash: if format >= 2 { input.u64() } else { 0 },
        secret: if format >= 3 { input.u64() } else { 0 },
        kind,
    };
    let mut b = encode_segment_header(&header);
    if format == 1 {
        // Format 1 pads its header, and reads nothing there.
        let pad = input.take(28);
        b[32..32 + pad.len()].copy_from_slice(pad);
        seal(&mut b);
    }
    let (read, _) = fuzzing::segment_header(&b).expect("a segment header built here reads back");
    assert_eq!(read, header);
    segment_header_bytes(&b);
    if format >= 2 {
        // A byte the format gives no meaning is one this version does not
        // know the meaning of: set, the header is refused, sound as its
        // checksum is.
        let free = free_from(format);
        let mut lie = b.clone();
        let at = free + input.below(60 - free);
        lie[at] = input.byte() | 1;
        seal(&mut lie);
        assert!(
            fuzzing::segment_header(&lie).is_none(),
            "a segment header of format {format} with a byte set that has no meaning reads"
        );
    }
    // Damage to up to four bytes in a row is never missed by a CRC-32C.
    let at = input.below(fuzzing::SEGMENT_HEADER - 3);
    let mask = input.u32().to_le_bytes();
    for (i, m) in mask.iter().enumerate() {
        b[at + i] ^= m;
    }
    if mask != [0; 4] {
        assert!(
            fuzzing::segment_header(&b).is_none(),
            "a segment header damaged at {at} by {mask:?} reads"
        );
    }
}

fn segment_header_bytes(b: &[u8]) {
    let Some((header, encoded)) = fuzzing::segment_header(b) else {
        return;
    };
    assert_eq!(encoded.len(), fuzzing::SEGMENT_HEADER);
    if header.format >= 2 {
        assert_eq!(
            encoded,
            b[..fuzzing::SEGMENT_HEADER],
            "one header, two encodings"
        );
    } else {
        assert_eq!(encoded[..32], b[..32], "one header, two encodings");
        assert_eq!((header.cluster_id, header.prev_chain_hash), (0, 0));
    }
    if header.format < 3 {
        assert_eq!(header.secret, 0, "a secret before format 3");
    }
    assert_eq!(
        fuzzing::segment_header(&encoded),
        Some((header, encoded.clone()))
    );
}

// Batch headers and bodies.

fn batch_header(input: &mut Input<'_>) {
    let format = format(input);
    let kind = if format == 5 { input.byte() % 2 } else { 0 };
    let secret = if format >= 3 { input.u64() } else { 0 };
    let seq = if format == 5 && kind == 1 {
        input.u64()
    } else {
        0
    };
    let offset = input.u64() % fuzzing::MAX_SEGMENT;
    let len = fuzzing::frame_header_len(format);
    let mut h = input.take(len).to_vec();
    h.resize(len, 0);
    if let FramePeek::Bad(_) = peek(&h, format, kind, secret, seq)
        && kind == 0
    {
        check_torn(&h, offset, format);
    }
}

/// What the log makes of `h` as a batch header of the format numbered
/// `format` (and `kind` for format 5), in a log whose secret is `secret`,
/// checked against the layout the format documents.
fn peek(h: &[u8], format: u8, kind: u8, secret: u64, seq: u64) -> FramePeek {
    let len = h.len();
    let chained = format >= 2;
    let reused = format == 5 && kind == 1;
    let sound = if reused {
        let magic = frame_magic_v5(secret, seq);
        assert_eq!(fuzzing::batch_magic(secret, seq), magic);
        h[44..48] == magic && frame_check_v5(&h[4..48], secret, seq) == u32_at(h, 0)
    } else {
        h[..4] == FRAME_MAGIC[magic_of(format)]
            && frame_check(&h[..len - 4], format, secret) == u32_at(h, len - 4)
    };
    // The high half of the flags of formats 2, 3 and 5 is the length of the
    // padding after the body. In formats 2 and 3 the low half must be zero; in
    // format 5 bits 0..4 hold `c` (in-flight count), bits 4..8 hold `k`
    // (`K - 1`), `c <= k`, and bits 8..16 must be zero.
    let flags = if chained { u32_at(h, 40) } else { 0 };
    let low = flags & 0xffff;
    let bad_flags = if format == 5 {
        (low & !0xff) != 0 || (low & 0x0f) > ((low >> 4) & 0x0f)
    } else {
        low != 0
    };
    // No batch runs past the last position there is.
    let fits = u64_at(h, 8).checked_add(u64::from(u32_at(h, 4))).is_some();
    let peeked = fuzzing::peek_frame(h, format, kind, secret, seq);
    match &peeked {
        FramePeek::End => assert!(
            h.iter().all(|b| *b == 0),
            "a batch header with data read as the end"
        ),
        FramePeek::Bad(why) => assert!(
            !sound && h.iter().any(|b| *b != 0),
            "a sound batch header refused: {why}"
        ),
        FramePeek::Wrong(why) => assert!(
            sound && (u32_at(h, 4) == 0 || bad_flags || !fits),
            "a batch header that keeps the rules refused: {why}"
        ),
        FramePeek::Header {
            first,
            count,
            view,
            parent,
            body_len,
            body_crc,
            pad,
        } => {
            assert!(
                sound && *count != 0 && !bad_flags && fits,
                "a batch header taken that breaks the rules"
            );
            let fields = if chained {
                (
                    u64_at(h, 8),
                    u32_at(h, 4),
                    u64_at(h, 16),
                    u64_at(h, 24),
                    u32_at(h, 32),
                    u32_at(h, 36),
                    flags >> 16,
                )
            } else {
                (
                    u64_at(h, 8),
                    u32_at(h, 4),
                    0,
                    0,
                    u32_at(h, 16),
                    u32_at(h, 20),
                    0,
                )
            };
            assert_eq!(
                (*first, *count, *view, *parent, *body_len, *body_crc, *pad),
                fields
            );
        }
    }
    peeked
}

/// What the log makes of `h`, found at `offset` where a batch header should
/// be, as a header a crash may have torn, checked against the conditions
/// the format gives.
fn check_torn(h: &[u8], offset: u64, format: u8) -> Option<(Option<u64>, Option<u64>)> {
    let torn = fuzzing::torn_header(h, offset, format);
    if let Some((zeros_from, batch_from)) = torn {
        let body_at = offset + h.len() as u64;
        assert!(
            zeros_from.is_some() || batch_from.is_some(),
            "a torn header without a condition"
        );
        assert!(batch_from.is_none_or(|at| at == body_at), "{torn:?}");
        assert!(zeros_from.is_none_or(|at| at >= body_at), "{torn:?}");
    }
    torn
}

/// A batch of format 1, which the log reads and no longer writes.
fn frame_v1(first: u64, records: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    for r in records {
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    let body_len = (out.len() - 32) as u32;
    let body_crc = crc32c(&out[32..]);
    out[..4].copy_from_slice(&FRAME_MAGIC[0]);
    out[4..8].copy_from_slice(&(records.len() as u32).to_le_bytes());
    out[8..16].copy_from_slice(&first.to_le_bytes());
    out[16..20].copy_from_slice(&body_len.to_le_bytes());
    out[20..24].copy_from_slice(&body_crc.to_le_bytes());
    seal(&mut out[..32]);
    out
}

fn batch(input: &mut Input<'_>) {
    let format = format(input);
    let kind = if format == 5 { input.byte() % 2 } else { 0 };
    let chained = format >= 2;
    let secret = if format >= 3 { input.u64() } else { 0 };
    let seq = if format == 5 && kind == 1 {
        input.u64()
    } else {
        0
    };
    // Positions stay as far below the largest as the log's do.
    let first = input.u64() >> 1;
    let view = if chained { input.u64() } else { 0 };
    let parent = if chained { input.u64() } else { 0 };
    // Zeros after the body, as a log written past the page cache leaves to
    // end the batch on the device's alignment.
    let pad = if chained { input.u16() } else { 0 };
    let records: Vec<&[u8]> = (0..1 + input.byte() % 4).map(|_| input.piece()).collect();
    let (frame, hash) = if chained {
        fuzzing::encode_frame(
            format, kind, secret, seq, first, view, parent, &records, pad,
        )
    } else {
        (frame_v1(first, &records), 0)
    };
    let (header, rest) = frame.split_at(fuzzing::frame_header_len(format));
    let FramePeek::Header {
        first: at,
        count,
        view: v,
        parent: p,
        body_len,
        body_crc,
        pad: padded,
    } = peek(header, format, kind, secret, seq)
    else {
        panic!("a batch header written as the format says does not read");
    };
    assert_eq!(
        (at, count, v, p, padded),
        (first, records.len() as u32, view, parent, u32::from(pad))
    );
    let (body, padding) = rest.split_at(rest.len() - usize::from(pad));
    assert!(padding.iter().all(|b| *b == 0), "padding that is not zeros");
    assert_eq!((body_len as usize, body_crc), (body.len(), crc32c(body)));
    if chained {
        assert_eq!(hash, batch_chain_hash(parent, view, first, count, body_crc));
    }
    assert!(
        fuzzing::check_body(body, count),
        "a body as written is refused"
    );
    assert!(
        !fuzzing::check_body(body, count - 1) && !fuzzing::check_body(body, count + 1),
        "a body read as another number of records"
    );
    let read = fuzzing::records(body, first);
    assert_eq!(read.len(), records.len());
    for (i, ((lsn, record), written)) in read.iter().zip(&records).enumerate() {
        assert_eq!((*lsn, record.as_slice()), (first + i as u64, *written));
    }
    if chained && kind == 0 {
        // Formats 2 and 3 (and format 5 kind 0) lay their batch headers out
        // alike, and neither takes a header of the other magic for its own,
        // whatever the secret.
        let other = if format == 2 { 3 } else { 2 };
        assert!(
            matches!(
                fuzzing::peek_frame(header, other, 0, secret, 0),
                FramePeek::Bad(_)
            ),
            "a batch header of format {format} read as one of format {other}"
        );
    }
    if format >= 3 {
        // Under another secret (or another segment number for kind 1) the
        // header is one only if it happens to match the layout's checks,
        // which `peek` works out for itself.
        let other = secret ^ 1 << (input.byte() % 64);
        peek(header, format, kind, other, seq);
        if format == 5 && kind == 1 {
            peek(header, format, kind, secret, seq.wrapping_add(1));
            peek(header, 3, 0, secret, 0);
        }
    }
    if kind == 0 {
        tear(input, header, body_len, format, secret);
    }
}

/// Tears `header`, of a batch whose body is `body_len` bytes long, as a
/// crash can, and checks that the log takes what is left for a torn write.
fn tear(input: &mut Input<'_>, header: &[u8], body_len: u32, format: u8, secret: u64) {
    let len = header.len();
    let offset = input.u64() % fuzzing::MAX_SEGMENT;
    // How far into the header the next sector starts.
    let split = (SECTOR - offset % SECTOR) as usize;
    let length_at = if format >= 2 { 32 } else { 16 };
    let body_at = offset + len as u64;
    let whole = body_at + u64::from(body_len);
    let mut torn = header.to_vec();
    let zeros_from = match input.byte() % 3 {
        // The write stopped inside the header.
        0 => {
            torn[1 + input.below(len - 1)..].fill(0);
            None
        }
        // The first sector was not written, and the second was.
        1 if split < len => {
            torn[..split].fill(0);
            Some((split <= length_at).then_some(whole))
        }
        // The first sector was written, and the second was not.
        2 if split < len => {
            torn[split..].fill(0);
            Some((split >= length_at + 4).then_some(whole))
        }
        _ => return,
    };
    // Zeros where there were zeros already change nothing.
    if !matches!(
        fuzzing::peek_frame(&torn, format, 0, secret, 0),
        FramePeek::Bad(_)
    ) {
        return;
    }
    let Some(found) = check_torn(&torn, offset, format) else {
        panic!("a batch header torn by a crash at {offset} is taken for damage");
    };
    if let Some(zeros_from) = zeros_from {
        assert_eq!(found, (zeros_from, Some(body_at)), "torn at {offset}");
    }
}

fn body(input: &mut Input<'_>) {
    let count = u32::from(input.byte());
    let first = input.u64() >> 1;
    let body = input.rest();
    let framed = fuzzing::check_body(body, count);
    assert_eq!(
        framed,
        records_in(body) == Some(count),
        "a body of {} bytes read as {count} records",
        body.len()
    );
    if !framed {
        return;
    }
    let read = fuzzing::records(body, first);
    let mut again = Vec::with_capacity(body.len());
    for (i, (lsn, record)) in read.iter().enumerate() {
        assert_eq!(*lsn, first + i as u64);
        again.extend_from_slice(&(record.len() as u32).to_le_bytes());
        again.extend_from_slice(record);
    }
    assert_eq!((read.len(), again.as_slice()), (count as usize, body));
}

/// How many framed records `body` is, if it is nothing else.
fn records_in(body: &[u8]) -> Option<u32> {
    let mut rest = body;
    let mut n = 0u32;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let len = u32_at(rest, 0) as usize;
        if rest.len() - 4 < len {
            return None;
        }
        rest = &rest[4 + len..];
        n += 1;
    }
    Some(n)
}

// Superblocks.

/// The length of a copy of the superblock, and of each of its two files.
const SUPERBLOCK_COPY: usize = 12_288;

/// The two files of the superblock: the copies of even generations, and
/// those of odd ones.
const SUPERBLOCK_NAMES: [&str; 2] = ["superblock", "superblock.1"];

/// A state of a replica that released nothing, of one that released, and of
/// one that is recovering.
fn superblock_state(input: &mut Input<'_>) -> SuperblockState {
    let state = SuperblockState {
        cluster_id: input.u64(),
        partition: input.u32(),
        view: input.u64(),
        voted_view: input.u64(),
        commit_lsn: Lsn(input.u64()),
        commit_chain_hash: input.u64(),
        ..SuperblockState::default()
    };
    match input.byte() % 4 {
        2 => SuperblockState {
            base: Lsn(input.u64()),
            base_chain_hash: input.u64(),
            ..state
        },
        3 => SuperblockState {
            base: Lsn(input.u64()),
            base_chain_hash: input.u64(),
            recovering: true,
            ..state
        },
        _ => state,
    }
}

/// Writes into a copy of version 4, or of a later version, the CRC-32C of
/// every other byte of its file at 4092.
fn superblock_seal(b: &mut [u8]) {
    let crc = crc32c_append(crc32c(&b[..4092]), &b[4096..]);
    b[4092..4096].copy_from_slice(&crc.to_le_bytes());
}

/// The area carried for later fields that the whole copies built hold:
/// zeros for a `seed` of 0, as in the seeds written before it was set.
fn superblock_carried(seed: u8) -> Vec<u8> {
    (0..2044u32)
        .map(|i| if seed == 0 { 0 } else { (i % 251) as u8 ^ seed })
        .collect()
}

/// The area carried for later fields of the whole copy of `generation` in
/// its file, if the file holds that copy.
fn superblock_carried_in(disk: &SimDisk, generation: u64) -> Option<Vec<u8>> {
    let b = disk.read_file("replica", SUPERBLOCK_NAMES[(generation % 2) as usize])?;
    let whole = b.len() == SUPERBLOCK_COPY
        && b[..8] == SUPERBLOCK_MAGIC
        && u64_at(&b, 8) == generation
        && crc32c_append(crc32c(&b[..4092]), &b[4096..]) == u32_at(&b, 4092);
    whole.then(|| b[2048..4092].to_vec())
}

/// One of the four ways a crash treats every write that was not synced:
/// lost, kept, torn by sectors of 512 bytes, or torn by blocks of 4 KiB.
fn superblock_way(n: u8) -> Faults {
    let torn = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    match n % 4 {
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        1 => Faults {
            crash_keep: (1, 1),
            ..Faults::default()
        },
        2 => torn,
        _ => Faults {
            crash_tear_block: (1, 1),
            ..torn
        },
    }
}

/// A copy of version 4 at `generation`, holding `state`, the area carried
/// for later fields `carried` and the group area `area`.
fn superblock_copy(
    generation: u64,
    state: &SuperblockState,
    carried: &[u8],
    area: &[u8],
) -> Vec<u8> {
    let mut b = vec![0u8; SUPERBLOCK_COPY];
    b[..8].copy_from_slice(&SUPERBLOCK_MAGIC);
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&state.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&state.partition.to_le_bytes());
    b[29] = u8::from(state.recovering);
    b[32..40].copy_from_slice(&state.view.to_le_bytes());
    b[40..48].copy_from_slice(&state.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&state.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&state.commit_chain_hash.to_le_bytes());
    b[64..72].copy_from_slice(&state.base.0.to_le_bytes());
    b[72..80].copy_from_slice(&state.base_chain_hash.to_le_bytes());
    b[80..84].copy_from_slice(&(area.len() as u32).to_le_bytes());
    b[84..88].copy_from_slice(&state.incarnation.to_le_bytes());
    b[88..96].copy_from_slice(&state.incarnation_at.to_le_bytes());
    b[2048..4092].copy_from_slice(carried);
    b[4096..4096 + area.len()].copy_from_slice(area);
    superblock_seal(&mut b);
    b
}

/// A file of the formats before 4: 1,024 bytes, with a copy of `version`
/// in one of its two places of 512 bytes.
fn superblock_old(version: u8, slot: usize, state: &SuperblockState) -> Vec<u8> {
    let mut b = vec![0u8; 1024];
    let copy = &mut b[slot * 512..][..512];
    copy[..8].copy_from_slice(&SUPERBLOCK_MAGIC);
    copy[7] = version;
    copy[8..16].copy_from_slice(&(2 + slot as u64).to_le_bytes());
    copy[16..24].copy_from_slice(&state.cluster_id.to_le_bytes());
    copy[32..40].copy_from_slice(&state.view.to_le_bytes());
    seal(copy);
    b
}

/// What the input put in one file of the superblock, as an open must read
/// it.
enum Built {
    /// No file.
    Missing,
    /// No copy: bytes of another length, or a copy that is damaged or in
    /// the file of the other parity.
    NoCopy,
    /// A whole copy of version 4: its generation, its state and its group
    /// area.
    Whole(u64, SuperblockState, Vec<u8>),
    /// What every open refuses: a whole copy with a byte this build does
    /// not understand, a copy of a later version, or a `superblock` of an
    /// earlier format.
    Refused,
    /// Bytes from the input, which may hold anything.
    Unknown,
}

/// What opening the superblock must give, when that is known: for a copy
/// taken, its generation after the open, its state, its group area and the
/// area carried for later fields.
enum Opened {
    Unknown,
    Refused,
    Damaged,
    Taken(u64, SuperblockState, Vec<u8>, Vec<u8>),
}

/// Builds the file of copy `copy` from the input, and says what it holds. A
/// copy built holds `carried`. `superblock` is cut a byte short or made a
/// byte long as `how` says.
fn superblock_file(
    input: &mut Input<'_>,
    copy: usize,
    how: u8,
    carried: &[u8],
) -> (Option<Vec<u8>>, Built) {
    let (mut bytes, mut built) = match input.byte() % 6 {
        0 => return (None, Built::Missing),
        1 => return (Some(input.take(SUPERBLOCK_COPY).to_vec()), Built::Unknown),
        _ => {
            let generation = input.u64();
            let state = superblock_state(input);
            let len = usize::from(input.u16()) % (GROUP_AREA_MAX + 1);
            let area = vec![input.byte() | 1; len];
            let mut b = superblock_copy(generation, &state, carried, &area);
            let placed = generation % 2 == copy as u64;
            let lie = input.byte();
            let built = match lie % 4 {
                0 if placed => Built::Whole(generation, state, area),
                0 => Built::NoCopy,
                1 => {
                    // A byte this build does not understand, sealed in.
                    match (lie >> 2) % 7 {
                        0 => b[28] = 2 + input.byte() % 254,
                        1 => b[29] |= 2 << (input.byte() % 7),
                        2 => b[30 + usize::from(input.byte() % 2)] = 1,
                        3 => {
                            b[84..88].copy_from_slice(&0u32.to_le_bytes());
                            b[88 + usize::from(input.byte() % 8)] = 1;
                        }
                        4 => b[96 + input.below(2048 - 96)] = 1,
                        5 if len < GROUP_AREA_MAX => {
                            b[4096 + len + input.below(GROUP_AREA_MAX - len)] = 1
                        }
                        _ => {
                            let over = GROUP_AREA_MAX as u32 + 1 + u32::from(input.u16());
                            b[80..84].copy_from_slice(&over.to_le_bytes());
                        }
                    }
                    superblock_seal(&mut b);
                    if placed {
                        Built::Refused
                    } else {
                        Built::NoCopy
                    }
                }
                2 => {
                    // One bit flipped, which the CRC-32C always finds.
                    let bit = input.below(SUPERBLOCK_COPY * 8);
                    b[bit / 8] ^= 1 << (bit % 8);
                    Built::NoCopy
                }
                _ => {
                    if input.bool() {
                        // A later version, in a file of one to six blocks,
                        // of either parity.
                        b[7] = 5 + input.byte() % 251;
                        b.resize(4096 * (1 + usize::from(input.byte() % 6)), 0);
                        superblock_seal(&mut b);
                        Built::Refused
                    } else {
                        // An earlier format, refused in `superblock` only.
                        let version = 1 + input.byte() % 3;
                        b = superblock_old(version, usize::from(input.byte() % 2), &state);
                        if copy == 0 {
                            Built::Refused
                        } else {
                            Built::NoCopy
                        }
                    }
                }
            };
            (b, built)
        }
    };
    // A `superblock` a byte short or a byte long holds no copy: it is
    // refused if it is a file of formats 1 to 3, whatever its length, and
    // one of whole blocks, made from the input alone, may hold anything.
    let cut = (how >> 1) % 4;
    if copy == 0 && (cut == 1 || cut == 2) && !bytes.is_empty() {
        let len = bytes.len();
        bytes.resize(if cut == 1 { len - 1 } else { len + 1 }, 0);
        built = if superblock_of_old_format(&bytes) {
            Built::Refused
        } else if bytes.len().is_multiple_of(4096) {
            Built::Unknown
        } else {
            Built::NoCopy
        };
    }
    (Some(bytes), built)
}

/// Whether eight bytes are the magic of formats 1 to 3.
fn superblock_old_magic(b: &[u8]) -> bool {
    b.len() >= 8 && b[..7] == SUPERBLOCK_MAGIC[..7] && (1..=3).contains(&b[7])
}

/// Whether `superblock` is a file of formats 1 to 3, as every open reads
/// it: its first eight bytes are the magic of one; or they are not the
/// magic of format 4 or later, the file is two units of a power of two from
/// 512 bytes to 64 KiB long, and the eight bytes at half its length are.
fn superblock_of_old_format(b: &[u8]) -> bool {
    if superblock_old_magic(b) {
        return true;
    }
    let newer = b.len() >= 8 && b[..7] == SUPERBLOCK_MAGIC[..7] && b[7] >= 4;
    let half = b.len() / 2;
    !newer
        && b.len().is_multiple_of(2)
        && half.is_power_of_two()
        && (512..=65_536).contains(&half)
        && superblock_old_magic(&b[half..])
}

/// What opening the superblock must give for the files built, whose whole
/// copies hold `carried`.
fn superblock_expected(mut files: [Built; 2], with_area: bool, carried: &[u8]) -> Opened {
    // A copy that holds a group area is refused by an open that reads none.
    for built in &mut files {
        if matches!(built, Built::Whole(_, _, area) if !area.is_empty() && !with_area) {
            *built = Built::Refused;
        }
    }
    if files.iter().any(|b| matches!(b, Built::Refused)) {
        return Opened::Refused;
    }
    if files.iter().any(|b| matches!(b, Built::Unknown)) {
        return Opened::Unknown;
    }
    // The whole copy of the highest generation is taken. Above generation 0,
    // and below the last, its state is written over the other copy at the
    // next generation, unless the other is whole and holds the same but
    // the commit point: the same fields relied on and the same group area
    // (every copy built holds the same store and carried bytes).
    let [first, twin] = files;
    let (taken, other) = match (first, twin) {
        (Built::Whole(a, sa, xa), Built::Whole(b, sb, xb)) => {
            if b > a {
                ((b, sb, xb), Some((sa, xa)))
            } else {
                ((a, sa, xa), Some((sb, xb)))
            }
        }
        (Built::Whole(a, sa, xa), _) => ((a, sa, xa), None),
        (_, Built::Whole(b, sb, xb)) => ((b, sb, xb), None),
        // With no `superblock`, a new one is made.
        (Built::Missing, _) => return superblock_made(),
        _ => return Opened::Damaged,
    };
    let (t, state, area) = taken;
    let holds = other.is_some_and(|(s, x)| relied(&s) == relied(&state) && x == area);
    let after = if t == 0 || holds {
        t
    } else {
        t.checked_add(1).unwrap_or(t)
    };
    Opened::Taken(after, state, area, carried.to_vec())
}

/// The fields of `s` a replica relies on: all but the commit point.
fn relied(s: &SuperblockState) -> SuperblockState {
    SuperblockState {
        commit_lsn: Lsn::ZERO,
        commit_chain_hash: 0,
        ..*s
    }
}

/// What an open that makes a new superblock gives.
fn superblock_made() -> Opened {
    Opened::Taken(
        0,
        SuperblockState::default(),
        Vec::new(),
        superblock_carried(0),
    )
}

fn superblock(input: &mut Input<'_>) {
    let disk = SimDisk::new(0, SimClock::new(0));
    let dir = disk.dir("replica");
    let how = input.byte();
    let with_area = how & 8 != 0;
    // The bits above, which the seeds written before them left 0, set the
    // area carried for later fields.
    let carried = superblock_carried(how >> 4);
    let open = |dir: &Arc<dyn Dir>, with_area: bool| {
        if with_area {
            Superblock::open_with_area(dir.clone())
        } else {
            Superblock::open(dir.clone())
        }
    };
    let seen = || {
        let mut names = dir.list().expect("a directory can be listed");
        names.sort();
        (
            names,
            SUPERBLOCK_NAMES.map(|name| disk.read_file("replica", name)),
        )
    };
    // With no file, a new superblock is made.
    let mut expected = superblock_made();
    if how & 1 != 0 {
        let files = [0, 1].map(|copy| {
            let (bytes, built) = superblock_file(input, copy, how, &carried);
            if let Some(bytes) = bytes {
                put(&*dir, SUPERBLOCK_NAMES[copy], &bytes);
            }
            built
        });
        expected = superblock_expected(files, with_area, &carried);
    }
    let before = seen();
    let opened = open(&dir, with_area);
    match (&opened, expected) {
        (_, Opened::Unknown) => {}
        (Ok(sb), Opened::Taken(generation, state, area, kept)) => {
            assert_eq!((sb.generation(), *sb.state()), (generation, state));
            assert_eq!(sb.area(), &area[..], "the group area taken");
            assert_eq!(
                superblock_carried_in(&disk, generation),
                Some(kept),
                "the area carried for later fields taken"
            );
        }
        // An open that refuses, or finds no whole copy, writes nothing.
        (Err(LogError::Io(e)), Opened::Refused) if e.kind() == ErrorKind::Unsupported => {
            assert!(seen() == before, "a refused open wrote");
        }
        (Err(LogError::Corrupt { .. }), Opened::Damaged) => {
            assert!(seen() == before, "an open that found no whole copy wrote");
        }
        (Ok(sb), _) => panic!(
            "a superblock opens at {} where it must not",
            sb.generation()
        ),
        (Err(e), _) => panic!("a superblock fails to open: {e}"),
    }
    let Ok(mut sb) = opened else {
        return;
    };
    let generation = sb.generation();
    let held = *sb.state();
    let area = sb.area().to_vec();
    let kept = superblock_carried_in(&disk, generation).expect("the copy taken is in its file");
    // A write of the commit point alone, or of a state from the input.
    let commit_only = input.bool();
    let state = if commit_only {
        SuperblockState {
            commit_lsn: Lsn(input.u64()),
            commit_chain_hash: input.u64(),
            ..held
        }
    } else {
        superblock_state(input)
    };
    // Read after every byte the seeds written before them hold, which so
    // read zeros here: a group area given to the write, empty or not, or
    // none; and a crash after some of the write's calls, under one of the
    // four ways, or none.
    let given = match input.byte() % 3 {
        0 => None,
        1 => Some(Vec::new()),
        _ => {
            let fill = input.byte() | 1;
            Some(vec![fill; usize::from(input.u16()) % (GROUP_AREA_MAX + 1)])
        }
    };
    let crash = input.byte();
    // A write that changes nothing but the commit point, and is given no
    // area, may go to one copy; every other goes to both. None passes the
    // last generation.
    let one = relied(&state) == relied(&held) && !state.recovering && given.is_none();
    let next_area = given.clone().unwrap_or_else(|| area.clone());
    let mut written = None;
    let tried = match sb.begin_write(&state, given.as_deref()) {
        Ok(()) => {
            // With a crash, it comes after `crash - 1` calls, or once the
            // write is done.
            let mut calls = 0u8;
            while crash == 0 || calls < crash - 1 {
                match sb.write_step() {
                    Ok(Some(g)) => {
                        written = Some(g);
                        break;
                    }
                    Ok(None) => calls += 1,
                    Err(e) => panic!("a superblock on a sound disk fails a write: {e}"),
                }
            }
            if let Some(g) = written {
                assert!(
                    generation.checked_add(2) == Some(g)
                        || (one && generation.checked_add(1) == Some(g)),
                    "a write after generation {generation} wrote {g}"
                );
            }
            Some((state, next_area.clone()))
        }
        Err(LogError::Corrupt { .. }) => {
            assert!(
                generation.checked_add(2).is_none(),
                "a write after generation {generation} is refused"
            );
            assert_eq!((sb.generation(), *sb.state()), (generation, held));
            None
        }
        Err(e) => panic!("a superblock on a sound disk fails a write: {e}"),
    };
    drop(sb);
    if crash != 0 {
        disk.set_faults(superblock_way(input.byte()));
        disk.crash();
    }
    // Only an open that reads a group area takes a copy that holds one.
    let sb =
        open(&dir, with_area || !next_area.is_empty()).expect("a superblock just written opens");
    let got = (*sb.state(), sb.area().to_vec());
    match (written, tried) {
        (Some(g), Some(tried)) => {
            assert!(got == tried, "the write done is not what opens");
            assert!(sb.generation() >= g);
        }
        // A write cut short by the crash: its state or the one before.
        (None, Some(tried)) => {
            assert!(
                got == tried || got == (held, area),
                "a write cut short opens as neither its state nor the one before"
            );
            assert!(sb.generation() >= generation);
        }
        _ => {
            assert!(got == (held, area), "a write refused changed the state");
            assert!(sb.generation() >= generation);
        }
    }
    assert_eq!(
        superblock_carried_in(&disk, sb.generation()),
        Some(kept),
        "the area carried for later fields kept"
    );
}

// Whole logs.

/// Opens the log on `disk`, to be created with [`SECRET`] if there is none
/// and to go on under it if no segment there carries a secret yet.
fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn segment_name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// Writes `bytes` as the whole of the file `name`, durably.
fn put(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    let mut file = match dir.open(name) {
        Ok(file) => file,
        Err(_) => dir.create(name).expect("a file can be made"),
    };
    file.set_len(0).expect("a file can be emptied");
    file.write_at(0, bytes).expect("a file can be written");
    file.sync().expect("a file can be synced");
    dir.sync().expect("a directory can be synced");
}

/// The bytes in the files of the log's directory.
fn stored(disk: &SimDisk) -> usize {
    let names = disk.dir("wal").list().unwrap_or_default();
    names
        .iter()
        .filter_map(|name| disk.read_file("wal", name))
        .map(|content| content.len())
        .sum()
}

/// One batch's records from the input: one to three, of up to `most`
/// bytes each.
fn records(input: &mut Input<'_>, most: usize) -> Vec<Vec<u8>> {
    (0..1 + input.byte() % 3)
        .map(|_| {
            let piece = input.piece();
            piece[..piece.len().min(most)].to_vec()
        })
        .collect()
}

/// Appends `records` and waits for the outcome, letting simulated time
/// pass.
fn append(wal: &mut Wal, clock: &SimClock, records: &[Vec<u8>]) -> Result<Lsn, LogError> {
    let mut batch = Records::new();
    for record in records {
        batch.push(record);
    }
    wal.begin_append(&batch)?;
    for _ in 0..10_000 {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
    panic!("an append never completes");
}

/// A log written through the log, then damaged. The model is exact unless
/// the damage could have forged a checksum.
fn damaged_log(input: &mut Input<'_>, given: usize) {
    let started = work::stats_wanted().then(std::time::Instant::now);
    let clock = SimClock::new(0);
    let disk = SimDisk::new(u64::from(input.byte()), clock.clone());
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut written: u64 = 0;
    let mut wal = open(&disk).expect("a new log opens");
    for _ in 0..input.byte() % 16 {
        if input.byte() % 8 == 7 {
            let before = Lsn(input.below(model.len() + 2) as u64);
            wal.release_before(before)
                .expect("a sound log lets records go");
            continue;
        }
        let batch = records(input, 1000);
        written = written.saturating_add(batch.iter().map(|r| r.len() as u64 + 64).sum::<u64>());
        let last = append(&mut wal, &clock, &batch).expect("a sound log takes an append");
        model.extend(batch);
        assert_eq!(last, Lsn(model.len() as u64));
    }
    if input.byte().is_multiple_of(3) {
        wal.close().expect("a sound log closes");
    }
    drop(wal);
    if input.bool() {
        disk.crash();
    }
    let damages = input.byte() % 8;
    let mut forged = false;
    for _ in 0..damages {
        forged |= damage(&disk, input);
    }
    let expect = if damages == 0 {
        Expect::Sound(&model)
    } else if forged {
        Expect::Anything
    } else {
        Expect::Model(&model)
    };
    let on_disk = stored(&disk) as u64;
    let built = on_disk.max(written);
    work::allow(TIME_BUILT.at(built));
    let units = given as u64 + on_disk;
    let ((), allocations) = counted(|| check_log(&disk, &clock, input, expect));
    LOG_ALLOCATIONS.check("log allocations", allocations, units);
    if let Some(started) = started
        && built > 0
    {
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        work::note("wal built time in nanoseconds", elapsed_ns, built);
    }
}

/// Damages one file of the log as the input says. Returns whether the
/// damage could have forged a checksum: whether it wrote bytes of the
/// input's choosing, or bytes the log wrote, somewhere else.
fn damage(disk: &SimDisk, input: &mut Input<'_>) -> bool {
    let dir = disk.dir("wal");
    let mut names = dir.list().expect("the directory lists");
    if names.is_empty() {
        return false;
    }
    names.sort();
    let name = names.swap_remove(input.below(names.len()));
    let content = disk.read_file("wal", &name).unwrap_or_default();
    let len = content.len();
    let mut file = dir.open(&name).expect("a listed file opens");
    match input.byte() % 6 {
        // One byte flipped.
        0 => {
            if len > 0 {
                disk.corrupt("wal", &name, input.below(len) as u64, input.byte() | 1);
            }
            false
        }
        // A run of bytes lost to zeros, as a sector that was never written.
        1 => {
            let at = input.below(len + 1);
            let end = (at + 1 + input.below(2048)).min(len);
            for (i, b) in content.iter().enumerate().take(end).skip(at) {
                if *b != 0 {
                    disk.corrupt("wal", &name, i as u64, *b);
                }
            }
            false
        }
        // The file cut short.
        2 => {
            file.set_len(input.below(len + 1) as u64)
                .expect("a file can be cut");
            file.sync().expect("a file can be synced");
            false
        }
        // The file gone.
        3 => {
            drop(file);
            dir.remove(&name).expect("a listed file can be removed");
            dir.sync().expect("a directory can be synced");
            false
        }
        // Bytes of the input's choosing.
        4 => {
            let at = input.below(len + 1);
            file.write_at(at as u64, input.piece())
                .expect("a file can be written");
            file.sync().expect("a file can be synced");
            true
        }
        // Bytes the log wrote, copied from elsewhere in the file.
        _ => {
            let from = input.below(len + 1);
            let end = (from + input.below(1024)).min(len);
            let to = input.below(len + 1);
            file.write_at(to as u64, &content[from..end])
                .expect("a file can be written");
            file.sync().expect("a file can be synced");
            true
        }
    }
}

/// A log whose files are built from the input: segments of any of the
/// formats with their batches, sound or not as the input says, under the
/// secret the log is opened with or another, what follows the batches, a
/// segment prepared after the last, and the file a close in order leaves.
fn built_log(input: &mut Input<'_>, given: usize) {
    let started = work::stats_wanted().then(std::time::Instant::now);
    let clock = SimClock::new(0);
    let disk = SimDisk::new(0, clock.clone());
    let dir = disk.dir("wal");
    let mut seq = 1 + u64::from(input.byte() % 4);
    let mut next = 1u64;
    let mut chain = 0u64;
    let mut cluster = 0u64;
    let mut secret = SECRET;
    // Where the last segment ends, for a close that says so.
    let mut end = None;
    for _ in 0..input.byte() % 5 {
        let format = format(input);
        let chained = format >= 2;
        let how = input.byte();
        let header = SegmentHeader {
            format,
            seq: if how & 2 != 0 {
                u64::from(input.u16())
            } else {
                seq
            },
            first: if how & 4 != 0 { input.u64() } else { next },
            size: if how & 8 != 0 {
                SIZES[input.below(SIZES.len())]
            } else {
                SEGMENT
            },
            cluster_id: match (chained, how & 16 != 0) {
                (false, _) => 0,
                (true, true) => input.u64(),
                (true, false) => cluster,
            },
            prev_chain_hash: match (chained, how & 32 != 0) {
                (false, _) => 0,
                (true, true) => input.u64(),
                (true, false) => chain,
            },
            secret: match (format >= 3, how & 1 != 0) {
                (false, _) => 0,
                (true, true) => input.u64(),
                (true, false) => secret,
            },
            kind: if format == 5 { input.byte() % 2 } else { 0 },
        };
        if chained {
            cluster = header.cluster_id;
        }
        if format >= 3 {
            secret = header.secret;
        }
        next = header.first;
        chain = header.prev_chain_hash;
        let room = header.size.min(MAX_FILE) as usize;
        let mut bytes = encode_segment_header(&header);
        for _ in 0..input.byte() % 6 {
            let (frame, hash, count) =
                built_frame(input, format, header.kind, secret, header.seq, next, chain);
            if bytes.len() + frame.len() > room {
                break;
            }
            bytes.extend_from_slice(&frame);
            next = next.wrapping_add(u64::from(count));
            chain = hash;
        }
        end = Some((seq, bytes.len() as u64, next));
        if how & 64 != 0 {
            // What a write cut short, or damage, left after the batches.
            bytes.extend_from_slice(input.piece());
        }
        let len = if how & 128 != 0 {
            input.below(room + 1)
        } else {
            room
        };
        bytes.resize(len, 0);
        put(&*dir, &segment_name(seq), &bytes);
        seq += 1;
    }
    let after = input.byte();
    if after & 1 != 0 {
        // The segment prepared after the last: zeros, unless damaged.
        let mut bytes = vec![0u8; SEGMENT as usize];
        if after & 2 != 0 {
            let at = input.below(bytes.len());
            let junk = input.piece();
            let n = junk.len().min(bytes.len() - at);
            bytes[at..at + n].copy_from_slice(&junk[..n]);
        }
        put(&*dir, &segment_name(seq), &bytes);
    }
    match (after >> 2) % 4 {
        0 => {}
        1 => {
            let (seq, tail, next) = end.unwrap_or((1, fuzzing::SEGMENT_HEADER as u64, 1));
            let spare = if after & 1 != 0 { SEGMENT } else { 0 };
            put(
                &*dir,
                "closed",
                &closed(seq, tail, next.wrapping_sub(1), spare),
            );
        }
        2 => {
            let fields = closed(input.u64(), input.u64(), input.u64(), input.u64());
            put(&*dir, "closed", &fields);
        }
        _ => put(&*dir, "closed", input.piece()),
    }
    let on_disk = stored(&disk) as u64;
    work::allow(TIME_BUILT.at(on_disk));
    let units = given as u64 + on_disk;
    let ((), allocations) = counted(|| check_log(&disk, &clock, input, Expect::Anything));
    LOG_ALLOCATIONS.check("log allocations", allocations, units);
    if let Some(started) = started
        && on_disk > 0
    {
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        work::note("wal built time in nanoseconds", elapsed_ns, on_disk);
    }
}

/// The file a close in order leaves.
fn closed(seq: u64, tail: u64, last: u64, spare: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(44);
    b.extend_from_slice(&CLOSED_MAGIC);
    for v in [seq, tail, last, spare] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&[0; 4]);
    seal(&mut b);
    b
}

/// A batch of the format numbered `format` built from the input, which goes
/// at `first` after the batch whose chain hash is `parent` unless the input
/// says otherwise, whose fields are sound unless it says otherwise, and
/// whose header is sealed, in format 3, under `secret` unless it says
/// otherwise. Gives its bytes, its chain hash and the number of records its
/// header claims.
fn built_frame(
    input: &mut Input<'_>,
    format: u8,
    kind: u8,
    secret: u64,
    seq: u64,
    first: u64,
    parent: u64,
) -> (Vec<u8>, u64, u32) {
    let chained = format >= 2;
    let how = input.byte();
    let first = if how & 1 != 0 { input.u64() } else { first };
    let parent = if how & 2 != 0 { input.u64() } else { parent };
    let view = if chained && how & 4 != 0 {
        input.u64()
    } else {
        0
    };
    let mut body = Vec::new();
    let records = records(input, 300);
    for record in &records {
        body.extend_from_slice(&(record.len() as u32).to_le_bytes());
        body.extend_from_slice(record);
    }
    let count = if how & 8 != 0 {
        u32::from(input.byte())
    } else {
        records.len() as u32
    };
    let body_len = if how & 16 != 0 {
        u32::from(input.u16())
    } else {
        body.len() as u32
    };
    // A body that fails its checksum.
    let body_crc = crc32c(&body) ^ u32::from(how & 32 != 0);
    let flags = if chained && how & 64 != 0 {
        u32::from(input.byte())
    } else {
        0
    };
    // A header sealed under a secret that is not the log's.
    let secret = if format >= 3 && how & 128 != 0 {
        input.u64()
    } else {
        secret
    };
    let len = fuzzing::frame_header_len(format);
    let mut out = vec![0u8; len];
    out[..4].copy_from_slice(&FRAME_MAGIC[magic_of(format)]);
    out[4..8].copy_from_slice(&count.to_le_bytes());
    out[8..16].copy_from_slice(&first.to_le_bytes());
    if chained {
        out[16..24].copy_from_slice(&view.to_le_bytes());
        out[24..32].copy_from_slice(&parent.to_le_bytes());
        out[32..36].copy_from_slice(&body_len.to_le_bytes());
        out[36..40].copy_from_slice(&body_crc.to_le_bytes());
        out[40..44].copy_from_slice(&flags.to_le_bytes());
    } else {
        out[16..20].copy_from_slice(&body_len.to_le_bytes());
        out[20..24].copy_from_slice(&body_crc.to_le_bytes());
    }
    seal_frame(&mut out, format, kind, secret, seq);
    out.extend_from_slice(&body);
    let hash = if chained {
        batch_chain_hash(parent, view, first, count, body_crc)
    } else {
        0
    };
    (out, hash, count)
}

/// What a log that opens must hold.
#[derive(Copy, Clone)]
enum Expect<'a> {
    /// Nothing was done to its files: all that was written, read back whole.
    Sound(&'a [Vec<u8>]),
    /// Its files were damaged in ways that cannot forge a checksum: some of
    /// what was written, each record at its own position.
    Model(&'a [Vec<u8>]),
    /// Anything, as long as it holds together.
    Anything,
}

/// Opens the log on `disk` and checks what it holds, through replay and a
/// reader; appends to it; and opens it again.
fn check_log(disk: &SimDisk, clock: &SimClock, input: &mut Input<'_>, expect: Expect<'_>) {
    let (model, sound) = match expect {
        Expect::Sound(model) => (Some(model), true),
        Expect::Model(model) => (Some(model), false),
        Expect::Anything => (None, false),
    };
    let mut wal = match open(disk) {
        Ok(wal) => wal,
        Err(e) => {
            assert!(!sound, "a sound log does not open: {e}");
            return;
        }
    };
    let (first, last) = (wal.first(), wal.last());
    assert!(
        first.0 >= 1 && u128::from(first.0) <= u128::from(last.0) + 1,
        "a log that holds from {first} to {last}"
    );
    if let Some(model) = model {
        assert!(
            last.0 <= model.len() as u64,
            "a log of {} records holds up to {last}",
            model.len()
        );
        if sound {
            assert_eq!(last.0, model.len() as u64, "a sound log lost records");
        }
    }
    let written = |lsn: Lsn, payload: &[u8]| {
        if let Some(model) = model {
            let record = usize::try_from(lsn.0 - 1)
                .ok()
                .and_then(|i| model.get(i))
                .unwrap_or_else(|| panic!("record {lsn} was never written"));
            assert_eq!(payload, record.as_slice(), "record {lsn}");
        }
    };
    replayed(&mut wal, first, last, &written, sound);
    read_through(&wal, input, &written, sound);

    let appended = records(input, 200);
    // A log that opens takes an append, unless it would need the last
    // position there is, which no record takes.
    let fits = u128::from(last.0) + (appended.len() as u128) < u128::from(u64::MAX);
    let at = match append(&mut wal, clock, &appended) {
        Ok(at) => {
            assert!(
                fits,
                "an append after {last} took the last position there is"
            );
            at
        }
        Err(e) => {
            assert!(!fits, "a log that opened refuses an append: {e}");
            return;
        }
    };
    assert_eq!(
        u128::from(at.0),
        u128::from(last.0) + appended.len() as u128,
        "an append after {last} ends at {at}"
    );
    if input.bool() {
        wal.close().expect("a log closes after an append");
    }
    drop(wal);
    if input.bool() {
        disk.crash();
    }
    let mut wal = match open(disk) {
        Ok(wal) => wal,
        Err(e) => {
            assert!(!sound, "a sound log does not open after an append: {e}");
            return;
        }
    };
    let (first, now) = (wal.first(), wal.last());
    if model.is_some() {
        assert_eq!(now, at, "a log appended to up to {at} opens up to {now}");
    } else {
        assert!(
            now >= at,
            "an append acknowledged up to {at} is gone: the log ends at {now}"
        );
    }
    let again = |lsn: Lsn, payload: &[u8]| {
        if lsn > last && lsn <= at {
            let record = &appended[(lsn.0 - last.0 - 1) as usize];
            assert_eq!(payload, record.as_slice(), "appended record {lsn}");
        } else if lsn <= last {
            written(lsn, payload);
        }
    };
    replayed(&mut wal, first, now, &again, sound);
    read_through(&wal, input, &again, sound);
}

/// Replays the log from `first`, checking that the positions run on to
/// `last` with none missing and none repeated, and each record with
/// `check`. A sound log must replay.
fn replayed(wal: &mut Wal, first: Lsn, last: Lsn, check: &dyn Fn(Lsn, &[u8]), sound: bool) {
    let mut next = u128::from(first.0);
    let done = wal.replay(first, &mut |lsn, payload| {
        assert_eq!(u128::from(lsn.0), next, "replay went on to {lsn}");
        next += 1;
        check(lsn, payload);
        Ok(())
    });
    match done {
        Ok(()) => assert_eq!(
            next,
            u128::from(last.0) + 1,
            "replay stopped before the last record, {last}"
        ),
        Err(e) => assert!(!sound, "a sound log fails its replay: {e}"),
    }
}

/// Reads the log through one of its readers, a few records at a time,
/// checking the positions as [`replayed`] does and, for a reader that tells
/// the batches, that each batch continues the chain of the one before.
fn read_through(wal: &Wal, input: &mut Input<'_>, check: &dyn Fn(Lsn, &[u8]), sound: bool) {
    let max = 1 + input.below(8);
    let batches = input.bool();
    let mut log_reader = if batches {
        None
    } else {
        match wal.reader() {
            Ok(reader) => Some(reader),
            Err(e) => {
                assert!(!sound, "a sound log gives no reader: {e}");
                return;
            }
        }
    };
    let mut wal_reader = wal.wal_reader();
    let (first, last) = (wal.first(), wal.last());
    let mut chain: Option<u64> = None;
    let mut at = first;
    while at <= last {
        let mut next = u128::from(at.0);
        let read = match &mut log_reader {
            Some(reader) => reader.read(at, max, &mut |lsn, payload| {
                assert_eq!(u128::from(lsn.0), next, "a reader went on to {lsn}");
                next += 1;
                check(lsn, payload);
                Ok(())
            }),
            None => wal_reader.read_batches(at, max, &mut |info, lsn, payload| {
                assert_eq!(u128::from(lsn.0), next, "a reader went on to {lsn}");
                next += 1;
                assert!(
                    info.first <= lsn
                        && u128::from(lsn.0) < u128::from(info.first.0) + u128::from(info.count),
                    "record {lsn} read as part of {info:?}"
                );
                if lsn == info.first
                    && let (Some(before), Some(parent)) = (chain, info.parent_hash)
                {
                    assert_eq!(
                        parent, before,
                        "a batch read that does not continue the chain"
                    );
                }
                chain = info.chain_hash;
                check(lsn, payload);
                Ok(())
            }),
        };
        let after = match read {
            Ok(after) => after,
            Err(e) => {
                assert!(!sound, "a sound log fails a read: {e}");
                return;
            }
        };
        assert!(
            after > at && u128::from(after.0) == next,
            "a read from {at} ended at {after}"
        );
        assert!(
            next - u128::from(at.0) <= max as u128,
            "a read of up to {max} records read more"
        );
        at = after;
    }
}

/// The seed inputs: the records of the record codec's tests; segment and
/// batch headers as the log's tests write and damage them; the superblock
/// of its tests; and the logs of the log's tests, damaged as they damage
/// them.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    record_seeds(&mut seeds);
    format_seeds(&mut seeds);
    superblock_seeds(&mut seeds);
    log_seeds(&mut seeds);
    seeds
}

/// The records the record codec's own tests write.
fn test_records() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(
        &mut out,
        Timestamp(77),
        Some(IdemKey(TEST_IDEM)),
        Some(9),
        b"acct-1",
        b"ok",
    );
    writer.fact(|b| b.extend_from_slice(b"deposited:5"));
    writer.fact(|_| {});
    writer.fact(|b| b.extend_from_slice(&[7u8; 300]));
    writer.finish();
    all.push(out);
    let mut out = Vec::new();
    RecordWriter::begin(&mut out, Timestamp(1), None, None, b"", b"").finish();
    all.push(out);
    let mut out = Vec::new();
    let mut writer =
        RecordWriter::begin(&mut out, Timestamp(5), Some(IdemKey(1)), None, b"k", b"r");
    writer.fact(|b| b.extend_from_slice(b"fact-one"));
    writer.fact(|b| b.extend_from_slice(b"fact-two"));
    writer.finish();
    all.push(out);
    // A group record and a system record, as the replication and the
    // engine write them.
    let mut out = Vec::new();
    put_group_record(&mut out, Timestamp(8), b"members").expect("a group record");
    all.push(out);
    let mut out = Vec::new();
    put_system_record(
        &mut out,
        Timestamp(9),
        1,
        &[(&[0x11; 16], Timestamp(1_000)), (&[0x22; 16], Timestamp(0))],
    )
    .expect("a system record");
    all.push(out);
    all
}

const TEST_IDEM: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;

fn record_seeds(seeds: &mut Vec<Vec<u8>>) {
    for record in test_records() {
        seeds.push(Script::new().byte(0).raw(&record).build());
    }
    // The first of them built here, with its key and its timer.
    seeds.push(
        Script::new()
            .byte(1)
            .u64(77)
            .byte(3)
            .u64(TEST_IDEM as u64)
            .u64((TEST_IDEM >> 64) as u64)
            .u64(9)
            .piece(b"acct-1")
            .piece(b"ok")
            .byte(3)
            .piece(b"deposited:5")
            .piece(b"")
            .piece(&[7u8; 300])
            .build(),
    );
    // The last, cut short in the middle of its first fact.
    seeds.push(
        Script::new()
            .byte(1)
            .u64(5)
            .byte(1 | 1 << 2)
            .u64(1)
            .u64(0)
            .piece(b"k")
            .piece(b"r")
            .byte(2)
            .piece(b"fact-one")
            .piece(b"fact-two")
            .byte(36)
            .build(),
    );
    // The second, with its flags damaged to claim a key it does not hold.
    seeds.push(
        Script::new()
            .byte(1)
            .u64(1)
            .byte(2 << 2)
            .piece(b"")
            .piece(b"")
            .byte(0)
            .byte(1)
            .byte(2)
            .build(),
    );
    // The system record of the codec's tests, built here, whole and then
    // cut short.
    for how in [16u8, 16 | 1 << 2] {
        seeds.push(
            Script::new()
                .byte(1)
                .u64(9)
                .byte(how)
                .byte(1)
                .byte(2)
                .piece(&[0x11; 16])
                .u64(1_000)
                .piece(&[0x22; 16])
                .u64(0)
                .byte(40)
                .build(),
        );
    }
    // A record with bytes put after its end.
    seeds.push(
        Script::new()
            .byte(1)
            .u64(2)
            .byte(3 << 2)
            .piece(b"acct-1")
            .piece(b"ok")
            .byte(1)
            .piece(b"x")
            .byte(29)
            .piece(b"junk")
            .build(),
    );
    // Version-2 scoped records (raw mode 0): empty, anonymous zero-byte scope,
    // tenant + principal with timer and facts, 2-byte varint length (128), and
    // the default 512-byte token scope maximum (2 + 255 + 255).
    let max_token_scope = encode_scope(&[b't'; 255], &[b'p'; 255]);
    assert_eq!(max_token_scope.len(), 512);
    let scoped_samples: [(Vec<u8>, Option<u64>); 5] = [
        (Vec::new(), None),
        (encode_scope(b"", b""), None),
        (encode_scope(b"t1", b"alice"), Some(9)),
        (vec![b's'; 128], None),
        (max_token_scope, Some(42)),
    ];
    for (scope, timer) in &scoped_samples {
        let mut out = Vec::new();
        let mut writer = RecordWriter::begin_scoped(
            &mut out,
            Timestamp(77),
            Some((IdemKey(TEST_IDEM), scope)),
            *timer,
            b"acct-1",
            b"ok",
        );
        writer.fact(|b| b.extend_from_slice(b"deposited:5"));
        writer.fact(|_| {});
        writer.finish();
        seeds.push(Script::new().byte(0).raw(&out).build());
    }
    // Malformed version-2 raw records (mode 0): truncated varint, truncated
    // payload, overlong varint, past-64-bit varint, missing HAS_IDEM, trailing.
    let mut base_v2 = Vec::new();
    let mut writer = RecordWriter::begin_scoped(
        &mut base_v2,
        Timestamp(77),
        Some((IdemKey(TEST_IDEM), &encode_scope(b"t1", b"alice"))),
        None,
        b"acct",
        b"ok",
    );
    writer.fact(|b| b.extend_from_slice(b"f"));
    writer.finish();
    let mut trunc_var = base_v2[..SCOPE_AT].to_vec();
    trunc_var.push(0x80);
    seeds.push(Script::new().byte(0).raw(&trunc_var).build());
    seeds.push(Script::new().byte(0).raw(&base_v2[..SCOPE_AT + 3]).build());
    let mut overlong = base_v2[..SCOPE_AT].to_vec();
    overlong.extend_from_slice(&[0x88, 0x00]);
    overlong.extend_from_slice(&base_v2[SCOPE_AT + 1..]);
    seeds.push(Script::new().byte(0).raw(&overlong).build());
    let mut past64 = base_v2[..SCOPE_AT].to_vec();
    past64.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]);
    past64.extend_from_slice(&base_v2[SCOPE_AT + 1..]);
    seeds.push(Script::new().byte(0).raw(&past64).build());
    let mut no_idem = Vec::new();
    RecordWriter::begin(&mut no_idem, Timestamp(1), None, None, b"k", b"").finish();
    no_idem[0] = 2;
    seeds.push(Script::new().byte(0).raw(&no_idem).build());
    let mut trailing = base_v2;
    trailing.push(0x00);
    seeds.push(Script::new().byte(0).raw(&trailing).build());
    // Scoped `record_value` (mode 1 with bit 32 set).
    seeds.push(
        Script::new()
            .byte(1)
            .u64(77)
            .byte(1 | 2 | 32)
            .u64(TEST_IDEM as u64)
            .u64((TEST_IDEM >> 64) as u64)
            .u64(9)
            .piece(&encode_scope(b"t1", b"bob"))
            .piece(b"acct-1")
            .piece(b"ok")
            .byte(1)
            .piece(b"fact")
            .build(),
    );
    // Dedicated version-2 scoped record cases (mode 9): all 9 mutation arms
    // across structured, max-token, raw, and 16 KiB boundary scopes.
    for arm in 0u8..9 {
        let shape = arm % 4;
        let timer_bit = if arm.is_multiple_of(2) { 0x80 } else { 0 };
        let how = shape | (arm << 2) | timer_bit;
        let mut s = Script::new();
        s.byte(9)
            .u64(100 + u64::from(arm))
            .byte(how)
            .u64(TEST_IDEM as u64)
            .u64((TEST_IDEM >> 64) as u64);
        if timer_bit != 0 {
            s.u64(55);
        }
        match shape {
            0 => {
                s.piece(b"tenant-1").piece(b"alice");
            }
            1 => {
                // Covers 255+255 = 512 bytes (index 6) and 128+0 (index 4).
                s.byte(if arm == 1 { 6 } else { 4 }).byte(0x41);
            }
            2 => {
                s.piece(b"");
            }
            _ => {
                // Covers 16,383 and 16,384 (3-byte varint boundary).
                s.byte(if arm == 3 { 8 } else { 9 }).byte(0x2a);
            }
        }
        s.piece(b"acct").piece(b"reply").byte(1).piece(b"fact");
        seeds.push(s.build());
    }
}

/// The start of the script of a batch of the format numbered `format`: the
/// format and, where it has one, the secret.
fn batch_script(format: u8) -> Script {
    let mut s = Script::new();
    s.byte(4).byte(magic_of(format) as u8);
    if format == 5 {
        s.byte(0);
    }
    if format >= 3 {
        s.u64(SECRET);
    }
    s
}

/// The end of the script of a batch: which bit of the secret is turned for
/// a second reading of the header, where the format has a secret, then the
/// offset the header is torn at and `how`.
fn torn_script(s: &mut Script, format: u8, offset: u64, how: &[u8]) -> Vec<u8> {
    if format >= 3 {
        s.byte(0);
    }
    s.u64(offset).raw(how).build()
}

fn format_seeds(seeds: &mut Vec<Vec<u8>>) {
    let written = fuzzing::WRITTEN;
    let first = SegmentHeader {
        format: written,
        seq: 1,
        first: 1,
        size: SEGMENT,
        cluster_id: 0,
        prev_chain_hash: 0,
        secret: SECRET,
        kind: 0,
    };
    // The header of a log's first segment, as read from its file, and that
    // of a log that format 2 began.
    seeds.push(
        Script::new()
            .byte(2)
            .byte(1)
            .raw(&encode_segment_header(&first))
            .build(),
    );
    let old = SegmentHeader {
        format: 2,
        secret: 0,
        ..first
    };
    seeds.push(
        Script::new()
            .byte(2)
            .byte(1)
            .raw(&encode_segment_header(&old))
            .build(),
    );
    // The first built here, and damaged in its sequence number.
    seeds.push(
        Script::new()
            .byte(2)
            .byte(0)
            .byte(magic_of(written) as u8)
            .byte(0)
            .u64(1)
            .u64(1)
            .u64(SEGMENT)
            .u64(0)
            .u64(0)
            .u64(SECRET)
            .byte(0)
            .byte(0)
            .byte(8)
            .u32(1)
            .build(),
    );
    // A segment of a cluster's log, damaged across its checksum, in format
    // 5 (kind 0 and kind 1) and in format 2, which has no secret.
    for seg_kind in [0u8, 1u8] {
        seeds.push(
            Script::new()
                .byte(2)
                .byte(0)
                .byte(magic_of(written) as u8)
                .byte(seg_kind)
                .u64(7)
                .u64(1001)
                .u64(1 << 20)
                .u64(0x0c1a_57e4)
                .u64(0xfeed_f00d_dead_beef)
                .u64(SECRET)
                .byte(2)
                .byte(0x80)
                .byte(58)
                .u32(0x0101_0101)
                .build(),
        );
    }
    seeds.push(
        Script::new()
            .byte(2)
            .byte(0)
            .byte(1)
            .u64(7)
            .u64(1001)
            .u64(1 << 20)
            .u64(0x0c1a_57e4)
            .u64(0xfeed_f00d_dead_beef)
            .byte(11)
            .byte(0)
            .byte(58)
            .u32(0x0101_0101)
            .build(),
    );
    // Format 1, with its padding.
    seeds.push(
        Script::new()
            .byte(2)
            .byte(0)
            .byte(0)
            .u64(3)
            .u64(77)
            .u64(SEGMENT)
            .raw(&[0; 28])
            .byte(0)
            .u32(0)
            .build(),
    );
    // Batch headers as read: whole, padded, torn at a sector boundary three
    // bytes in, and read under another secret than the one they were sealed
    // with; one of format 2, read as it is and as one of format 3, which is
    // what a record that holds it would be read as; and one of format 1.
    let len = fuzzing::frame_header_len(written);
    let as_read = |secret: u64, offset: u64, header: &[u8]| {
        Script::new()
            .byte(3)
            .byte(magic_of(written) as u8)
            .byte(0)
            .u64(secret)
            .u64(offset)
            .raw(header)
            .build()
    };
    let as_read_reused = |secret: u64, seq: u64, offset: u64, header: &[u8]| {
        Script::new()
            .byte(3)
            .byte(magic_of(written) as u8)
            .byte(1)
            .u64(secret)
            .u64(seq)
            .u64(offset)
            .raw(header)
            .build()
    };
    let (frame, _) = fuzzing::encode_frame(written, 0, SECRET, 1, 1, 0, 0, &[b"one", b"two"], 0);
    let header = &frame[..len];
    seeds.push(as_read(SECRET, 64, header));
    let (padded, _) = fuzzing::encode_frame(written, 0, SECRET, 1, 1, 0, 0, &[b"one", b"two"], 450);
    seeds.push(as_read(SECRET, 64, &padded[..len]));
    let mut torn = header.to_vec();
    torn[..3].fill(0);
    seeds.push(as_read(SECRET, 509, &torn));
    seeds.push(as_read(SECRET ^ 1, 64, header));
    // Reused (kind-1) header seeds: whole, wrong segment number, cut across
    // bytes 40..48, and magic byte alone damaged.
    let (reused, _) = fuzzing::encode_frame(written, 1, SECRET, 5, 1, 0, 0, &[b"one", b"two"], 0);
    let reused_head = &reused[..len];
    seeds.push(as_read_reused(SECRET, 5, 64, reused_head));
    seeds.push(as_read_reused(SECRET, 6, 64, reused_head));
    for cut in 40..=47 {
        let mut partial = reused_head.to_vec();
        partial[cut..].fill(0xa5);
        seeds.push(as_read_reused(SECRET, 5, 64, &partial));
    }
    let mut bad_magic = reused_head.to_vec();
    bad_magic[47] ^= 1;
    seeds.push(as_read_reused(SECRET, 5, 64, &bad_magic));
    let (old, _) = fuzzing::encode_frame(2, 0, 0, 1, 1, 0, 0, &[b"one", b"two"], 0);
    let old = &old[..fuzzing::frame_header_len(2)];
    seeds.push(Script::new().byte(3).byte(1).u64(64).raw(old).build());
    seeds.push(as_read(SECRET, 64, old));
    let v1 = frame_v1(1, &[b"one"]);
    seeds.push(Script::new().byte(3).byte(0).u64(64).raw(&v1[..32]).build());
    for format in [2, written] {
        // Batches, torn as the log's tests tear them: at the sector
        // boundary a header starts one byte before, either sector
        // unwritten; and inside the header.
        for (offset, how) in [(509u64, 1u8), (511, 1), (511, 2)] {
            let mut s = batch_script(format);
            s.u64(2)
                .u64(0)
                .u64(0)
                .u16(0)
                .byte(1)
                .piece(b"one")
                .piece(b"two");
            seeds.push(torn_script(&mut s, format, offset, &[how]));
        }
        let mut s = batch_script(format);
        s.u64(4)
            .u64(3)
            .u64(0xfeed_f00d_dead_beef)
            .u16(0)
            .byte(0)
            .piece(&[8u8; 584]);
        seeds.push(torn_script(&mut s, format, 512, &[0, 40]));
        // A batch padded to end on a sector, as written past the page
        // cache, and one with the most padding there can be.
        for pad in [512 - 48 - 4 - 3, u16::MAX] {
            let mut s = batch_script(format);
            s.u64(9)
                .u64(2)
                .u64(0x0dd_ba11)
                .u16(pad)
                .byte(0)
                .piece(b"one");
            seeds.push(torn_script(&mut s, format, 1024, &[0, 40]));
        }
    }
    seeds.push(
        Script::new()
            .byte(4)
            .byte(0)
            .u64(2)
            .byte(2)
            .piece(b"a")
            .piece(b"bb")
            .piece(b"ccc")
            .u64(1000)
            .byte(0)
            .byte(20)
            .build(),
    );
    // Bodies: two records, the same read as three, and none.
    let mut body = Vec::new();
    for record in [&b"one"[..], b"two"] {
        body.extend_from_slice(&(record.len() as u32).to_le_bytes());
        body.extend_from_slice(record);
    }
    seeds.push(Script::new().byte(5).byte(2).u64(2).raw(&body).build());
    seeds.push(Script::new().byte(5).byte(3).u64(2).raw(&body).build());
    seeds.push(Script::new().byte(5).byte(0).u64(2).build());
}

/// The state of the superblock's own tests.
fn test_state(script: &mut Script) -> &mut Script {
    script
        .u64(0x0c1a_57e4)
        .u32(7)
        .u64(12)
        .u64(13)
        .u64(1001)
        .u64(0xfeed_f00d_dead_beef)
        .byte(0)
}

/// The state of the superblock's own tests, released at 900, or recovering
/// with its log from 900 on.
fn test_state_released(script: &mut Script, recovering: bool) -> &mut Script {
    script
        .u64(0x0c1a_57e4)
        .u32(7)
        .u64(12)
        .u64(13)
        .u64(1001)
        .u64(0xfeed_f00d_dead_beef)
        .byte(if recovering { 3 } else { 2 })
        .u64(900)
        .u64(0x0dd_ba11)
}

/// A file holding a copy at `generation` of the state of the superblock's
/// own tests, with a group area of `area` bytes, damaged as `lie` says.
fn test_copy(script: &mut Script, generation: u64, area: u16, lie: u8) -> &mut Script {
    script.byte(2).u64(generation);
    test_state(script).u16(area).byte(0x5a).byte(lie)
}

fn superblock_seeds(seeds: &mut Vec<Vec<u8>>) {
    // A new superblock, written once.
    seeds.push(test_state(Script::new().byte(6).byte(0).byte(0)).build());
    // Two whole copies, at generations 4 and 5, then a state written over
    // them, and then the commit point alone.
    let mut both = Script::new();
    both.byte(6).byte(1);
    test_copy(&mut both, 4, 0, 0);
    test_copy(&mut both, 5, 0, 0);
    let mut commit = both.clone();
    seeds.push(test_state(both.byte(0)).build());
    seeds.push(commit.byte(1).u64(1002).u64(0xabad_cafe).build());
    // The newer copy with `incarnation_at` set while `incarnation == 0`.
    let mut lie = Script::new();
    lie.byte(6).byte(1);
    test_copy(&mut lie, 4, 0, 0);
    seeds.push(test_copy(&mut lie, 5, 0, 1 | (3 << 2)).byte(0).build());
    // The newer copy with a bit flipped, in byte 40.
    let mut flipped = Script::new();
    flipped.byte(6).byte(1);
    test_copy(&mut flipped, 4, 0, 0);
    test_copy(&mut flipped, 5, 0, 2).u32(8 * 40);
    seeds.push(test_state(flipped.byte(0)).build());
    // A copy in the file of the other parity, and a whole one at 3.
    let mut misplaced = Script::new();
    misplaced.byte(6).byte(1);
    test_copy(&mut misplaced, 5, 0, 0);
    test_copy(&mut misplaced, 3, 0, 0);
    seeds.push(test_state(misplaced.byte(0)).build());
    // Never written, and a `superblock` a byte too short.
    seeds.push(test_state(Script::new().byte(6).byte(1).byte(0).byte(0).byte(0)).build());
    let mut short = Script::new();
    short.byte(6).byte(3);
    seeds.push(test_copy(&mut short, 4, 0, 0).byte(0).build());
    // A copy that released at generation 4 and a recovering one at 5, then
    // a released state written over them.
    let mut kept = Script::new();
    kept.byte(6).byte(1).byte(2).u64(4);
    test_state_released(&mut kept, false)
        .u16(0)
        .byte(0x5a)
        .byte(0);
    kept.byte(2).u64(5);
    test_state_released(&mut kept, true)
        .u16(0)
        .byte(0x5a)
        .byte(0);
    seeds.push(test_state_released(kept.byte(0), false).build());
    // Copies with a group area, under an open that reads it and under one
    // that does not.
    for how in [9, 1] {
        let mut area = Script::new();
        area.byte(6).byte(how);
        test_copy(&mut area, 4, 100, 0);
        test_copy(&mut area, 5, 100, 0);
        seeds.push(area.byte(1).u64(1002).u64(0xabad_cafe).build());
    }
    // A `superblock` of version 3, and a `superblock.1` of version 5.
    let mut old = Script::new();
    old.byte(6).byte(1);
    seeds.push(
        test_copy(&mut old, 4, 0, 3)
            .byte(0)
            .byte(2)
            .byte(0)
            .byte(0)
            .build(),
    );
    let mut later = Script::new();
    later.byte(6).byte(1);
    test_copy(&mut later, 4, 0, 0);
    seeds.push(
        test_copy(&mut later, 5, 0, 3)
            .byte(1)
            .byte(0)
            .byte(2)
            .build(),
    );
    // Copies at the last two generations, and a write after them.
    let mut last = Script::new();
    last.byte(6).byte(1);
    test_copy(&mut last, u64::MAX - 1, 0, 0);
    test_copy(&mut last, u64::MAX, 0, 0);
    seeds.push(test_state(last.byte(0)).build());
    // Copies that carry an area for later fields, and a state written over
    // them with a group area of 300 bytes, under an open that reads none.
    let mut carried = Script::new();
    carried.byte(6).byte(1 | (5 << 4));
    test_copy(&mut carried, 4, 0, 0);
    test_copy(&mut carried, 5, 0, 0);
    seeds.push(
        test_state(carried.byte(0))
            .byte(2)
            .byte(0x33)
            .u16(300)
            .build(),
    );
    // A state written over two whole copies and cut by a crash: after the
    // write of its first half, torn by sectors; after that of its second
    // half, torn by blocks; and, given an empty group area, after the sync
    // of its first half, with what was not synced lost.
    for (given, calls, way) in [(0, 1, 2), (0, 3, 3), (1, 2, 0)] {
        let mut cut = Script::new();
        cut.byte(6).byte(1);
        test_copy(&mut cut, 4, 0, 0);
        test_copy(&mut cut, 5, 0, 0);
        seeds.push(
            test_state(cut.byte(0))
                .byte(given)
                .byte(calls + 1)
                .byte(way)
                .build(),
        );
    }
    // The commit point alone, cut after its write and before its sync, with
    // the write kept.
    let mut single = Script::new();
    single.byte(6).byte(1);
    test_copy(&mut single, 4, 0, 0);
    test_copy(&mut single, 5, 0, 0);
    seeds.push(
        single
            .byte(1)
            .u64(1002)
            .u64(0xabad_cafe)
            .byte(0)
            .byte(2)
            .byte(1)
            .build(),
    );
}

fn log_seeds(seeds: &mut Vec<Vec<u8>>) {
    // The log's tests: three batches, the second of which has its header
    // start on the last byte of the first sector, which is then lost.
    let mut s = Script::new();
    s.byte(7).byte(7).byte(3);
    s.byte(0).byte(0).piece(&[7u8; 395]);
    s.byte(0).byte(0).piece(b"second");
    s.byte(0).byte(0).piece(b"third");
    s.byte(1).byte(0).byte(1).byte(0).byte(1).u16(511).u16(0);
    s.byte(0)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // Three batches, the third of which is lost whole.
    let mut s = Script::new();
    s.byte(7).byte(7).byte(3);
    s.byte(0).byte(0).piece(&[7u8; 396]);
    s.byte(0).byte(0).piece(&[8u8; 584]);
    s.byte(0).byte(0).piece(b"third");
    s.byte(1).byte(0).byte(1).byte(0).byte(1).u16(1148).u16(387);
    s.byte(2)
        .byte(1)
        .byte(0)
        .piece(b"again")
        .byte(1)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // Records over several segments, some let go, closed in order and
    // then a crash: nothing damaged.
    let mut s = Script::new();
    s.byte(7).byte(1).byte(7);
    for i in 0..6u8 {
        s.byte(0).byte(1).piece(&[i; 700]).piece(&[i; 64]);
    }
    s.byte(7).byte(13);
    s.byte(0).byte(1).byte(0);
    s.byte(4)
        .byte(0)
        .byte(1)
        .piece(b"x")
        .piece(b"y")
        .byte(0)
        .byte(1)
        .byte(7)
        .byte(1);
    seeds.push(s.build());
    // Part of a batch header written after the last batch, and a flipped
    // byte in the file a close leaves.
    let mut s = Script::new();
    s.byte(7).byte(2).byte(2);
    s.byte(0).byte(1).piece(b"first").piece(b"second");
    s.byte(0).byte(0).piece(b"third");
    s.byte(0).byte(0).byte(2);
    s.byte(0).byte(4).u16(188).piece(b"ZRB3\x01\0\0\0");
    s.byte(2).byte(0).byte(20).byte(1);
    s.byte(1)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());

    // Logs built here: one segment, closed in order.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(1);
    s.byte(2).byte(0).byte(3);
    s.byte(0).byte(0).piece(b"one");
    s.byte(0).byte(1).piece(b"two").piece(b"three");
    s.byte(0).byte(0).piece(&[7u8; 300]);
    s.byte(4)
        .byte(0)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // A segment of format 1, one of format 2 and one of format 3, then one
    // prepared.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(3);
    s.byte(0).byte(0).byte(2);
    s.byte(0).byte(0).piece(b"old-1");
    s.byte(0).byte(0).piece(b"old-2");
    s.byte(1).byte(0).byte(1);
    s.byte(0).byte(0).piece(b"mid-1");
    s.byte(2).byte(0).byte(1);
    s.byte(0).byte(0).piece(b"new-1");
    s.byte(1)
        .byte(2)
        .byte(1)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(2)
        .byte(1);
    seeds.push(s.build());
    // A log that format 2 wrote and that format 3 goes on from: two
    // segments, the second of which holds only its header.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(2);
    s.byte(1).byte(0).byte(2);
    s.byte(0).byte(0).piece(b"old-1");
    s.byte(0).byte(1).piece(b"old-2").piece(b"old-3");
    s.byte(1).byte(0).byte(0);
    s.byte(0)
        .byte(3)
        .byte(1)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(1)
        .byte(3)
        .byte(0);
    seeds.push(s.build());
    // Two segments of a cluster's log, with batches written in views 3
    // and 4, and part of a header after the last batch, as a crash leaves
    // it.
    let mut s = Script::new();
    s.byte(8).byte(1).byte(2);
    s.byte(2).byte(16).u64(0x0c1a_57e4).byte(2);
    s.byte(4).u64(3).byte(0).piece(b"one");
    s.byte(4).u64(3).byte(0).piece(&[1u8; 900]);
    s.byte(2).byte(64).byte(1);
    s.byte(4).u64(4).byte(0).piece(b"two");
    s.piece(b"ZRB3\x01\0\0\0\x05\0\0\0");
    s.byte(0)
        .byte(0)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // A batch whose header is sealed under no secret, as the bytes of a
    // record would be, after the batches of the log, and one sealed under
    // the log's own after it.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(1);
    s.byte(2).byte(0).byte(3);
    s.byte(0).byte(0).piece(b"one");
    s.byte(128).byte(0).piece(b"two").u64(0);
    s.byte(0).byte(0).piece(b"three");
    s.byte(0)
        .byte(0)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // A segment that carries another secret than the segment before it.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(2);
    s.byte(2).byte(0).byte(1);
    s.byte(0).byte(0).piece(&[7u8; 200]);
    s.byte(2).byte(1).u64(7).byte(1);
    s.byte(0).byte(0).piece(b"two");
    s.byte(0);
    seeds.push(s.build());
    // A close that says the log ends where it does not.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(1);
    s.byte(2).byte(0).byte(1).byte(0).byte(0).piece(b"one");
    s.byte(8).u64(1).u64(200).u64(7).u64(0);
    s.byte(0)
        .byte(0)
        .byte(0)
        .piece(b"again")
        .byte(0)
        .byte(0)
        .byte(0)
        .byte(0);
    seeds.push(s.build());
    // A batch whose header claims more records than its body holds.
    let mut s = Script::new();
    s.byte(8).byte(0).byte(1);
    s.byte(2).byte(0).byte(2);
    s.byte(0).byte(0).piece(b"one");
    s.byte(8).byte(0).piece(b"two").byte(2);
    s.byte(0);
    seeds.push(s.build());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_v2(scope: &[u8], timer: Option<u64>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut writer = RecordWriter::begin_scoped(
            &mut out,
            Timestamp(1234),
            Some((IdemKey(TEST_IDEM), scope)),
            timer,
            b"acct",
            b"ok",
        );
        writer.fact(|b| b.extend_from_slice(b"deposited:5"));
        writer.fact(|_| {});
        writer.finish();
        out
    }

    #[test]
    fn every_record_wal_seed_runs_cleanly() {
        for (idx, seed) in seeds().iter().enumerate() {
            assert!(
                seed.len() <= 8192,
                "seed {idx} length {} exceeds fuzz_record_wal max_len 8192",
                seed.len()
            );
            run(seed);
        }
    }

    #[test]
    fn v1_and_v2_canonical_round_trip_preserves_scope_distinctness() {
        let mut v1 = Vec::new();
        let mut w = RecordWriter::begin(
            &mut v1,
            Timestamp(1234),
            Some(IdemKey(TEST_IDEM)),
            None,
            b"acct",
            b"ok",
        );
        w.fact(|b| b.extend_from_slice(b"deposited:5"));
        w.fact(|_| {});
        w.finish();
        assert_eq!(v1[0], 1);
        record_bytes(&v1);
        assert_eq!(parse_bounded(&v1).unwrap().scope, None);

        let v2_empty = build_v2(b"", None);
        let v2_anon = build_v2(&encode_scope(b"", b""), None);
        let v2_alice = build_v2(&encode_scope(b"t1", b"alice"), Some(9));
        let v2_max = build_v2(&encode_scope(&[b't'; 255], &[b'p'; 255]), Some(1));
        for (bytes, expected) in [
            (&v2_empty, &b""[..]),
            (&v2_anon, &b"\x00"[..]),
            (&v2_alice, &b"\x02t1alice"[..]),
        ] {
            assert_eq!(bytes[0], 2);
            record_bytes(bytes);
            assert_eq!(parse_bounded(bytes).unwrap().scope, Some(expected));
        }
        assert_eq!(parse_bounded(&v2_max).unwrap().scope.unwrap().len(), 512);
        record_bytes(&v2_max);
        assert_ne!(v1, v2_empty);
        assert_ne!(v2_empty, v2_anon);

        for len in RAW_SCOPE_LENS {
            let scope: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let rec = build_v2(&scope, None);
            assert_eq!(rec[0], 2);
            record_bytes(&rec);
            assert_eq!(parse_bounded(&rec).unwrap().scope, Some(&scope[..]));
        }
    }

    #[test]
    fn malformed_v2_scopes_are_rejected_without_panic_and_with_bounded_allocations() {
        let valid = build_v2(&encode_scope(b"t1", b"alice"), Some(7));
        // Every prefix truncation is refused with bounded allocations.
        for cut in 0..valid.len() {
            assert_refused_bounded(&valid[..cut], "truncated v2 record parsed");
        }
        // Unterminated scope length varints (1..=9 continuation bytes).
        for n in 1..=9 {
            let mut bad = valid[..SCOPE_AT].to_vec();
            bad.resize(SCOPE_AT + n, 0x80);
            assert_refused_bounded(&bad, "unterminated scope varint parsed");
        }
        // Scope lengths past the end of the buffer, including u64::MAX.
        for claimed in [9u64, 127, 128, 1 << 20, u64::from(u32::MAX), u64::MAX] {
            let mut bad = valid[..SCOPE_AT].to_vec();
            put_var(&mut bad, claimed);
            bad.extend_from_slice(&valid[SCOPE_AT + 1..]);
            assert_refused_bounded(&bad, "over-declared scope length parsed");
        }
        // Non-shortest (overlong) varint encodings for scope length.
        for overlong in [
            &[0x80, 0x00][..],
            &[0x88, 0x00][..],
            &[0x88, 0x80, 0x00][..],
            &[0x88, 0x80, 0x80, 0x80, 0x00][..],
        ] {
            let mut bad = valid[..SCOPE_AT].to_vec();
            bad.extend_from_slice(overlong);
            bad.extend_from_slice(&valid[SCOPE_AT + 1..]);
            assert_refused_bounded(&bad, "overlong scope length varint parsed");
        }
        // Varints exceeding 64 bits.
        for past64 in [
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02][..],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f][..],
            &[0x80; 10][..],
        ] {
            let mut bad = valid[..SCOPE_AT].to_vec();
            bad.extend_from_slice(past64);
            bad.extend_from_slice(&valid[SCOPE_AT + 1..]);
            assert_refused_bounded(&bad, "past-64-bit scope length varint parsed");
        }
        // Version 2 without HAS_IDEM, version 2 group/system, unknown flags, unknown versions, trailing.
        let mut bare = Vec::new();
        RecordWriter::begin(&mut bare, Timestamp(1), None, Some(5), b"acct", b"ok").finish();
        bare[0] = 2;
        assert_refused_bounded(&bare, "v2 without HAS_IDEM parsed");
        let mut group = Vec::new();
        put_group_record(&mut group, Timestamp(1), b"members").unwrap();
        group[0] = 2;
        assert_refused_bounded(&group, "v2 group record parsed");
        let mut sys = Vec::new();
        put_system_record(&mut sys, Timestamp(1), 1, &[(b"k", Timestamp(10))]).unwrap();
        sys[0] = 2;
        assert_refused_bounded(&sys, "v2 system record parsed");
        for flag in [0x04u8, 0x08, 0x10, 0x20, 0x40, 0x80] {
            let mut bad = valid.clone();
            bad[1] |= flag;
            assert_refused_bounded(&bad, "v2 with invalid flag bit parsed");
        }
        for ver in [0u8, 1, 3, 255] {
            let mut bad = valid.clone();
            bad[0] = ver;
            assert_refused_bounded(&bad, "v2 with wrong version byte parsed");
        }
        let mut trailing = valid;
        trailing.push(0);
        assert_refused_bounded(&trailing, "v2 with trailing byte parsed");
    }

    #[test]
    fn logs_built_from_short_inputs_are_allowed_time_for_what_was_built() {
        // Non-log modes (0..=6 and 9) must allow zero extra built time.
        let all_seeds = seeds();
        for mode in [0u8, 1, 2, 3, 4, 5, 6, 9] {
            let sample = all_seeds
                .iter()
                .find(|s| s.first().copied().is_some_and(|b| b % 10 == mode))
                .unwrap_or_else(|| panic!("missing seed for mode {mode}"));
            assert_eq!(
                work::allowed(sample, run),
                0,
                "mode {mode} must not allow built WAL time"
            );
        }

        let short_damaged_logs: &[(&[u8], u64)] = &[
            (
                &[
                    0x07, 0xf8, 0xfd, 0xff, 0xfe, 0x05, 0x66, 0x21, 0xb3, 0x2b, 0x97, 0x02, 0x00,
                    0x14, 0x01, 0x01, 0x00, 0x3c, 0x30, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x14,
                    0x01, 0x01, 0x00, 0x00, 0x05, 0x61, 0x8d, 0xfe, 0xf7, 0xa5, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00,
                ],
                53_292,
            ),
            (
                &[
                    0x07, 0xf8, 0xfd, 0xff, 0x05, 0x2a, 0x00, 0x17, 0x04, 0x00, 0x00, 0x00, 0x02,
                    0x00, 0x05, 0x61, 0xad, 0x01, 0x73, 0x81, 0x07, 0x07, 0x00,
                ],
                53_292,
            ),
        ];
        for (data, expected_built) in short_damaged_logs {
            let allowed = work::allowed(data, run);
            assert_eq!(
                allowed,
                TIME_BUILT.at(*expected_built),
                "short damaged_log input ({} bytes) allowed {allowed} ({} built units)",
                data.len(),
                allowed / TIME_BUILT.per_unit
            );
            crate::RECORD_WAL.fuzz(data);
        }

        // Constructed built_log with one 4096-byte segment and no closed file.
        let built = Script::new()
            .byte(8) // mode built_log
            .byte(0) // seq = 1
            .byte(1) // 1 segment
            .byte(2) // format 3
            .byte(0) // how = 0 (size = SEGMENT, len = SEGMENT)
            .byte(1) // 1 frame
            .byte(0) // built_frame how = 0
            .byte(0) // 1 record
            .piece(b"one")
            .byte(0) // after = 0 (no spare segment, no closed file)
            .build();
        assert_eq!(work::allowed(&built, run), TIME_BUILT.at(SEGMENT));
        crate::RECORD_WAL.fuzz(&built);

        // Truncated damaged_log (both segments cut to 0 bytes): on_disk == 0, uses written.
        let rec_body = vec![b'a'; 100];
        let expected_written = rec_body.len() as u64 + 64;
        let truncated = Script::new()
            .byte(7) // mode damaged_log
            .byte(0) // disk seed
            .byte(1) // 1 loop step
            .byte(0) // append branch (% 8 != 7)
            .byte(0) // 1 record in batch
            .piece(&rec_body)
            .byte(1) // close (% 3 != 0)
            .byte(0) // no crash
            .byte(2) // 2 damages (cut both segment files)
            .byte(0) // file idx 0
            .byte(2) // damage kind 2: set_len
            .u16(0) // truncate to 0 bytes (below(4097) reads u16)
            .byte(1) // file idx 1
            .byte(2) // damage kind 2: set_len
            .u16(0) // truncate to 0 bytes (below(4097) reads u16)
            .build();
        assert_eq!(
            work::allowed(&truncated, run),
            TIME_BUILT.at(expected_written)
        );
        crate::RECORD_WAL.fuzz(&truncated);

        // Resized damaged_log (segment extended past 4096): on_disk == 2 * 4096 + 200 > written.
        let grown = vec![b'b'; 200];
        let resized = Script::new()
            .byte(7) // mode damaged_log
            .byte(0) // disk seed
            .byte(1) // 1 loop step
            .byte(0) // append branch
            .byte(0) // 1 record in batch
            .piece(b"hi")
            .byte(1) // no close
            .byte(0) // no crash
            .byte(1) // 1 damage
            .byte(0) // file idx 0
            .byte(4) // damage kind 4: write_at
            .u16(SEGMENT as u16) // write at EOF (below(4097) reads u16)
            .piece(&grown)
            .build();
        assert_eq!(
            work::allowed(&resized, run),
            TIME_BUILT.at(2 * SEGMENT + grown.len() as u64)
        );
        crate::RECORD_WAL.fuzz(&resized);
    }
}
