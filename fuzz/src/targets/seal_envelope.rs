//! `fuzz_seal_envelope`: the sealed form of [`zr_seal`], covering both
//! version-1 envelopes ([`zr_seal::envelope::open`]) and context-bound
//! version-2 envelopes ([`zr_seal::envelope::open_v2`],
//! [`zr_seal::envelope::open_with_context`], and
//! [`zr_seal::envelope::open_snapshot_with_context`]).
//!
//! The first byte modulo 4 picks what the rest is:
//!
//! - `0`: version-1 bytes, opened as each kind of item: they must fail as the
//!   sealed form says (too short under 33 bytes, of another version, or under
//!   a key the ring does not hold), and otherwise fail to authenticate unless
//!   they are what the key they name sealed. Bytes that open must match
//!   re-sealing their plaintext under the same key, nonce and kind, and
//!   `key_id` must read the header as the form lays it out;
//! - `1`: a version-1 plaintext, sealed under a key, nonce and kind from the
//!   input: it must open as that kind to the plaintext, and not as another
//!   kind, nor with one byte changed, one byte short, or one byte more;
//! - `2`: version-2 (or mixed v1/v2) bytes with an arbitrary `(partition,
//!   position, routing key)` context: `open_v2`, `open_with_context`,
//!   `open_snapshot_with_context`, `header`, and `key_id_any` must enforce the
//!   exact error order, allocation bounds, and round-trip identity;
//! - `3`: a version-2 plaintext and context, sealed under a key, nonce and kind
//!   from the input: it must open under that exact context, and fail under any
//!   other kind, partition, position, routing key, relabelled key id under the
//!   same key bytes, single-byte tamper, truncation, or trailing byte, and
//!   follow the exact tombstone rules (`p < q` vs `p >= q`, cross-partition,
//!   and snapshot refusal).
//!
//! Opening allocates once at most for the plaintext (plus at most one AAD
//! buffer when a version-2 routing key exceeds the 256-byte stack fast path).

use std::sync::{Mutex, OnceLock};

use zr_core::{CodecCtx, DecodeOutcome, Lsn, PartitionId, Position, SnapshotCtx};
use zr_seal::envelope::{self, AadContext, ContextError, Header, OVERHEAD};
use zr_seal::{Algorithm, KeyRing, Kind, NONCE_LEN, NonceSource, OpenError, OpenV2Error};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// What one opening may allocate on the stack AAD fast path: the plaintext.
const OPEN_ALLOCATIONS: Linear = Linear {
    base: 1,
    per_unit: 0,
};

/// What one version-2 opening may allocate when the routing key exceeds the
/// 256-byte stack fast path: the plaintext plus one heap AAD buffer.
const OPEN_LONG_KEY_ALLOCATIONS: Linear = Linear {
    base: 2,
    per_unit: 0,
};

/// The keys of the ring: their ids, ciphers and bytes.
const KEYS: [(u32, Algorithm, [u8; 32]); 2] = [
    (1, Algorithm::Aes256Gcm, [0x11; 32]),
    (0x0102_0304, Algorithm::ChaCha20Poly1305, [0x22; 32]),
];

/// Twin key ids holding identical key material to `KEYS`, for testing that
/// version-2 authenticates `key_id` even when key bytes match.
const TWIN_IDS: [u32; 2] = [1001, 0x0102_0305];

/// A key id the ring does not hold.
const UNKNOWN: u32 = 2;

/// Fixed tombstone position used by `tombstoned_ring()` for mode-3 erasure
/// checks without per-input ring construction.
const ERASE_POS: Position = Position {
    partition: 0,
    lsn: Lsn(100),
};

const KINDS: [Kind; 3] = [Kind::Fact, Kind::Reply, Kind::Snapshot];

/// The version-1 byte, as the envelope module documents it.
const VERSION: u8 = 1;

/// The version-2 byte, as the envelope module documents it.
const VERSION_V2: u8 = 2;

/// The version-3 byte, as the envelope module documents it.
const VERSION_V3: u8 = 3;

/// The ring, once with each key current.
fn rings() -> &'static [KeyRing; 2] {
    static RINGS: OnceLock<[KeyRing; 2]> = OnceLock::new();
    RINGS.get_or_init(|| {
        let [(first, algorithm, key), (second, other, other_key)] = KEYS;
        let mut ring = KeyRing::new(first, algorithm, &key).expect("a key of 32 bytes");
        ring.add(second, other, &other_key)
            .expect("a key of 32 bytes");
        let mut rotated = ring.clone();
        rotated.set_current(second).expect("a key of the ring");
        [ring, rotated]
    })
}

/// Ring holding both `KEYS` and their `TWIN_IDS` with identical key material.
fn relabel_ring() -> &'static KeyRing {
    static RING: OnceLock<KeyRing> = OnceLock::new();
    RING.get_or_init(|| {
        let mut ring = rings()[0].clone();
        for (i, &(_, alg, ref raw)) in KEYS.iter().enumerate() {
            ring.add(TWIN_IDS[i], alg, raw)
                .expect("twin key of 32 bytes");
        }
        ring
    })
}

/// Ring where both keys of `KEYS` are tombstoned at `ERASE_POS`.
fn tombstoned_ring() -> &'static KeyRing {
    static RING: OnceLock<KeyRing> = OnceLock::new();
    RING.get_or_init(|| {
        let mut ring = rings()[0].clone();
        ring.rotate(3, Algorithm::Aes256Gcm, &[0x33; 32])
            .expect("active replacement key");
        for &(id, _, _) in &KEYS {
            ring.tombstone(id, ERASE_POS).expect("tombstone key");
        }
        ring
    })
}

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => open_v1_bytes(input.rest()),
        1 => sealed(&mut input),
        2 => open_v2_bytes(&mut input),
        _ => sealed_v2(&mut input),
    }
}

/// Mode 0: arbitrary bytes opened as version 1.
fn open_v1_bytes(bytes: &[u8]) {
    for kind in KINDS {
        if let Ok(plain) = open(kind, bytes) {
            let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
            let nonce = bytes[5..5 + NONCE_LEN]
                .try_into()
                .expect("twelve bytes of nonce");
            assert_eq!(
                seal(id, nonce, kind, &plain),
                bytes,
                "{bytes:02x?} opens as a {kind:?}, but is not what sealing it gives"
            );
        }
    }
    let header = (bytes.len() >= OVERHEAD && bytes[0] == VERSION)
        .then(|| u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]));
    assert_eq!(
        envelope::key_id(bytes),
        header,
        "the key id of {bytes:02x?}"
    );
}

/// Mode 1: seals a version-1 plaintext from the input, and opens it and what is near it.
fn sealed(input: &mut Input<'_>) {
    let id = KEYS[input.below(KEYS.len())].0;
    let kind = KINDS[input.below(KINDS.len())];
    let mut nonce = [0u8; NONCE_LEN];
    let given = input.take(NONCE_LEN);
    nonce[..given.len()].copy_from_slice(given);
    let place = usize::from(input.u16());
    let by = input.byte().max(1);
    let plain = input.rest();
    let bytes = seal(id, nonce, kind, plain);
    let mut header = vec![VERSION];
    header.extend_from_slice(&id.to_be_bytes());
    header.extend_from_slice(&nonce);
    assert_eq!(
        bytes.len(),
        plain.len() + OVERHEAD,
        "the length of a sealed item"
    );
    assert_eq!(bytes[..header.len()], header, "the header of a sealed item");
    for other in KINDS {
        let opened = open(other, &bytes);
        if other == kind {
            assert_eq!(
                opened.as_deref(),
                Ok(plain),
                "a {kind:?} opens as it was sealed"
            );
        } else {
            assert!(opened.is_err(), "a {kind:?} opens as a {other:?}");
        }
    }
    let mut changed = bytes.clone();
    changed[place % bytes.len()] ^= by;
    assert!(
        open(kind, &changed).is_err(),
        "a {kind:?} opens with byte {} changed",
        place % bytes.len()
    );
    assert!(
        open(kind, &bytes[..bytes.len() - 1]).is_err(),
        "a {kind:?} opens one byte short"
    );
    let mut longer = bytes;
    longer.push(by);
    assert!(
        open(kind, &longer).is_err(),
        "a {kind:?} opens with a byte more"
    );
}

fn make_ctx<'a>(
    kind: Kind,
    partition: PartitionId,
    pos_partition: PartitionId,
    lsn: u64,
    key: &'a [u8],
) -> AadContext<'a> {
    let position = Position {
        partition: pos_partition,
        lsn: Lsn(lsn),
    };
    match kind {
        Kind::Fact => AadContext::Fact(CodecCtx::new(partition, key, position)),
        Kind::Reply => AadContext::Reply(CodecCtx::new(partition, key, position)),
        Kind::Snapshot => AadContext::Snapshot(SnapshotCtx::new(partition, position)),
    }
}

/// Mode 2: arbitrary bytes opened via version-2 and mixed v1/v2 entry points.
fn open_v2_bytes(input: &mut Input<'_>) {
    let partition = u32::from(input.byte());
    let mismatch = input.byte().is_multiple_of(16);
    let pos_partition = if mismatch {
        partition.wrapping_add(1)
    } else {
        partition
    };
    let lsn = input.u64();
    let key = input.piece();
    let bytes = input.rest();

    // Header and key_id_any must match the raw wire header for v1, v2, and v3.
    let expected_header = (bytes.len() >= OVERHEAD
        && (bytes[0] == VERSION || bytes[0] == VERSION_V2 || bytes[0] == VERSION_V3))
        .then(|| Header {
            version: bytes[0],
            key_id: u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            nonce: bytes[5..5 + NONCE_LEN].try_into().expect("12-byte nonce"),
        });
    assert_eq!(envelope::header(bytes), expected_header);
    assert_eq!(
        envelope::key_id_any(bytes),
        expected_header.map(|h| h.key_id)
    );

    for kind in KINDS {
        let ctx = make_ctx(kind, partition, pos_partition, lsn, key);
        for allow_v1 in [false, true] {
            if let Ok(DecodeOutcome::Value(plain)) = open_v2_checked(ctx, bytes, allow_v1) {
                let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                let nonce: [u8; NONCE_LEN] = bytes[5..5 + NONCE_LEN]
                    .try_into()
                    .expect("twelve bytes of nonce");
                let rebuilt = if bytes[0] == VERSION {
                    seal(id, nonce, kind, &plain)
                } else if bytes[0] == VERSION_V2 {
                    seal_v2(id, nonce, ctx, &plain)
                } else {
                    seal_v3(id, nonce, ctx, &plain)
                };
                assert_eq!(
                    rebuilt, bytes,
                    "{bytes:02x?} opened as {kind:?} (allow_v1={allow_v1}), but re-sealing differs"
                );
            }
        }
        if kind == Kind::Snapshot {
            let sctx = SnapshotCtx::new(
                partition,
                Position {
                    partition: pos_partition,
                    lsn: Lsn(lsn),
                },
            );
            let snap_res = envelope::open_snapshot_with_context(&rings()[0], sctx, bytes);
            let ctx_res = envelope::open_with_context(&rings()[0], ctx, bytes);
            match (snap_res, ctx_res) {
                (Ok(a), Ok(DecodeOutcome::Value(b))) => assert_eq!(a, b),
                (Err(e1), Err(e2)) => assert_eq!(e1, e2),
                other => {
                    panic!("open_snapshot_with_context disagreed with open_with_context: {other:?}")
                }
            }
        }
    }
}

/// Mode 3: seals a version-2 plaintext bound to a fuzzed context, then verifies
/// context isolation, `key_id` authentication, tamper refusal, and tombstones.
fn sealed_v2(input: &mut Input<'_>) {
    let key_idx = input.below(KEYS.len());
    let id = KEYS[key_idx].0;
    let kind = KINDS[input.below(KINDS.len())];
    let mut nonce = [0u8; NONCE_LEN];
    let given = input.take(NONCE_LEN);
    nonce[..given.len()].copy_from_slice(given);
    let partition = u32::from(input.byte());
    let lsn = input.u64();
    let key = input.piece();
    let place = usize::from(input.u16());
    let by = input.byte().max(1);
    let plain = input.rest();

    let ctx = make_ctx(kind, partition, partition, lsn, key);
    let bytes = seal_v2(id, nonce, ctx, plain);

    assert_eq!(bytes.len(), plain.len() + OVERHEAD);
    assert_eq!(bytes[0], VERSION_V2);
    assert_eq!(&bytes[1..5], &id.to_be_bytes());
    assert_eq!(&bytes[5..5 + NONCE_LEN], &nonce);
    assert_eq!(envelope::key_id(&bytes), None, "v1 key_id ignores v2");
    assert_eq!(envelope::key_id_any(&bytes), Some(id));
    assert_eq!(
        envelope::header(&bytes),
        Some(Header {
            version: VERSION_V2,
            key_id: id,
            nonce,
        })
    );

    // Exact context opens under open_v2, open_with_context, and (for Snapshot) open_snapshot_with_context.
    assert_eq!(
        open_v2_checked(ctx, &bytes, false),
        Ok(DecodeOutcome::Value(plain.to_vec()))
    );
    assert_eq!(
        open_v2_checked(ctx, &bytes, true),
        Ok(DecodeOutcome::Value(plain.to_vec()))
    );
    if kind == Kind::Snapshot {
        let sctx = SnapshotCtx::new(
            partition,
            Position {
                partition,
                lsn: Lsn(lsn),
            },
        );
        assert_eq!(
            envelope::open_snapshot_with_context(&rings()[0], sctx, &bytes).as_deref(),
            Ok(plain)
        );
    }

    // Wrong domain fails authentication.
    for other in KINDS {
        if other != kind {
            let other_ctx = make_ctx(other, partition, partition, lsn, key);
            assert_eq!(
                open_v2_checked(other_ctx, &bytes, true),
                Err(OpenV2Error::Authentication)
            );
        }
    }

    // Wrong partition fails authentication.
    let other_part = partition.wrapping_add(1);
    assert_eq!(
        open_v2_checked(
            make_ctx(kind, other_part, other_part, lsn, key),
            &bytes,
            true
        ),
        Err(OpenV2Error::Authentication)
    );

    // Wrong position fails authentication.
    let other_lsn = lsn.wrapping_add(1);
    assert_eq!(
        open_v2_checked(
            make_ctx(kind, partition, partition, other_lsn, key),
            &bytes,
            true
        ),
        Err(OpenV2Error::Authentication)
    );

    // Wrong routing key fails authentication for Fact and Reply.
    if kind != Kind::Snapshot {
        let other_key = if key.is_empty() {
            vec![1u8]
        } else {
            let mut k = key.to_vec();
            k[0] ^= 1;
            k
        };
        assert_eq!(
            open_v2_checked(
                make_ctx(kind, partition, partition, lsn, &other_key),
                &bytes,
                true
            ),
            Err(OpenV2Error::Authentication)
        );
    }

    // Relabelling key_id to a twin holding identical key bytes fails authentication.
    let mut relabelled = bytes.clone();
    relabelled[1..5].copy_from_slice(&TWIN_IDS[key_idx].to_be_bytes());
    assert_eq!(
        envelope::open_v2(relabel_ring(), ctx, &relabelled),
        Err(OpenV2Error::Authentication)
    );

    // Single-byte tamper, truncation, and trailing byte all fail.
    let mut changed = bytes.clone();
    changed[place % bytes.len()] ^= by;
    assert!(open_v2_checked(ctx, &changed, true).is_err());
    assert!(open_v2_checked(ctx, &bytes[..bytes.len() - 1], true).is_err());
    let mut longer = bytes.clone();
    longer.push(by);
    assert!(open_v2_checked(ctx, &longer, true).is_err());

    // Tombstone rules on tombstoned_ring() (keys tombstoned at ERASE_POS = (0, 100)):
    // 1. p < q on partition 0 -> Erased for Fact/Reply, InvalidErasure for Snapshot.
    let before_ctx = make_ctx(kind, 0, 0, 50, key);
    let res = envelope::open_v2(tombstoned_ring(), before_ctx, &bytes);
    if kind == Kind::Snapshot {
        assert_eq!(
            res,
            Err(OpenV2Error::InvalidErasure {
                id,
                item: Position {
                    partition: 0,
                    lsn: Lsn(50),
                },
                erased_by: ERASE_POS,
            })
        );
    } else {
        assert_eq!(res, Ok(DecodeOutcome::Erased { by: ERASE_POS }));
    }
    // 2. p == q, p > q, and cross-partition -> InvalidErasure for every kind.
    for (p, l) in [(0, 100), (0, 101), (1, 50)] {
        let bad_ctx = make_ctx(kind, p, p, l, key);
        assert_eq!(
            envelope::open_v2(tombstoned_ring(), bad_ctx, &bytes),
            Err(OpenV2Error::InvalidErasure {
                id,
                item: Position {
                    partition: p,
                    lsn: Lsn(l),
                },
                erased_by: ERASE_POS,
            })
        );
    }
}

/// `plain` sealed as version-1 `kind` under key `id` and `nonce`.
fn seal(id: u32, nonce: [u8; NONCE_LEN], kind: Kind, plain: &[u8]) -> Vec<u8> {
    let at = KEYS
        .iter()
        .position(|key| key.0 == id)
        .expect("a key of the ring");
    let mut out = Vec::new();
    envelope::seal(
        &rings()[at],
        &Given(Mutex::new(Some(nonce))),
        kind,
        plain,
        &mut out,
    )
    .expect("a plaintext of the input's length seals");
    out
}

/// `plain` sealed as version-2 bound to `ctx` under key `id` and `nonce`.
fn seal_v2(id: u32, nonce: [u8; NONCE_LEN], ctx: AadContext<'_>, plain: &[u8]) -> Vec<u8> {
    let at = KEYS
        .iter()
        .position(|key| key.0 == id)
        .expect("a key of the ring");
    let mut out = Vec::new();
    match ctx {
        AadContext::Snapshot(sctx) => {
            envelope::seal_snapshot_v2(
                &rings()[at],
                &Given(Mutex::new(Some(nonce))),
                sctx,
                plain,
                &mut out,
            )
            .expect("a snapshot of the input's length seals");
        }
        other => {
            envelope::seal_v2(
                &rings()[at],
                &Given(Mutex::new(Some(nonce))),
                other,
                plain,
                &mut out,
            )
            .expect("a plaintext of the input's length seals");
        }
    }
    out
}

/// `plain` sealed as version-3 bound to `ctx` under key `id` and `nonce`.
fn seal_v3(id: u32, nonce: [u8; NONCE_LEN], ctx: AadContext<'_>, plain: &[u8]) -> Vec<u8> {
    let at = KEYS
        .iter()
        .position(|key| key.0 == id)
        .expect("a key of the ring");
    let mut out = Vec::new();
    envelope::seal_v3(
        &rings()[at],
        &Given(Mutex::new(Some(nonce))),
        ctx,
        plain,
        &mut out,
    )
    .expect("a plaintext of the input's length seals");
    out
}
/// The one nonce the input names, given once and then none: the seal
/// crate's own source takes a seed only from inside its crate, and the
/// first nonce it gave was its seed, so the sealed bytes are the same.
struct Given(Mutex<Option<[u8; NONCE_LEN]>>);

impl NonceSource for Given {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Opens `bytes` as version-1 `kind` with the ring that holds both keys, and holds
/// the error to what the sealed form says of the bytes.
fn open(kind: Kind, bytes: &[u8]) -> Result<Vec<u8>, OpenError> {
    // The ring is made by the first input a process runs, and what making
    // it allocates is not the opening's.
    let ring = &rings()[0];
    let (opened, allocations) = counted(|| envelope::open(ring, kind, bytes));
    OPEN_ALLOCATIONS.check("seal open allocations", allocations, bytes.len() as u64);
    let expected = if bytes.len() < OVERHEAD {
        Some(OpenError::TooShort)
    } else if bytes[0] != VERSION {
        Some(OpenError::Version(bytes[0]))
    } else {
        let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        (!KEYS.iter().any(|key| key.0 == id)).then_some(OpenError::UnknownKey(id))
    };
    match (&opened, expected) {
        (Err(error), Some(expected)) => assert_eq!(*error, expected, "{bytes:02x?}"),
        (Err(OpenError::Authentication), None) => {}
        (Ok(plain), None) => assert_eq!(plain.len() + OVERHEAD, bytes.len()),
        (opened, expected) => panic!(
            "{bytes:02x?} opens as a {kind:?} to {opened:02x?}, where the sealed form gives \
             {expected:?}"
        ),
    }
    opened
}

/// Opens `bytes` via `open_v2` (`allow_v1 == false`) or `open_with_context`
/// (`allow_v1 == true`) and checks error ordering and allocation bounds.
fn open_v2_checked(
    ctx: AadContext<'_>,
    bytes: &[u8],
    allow_v1: bool,
) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
    let ring = &rings()[0];
    let (opened, allocations) = counted(|| {
        if allow_v1 {
            envelope::open_with_context(ring, ctx, bytes)
        } else {
            envelope::open_v2(ring, ctx, bytes)
        }
    });
    let long_key = match ctx {
        AadContext::Fact(c) | AadContext::Reply(c) => c.key.len() > 256,
        _ => false,
    };
    let bound = if long_key {
        OPEN_LONG_KEY_ALLOCATIONS
    } else {
        OPEN_ALLOCATIONS
    };
    bound.check("seal open_v2 allocations", allocations, bytes.len() as u64);

    let expected = if ctx.partition() != ctx.position().partition {
        Some(OpenV2Error::Context(ContextError::PartitionMismatch {
            context: ctx.partition(),
            position: ctx.position().partition,
        }))
    } else if bytes.len() < OVERHEAD {
        Some(OpenV2Error::TooShort)
    } else if bytes[0] != VERSION_V2
        && !(allow_v1 && (bytes[0] == VERSION || bytes[0] == VERSION_V3))
    {
        Some(OpenV2Error::Version(bytes[0]))
    } else {
        let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        (!KEYS.iter().any(|key| key.0 == id)).then_some(OpenV2Error::UnknownKey(id))
    };
    match (&opened, expected) {
        (Err(error), Some(expected)) => assert_eq!(*error, expected, "{bytes:02x?}"),
        (Err(OpenV2Error::Authentication), None) => {}
        (Ok(DecodeOutcome::Value(plain)), None) => assert_eq!(plain.len() + OVERHEAD, bytes.len()),
        (opened, expected) => panic!(
            "{bytes:02x?} opened under {ctx:?} (allow_v1={allow_v1}) to {opened:02x?}, expected \
             {expected:?}"
        ),
    }
    opened
}

/// The seeds: items of each kind under each key, empty and not, version 1 and
/// version 2, sealed and as bytes to open, and bytes one detail away from sound.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let nonce = *b"twelve bytes";
    let plains: [(u8, &[u8]); 3] = [(0, b""), (1, b"a fact"), (2, &[0x5a; 300])];
    for at in 0..KEYS.len() {
        for (kind, plain) in plains {
            seeds.push(
                Script::new()
                    .byte(1)
                    .byte(at as u8)
                    .byte(kind)
                    .raw(&nonce)
                    .u16(7)
                    .byte(0x80)
                    .raw(plain)
                    .build(),
            );
        }
    }
    let item = seal(KEYS[1].0, nonce, Kind::Reply, b"a reply");
    let empty = seal(KEYS[0].0, nonce, Kind::Fact, b"");
    let mut version = item.clone();
    version[0] = 2;
    let mut unknown = item.clone();
    unknown[1..5].copy_from_slice(&UNKNOWN.to_be_bytes());
    for bytes in [
        item.clone(),
        empty.clone(),
        empty[..OVERHEAD - 1].to_vec(),
        version,
        unknown,
        Vec::new(),
    ] {
        seeds.push(Script::new().byte(0).raw(&bytes).build());
    }

    // Version-2 round-trip seeds (mode 3), covering short and >256-byte routing keys.
    let long_key = [b'k'; 280];
    for at in 0..KEYS.len() {
        for (kind, plain) in plains {
            let key: &[u8] = if kind == 1 { &long_key } else { b"acct/1" };
            seeds.push(
                Script::new()
                    .byte(3)
                    .byte(at as u8)
                    .byte(kind)
                    .raw(&nonce)
                    .byte(0)
                    .u64(42)
                    .piece(key)
                    .u16(9)
                    .byte(0x01)
                    .raw(plain)
                    .build(),
            );
        }
    }

    // Version-2 open seeds (mode 2): valid v2 fact/reply/snapshot, v1 compat, bad version,
    // unknown key, truncated, and mismatched partition context.
    let v2_fact = seal_v2(
        KEYS[0].0,
        nonce,
        make_ctx(Kind::Fact, 3, 3, 7, b"acct/1"),
        b"hello v2",
    );
    let v2_reply = seal_v2(
        KEYS[1].0,
        nonce,
        make_ctx(Kind::Reply, 3, 3, 7, &long_key),
        b"reply v2",
    );
    let v2_snap = seal_v2(
        KEYS[0].0,
        nonce,
        make_ctx(Kind::Snapshot, 3, 3, 7, b""),
        b"snap v2",
    );
    let mut v2_bad_ver = v2_fact.clone();
    v2_bad_ver[0] = 9;
    let mut v2_unknown = v2_fact.clone();
    v2_unknown[1..5].copy_from_slice(&UNKNOWN.to_be_bytes());
    for (mismatch_byte, key, bytes) in [
        (1u8, b"acct/1".as_slice(), v2_fact.as_slice()),
        (1u8, long_key.as_slice(), v2_reply.as_slice()),
        (1u8, b"".as_slice(), v2_snap.as_slice()),
        (1u8, b"acct/1".as_slice(), item.as_slice()),
        (1u8, b"acct/1".as_slice(), v2_bad_ver.as_slice()),
        (1u8, b"acct/1".as_slice(), v2_unknown.as_slice()),
        (1u8, b"acct/1".as_slice(), &v2_fact[..OVERHEAD - 1]),
        (0u8, b"acct/1".as_slice(), v2_fact.as_slice()),
    ] {
        seeds.push(
            Script::new()
                .byte(2)
                .byte(3)
                .byte(mismatch_byte)
                .u64(7)
                .piece(key)
                .raw(bytes)
                .build(),
        );
    }
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers of the sealed form here are the crate's.
    #[test]
    fn the_form_is_the_crates() {
        assert_eq!(VERSION, envelope::VERSION);
        assert_eq!(VERSION_V2, envelope::VERSION_V2);
        assert_eq!(VERSION_V3, envelope::VERSION_V3);
        assert_eq!(OVERHEAD, 1 + 4 + NONCE_LEN + envelope::TAG_LEN);
        assert_eq!(OVERHEAD, 33);
        assert!(!rings()[0].contains(UNKNOWN));
    }

    #[test]
    fn all_seeds_pass() {
        for seed in seeds() {
            run(&seed);
        }
    }
}
