//! `fuzz_seal_envelope`: the sealed form of [`zr_seal`], opened by
//! [`zr_seal::envelope::open`].
//!
//! The first byte picks what the rest is:
//!
//! - bytes, opened as each kind of item: they must fail as the sealed form
//!   says, too short under 33 bytes, of another version, or under a key the
//!   ring does not hold, and otherwise fail to authenticate unless they are
//!   what the key they name sealed. Bytes that open must be what sealing
//!   their plaintext again under the same key, nonce and kind gives, and
//!   `key_id` must read the header as the form lays it out;
//! - a plaintext, sealed under a key, a nonce and a kind from the input: it
//!   must open as that kind to the plaintext, and not as another kind, nor
//!   with one byte changed, one byte short, or one byte more.
//!
//! Opening allocates once at most, for the plaintext, whatever it is given.

use std::sync::{Mutex, OnceLock};

use zr_seal::envelope::{self, OVERHEAD};
use zr_seal::{Algorithm, KeyRing, Kind, NONCE_LEN, NonceSource, OpenError};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// What one opening may allocate: the plaintext.
const OPEN_ALLOCATIONS: Linear = Linear {
    base: 1,
    per_unit: 0,
};

/// The keys of the ring: their ids, ciphers and bytes.
const KEYS: [(u32, Algorithm, [u8; 32]); 2] = [
    (1, Algorithm::Aes256Gcm, [0x11; 32]),
    (0x0102_0304, Algorithm::ChaCha20Poly1305, [0x22; 32]),
];

/// A key id the ring does not hold.
const UNKNOWN: u32 = 2;

const KINDS: [Kind; 3] = [Kind::Fact, Kind::Reply, Kind::Snapshot];

/// The version of the sealed form, as the envelope module documents it.
const VERSION: u8 = 1;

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

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    if input.byte().is_multiple_of(2) {
        let bytes = input.rest();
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
    } else {
        sealed(&mut input);
    }
}

/// Seals a plaintext from the input, and opens it and what is near it.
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

/// `plain` sealed as `kind` under key `id` and `nonce`.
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

/// The one nonce the input names, given once and then none: the seal
/// crate's own source takes a seed only from inside its crate, and the
/// first nonce it gave was its seed, so the sealed bytes are the same.
struct Given(Mutex<Option<[u8; NONCE_LEN]>>);

impl NonceSource for Given {
    fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Opens `bytes` as `kind` with the ring that holds both keys, and holds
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

/// The seeds: items of each kind under each key, empty and not, sealed
/// and as bytes to open, and bytes one detail away from sound.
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
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers of the sealed form here are the crate's.
    #[test]
    fn the_form_is_the_crates() {
        assert_eq!(VERSION, envelope::VERSION);
        assert_eq!(OVERHEAD, 1 + 4 + NONCE_LEN + envelope::TAG_LEN);
        assert_eq!(OVERHEAD, 33);
        assert!(!rings()[0].contains(UNKNOWN));
    }
}
