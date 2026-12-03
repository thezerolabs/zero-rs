//! The sealed form: what sealed bytes look like and how they are made and
//! opened.
//!
//! # The sealed form
//!
//! ```text
//! bytes  field
//! 1      version: 0x01
//! 4      key id, big-endian
//! 12     nonce
//! n      ciphertext, exactly as long as the plaintext
//! 16     authentication tag
//! ```
//!
//! A sealed item is therefore 33 bytes longer than its plaintext, and the
//! shortest one, for an empty plaintext, is 33 bytes.
//!
//! The key id names a key in the [`KeyRing`], and with it the cipher:
//! AES-256-GCM or ChaCha20-Poly1305, each with a 256-bit key, the 96-bit
//! nonce from the header, and a 128-bit tag.
//!
//! The additional authenticated data is six bytes that are not stored:
//!
//! ```text
//! bytes  field
//! 1      version: 0x01
//! 1      kind: 0x01 fact, 0x02 reply, 0x03 snapshot
//! 4      key id, big-endian
//! ```
//!
//! So the tag covers every bit of the sealed form and the kind of item it
//! was sealed as. Changing any byte, cutting bytes off, adding bytes, or
//! presenting a sealed reply where a fact is expected all fail to open.
//!
//! # What the seal does not cover
//!
//! Each item is sealed by itself. Nothing ties an item to its place: a
//! party able to rewrite the store could put one sealed fact where another
//! was, replay an old snapshot, or drop items, and each would still open.
//! The length of the plaintext is visible, as are the key id and everything
//! the store keeps beside the sealed bytes, such as routing keys and times.

use std::fmt;

use ring::aead;
use zr_core::CodecError;

use crate::keys::KeyRing;
use crate::nonce::{NONCE_LEN, NonceSource};

/// The version byte every sealed item starts with.
pub const VERSION: u8 = 1;

/// The bytes in front of the ciphertext: version, key id and nonce.
pub const HEADER_LEN: usize = 1 + 4 + NONCE_LEN;

/// The length of the authentication tag after the ciphertext.
pub const TAG_LEN: usize = 16;

/// How much longer a sealed item is than its plaintext.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// What a sealed item is. Bytes sealed as one kind do not open as another.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// An encoded fact, as the log stores it.
    Fact = 1,
    /// An encoded reply, as the log stores it for repeated commands.
    Reply = 2,
    /// A snapshot of a partition's state.
    Snapshot = 3,
}

/// Why bytes could not be sealed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The nonce source has no nonces left.
    NoNonce,
    /// The plaintext is longer than the cipher can seal under one nonce.
    TooLong,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::NoNonce => "the nonce source has no nonces left",
            SealError::TooLong => "the plaintext is too long to seal",
        })
    }
}

impl std::error::Error for SealError {}

/// Why bytes could not be opened.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// There are fewer bytes than the shortest sealed item has.
    TooShort,
    /// The version byte is not one this crate reads.
    Version(u8),
    /// The key ring holds no key with the id the bytes name.
    UnknownKey(u32),
    /// The bytes are not what the key sealed as this kind: they were
    /// changed, cut, sealed as another kind or sealed with another key.
    Authentication,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::TooShort => f.write_str("sealed bytes are too short"),
            OpenError::Version(version) => {
                write!(f, "sealed bytes have unknown version {version}")
            }
            OpenError::UnknownKey(id) => write!(f, "sealed with key {id}, which is not held"),
            OpenError::Authentication => f.write_str("sealed bytes failed authentication"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<OpenError> for CodecError {
    fn from(error: OpenError) -> CodecError {
        CodecError::new(error.to_string())
    }
}

/// The additional authenticated data for an item of `kind` under key `id`.
fn aad(kind: Kind, id: u32) -> aead::Aad<[u8; 6]> {
    let id = id.to_be_bytes();
    aead::Aad::from([VERSION, kind as u8, id[0], id[1], id[2], id[3]])
}

/// A sealed item in the making: its header is in the buffer, and the
/// plaintext is to be appended and then sealed where it lies.
pub(crate) struct Draft<'k> {
    key: &'k aead::LessSafeKey,
    id: u32,
    kind: Kind,
    nonce: [u8; NONCE_LEN],
    /// Where the header starts in the buffer.
    start: usize,
    header: [u8; HEADER_LEN],
}

/// A new sealed item whose header is to start at `start` in the buffer.
fn draft<'k, N: NonceSource + ?Sized>(
    keys: &'k KeyRing,
    nonces: &N,
    kind: Kind,
    start: usize,
) -> Result<Draft<'k>, SealError> {
    let nonce = nonces.next_nonce().ok_or(SealError::NoNonce)?;
    let (id, key) = keys.current_key();
    let mut header = [0u8; HEADER_LEN];
    header[0] = VERSION;
    header[1..5].copy_from_slice(&id.to_be_bytes());
    header[5..].copy_from_slice(&nonce);
    Ok(Draft {
        key,
        id,
        kind,
        nonce,
        start,
        header,
    })
}

/// Appends the header of a new sealed item to `out`. The caller appends the
/// plaintext and calls [`finish`].
pub(crate) fn begin<'k, N: NonceSource + ?Sized>(
    keys: &'k KeyRing,
    nonces: &N,
    kind: Kind,
    out: &mut Vec<u8>,
) -> Result<Draft<'k>, SealError> {
    let draft = draft(keys, nonces, kind, out.len())?;
    out.extend_from_slice(&draft.header);
    Ok(draft)
}

/// Starts a new sealed item that is to take up a buffer by itself, and
/// writes nothing yet. The caller writes the plaintext into an empty buffer
/// and calls [`finish_in_front`], which puts the header in front of it.
pub(crate) fn begin_in_front<'k, N: NonceSource + ?Sized>(
    keys: &'k KeyRing,
    nonces: &N,
    kind: Kind,
) -> Result<Draft<'k>, SealError> {
    draft(keys, nonces, kind, 0)
}

/// Puts the draft's header in front of everything in `out`, which is the
/// plaintext, then seals the plaintext where it lies and appends the tag.
/// On an error from the cipher `out` is emptied, so no plaintext is left in
/// it.
pub(crate) fn finish_in_front(draft: Draft<'_>, out: &mut Vec<u8>) -> Result<(), SealError> {
    debug_assert_eq!(draft.start, 0);
    let len = out.len();
    out.reserve(HEADER_LEN + TAG_LEN);
    out.extend_from_slice(&draft.header);
    out.copy_within(..len, HEADER_LEN);
    out[..HEADER_LEN].copy_from_slice(&draft.header);
    finish(draft, out)
}

/// Seals everything in `out` after the draft's header, where it lies, and
/// appends the tag. On an error from the cipher `out` is cut back to where
/// the draft began, so no plaintext is left in it.
///
/// The header must be in `out` where the draft began, as every caller puts
/// it just before: no application's encoder runs between the two, for each
/// writes into a buffer that holds nothing of the header.
pub(crate) fn finish(draft: Draft<'_>, out: &mut Vec<u8>) -> Result<(), SealError> {
    let body = draft.start + HEADER_LEN;
    debug_assert!(
        out.get(draft.start..body) == Some(&draft.header[..]),
        "the header of a sealed item is not where it was put"
    );
    let nonce = aead::Nonce::assume_unique_for_key(draft.nonce);
    match draft
        .key
        .seal_in_place_separate_tag(nonce, aad(draft.kind, draft.id), &mut out[body..])
    {
        Ok(tag) => {
            out.extend_from_slice(tag.as_ref());
            Ok(())
        }
        Err(_) => {
            out.truncate(draft.start);
            Err(SealError::TooLong)
        }
    }
}

/// Drops a draft: cuts `out` back to where the draft began.
pub(crate) fn abandon(draft: Draft<'_>, out: &mut Vec<u8>) {
    out.truncate(draft.start);
}

/// Seals `plain` as an item of `kind` under the ring's current key and
/// appends the sealed form to `out`. On an error nothing is appended.
pub fn seal<N: NonceSource + ?Sized>(
    keys: &KeyRing,
    nonces: &N,
    kind: Kind,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealError> {
    let draft = begin(keys, nonces, kind, out)?;
    out.extend_from_slice(plain);
    finish(draft, out)
}

/// Opens bytes that were sealed as an item of `kind` and returns the
/// plaintext.
///
/// Fails, and never panics, if the bytes are too short, name a version or a
/// key this ring does not know, or are not exactly what that key sealed as
/// this kind. The tag is compared in constant time. The only memory taken is
/// for the plaintext, which is 33 bytes shorter than the input.
pub fn open(keys: &KeyRing, kind: Kind, sealed: &[u8]) -> Result<Vec<u8>, OpenError> {
    let (version, id, nonce, rest) = match sealed {
        [version, i0, i1, i2, i3, rest @ ..] if rest.len() >= NONCE_LEN + TAG_LEN => {
            let (nonce, rest) = rest.split_at(NONCE_LEN);
            let id = u32::from_be_bytes([*i0, *i1, *i2, *i3]);
            (*version, id, nonce, rest)
        }
        _ => return Err(OpenError::TooShort),
    };
    if version != VERSION {
        return Err(OpenError::Version(version));
    }
    let key = keys.get(id).ok_or(OpenError::UnknownKey(id))?;
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce =
        aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| OpenError::Authentication)?;
    let tag = aead::Tag::try_from(tag).map_err(|_| OpenError::Authentication)?;
    let mut plain = ciphertext.to_vec();
    key.open_in_place_separate_tag(nonce, aad(kind, id), tag, &mut plain, 0..)
        .map_err(|_| OpenError::Authentication)?;
    Ok(plain)
}

/// The id of the key that sealed these bytes, read from the header without
/// opening anything. `None` if the bytes are too short to be a sealed item
/// or have another version.
///
/// It tells which key an item needs, for example when checking whether an
/// old key is still in use before removing it. The id is not authenticated
/// until the item is opened.
pub fn key_id(sealed: &[u8]) -> Option<u32> {
    match sealed {
        [VERSION, i0, i1, i2, i3, ..] if sealed.len() >= OVERHEAD => {
            Some(u32::from_be_bytes([*i0, *i1, *i2, *i3]))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Algorithm;
    use crate::nonce::CounterNonces;

    const KEY: [u8; 32] = [0x42; 32];

    fn ring(algorithm: Algorithm) -> KeyRing {
        KeyRing::new(0x0A0B_0C0D, algorithm, &KEY).unwrap()
    }

    fn nonces() -> CounterNonces {
        CounterNonces::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
    }

    /// A source with nothing to give.
    struct Spent;

    impl NonceSource for Spent {
        fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
            None
        }
    }

    #[test]
    fn the_sizes_are_what_the_documentation_says() {
        assert_eq!(HEADER_LEN, 17);
        assert_eq!(TAG_LEN, 16);
        assert_eq!(OVERHEAD, 33);
        assert_eq!(TAG_LEN, aead::MAX_TAG_LEN);
        assert_eq!(NONCE_LEN, aead::NONCE_LEN);
        assert_eq!(Kind::Fact as u8, 1);
        assert_eq!(Kind::Reply as u8, 2);
        assert_eq!(Kind::Snapshot as u8, 3);
    }

    #[test]
    fn the_layout_is_exactly_as_documented() {
        for (algorithm, ring_algorithm) in [
            (Algorithm::Aes256Gcm, &aead::AES_256_GCM),
            (Algorithm::ChaCha20Poly1305, &aead::CHACHA20_POLY1305),
        ] {
            let plain = b"the plaintext";
            let mut sealed = Vec::new();
            seal(&ring(algorithm), &nonces(), Kind::Reply, plain, &mut sealed).unwrap();

            assert_eq!(sealed.len(), plain.len() + 33);
            assert_eq!(sealed[0], 0x01);
            assert_eq!(&sealed[1..5], &[0x0A, 0x0B, 0x0C, 0x0D]);
            assert_eq!(&sealed[5..17], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

            // The same cipher, key, nonce and additional data, used
            // directly, give the same ciphertext and tag.
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(ring_algorithm, &KEY).unwrap());
            let mut expected = plain.to_vec();
            let tag = key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
                    aead::Aad::from([0x01, 0x02, 0x0A, 0x0B, 0x0C, 0x0D]),
                    &mut expected,
                )
                .unwrap();
            assert_eq!(&sealed[17..17 + plain.len()], &expected[..]);
            assert_eq!(&sealed[17 + plain.len()..], tag.as_ref());
            assert_ne!(&expected[..], &plain[..]);
        }
    }

    #[test]
    fn sealing_appends_and_leaves_what_was_there() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"already here".to_vec();
        seal(&ring, &nonces(), Kind::Fact, b"one", &mut out).unwrap();
        assert_eq!(&out[..12], b"already here");
        assert_eq!(out.len(), 12 + 3 + OVERHEAD);
        assert_eq!(open(&ring, Kind::Fact, &out[12..]).unwrap(), b"one");
    }

    #[test]
    fn a_failed_seal_appends_nothing() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"already here".to_vec();
        assert_eq!(
            seal(&ring, &Spent, Kind::Fact, b"one", &mut out),
            Err(SealError::NoNonce)
        );
        assert_eq!(out, b"already here");
    }

    /// No caller disturbs the header between putting it in the buffer and
    /// sealing, so `finish` has no error for it; a build with debug
    /// assertions stops at once if one ever did.
    #[cfg(debug_assertions)]
    #[test]
    fn a_draft_whose_header_was_disturbed_is_not_sealed() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let ring = ring(Algorithm::Aes256Gcm);
        let source = nonces();
        fn sealed(out: &mut Vec<u8>, draft: Draft<'_>) -> bool {
            catch_unwind(AssertUnwindSafe(|| finish(draft, out))).is_ok()
        }

        // The buffer was cleared and written from the start.
        let mut out = Vec::new();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out.clear();
        out.extend_from_slice(b"plaintext that is longer than a header");
        assert!(!sealed(&mut out, draft), "a cleared buffer was sealed");

        // The buffer was cut short.
        let mut out = b"prefix".to_vec();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out.truncate(8);
        assert!(!sealed(&mut out, draft), "a buffer cut short was sealed");

        // One header byte was overwritten.
        let mut out = Vec::new();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out[9] ^= 1;
        out.extend_from_slice(b"plaintext");
        assert!(!sealed(&mut out, draft), "a changed header was sealed");
    }

    #[test]
    fn an_abandoned_draft_leaves_no_trace() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"prefix".to_vec();
        let draft = begin(&ring, &nonces(), Kind::Snapshot, &mut out).unwrap();
        out.extend_from_slice(b"half a snapshot");
        abandon(draft, &mut out);
        assert_eq!(out, b"prefix");
    }

    #[test]
    fn the_key_id_can_be_read_without_opening() {
        let mut sealed = Vec::new();
        seal(
            &ring(Algorithm::ChaCha20Poly1305),
            &nonces(),
            Kind::Fact,
            b"",
            &mut sealed,
        )
        .unwrap();
        assert_eq!(sealed.len(), OVERHEAD);
        assert_eq!(key_id(&sealed), Some(0x0A0B_0C0D));
        assert_eq!(key_id(&sealed[..OVERHEAD - 1]), None);
        assert_eq!(key_id(&[]), None);
        sealed[0] = 2;
        assert_eq!(key_id(&sealed), None);
    }

    #[test]
    fn errors_say_what_went_wrong() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut sealed = Vec::new();
        seal(&ring, &nonces(), Kind::Fact, b"plain", &mut sealed).unwrap();

        assert_eq!(open(&ring, Kind::Fact, &[]), Err(OpenError::TooShort));
        assert_eq!(
            open(&ring, Kind::Fact, &sealed[..OVERHEAD - 1]),
            Err(OpenError::TooShort)
        );
        let mut other_version = sealed.clone();
        other_version[0] = 9;
        assert_eq!(
            open(&ring, Kind::Fact, &other_version),
            Err(OpenError::Version(9))
        );
        let mut other_key = sealed.clone();
        other_key[4] ^= 1;
        assert_eq!(
            open(&ring, Kind::Fact, &other_key),
            Err(OpenError::UnknownKey(0x0A0B_0C0C))
        );
        assert_eq!(
            open(&ring, Kind::Reply, &sealed),
            Err(OpenError::Authentication)
        );
        let error: CodecError = OpenError::UnknownKey(7).into();
        assert_eq!(error.0, "sealed with key 7, which is not held");
    }
}
