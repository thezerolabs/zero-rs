//! `fuzz_auth_token`: the signed bearer tokens of [`zr_auth`], checked by
//! [`zr_auth::verify`].
//!
//! Each verification is held to a model of it written here from the format
//! the token module documents, with its own base64url (RFC 4648, section 5)
//! and its own HMAC-SHA-256 (RFC 2104): the two must agree on the error, or
//! on every claim. Verifying allocates for the claims it returns and nothing
//! else, and claims that verify are issued again as the same text, since
//! each set of claims has one.
//!
//! The first byte picks what the rest is:
//!
//! - text, checked as it is;
//! - a body, signed here, with the secret of the key it names or another;
//! - claims, issued by the key set and checked against a token written here
//!   from the format, then checked, and checked again with one character
//!   changed, which must fail.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use zr_auth::{Claims, Keys, TokenError, issue, verify};
use zr_core::Timestamp;

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// What one verification may allocate: the principal and the tenant.
const VERIFY_ALLOCATIONS: Linear = Linear {
    base: 2,
    per_unit: 0,
};

/// The keys tokens are checked with: their ids and secrets.
const KEYS: [(u32, &[u8]); 2] = [(1, &[0x5a; 32]), (7, &[0xa7; 40])];

/// A key id the key set does not hold.
const UNKNOWN: u32 = 9;

/// The format's numbers, as the module documents them.
const VERSION: u8 = 1;
const FLAG_TENANT: u8 = 1;
const FLAG_NOT_BEFORE: u8 = 2;
const TAG_LEN: usize = 32;
const MIN_BODY_LEN: usize = 16;
const MIN_TOKEN_LEN: usize = 64;
const MAX_TOKEN_LEN: usize = 755;

/// The key set, once with each key current.
fn key_sets() -> &'static [Keys; 2] {
    static SETS: OnceLock<[Keys; 2]> = OnceLock::new();
    SETS.get_or_init(|| {
        let mut keys = Keys::new(KEYS[0].0, KEYS[0].1).expect("a secret of 32 bytes");
        keys.add(KEYS[1].0, KEYS[1].1)
            .expect("a secret of 40 bytes");
        let mut other = keys.clone();
        other.set_current(KEYS[1].0).expect("a key of the set");
        [keys, other]
    })
}

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let mode = input.byte() % 3;
    let wall = input.u64();
    match mode {
        0 => {
            check(input.rest(), wall);
        }
        1 => {
            let wrong = input.bool();
            let body = input.rest();
            let named = body
                .get(1..5)
                .map(|id| u32::from_be_bytes([id[0], id[1], id[2], id[3]]));
            let mut at = KEYS
                .iter()
                .position(|&(id, _)| Some(id) == named)
                .unwrap_or(0);
            if wrong {
                at = 1 - at;
            }
            check(&signed(KEYS[at].1, body), wall);
        }
        _ => claims(&mut input, wall),
    }
}

/// Issues a token for claims read from the input, and checks it.
fn claims(input: &mut Input<'_>, wall: u64) {
    let at = input.below(KEYS.len());
    let flags = input.byte();
    let principal = input.piece();
    let expires = input.u64();
    let Ok(mut claims) = Claims::new(principal, Timestamp(expires)) else {
        return;
    };
    let not_before = (flags & FLAG_NOT_BEFORE != 0).then(|| input.u64());
    if let Some(not_before) = not_before {
        claims = claims.with_not_before(Timestamp(not_before));
    }
    let mut tenant = None;
    if flags & FLAG_TENANT != 0 {
        let named = input.piece();
        let Ok(with) = claims.clone().with_tenant(named) else {
            return;
        };
        claims = with;
        tenant = Some(named);
    }
    let token = issue(&key_sets()[at], &claims);
    let mut body = vec![VERSION];
    body.extend_from_slice(&KEYS[at].0.to_be_bytes());
    body.push(flags & (FLAG_TENANT | FLAG_NOT_BEFORE));
    body.extend_from_slice(&expires.to_be_bytes());
    if let Some(not_before) = not_before {
        body.extend_from_slice(&not_before.to_be_bytes());
    }
    body.push(principal.len() as u8);
    body.extend_from_slice(principal);
    if let Some(tenant) = tenant {
        body.push(tenant.len() as u8);
        body.extend_from_slice(tenant);
    }
    assert_eq!(
        token.as_bytes(),
        signed(KEYS[at].1, &body),
        "the token issued for {claims:?} is not the one its format gives"
    );
    check(token.as_bytes(), wall);
    let mut changed = token.into_bytes();
    let place = input.below(changed.len());
    let by = 1 + input.below(63) as u8;
    changed[place] = ALPHABET[usize::from((sextet(changed[place]).unwrap_or(0) + by) % 64)];
    assert!(
        !check(&changed, wall),
        "a token with one character changed verifies: {:?}",
        String::from_utf8_lossy(&changed)
    );
}

/// Checks `token` at `wall` against the model, and says whether it
/// verified.
fn check(token: &[u8], wall: u64) -> bool {
    let keys = &key_sets()[0];
    let (verified, allocations) = counted(|| verify(keys, token, Timestamp(wall)));
    VERIFY_ALLOCATIONS.check("auth verify allocations", allocations, token.len() as u64);
    let shown = String::from_utf8_lossy(token);
    match (&verified, model(token, wall)) {
        (Ok(claims), Ok(read)) => {
            assert_eq!(
                claims.principal(),
                read.principal,
                "the principal of {shown:?}"
            );
            assert_eq!(
                claims.tenant(),
                read.tenant.as_deref(),
                "the tenant of {shown:?}"
            );
            assert_eq!(
                claims.expires(),
                Timestamp(read.expires),
                "the expiry of {shown:?}"
            );
            assert_eq!(
                claims.not_before(),
                read.not_before.map(Timestamp),
                "the not-before time of {shown:?}"
            );
            let at = KEYS
                .iter()
                .position(|&(id, _)| id == read.key)
                .expect("a token verifies only under a key of the set");
            assert_eq!(
                issue(&key_sets()[at], claims).as_bytes(),
                token,
                "the claims of {shown:?} are issued as another text"
            );
        }
        (Err(error), Err(expected)) => {
            assert_eq!(*error, expected, "the error for {shown:?} at {wall}");
        }
        (verified, expected) => panic!(
            "{shown:?} at {wall} verifies as {verified:?}, where the format gives {:?}",
            expected.map(|read| read.principal)
        ),
    }
    verified.is_ok()
}

/// The claims of a token as the model reads them, with the key it names.
#[derive(Debug)]
struct Read {
    key: u32,
    principal: Vec<u8>,
    tenant: Option<Vec<u8>>,
    expires: u64,
    not_before: Option<u64>,
}

/// What verifying `token` at `wall` should give, in the order the token
/// module documents: the length of the text, its base64url, the version and
/// key id, the signature, the body, then the times.
fn model(token: &[u8], wall: u64) -> Result<Read, TokenError> {
    if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token.len()) {
        return Err(TokenError::Malformed);
    }
    let raw = decode(token).ok_or(TokenError::Malformed)?;
    if raw.len() < MIN_BODY_LEN + TAG_LEN {
        return Err(TokenError::Malformed);
    }
    let (body, tag) = raw.split_at(raw.len() - TAG_LEN);
    if body[0] != VERSION {
        return Err(TokenError::Malformed);
    }
    let key = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let (_, secret) = KEYS
        .iter()
        .find(|&&(id, _)| id == key)
        .ok_or(TokenError::UnknownKey)?;
    if hmac(secret, body) != tag {
        return Err(TokenError::BadSignature);
    }
    let read = parse(key, body).ok_or(TokenError::Malformed)?;
    if wall >= read.expires {
        return Err(TokenError::Expired);
    }
    if read.not_before.is_some_and(|not_before| wall < not_before) {
        return Err(TokenError::NotYetValid);
    }
    Ok(read)
}

/// The bytes of a body not yet read.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let taken = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(taken)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    /// A length of 1 to 255 and that many bytes.
    fn text(&mut self) -> Option<Vec<u8>> {
        let len = usize::from(self.take(1)?[0]);
        if len == 0 {
            return None;
        }
        self.take(len).map(<[u8]>::to_vec)
    }
}

/// The claims of a signed body: the fields the format lays out, no flag
/// the format does not name, and nothing after.
fn parse(key: u32, body: &[u8]) -> Option<Read> {
    let flags = body[5];
    if flags & !(FLAG_TENANT | FLAG_NOT_BEFORE) != 0 {
        return None;
    }
    let mut rest = Rest(&body[6..]);
    let expires = rest.u64()?;
    let not_before = if flags & FLAG_NOT_BEFORE != 0 {
        Some(rest.u64()?)
    } else {
        None
    };
    let principal = rest.text()?;
    let tenant = if flags & FLAG_TENANT != 0 {
        Some(rest.text()?)
    } else {
        None
    };
    if !rest.0.is_empty() {
        return None;
    }
    Some(Read {
        key,
        principal,
        tenant,
        expires,
        not_before,
    })
}

/// The alphabet of base64url, RFC 4648, table 2.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn sextet(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|&a| a == c).map(|at| at as u8)
}

/// The base64url text of `bytes`, with no padding.
fn encode(bytes: &[u8]) -> Vec<u8> {
    let mut text = Vec::new();
    for group in bytes.chunks(3) {
        let mut bits = [0u8; 3];
        bits[..group.len()].copy_from_slice(group);
        let n = (u32::from(bits[0]) << 16) | (u32::from(bits[1]) << 8) | u32::from(bits[2]);
        for i in 0..=group.len() {
            text.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    text
}

/// The bytes of a base64url text with no padding, if it is the encoding
/// of some: every character in the alphabet, a length that is not one more
/// than a multiple of four, and the bits a short last group leaves over all
/// zero (RFC 4648, section 3.5).
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut bytes = Vec::new();
    for group in text.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in group.iter().enumerate() {
            n |= u32::from(sextet(c)?) << (18 - 6 * i);
        }
        let whole = group.len() - 1;
        let left_over = n & (0xff_ffff >> (8 * whole));
        if left_over != 0 {
            return None;
        }
        bytes.extend_from_slice(&n.to_be_bytes()[1..1 + whole]);
    }
    Some(bytes)
}

/// HMAC-SHA-256 of `message` under `key`, as RFC 2104 defines it.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |with: u8| block.map(|b| b ^ with);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// The token text for `body`, signed with `secret`.
fn signed(secret: &[u8], body: &[u8]) -> Vec<u8> {
    let mut raw = body.to_vec();
    raw.extend_from_slice(&hmac(secret, body));
    encode(&raw)
}

/// The seeds: tokens of each shape, checked before, within and after their
/// times; signed bodies one detail away from sound; and texts that are not
/// base64url.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let claims = |at: u8, flags: u8, wall: u64| {
        let mut script = Script::new();
        script.byte(2).u64(wall).byte(at).byte(flags);
        script.piece(b"alice").u64(2_000);
        if flags & FLAG_NOT_BEFORE != 0 {
            script.u64(1_000);
        }
        if flags & FLAG_TENANT != 0 {
            script.piece(b"acme");
        }
        // The character changed, and by how much.
        script.byte(40).byte(5);
        script.build()
    };
    for wall in [999, 1_000, 1_999, 2_000] {
        for flags in 0..4 {
            seeds.push(claims(flags % 2, flags, wall));
        }
    }
    let body = |key: u32, flags: u8, rest: &[u8]| {
        let mut body = vec![VERSION];
        body.extend_from_slice(&key.to_be_bytes());
        body.push(flags);
        body.extend_from_slice(&2_000u64.to_be_bytes());
        body.extend_from_slice(rest);
        body
    };
    let bodies = [
        body(1, 0, b"\x05alice"),
        body(7, 3, b"\0\0\0\0\0\0\x03\xe8\x05alice\x04acme"),
        body(1, 4, b"\x05alice"),
        body(1, 0, b"\0\0"),
        body(1, 0, b"\x05alice!"),
        body(1, 1, b"\x05alice"),
        body(UNKNOWN, 0, b"\x05alice"),
        [&[2][..], &body(1, 0, b"\x05alice")[1..]].concat(),
    ];
    for body in &bodies {
        for wrong in [false, true] {
            seeds.push(
                Script::new()
                    .byte(1)
                    .u64(1_500)
                    .byte(u8::from(wrong))
                    .raw(body)
                    .build(),
            );
        }
    }
    let good = signed(KEYS[0].1, &bodies[0]);
    let mut texts = vec![good.clone(), good[..63].to_vec(), vec![b'A'; 756]];
    let mut padded = good.clone();
    padded.push(b'=');
    texts.push(padded);
    let mut plus = good.clone();
    plus[10] = b'+';
    texts.push(plus);
    for text in texts {
        seeds.push(Script::new().byte(0).u64(1_500).raw(&text).build());
    }
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::hex;

    /// The HMAC here is RFC 2104's: the second and sixth cases of RFC 4231.
    #[test]
    fn the_hmac_gives_the_values_of_rfc_4231() {
        assert_eq!(
            hmac(b"Jefe", b"what do ya want for nothing?").to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )
            .to_vec(),
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
    }

    /// Each kind of seed ends as it was written to: the signed bodies one
    /// detail away from sound fail for that detail.
    #[test]
    fn the_seeds_fail_for_their_reasons() {
        fn checked(seed: &[u8]) -> Result<u32, TokenError> {
            let mut input = Input::new(seed);
            input.byte();
            let wall = input.u64();
            input.byte();
            let body = input.rest();
            model(&signed(KEYS[usize::from(body[4] == 7)].1, body), wall).map(|read| read.key)
        }
        let seeds = seeds();
        let bodies = &seeds[16..32];
        assert_eq!(checked(&bodies[0]), Ok(1));
        assert_eq!(checked(&bodies[2]), Ok(7));
        for (at, error) in [
            (4, TokenError::Malformed),
            (6, TokenError::Malformed),
            (8, TokenError::Malformed),
            (10, TokenError::Malformed),
            (12, TokenError::UnknownKey),
            (14, TokenError::Malformed),
        ] {
            assert_eq!(checked(&bodies[at]).map(|_| ()), Err(error), "seed {at}");
        }
    }

    /// The base64url here is RFC 4648's: its test vectors, with the padding
    /// left off, and one text for each string.
    #[test]
    fn base64url_follows_rfc_4648() {
        let vectors: [(&[u8], &[u8]); 8] = [
            (b"", b""),
            (b"f", b"Zg"),
            (b"fo", b"Zm8"),
            (b"foo", b"Zm9v"),
            (b"foob", b"Zm9vYg"),
            (b"fooba", b"Zm9vYmE"),
            (b"foobar", b"Zm9vYmFy"),
            (b"\xfb\xff", b"-_8"),
        ];
        for (bytes, text) in vectors {
            assert_eq!(encode(bytes), text);
            assert_eq!(decode(text).as_deref(), Some(bytes));
        }
        for text in [&b"Z"[..], b"Zh", b"Zm9", b"Zm9v=", b"Zm+v", b"Zm/v"] {
            assert_eq!(decode(text), None, "{:?}", String::from_utf8_lossy(text));
        }
    }

    /// The format's numbers here are the crate's.
    #[test]
    fn the_lengths_are_the_crates() {
        assert_eq!(MIN_TOKEN_LEN, zr_auth::token::MIN_TOKEN_LEN);
        assert_eq!(MAX_TOKEN_LEN, zr_auth::token::MAX_TOKEN_LEN);
        assert_eq!(TAG_LEN, zr_auth::token::TAG_LEN);
        assert_eq!(VERSION, zr_auth::token::VERSION);
    }
}
