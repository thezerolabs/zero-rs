//! Tokens from the outside: issuing, verifying, and everything that must not
//! verify.

use aws_lc_rs::hmac;
use zero_rs_auth::keys::{MAX_KEYS, MIN_SECRET_LEN};
use zero_rs_auth::token::{
    MAX_AUDIENCE_LEN, MAX_PRINCIPAL_LEN, MAX_TENANT_LEN, MAX_TOKEN_LEN, MIN_TOKEN_LEN, TAG_LEN,
    TOKEN_ID_LEN, TokenId,
};
use zero_rs_auth::{Claims, KeyError, Keys, TokenError, issue, verify};
use zr_base::Rng;
use zr_core::Timestamp;

const SECRET_A: [u8; 32] = [0x11; 32];
const SECRET_B: [u8; 32] = [0x22; 32];
const NOW: Timestamp = Timestamp(1_700_000_000_000_000_000);
const HOUR: u64 = 3_600_000_000_000;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding, written again here so the tests do not lean on
/// the code they check.
fn b64(input: &[u8]) -> String {
    let mut bits = 0u32;
    let mut have = 0;
    let mut out = String::new();
    for &byte in input {
        bits = (bits << 8) | byte as u32;
        have += 8;
        while have >= 6 {
            have -= 6;
            out.push(ALPHABET[((bits >> have) & 63) as usize] as char);
        }
    }
    if have > 0 {
        out.push(ALPHABET[((bits << (6 - have)) & 63) as usize] as char);
    }
    out
}

/// The bytes of a base64url text. Lenient: only for texts the tests made.
fn unb64(text: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut have = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c).expect("alphabet") as u32;
        bits = (bits << 6) | v;
        have += 6;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    out
}

fn keys() -> Keys {
    Keys::new(1, &SECRET_A).unwrap()
}

fn later() -> Timestamp {
    Timestamp(NOW.0 + HOUR)
}

fn sample() -> Claims {
    Claims::new("alice@example.com", later())
        .unwrap()
        .with_tenant("acme")
        .unwrap()
        .with_not_before(Timestamp(NOW.0 - HOUR))
}

#[test]
fn round_trip_of_every_shape_of_claims() {
    let keys = keys();
    let plain = Claims::new("alice", later()).unwrap();
    let with_tenant = plain.clone().with_tenant("acme").unwrap();
    let with_not_before = plain.clone().with_not_before(NOW);
    let with_both = with_tenant.clone().with_not_before(Timestamp(0));
    let binary = Claims::new(vec![0x00, 0xFF, 0x1F, 0x80], later())
        .unwrap()
        .with_tenant(vec![0xFE, 0x00])
        .unwrap();
    for claims in [plain, with_tenant, with_not_before, with_both, binary] {
        let token = issue(&keys, &claims);
        assert!(token.len() >= MIN_TOKEN_LEN && token.len() <= MAX_TOKEN_LEN);
        assert!(
            token.bytes().all(|c| ALPHABET.contains(&c)),
            "{token} is not URL-safe"
        );
        let back = verify(&keys, token.as_bytes(), NOW).unwrap();
        assert_eq!(back, claims);
    }
}

#[test]
fn claims_report_what_they_were_given() {
    let claims = sample();
    assert_eq!(claims.principal(), b"alice@example.com");
    assert_eq!(claims.tenant(), Some(&b"acme"[..]));
    assert_eq!(claims.expires(), later());
    assert_eq!(claims.not_before(), Some(Timestamp(NOW.0 - HOUR)));
    let bare = Claims::new("bob", later()).unwrap();
    assert_eq!(bare.tenant(), None);
    assert_eq!(bare.not_before(), None);
}

#[test]
fn issuing_is_deterministic() {
    let keys = keys();
    assert_eq!(issue(&keys, &sample()), issue(&keys, &sample()));
}

#[test]
fn a_token_built_by_hand_from_the_documented_format_verifies() {
    let mut body = vec![0x01];
    body.extend_from_slice(&1u32.to_be_bytes());
    body.push(0b11);
    body.extend_from_slice(&later().0.to_be_bytes());
    body.extend_from_slice(&(NOW.0 - HOUR).to_be_bytes());
    body.push(17);
    body.extend_from_slice(b"alice@example.com");
    body.push(4);
    body.extend_from_slice(b"acme");
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &SECRET_A), &body);
    assert_eq!(tag.as_ref().len(), TAG_LEN);
    body.extend_from_slice(tag.as_ref());
    let by_hand = b64(&body);

    assert_eq!(verify(&keys(), by_hand.as_bytes(), NOW), Ok(sample()));
    assert_eq!(by_hand, issue(&keys(), &sample()));
}

#[test]
fn changing_any_character_fails() {
    let keys = keys();
    let token = issue(&keys, &sample()).into_bytes();
    for at in 0..token.len() {
        for &other in ALPHABET.iter() {
            if other == token[at] {
                continue;
            }
            let mut changed = token.clone();
            changed[at] = other;
            assert!(
                verify(&keys, &changed, NOW).is_err(),
                "character {at} changed to {} still verified",
                other as char
            );
        }
        for other in [b'=', b'.', b' ', b'+', b'/', 0x00, 0x80, 0xFF] {
            let mut changed = token.clone();
            changed[at] = other;
            assert_eq!(
                verify(&keys, &changed, NOW),
                Err(TokenError::Malformed),
                "character {at} changed to byte {other:#x}"
            );
        }
    }
}

/// The byte ranges of each part of the body of `sample()`'s token.
fn parts() -> [(&'static str, std::ops::Range<usize>); 9] {
    [
        ("version", 0..1),
        ("key id", 1..5),
        ("flags", 5..6),
        ("expiry", 6..14),
        ("not-before", 14..22),
        ("principal length", 22..23),
        ("principal", 23..40),
        ("tenant length", 40..41),
        ("tenant", 41..45),
    ]
}

#[test]
fn flipping_any_bit_of_any_part_fails() {
    let keys = keys();
    let raw = unb64(&issue(&keys, &sample()));
    assert_eq!(raw.len(), 45 + TAG_LEN);
    let mut covered = 0;
    for (part, range) in parts() {
        covered += range.len();
        for at in range {
            for bit in 0..8 {
                let mut changed = raw.clone();
                changed[at] ^= 1 << bit;
                let got = verify(&keys, b64(&changed).as_bytes(), NOW);
                let want = match part {
                    "version" => TokenError::Malformed,
                    "key id" => TokenError::UnknownKey,
                    _ => TokenError::BadSignature,
                };
                assert_eq!(got, Err(want), "{part}: byte {at} bit {bit}");
            }
        }
    }
    assert_eq!(covered, 45, "the parts must cover the whole body");
    for at in 45..raw.len() {
        for bit in 0..8 {
            let mut changed = raw.clone();
            changed[at] ^= 1 << bit;
            assert_eq!(
                verify(&keys, b64(&changed).as_bytes(), NOW),
                Err(TokenError::BadSignature),
                "tag: byte {at} bit {bit}"
            );
        }
    }
}

#[test]
fn swapping_parts_between_two_tokens_fails() {
    let keys = keys();
    let a = unb64(&issue(&keys, &sample()));
    let other = Claims::new("bobby@example.com", Timestamp(later().0 + HOUR))
        .unwrap()
        .with_tenant("evil")
        .unwrap()
        .with_not_before(Timestamp(1));
    let b = unb64(&issue(&keys, &other));
    assert_eq!(a.len(), b.len());
    for (part, range) in parts() {
        if a[range.clone()] == b[range.clone()] {
            continue;
        }
        let mut mixed = a.clone();
        mixed[range.clone()].copy_from_slice(&b[range]);
        assert_eq!(
            verify(&keys, b64(&mixed).as_bytes(), NOW),
            Err(TokenError::BadSignature),
            "{part} taken from another token"
        );
    }
    // One token's signature on the other's body.
    let mut mixed = a.clone();
    mixed[45..].copy_from_slice(&b[45..]);
    assert_eq!(
        verify(&keys, b64(&mixed).as_bytes(), NOW),
        Err(TokenError::BadSignature)
    );
}

#[test]
fn a_wrong_secret_under_the_same_id_fails() {
    let token = issue(&keys(), &sample());
    let other = Keys::new(1, &SECRET_B).unwrap();
    assert_eq!(
        verify(&other, token.as_bytes(), NOW),
        Err(TokenError::BadSignature)
    );
}

#[test]
fn an_unknown_key_id_fails() {
    let token = issue(&Keys::new(42, &SECRET_A).unwrap(), &sample());
    // The same secret under another id is still another key.
    assert_eq!(
        verify(&keys(), token.as_bytes(), NOW),
        Err(TokenError::UnknownKey)
    );
}

#[test]
fn a_token_relabelled_with_another_known_key_fails() {
    let mut keys = keys();
    keys.add(2, &SECRET_B).unwrap();
    let mut raw = unb64(&issue(&keys, &sample()));
    raw[1..5].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        verify(&keys, b64(&raw).as_bytes(), NOW),
        Err(TokenError::BadSignature)
    );
}

#[test]
fn expiry_is_checked_against_the_given_time() {
    let keys = keys();
    let expires = Timestamp(5_000);
    let token = issue(&keys, &Claims::new("alice", expires).unwrap());
    let token = token.as_bytes();
    assert!(verify(&keys, token, Timestamp(0)).is_ok());
    assert!(verify(&keys, token, Timestamp(4_999)).is_ok());
    assert_eq!(
        verify(&keys, token, Timestamp(5_000)),
        Err(TokenError::Expired)
    );
    assert_eq!(
        verify(&keys, token, Timestamp(5_001)),
        Err(TokenError::Expired)
    );
    assert_eq!(
        verify(&keys, token, Timestamp(u64::MAX)),
        Err(TokenError::Expired)
    );
}

#[test]
fn not_before_is_checked_against_the_given_time() {
    let keys = keys();
    let claims = Claims::new("alice", Timestamp(5_000))
        .unwrap()
        .with_not_before(Timestamp(1_000));
    let token = issue(&keys, &claims);
    let token = token.as_bytes();
    assert_eq!(
        verify(&keys, token, Timestamp(0)),
        Err(TokenError::NotYetValid)
    );
    assert_eq!(
        verify(&keys, token, Timestamp(999)),
        Err(TokenError::NotYetValid)
    );
    assert!(verify(&keys, token, Timestamp(1_000)).is_ok());
    assert!(verify(&keys, token, Timestamp(4_999)).is_ok());
    assert_eq!(
        verify(&keys, token, Timestamp(5_000)),
        Err(TokenError::Expired)
    );
}

#[test]
fn the_extremes_of_time_are_handled() {
    let keys = keys();
    let never = issue(&keys, &Claims::new("a", Timestamp(u64::MAX)).unwrap());
    assert!(verify(&keys, never.as_bytes(), Timestamp(u64::MAX - 1)).is_ok());
    assert_eq!(
        verify(&keys, never.as_bytes(), Timestamp(u64::MAX)),
        Err(TokenError::Expired)
    );
    let dead = issue(&keys, &Claims::new("a", Timestamp(0)).unwrap());
    assert_eq!(
        verify(&keys, dead.as_bytes(), Timestamp(0)),
        Err(TokenError::Expired)
    );
    let far = Claims::new("a", Timestamp(u64::MAX))
        .unwrap()
        .with_not_before(Timestamp(u64::MAX));
    assert_eq!(
        verify(
            &keys,
            issue(&keys, &far).as_bytes(),
            Timestamp(u64::MAX - 1)
        ),
        Err(TokenError::NotYetValid)
    );
}

#[test]
fn rotation_keeps_old_tokens_valid_until_the_old_key_is_removed() {
    let mut keys = keys();
    let old = issue(&keys, &sample());

    // Step one: the new key is known but not yet used.
    keys.add(2, &SECRET_B).unwrap();
    assert_eq!(keys.current(), 1);
    assert_eq!(issue(&keys, &sample()), old);

    // Step two: the new key signs.
    keys.set_current(2).unwrap();
    let new = issue(&keys, &sample());
    assert_ne!(new, old);
    assert_eq!(&unb64(&new)[1..5], &2u32.to_be_bytes());
    assert_eq!(verify(&keys, old.as_bytes(), NOW), Ok(sample()));
    assert_eq!(verify(&keys, new.as_bytes(), NOW), Ok(sample()));

    // A verifier that has not learnt the new key yet refuses the new token.
    assert_eq!(
        verify(&Keys::new(1, &SECRET_A).unwrap(), new.as_bytes(), NOW),
        Err(TokenError::UnknownKey)
    );

    // Step three: the old key is retired.
    assert_eq!(keys.remove(2), Err(KeyError::Current(2)));
    keys.remove(1).unwrap();
    assert_eq!(
        verify(&keys, old.as_bytes(), NOW),
        Err(TokenError::UnknownKey)
    );
    assert_eq!(verify(&keys, new.as_bytes(), NOW), Ok(sample()));
}

#[test]
fn rotate_adds_and_switches_in_one_step() {
    let mut keys = keys();
    let old = issue(&keys, &sample());
    keys.rotate(7, &SECRET_B).unwrap();
    assert_eq!(keys.current(), 7);
    let new = issue(&keys, &sample());
    assert!(verify(&keys, old.as_bytes(), NOW).is_ok());
    assert!(verify(&keys, new.as_bytes(), NOW).is_ok());
    assert_eq!(keys.len(), 2);
}

#[test]
fn every_key_in_a_full_set_verifies() {
    let mut keys = Keys::new(0, &[0u8; MIN_SECRET_LEN]).unwrap();
    let mut tokens = vec![issue(&keys, &sample())];
    for id in 1..MAX_KEYS as u32 {
        keys.rotate(id, &[id as u8; MIN_SECRET_LEN]).unwrap();
        tokens.push(issue(&keys, &sample()));
    }
    for token in &tokens {
        assert_eq!(verify(&keys, token.as_bytes(), NOW), Ok(sample()));
    }
}

#[test]
fn every_truncation_fails() {
    let keys = keys();
    for claims in [sample(), Claims::new("p", later()).unwrap()] {
        let token = issue(&keys, &claims).into_bytes();
        for cut in 0..token.len() {
            assert!(
                verify(&keys, &token[..cut], NOW).is_err(),
                "the first {cut} characters verified"
            );
            assert!(
                verify(&keys, &token[token.len() - cut..], NOW).is_err(),
                "the last {cut} characters verified"
            );
        }
        for cut in 1..token.len() {
            let mut gap = token[..cut].to_vec();
            gap.extend_from_slice(&token[cut + 1..]);
            assert!(
                verify(&keys, &gap, NOW).is_err(),
                "verified without character {cut}"
            );
        }
    }
}

#[test]
fn anything_added_fails() {
    let keys = keys();
    let token = issue(&keys, &sample()).into_bytes();
    for &extra in ALPHABET.iter().chain(b"= .\n\0".iter()) {
        let mut longer = token.clone();
        longer.push(extra);
        assert!(verify(&keys, &longer, NOW).is_err());
        let mut longer = vec![extra];
        longer.extend_from_slice(&token);
        assert!(verify(&keys, &longer, NOW).is_err());
    }
    let mut doubled = token.clone();
    doubled.extend_from_slice(&token);
    assert!(verify(&keys, &doubled, NOW).is_err());
}

#[test]
fn length_limits_are_enforced_before_decoding() {
    let keys = keys();
    assert_eq!(verify(&keys, b"", NOW), Err(TokenError::Malformed));
    assert_eq!(
        verify(&keys, &[b'A'; MIN_TOKEN_LEN - 1], NOW),
        Err(TokenError::Malformed)
    );
    assert_eq!(
        verify(&keys, &vec![b'A'; MAX_TOKEN_LEN + 1], NOW),
        Err(TokenError::Malformed)
    );
    assert_eq!(
        verify(&keys, &vec![b'A'; 16 * 1024 * 1024], NOW),
        Err(TokenError::Malformed)
    );
    // A text of valid characters and valid length is still not a token:
    // all-zero bytes carry version 0.
    assert_eq!(
        verify(&keys, &[b'A'; MIN_TOKEN_LEN], NOW),
        Err(TokenError::Malformed)
    );
}

#[test]
fn claims_at_the_size_limits_round_trip() {
    let keys = keys();
    let claims = Claims::new(vec![b'p'; MAX_PRINCIPAL_LEN], later())
        .unwrap()
        .with_tenant(vec![b't'; MAX_TENANT_LEN])
        .unwrap()
        .with_not_before(NOW)
        .with_issued_at(NOW)
        .with_id(TokenId::new([b'i'; TOKEN_ID_LEN]))
        .with_audience(vec![b'a'; MAX_AUDIENCE_LEN])
        .unwrap();
    let token = issue(&keys, &claims);
    assert_eq!(token.len(), MAX_TOKEN_LEN);
    assert_eq!(verify(&keys, token.as_bytes(), NOW), Ok(claims));
}

#[test]
fn random_bytes_never_verify_and_never_panic() {
    let keys = keys();
    let mut rng = Rng::new(0x5EED_0001);
    for _ in 0..20_000 {
        let len = rng.below(MAX_TOKEN_LEN as u64 + 64) as usize;
        let mut garbage = vec![0u8; len];
        rng.fill(&mut garbage);
        assert!(verify(&keys, &garbage, NOW).is_err());
    }
}

#[test]
fn random_text_in_the_alphabet_never_verifies() {
    let keys = keys();
    let mut rng = Rng::new(0x5EED_0002);
    for _ in 0..20_000 {
        let len = rng.range(MIN_TOKEN_LEN as u64 - 4, MAX_TOKEN_LEN as u64 + 4) as usize;
        let text: Vec<u8> = (0..len).map(|_| ALPHABET[rng.below(64) as usize]).collect();
        assert!(verify(&keys, &text, NOW).is_err());
    }
}

#[test]
fn random_bodies_with_the_right_version_and_key_never_verify() {
    // Garbage that gets as far as the signature check.
    let keys = keys();
    let mut rng = Rng::new(0x5EED_0003);
    for _ in 0..20_000 {
        let len = rng.range(48, 566) as usize;
        let mut raw = vec![0u8; len];
        rng.fill(&mut raw);
        raw[0] = 1;
        raw[1..5].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            verify(&keys, b64(&raw).as_bytes(), NOW),
            Err(TokenError::BadSignature)
        );
    }
}

#[test]
fn random_damage_to_a_valid_token_never_verifies() {
    let keys = keys();
    let token = issue(&keys, &sample()).into_bytes();
    let mut rng = Rng::new(0x5EED_0004);
    for _ in 0..20_000 {
        let mut damaged = token.clone();
        for _ in 0..rng.range(1, 4) {
            let at = rng.below(damaged.len() as u64) as usize;
            match rng.below(3) {
                0 => damaged[at] = rng.next_u64() as u8,
                1 => {
                    damaged.remove(at);
                }
                _ => damaged.insert(at, ALPHABET[rng.below(64) as usize]),
            }
            if damaged.is_empty() {
                break;
            }
        }
        if damaged == token {
            continue;
        }
        assert!(verify(&keys, &damaged, NOW).is_err());
    }
}
