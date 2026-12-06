//! What a received message becomes: the command handed to the gateway.

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, hash64};

/// The name of the command submitted for every message received.
pub const COMMAND_NAME: &str = "smtp.message";

/// The name of the message the gateway's checks are asked to judge for
/// each recipient, where it is named and before any content is taken. It is
/// a query that is judged and never sent on: no application sees it.
pub const ENVELOPE_NAME: &str = "smtp.envelope";

/// The name of the message the gateway's checks are asked to judge for a
/// credential given with AUTH, before the client is told it is taken. It
/// is a query that is judged and never sent on, with nothing in it but the
/// credential.
pub const AUTH_NAME: &str = "smtp.auth";

/// The idempotency key of the command for a message.
///
/// It depends on the content of the message, through its blob, and on the
/// envelope, so the same message sent again to the same recipients gets the
/// same key and is applied once. `from` is the sender's mailbox, empty for
/// the null reverse-path, and `to` holds the recipients' mailboxes in the
/// order they were given. Both are taken as the client wrote them: letter
/// case matters, and so does the order of the recipients.
///
/// The key is made from two calls to `zr_core::hash64` over the same bytes
/// behind two different first bytes: 1 for the high 64 bits and 2 for the
/// low 64 bits. The bytes are the blob's hash, its length as eight
/// big-endian bytes, and then the sender and each recipient in turn, each
/// behind its own length as four big-endian bytes.
pub fn idem_key(blob: &BlobRef, from: &[u8], to: &[Bytes]) -> IdemKey {
    let addresses = to
        .iter()
        .map(|recipient| recipient.len() + 4)
        .sum::<usize>();
    let mut input = Vec::with_capacity(1 + 32 + 8 + 4 + from.len() + addresses);
    input.push(1);
    input.extend_from_slice(&blob.hash);
    input.extend_from_slice(&blob.len.to_be_bytes());
    let mut field = |bytes: &[u8]| {
        // No address is anywhere near four gigabytes long.
        input.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(bytes);
    };
    field(from);
    for recipient in to {
        field(recipient);
    }
    let high = hash64(&input);
    input[0] = 2;
    let low = hash64(&input);
    IdemKey((u128::from(high) << 64) | u128::from(low))
}

/// What the idempotency key of the command for a message is derived from,
/// in [`IdemDomain::Smtp`](zr_core::IdemDomain::Smtp): the blob's hash, its
/// length as eight big-endian bytes, and then the sender and each recipient
/// in turn, each behind its own length as four big-endian bytes.
///
/// It depends on the content of the message, through its blob, and on the
/// envelope, so the same message sent again to the same recipients gets the
/// same key and is applied once. `from` is the sender's mailbox, empty for
/// the null reverse-path, and `to` holds the recipients' mailboxes in the
/// order they were given. Both are taken as the client wrote them: letter
/// case matters, and so does the order of the recipients.
pub fn idem_input(blob: &BlobRef, from: &[u8], to: &[Bytes]) -> Bytes {
    let addresses = to
        .iter()
        .map(|recipient| recipient.len() + 4)
        .sum::<usize>();
    let mut input = Vec::with_capacity(32 + 8 + 4 + from.len() + addresses);
    input.extend_from_slice(&blob.hash);
    input.extend_from_slice(&blob.len.to_be_bytes());
    let mut field = |bytes: &[u8]| {
        // No address is anywhere near four gigabytes long.
        input.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(bytes);
    };
    field(from);
    for recipient in to {
        field(recipient);
    }
    Bytes::from(input)
}

/// The routing key of the command for a message: the first recipient's
/// mailbox in lower case.
pub(crate) fn routing_key(to: &[Bytes]) -> Bytes {
    let first = to
        .first()
        .map(|recipient| &recipient[..])
        .unwrap_or_default();
    Bytes::from(first.to_ascii_lowercase())
}

/// The payload of the command for a message: a JSON object with the
/// envelope, the name the client gave itself, and the blob holding the
/// content.
pub(crate) fn payload(from: &[u8], to: &[Bytes], helo: &[u8], blob: &BlobRef) -> Bytes {
    let mut json = envelope(from, to, helo);
    json.extend_from_slice(b",\"blob\":");
    string(&mut json, blob.hex().as_bytes());
    json.extend_from_slice(b",\"len\":");
    json.extend_from_slice(blob.len.to_string().as_bytes());
    json.push(b'}');
    Bytes::from(json)
}

/// The payload of the message judged for one recipient: the JSON object of
/// [`payload`] with no blob in it, and `to` alone among the recipients.
pub(crate) fn judged(from: &[u8], to: &Bytes, helo: &[u8]) -> Bytes {
    let mut json = envelope(from, std::slice::from_ref(to), helo);
    json.push(b'}');
    Bytes::from(json)
}

/// The start of a JSON object with the envelope and the name the client
/// gave itself, left open for what follows.
fn envelope(from: &[u8], to: &[Bytes], helo: &[u8]) -> Vec<u8> {
    let addresses = to
        .iter()
        .map(|recipient| recipient.len() + 3)
        .sum::<usize>();
    let mut json = Vec::with_capacity(128 + from.len() + addresses + helo.len());
    json.extend_from_slice(b"{\"from\":");
    string(&mut json, from);
    json.extend_from_slice(b",\"to\":[");
    for (i, recipient) in to.iter().enumerate() {
        if i > 0 {
            json.push(b',');
        }
        string(&mut json, recipient);
    }
    json.extend_from_slice(b"],\"helo\":");
    string(&mut json, helo);
    json
}

/// Writes `text` as a JSON string.
///
/// Everything that reaches this from a command line is printable ASCII, of
/// which only the quote and the backslash need escaping. Any other byte is
/// written as a `\u00XX` escape all the same, so the result is valid JSON
/// whatever it is given.
fn string(json: &mut Vec<u8>, text: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    json.push(b'"');
    for &byte in text {
        match byte {
            b'"' => json.extend_from_slice(b"\\\""),
            b'\\' => json.extend_from_slice(b"\\\\"),
            0x20..=0x7e => json.push(byte),
            _ => {
                json.extend_from_slice(b"\\u00");
                json.push(HEX[usize::from(byte >> 4)]);
                json.push(HEX[usize::from(byte & 15)]);
            }
        }
    }
    json.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> BlobRef {
        let mut hash = [0u8; 32];
        for (i, byte) in hash.iter_mut().enumerate() {
            *byte = (i as u8) * 8 + 1;
        }
        BlobRef { hash, len: 1234 }
    }

    fn list(addresses: &[&str]) -> Vec<Bytes> {
        addresses
            .iter()
            .map(|address| Bytes::copy_from_slice(address.as_bytes()))
            .collect()
    }

    #[test]
    fn the_payload_is_the_envelope_and_the_blob() {
        let to = list(&["Jones@Foo.example", "green@foo.example"]);
        let json = payload(b"Smith@bar.example", &to, b"bar.example", &blob());
        let expected = format!(
            "{{\"from\":\"Smith@bar.example\",\
             \"to\":[\"Jones@Foo.example\",\"green@foo.example\"],\
             \"helo\":\"bar.example\",\
             \"blob\":\"{}\",\"len\":1234}}",
            blob().hex()
        );
        assert_eq!(json, expected.as_bytes());
        assert_eq!(blob().hex().len(), 64);
    }

    #[test]
    fn the_null_sender_is_an_empty_string() {
        let json = payload(b"", &list(&["a@b.example"]), b"[192.0.2.1]", &blob());
        let text = std::str::from_utf8(&json).unwrap();
        assert!(
            text.starts_with("{\"from\":\"\",\"to\":[\"a@b.example\"],\"helo\":\"[192.0.2.1]\",")
        );
    }

    #[test]
    fn strings_are_escaped() {
        let to = list(&["\"a \\\" b\\\\\"@c.example"]);
        let json = payload(b"\"x\"@y.example", &to, b"h", &blob());
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["from"], "\"x\"@y.example");
        assert_eq!(value["to"][0], "\"a \\\" b\\\\\"@c.example");
        assert_eq!(value["helo"], "h");
        assert_eq!(value["blob"], blob().hex());
        assert_eq!(value["len"], 1234);
        assert_eq!(value.as_object().unwrap().len(), 5);
    }

    #[test]
    fn any_bytes_give_valid_json() {
        let every: Vec<u8> = (0..=255).collect();
        let to = vec![Bytes::from(every.clone()), Bytes::new()];
        let json = payload(&every, &to, &every, &blob());
        assert!(json.is_ascii());
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let expected: String = every.iter().map(|&b| char::from(b)).collect();
        assert_eq!(value["from"], expected);
        assert_eq!(value["to"][0], expected);
        assert_eq!(value["to"][1], "");
        assert_eq!(value["helo"], expected);
    }

    #[test]
    fn the_routing_key_is_the_first_recipient_in_lower_case() {
        let to = list(&["Jones@Foo.EXAMPLE", "Other@foo.example"]);
        assert_eq!(routing_key(&to), "jones@foo.example");
        assert_eq!(
            routing_key(&list(&["\"A B\"@[IPv6:2001:DB8::1]"])),
            "\"a b\"@[ipv6:2001:db8::1]"
        );
        assert_eq!(routing_key(&[]), "");
    }

    #[test]
    fn the_idempotency_key_is_two_prefixed_hashes() {
        let to = list(&["a@b.example", "c@d.example"]);
        let mut input = vec![1u8];
        input.extend_from_slice(&blob().hash);
        input.extend_from_slice(&1234u64.to_be_bytes());
        input.extend_from_slice(&[0, 0, 0, 13]);
        input.extend_from_slice(b"s@t.example.x");
        input.extend_from_slice(&[0, 0, 0, 11]);
        input.extend_from_slice(b"a@b.example");
        input.extend_from_slice(&[0, 0, 0, 11]);
        input.extend_from_slice(b"c@d.example");
        let high = hash64(&input);
        input[0] = 2;
        let low = hash64(&input);
        assert_eq!(
            idem_key(&blob(), b"s@t.example.x", &to),
            IdemKey((u128::from(high) << 64) | u128::from(low))
        );
    }

    #[test]
    fn the_idempotency_key_follows_the_content_and_the_envelope() {
        let to = list(&["a@b.example", "c@d.example"]);
        let key = idem_key(&blob(), b"s@t.example", &to);
        assert_eq!(key, idem_key(&blob(), b"s@t.example", &to));

        let mut other = blob();
        other.hash[31] ^= 1;
        assert_ne!(key, idem_key(&other, b"s@t.example", &to));
        let mut other = blob();
        other.len += 1;
        assert_ne!(key, idem_key(&other, b"s@t.example", &to));
        assert_ne!(key, idem_key(&blob(), b"S@t.example", &to));
        assert_ne!(key, idem_key(&blob(), b"", &to));
        assert_ne!(key, idem_key(&blob(), b"s@t.example", &to[..1]));
        assert_ne!(
            key,
            idem_key(
                &blob(),
                b"s@t.example",
                &list(&["c@d.example", "a@b.example"])
            )
        );
        assert_ne!(key, idem_key(&blob(), b"s@t.example", &[]));
        // Where one address ends and the next begins is part of the key.
        assert_ne!(
            idem_key(&blob(), b"", &list(&["ab", "c"])),
            idem_key(&blob(), b"", &list(&["a", "bc"]))
        );
        assert_ne!(
            idem_key(&blob(), b"ab", &list(&["c"])),
            idem_key(&blob(), b"a", &list(&["bc"]))
        );
        assert_ne!(
            idem_key(&blob(), b"", &list(&["a"])),
            idem_key(&blob(), b"a", &[])
        );
    }
}
