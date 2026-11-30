//! The client's response in an AUTH exchange (RFC 4954): PLAIN (RFC 4616),
//! OAUTHBEARER (RFC 7628) and XOAUTH2.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;

/// The separator of the parts of an OAUTHBEARER or XOAUTH2 message: `^A`.
const KVSEP: u8 = 0x01;

/// A SASL mechanism this server offers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    /// PLAIN: a user name and a password.
    Plain,
    /// OAUTHBEARER: an OAuth 2.0 bearer token.
    OAuthBearer,
    /// XOAUTH2, the older form of OAUTHBEARER that mail clients still use.
    XOAuth2,
}

impl Mechanism {
    /// The mechanism with this name, in any mix of upper and lower case.
    pub(crate) fn named(name: &[u8]) -> Option<Mechanism> {
        [
            (&b"PLAIN"[..], Mechanism::Plain),
            (b"OAUTHBEARER", Mechanism::OAuthBearer),
            (b"XOAUTH2", Mechanism::XOAuth2),
        ]
        .into_iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known))
        .map(|(_, mechanism)| mechanism)
    }

    /// Whether a response of the wrong form is answered with an error in a
    /// 334, which the client acknowledges before the exchange fails, rather
    /// than failed at once. The bearer mechanisms work so (RFC 7628 section
    /// 3.2.3).
    pub(crate) fn reports_errors(self) -> bool {
        self != Mechanism::Plain
    }
}

/// Why a response was not taken.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthError {
    /// The client gave up, with `*`.
    Cancelled,
    /// The response is not base64.
    NotBase64,
    /// It is base64, of something that is not a message of the mechanism.
    Invalid,
}

/// Reads a response to AUTH and returns the credential in it: the password
/// of PLAIN, the bearer token of the others. `initial` says whether the
/// response came on the AUTH line.
pub(crate) fn credential(
    mechanism: Mechanism,
    response: &[u8],
    initial: bool,
) -> Result<Bytes, AuthError> {
    let message = decode(response, initial)?;
    let found = match mechanism {
        Mechanism::Plain => plain(&message),
        Mechanism::OAuthBearer => oauthbearer(&message),
        Mechanism::XOAuth2 => xoauth2(&message),
    };
    found.ok_or(AuthError::Invalid)
}

/// Decodes a response. `initial` says whether it came on the AUTH line,
/// where `=` stands for an empty one. A response sent after a 334 may be
/// `*` instead, which gives up.
pub(crate) fn decode(response: &[u8], initial: bool) -> Result<Vec<u8>, AuthError> {
    if !initial && response == b"*" {
        return Err(AuthError::Cancelled);
    }
    if initial && response == b"=" {
        return Ok(Vec::new());
    }
    STANDARD.decode(response).map_err(|_| AuthError::NotBase64)
}

/// The password in a PLAIN message: the identity to act as, which may be
/// empty, the user name and the password, with a NUL between each, in
/// UTF-8 (RFC 4616 section 2). The user name and the password may not be
/// empty. The names are not used: the gateway's checks find who the client
/// is from the password.
fn plain(message: &[u8]) -> Option<Bytes> {
    std::str::from_utf8(message).ok()?;
    let mut parts = message.split(|&b| b == 0);
    let (_, user, password) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || user.is_empty() || password.is_empty() {
        return None;
    }
    Some(Bytes::copy_from_slice(password))
}

/// The bearer token in an OAUTHBEARER message (RFC 7628 section 3.1): a
/// GS2 header (RFC 5801 section 4), `^A`, then key-value pairs, each ended
/// by `^A`, and one more `^A`. The header says the client does not bind the
/// channel, `n` or `y`, and may name an identity to act as, which is not
/// used. Of the pairs only `auth` is read; the others are ignored, as the
/// RFC says.
fn oauthbearer(message: &[u8]) -> Option<Bytes> {
    let header = message
        .strip_prefix(b"n,")
        .or_else(|| message.strip_prefix(b"y,"))?;
    let comma = header.iter().position(|&b| b == b',')?;
    let (identity, rest) = (&header[..comma], &header[comma + 1..]);
    if !identity.is_empty() && !identity.strip_prefix(b"a=").is_some_and(is_saslname) {
        return None;
    }
    bearer(rest.strip_prefix(&[KVSEP])?)
}

/// The bearer token in an XOAUTH2 message: `user=`, the user, `^A`, then
/// the pairs as in OAUTHBEARER. The user may not be empty and is not used.
fn xoauth2(message: &[u8]) -> Option<Bytes> {
    let rest = message.strip_prefix(b"user=")?;
    let end = rest.iter().position(|&b| b == KVSEP)?;
    let user = &rest[..end];
    if user.is_empty() || std::str::from_utf8(user).is_err() {
        return None;
    }
    bearer(&rest[end + 1..])
}

/// The token in a list of key-value pairs, each ended by `^A`, with one
/// more `^A` at the end and nothing after it. A key is letters and a value
/// printable ASCII, spaces and line breaks. There must be exactly one
/// `auth` pair, holding a bearer token as an HTTP Authorization header
/// would (RFC 6750 section 2.1).
fn bearer(mut pairs: &[u8]) -> Option<Bytes> {
    let mut token = None;
    loop {
        let end = pairs.iter().position(|&b| b == KVSEP)?;
        let (pair, rest) = (&pairs[..end], &pairs[end + 1..]);
        if pair.is_empty() {
            return if rest.is_empty() { token } else { None };
        }
        let equals = pair.iter().position(|&b| b == b'=')?;
        let (key, value) = (&pair[..equals], &pair[equals + 1..]);
        let value_byte = |&b: &u8| matches!(b, 0x20..=0x7e | b'\t' | b'\r' | b'\n');
        if key.is_empty()
            || !key.iter().all(u8::is_ascii_alphabetic)
            || !value.iter().all(value_byte)
        {
            return None;
        }
        if key == b"auth" {
            if token.is_some() {
                return None;
            }
            token = Some(bearer_token(value)?);
        }
        pairs = rest;
    }
}

/// The token in `Bearer <token>`. The scheme's name may be in any case and
/// is followed by one space or more; the token is a b64token.
fn bearer_token(value: &[u8]) -> Option<Bytes> {
    let scheme = value.get(..6)?;
    if !scheme.eq_ignore_ascii_case(b"Bearer") {
        return None;
    }
    let rest = &value[6..];
    let spaces = rest.iter().take_while(|&&b| b == b' ').count();
    let token = &rest[spaces..];
    (spaces > 0 && is_b64token(token)).then(|| Bytes::copy_from_slice(token))
}

/// Whether `token` is a b64token (RFC 6750 section 2.1): letters, digits
/// and `-._~+/`, at least one, then any number of `=`.
fn is_b64token(token: &[u8]) -> bool {
    let body = token.iter().position(|&b| b == b'=').unwrap_or(token.len());
    let (chars, padding) = token.split_at(body);
    let char_ok = |b: &u8| b.is_ascii_alphanumeric() || b"-._~+/".contains(b);
    !chars.is_empty() && chars.iter().all(char_ok) && padding.iter().all(|&b| b == b'=')
}

/// Whether `name` is a saslname (RFC 5801 section 4): UTF-8, at least one
/// character, no NUL, and `=` only in `=2C` and `=3D`. The comma that ends
/// it is never in it.
fn is_saslname(name: &[u8]) -> bool {
    if name.is_empty() || name.contains(&0) || std::str::from_utf8(name).is_err() {
        return false;
    }
    let mut rest = name;
    while let Some(at) = rest.iter().position(|&b| b == b'=') {
        let escape = rest.get(at + 1..at + 3);
        if escape != Some(b"2C") && escape != Some(b"3D") {
            return false;
        }
        rest = &rest[at + 3..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(message: &[u8]) -> Vec<u8> {
        STANDARD.encode(message).into_bytes()
    }

    /// The password in a response to AUTH PLAIN.
    fn password(response: &[u8], initial: bool) -> Result<Bytes, AuthError> {
        credential(Mechanism::Plain, response, initial)
    }

    /// The token in an OAUTHBEARER message, or in an XOAUTH2 one.
    fn token(mechanism: Mechanism, message: &[u8]) -> Option<Bytes> {
        match credential(mechanism, &encoded(message), true) {
            Ok(token) => Some(token),
            Err(AuthError::Invalid) => None,
            Err(e) => panic!("{message:?}: {e:?}"),
        }
    }

    #[test]
    fn the_password_is_what_follows_the_second_nul() {
        for message in [
            &b"\0me\0token-1"[..],
            b"me\0me\0token-1",
            b"you\0me\0token-1",
        ] {
            let got = password(&encoded(message), true);
            assert_eq!(got, Ok(Bytes::from_static(b"token-1")), "{message:?}");
            assert_eq!(password(&encoded(message), false), got);
        }
        let unicode = "\0j\u{f6}rg\0p\u{e4}ss".as_bytes();
        let got = password(&encoded(unicode), true).unwrap();
        assert_eq!(&got[..], "p\u{e4}ss".as_bytes());
    }

    #[test]
    fn a_response_that_is_not_a_plain_message_is_invalid() {
        for message in [
            &b""[..],
            b"token-1",
            b"\0token-1",
            b"\0\0token-1",
            b"\0me\0",
            b"\0me\0to\0ken",
            b"\0me\0\xff",
        ] {
            assert_eq!(
                password(&encoded(message), true),
                Err(AuthError::Invalid),
                "{message:?}"
            );
        }
        // `=` is an empty response, only on the AUTH line.
        assert_eq!(password(b"=", true), Err(AuthError::Invalid));
        assert_eq!(password(b"=", false), Err(AuthError::NotBase64));
    }

    #[test]
    fn a_response_must_be_base64_with_its_padding() {
        for response in [
            &b"!!!!"[..],
            b"AG1lAHRva2VuAA",
            b"AG1lAHRva2VuAA=",
            b"AG1l AHRva2Vu",
            b"*",
        ] {
            assert_eq!(
                password(response, true),
                Err(AuthError::NotBase64),
                "{response:?}"
            );
        }
        assert_eq!(password(b"AG1lAHRva2VuAA==", true), Err(AuthError::Invalid));
        assert_eq!(
            password(b"AG1lAHRva2Vu", true),
            Ok(Bytes::from_static(b"token"))
        );
    }

    #[test]
    fn a_star_gives_up_only_after_a_334() {
        assert_eq!(password(b"*", false), Err(AuthError::Cancelled));
        assert_eq!(password(b"*", true), Err(AuthError::NotBase64));
    }

    #[test]
    fn mechanisms_are_known_by_name_in_any_case() {
        assert_eq!(Mechanism::named(b"PLAIN"), Some(Mechanism::Plain));
        assert_eq!(Mechanism::named(b"plain"), Some(Mechanism::Plain));
        assert_eq!(
            Mechanism::named(b"OAuthBearer"),
            Some(Mechanism::OAuthBearer)
        );
        assert_eq!(Mechanism::named(b"xoauth2"), Some(Mechanism::XOAuth2));
        for name in [
            &b""[..],
            b"LOGIN",
            b"XOAUTH",
            b"PLAIN2",
            b"OAUTHBEARER-PLUS",
        ] {
            assert_eq!(Mechanism::named(name), None, "{name:?}");
        }
    }

    #[test]
    fn an_oauthbearer_message_gives_its_bearer_token() {
        let rfc = b"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01\
                    auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01";
        let got = token(Mechanism::OAuthBearer, rfc).unwrap();
        assert_eq!(&got[..], b"vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==");
        for message in [
            &b"n,,\x01auth=Bearer abc\x01\x01"[..],
            b"y,,\x01auth=Bearer abc\x01\x01",
            b"n,a=a=2Cb=3Dc,\x01auth=Bearer abc\x01\x01",
            b"n,a=j\xc3\xb6rg,\x01auth=Bearer abc\x01\x01",
            b"n,,\x01auth=bearer abc\x01\x01",
            b"n,,\x01auth=BEARER   abc\x01\x01",
            // Keys other than `auth` are ignored, whatever their value.
            b"n,,\x01Auth=x\x01auth=Bearer abc\x01x=\x01y=a b\tc\r\n\x01\x01",
        ] {
            let got = token(Mechanism::OAuthBearer, message);
            assert_eq!(got.as_deref(), Some(&b"abc"[..]), "{message:?}");
        }
        let got = token(
            Mechanism::OAuthBearer,
            b"n,,\x01auth=Bearer a-._~+/9==\x01\x01",
        );
        assert_eq!(got.as_deref(), Some(&b"a-._~+/9=="[..]));
    }

    #[test]
    fn a_message_that_is_not_oauthbearer_is_invalid() {
        for message in [
            &b""[..],
            // The lone ^A a client sends after an error.
            b"\x01",
            b"n,,\x01\x01",
            b"n,,\x01auth=Bearer abc\x01",
            b"n,,\x01auth=Bearer abc\x01\x01\x01",
            b"n,,\x01auth=Bearer abc\x01\x01x",
            b"n,,auth=Bearer abc\x01\x01",
            b"n,\x01auth=Bearer abc\x01\x01",
            b"n,,\x01auth=Bearer abc\x01auth=Bearer abc\x01\x01",
            // Keys are compared as they are written: this one is not `auth`.
            b"n,,\x01Auth=Bearer abc\x01\x01",
            // Channel binding, and the header of a mechanism that is not
            // standard.
            b"p=tls-unique,,\x01auth=Bearer abc\x01\x01",
            b"F,n,,\x01auth=Bearer abc\x01\x01",
            // An identity that is not `a=` and a saslname.
            b"n,user,\x01auth=Bearer abc\x01\x01",
            b"n,a=,\x01auth=Bearer abc\x01\x01",
            b"n,a=x=2,\x01auth=Bearer abc\x01\x01",
            b"n,a=x=41,\x01auth=Bearer abc\x01\x01",
            b"n,a=\xff,\x01auth=Bearer abc\x01\x01",
            b"n,a=x\0y,\x01auth=Bearer abc\x01\x01",
            // Pairs that are not key=value.
            b"n,,\x01auth\x01\x01",
            b"n,,\x01=x\x01auth=Bearer abc\x01\x01",
            b"n,,\x01a-b=x\x01auth=Bearer abc\x01\x01",
            b"n,,\x01x=\0\x01auth=Bearer abc\x01\x01",
            b"n,,\x01x=\xc3\xb6\x01auth=Bearer abc\x01\x01",
            // An auth value that is not a bearer token.
            b"n,,\x01auth=Basic YTpi\x01\x01",
            b"n,,\x01auth=Bearer\x01\x01",
            b"n,,\x01auth=Bearer \x01\x01",
            b"n,,\x01auth=Bearerabc\x01\x01",
            b"n,,\x01auth=Bearer abc def\x01\x01",
            b"n,,\x01auth=Bearer ab=c\x01\x01",
            b"n,,\x01auth=Bearer ===\x01\x01",
            b"n,,\x01auth=Bearer a\"b\x01\x01",
        ] {
            assert_eq!(token(Mechanism::OAuthBearer, message), None, "{message:?}");
        }
    }

    #[test]
    fn an_xoauth2_message_gives_its_bearer_token() {
        let google = b"user=someuser@example.com\x01\
                       auth=Bearer ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg\x01\x01";
        let got = token(Mechanism::XOAuth2, google).unwrap();
        assert_eq!(&got[..], b"ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg");
        for message in [
            &b""[..],
            b"\x01",
            b"user=\x01auth=Bearer abc\x01\x01",
            b"user=\xff\x01auth=Bearer abc\x01\x01",
            b"user=u\x01\x01",
            b"user=u\x01auth=Bearer abc\x01",
            b"user=u\x01auth=Bearer abc\x01\x01\x01",
            b"user=u\x01auth=Bearer abc",
            b"auth=Bearer abc\x01user=u\x01\x01",
            b"n,,\x01auth=Bearer abc\x01\x01",
            b"user=u\x01auth=Basic YTpi\x01\x01",
        ] {
            assert_eq!(token(Mechanism::XOAuth2, message), None, "{message:?}");
        }
    }

    #[test]
    fn bearer_responses_are_decoded_as_plain_ones_are() {
        for mechanism in [Mechanism::OAuthBearer, Mechanism::XOAuth2] {
            assert_eq!(credential(mechanism, b"=", true), Err(AuthError::Invalid));
            assert_eq!(
                credential(mechanism, b"=", false),
                Err(AuthError::NotBase64)
            );
            assert_eq!(
                credential(mechanism, b"*", false),
                Err(AuthError::Cancelled)
            );
            assert_eq!(
                credential(mechanism, b"AQ", true),
                Err(AuthError::NotBase64)
            );
            assert!(mechanism.reports_errors());
        }
        assert!(!Mechanism::Plain.reports_errors());
    }
}
