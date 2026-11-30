//! The client's response in an AUTH PLAIN exchange (RFC 4954, RFC 4616).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;

/// Why a response was not taken.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthError {
    /// The client gave up, with `*`.
    Cancelled,
    /// The response is not base64.
    NotBase64,
    /// It is base64, of something that is not a PLAIN message.
    Invalid,
}

/// Reads a response to AUTH PLAIN and returns the password in it.
/// `initial` says whether the response came on the AUTH line, where `=`
/// stands for an empty one. A response sent after a 334 may be `*`
/// instead, which gives up.
pub(crate) fn password(response: &[u8], initial: bool) -> Result<Bytes, AuthError> {
    if !initial && response == b"*" {
        return Err(AuthError::Cancelled);
    }
    let message = if initial && response == b"=" {
        Vec::new()
    } else {
        STANDARD
            .decode(response)
            .map_err(|_| AuthError::NotBase64)?
    };
    plain(&message).ok_or(AuthError::Invalid)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(message: &[u8]) -> Vec<u8> {
        STANDARD.encode(message).into_bytes()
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
}
