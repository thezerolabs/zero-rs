//! The authentication check: a token in, a principal out.

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Message, Verdict};

use crate::keys::Keys;
use crate::token::{self, TokenError};

/// What a client is told when it presented no credential.
const DETAIL_MISSING: &str = "credential required";
/// What a client is told when its credential was genuine and has expired.
const DETAIL_EXPIRED: &str = "expired credential";
/// What a client is told about every other failure.
const DETAIL_INVALID: &str = "invalid credential";

/// The authorization scheme a credential may be prefixed with.
const SCHEME: &[u8] = b"bearer ";

/// Authenticates messages by the bearer token in their credential. Belongs
/// in [`Slot::Authenticate`](zr_gateway::Slot::Authenticate).
///
/// For each message:
///
/// * A valid token sets `principal` to the token's principal and, when the
///   token names a tenant, sets `tenant` to it. A token that names no tenant
///   leaves `tenant` as it was.
/// * A credential that is not a valid token is refused with
///   [`RefusalCode::Unauthorized`]. The detail says "expired credential" for
///   a genuine token past its expiry and "invalid credential" for everything
///   else, including a token that is not valid yet, so a client learns
///   nothing about why a forged or damaged token failed.
/// * An empty credential is refused with the detail "credential required",
///   unless anonymous messages are allowed. Then it passes, and `principal`
///   is cleared so that an anonymous message always has an empty principal.
///
/// The credential may be the token alone or the token after the word
/// `Bearer` and one space, in any letter case, which is how an HTTP
/// `Authorization` header carries it.
///
/// The time a token is checked against is [`CheckCtx::wall`]; this check
/// never reads a clock. It keeps no state between messages, so every edge
/// core can have its own clone.
#[derive(Clone, Debug)]
pub struct TokenAuth {
    keys: Keys,
    anonymous: bool,
}

impl TokenAuth {
    /// A check that requires a valid token on every message.
    pub fn new(keys: Keys) -> TokenAuth {
        TokenAuth {
            keys,
            anonymous: false,
        }
    }

    /// Sets whether a message with an empty credential passes, with an empty
    /// principal. A credential that is present but not valid is refused
    /// either way.
    pub fn allow_anonymous(mut self, allow: bool) -> TokenAuth {
        self.anonymous = allow;
        self
    }

    /// The keys tokens are verified against.
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// The keys, to rotate them.
    pub fn keys_mut(&mut self) -> &mut Keys {
        &mut self.keys
    }
}

/// The token inside a credential: the credential without a leading
/// `Bearer ` if it has one.
fn bare(credential: &[u8]) -> &[u8] {
    match credential.split_at_checked(SCHEME.len()) {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case(SCHEME) => token,
        _ => credential,
    }
}

fn refuse(detail: &str) -> Verdict {
    Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, detail))
}

impl Check for TokenAuth {
    fn name(&self) -> &'static str {
        "token-auth"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        if message.credential.is_empty() {
            if !self.anonymous {
                return refuse(DETAIL_MISSING);
            }
            message.principal.clear();
            return Verdict::Pass;
        }
        match token::verify(&self.keys, bare(&message.credential), ctx.wall) {
            Ok(claims) => {
                let (principal, tenant) = claims.into_identity();
                message.principal = principal.into();
                if let Some(tenant) = tenant {
                    message.tenant = tenant.into();
                }
                Verdict::Pass
            }
            Err(TokenError::Expired) => refuse(DETAIL_EXPIRED),
            Err(_) => refuse(DETAIL_INVALID),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scheme_is_optional_and_case_blind() {
        assert_eq!(bare(b"abc"), b"abc");
        assert_eq!(bare(b"Bearer abc"), b"abc");
        assert_eq!(bare(b"bearer abc"), b"abc");
        assert_eq!(bare(b"BEARER abc"), b"abc");
        assert_eq!(bare(b"Bearer "), b"");
        assert_eq!(bare(b"Bearer"), b"Bearer");
        assert_eq!(bare(b"Bearerabc"), b"Bearerabc");
        assert_eq!(bare(b"Basic abc"), b"Basic abc");
        assert_eq!(bare(b""), b"");
        // Only one space belongs to the scheme.
        assert_eq!(bare(b"Bearer  abc"), b" abc");
    }
}
