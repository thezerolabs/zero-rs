//! The token: what it carries and exactly how it is written.
//!
//! A token is self-contained. It names who the bearer is, optionally which
//! tenant they belong to, and until when the token is good, and it carries a
//! signature that only a holder of the signing secret can produce. Checking
//! one needs the key set and the current time, nothing else.
//!
//! It may also carry, and by default [`TokenAuth`](crate::TokenAuth) wants
//! it to carry, a [`TokenId`] by which it can be revoked on its own, the
//! time it was issued, by which its lifetime can be capped, and an audience:
//! the name of the listener it is meant for.
//!
//! # Format (version 1)
//!
//! A token is the text
//!
//! ```text
//! base64url( body || tag )
//! ```
//!
//! where `base64url` is base64 with the URL-safe alphabet (`A-Z a-z 0-9 - _`)
//! and no padding (RFC 4648, section 5), `||` joins bytes, and `tag` is the
//! 32 bytes of `HMAC-SHA-256(secret, body)`. The body is binary:
//!
//! ```text
//! bytes  field
//! 1      version: 0x01
//! 4      key id, big-endian
//! 1      flags: bit 0 = a tenant follows the principal
//!               bit 1 = a not-before time follows the expiry
//!               bit 2 = an issue time follows
//!               bit 3 = a token id follows
//!               bit 4 = an audience follows the tenant
//!               bits 5 to 7 are zero
//! 8      expiry, big-endian nanoseconds since the Unix epoch
//! 8      not-before, same form                  (only if flag bit 1)
//! 8      issued at, same form                   (only if flag bit 2)
//! 16     token id                               (only if flag bit 3)
//! 1      length P of the principal, 1 to 255
//! P      the principal
//! 1      length T of the tenant, 1 to 255       (only if flag bit 0)
//! T      the tenant                             (only if flag bit 0)
//! 1      length A of the audience, 1 to 255     (only if flag bit 4)
//! A      the audience                           (only if flag bit 4)
//! ```
//!
//! Nothing may follow the last field. A token is therefore 64 to 1,128
//! characters long ([`MIN_TOKEN_LEN`], [`MAX_TOKEN_LEN`]).
//!
//! The token is valid at wall-clock time `t` when `not-before <= t < expiry`.
//! A token with no not-before time is valid from the start of time.
//!
//! Bits 2 to 4 were added after zero-rs 0.2, whose tokens never set them. A
//! token without the claims they announce is written exactly as 0.2 wrote
//! it, and reads as it did. A verifier of 0.2 refuses a token that sets one
//! of them as not well formed.
//!
//! # One text per token
//!
//! Each set of claims has exactly one body and each byte string exactly one
//! text: the decoder refuses padding, characters outside the alphabet and
//! unused bits that are not zero, and the parser refuses unknown flags, zero
//! lengths and trailing bytes. Changing, adding or removing any character of
//! a token changes the bytes the signature covers, or the signature, or makes
//! the text undecodable; in each case verification fails.
//!
//! # What verification does, in order
//!
//! 1. Refuses a text shorter than [`MIN_TOKEN_LEN`] or longer than
//!    [`MAX_TOKEN_LEN`], before anything is decoded.
//! 2. Decodes it into a fixed buffer on the stack.
//! 3. Reads the version and the key id and looks the key up.
//! 4. Checks the signature in constant time.
//! 5. Only then parses the claims and compares the times.
//!
//! So nothing in an unsigned token is acted on beyond its version and key
//! id, and "expired" is only ever said about a token that was really issued.
//!
//! [`verify`] checks the signature and the two times, exactly. The audience,
//! the revoked ids, the cap on a lifetime and the leeway for clocks are the
//! rules of a listener, and [`TokenAuth`](crate::TokenAuth) applies them.

use std::fmt;

use aws_lc_rs::hmac;
use zr_base::{Entropy, EntropyError};
use zr_core::Timestamp;

use crate::b64;
use crate::keys::Keys;

/// The version byte of the format described in the [module documentation](self).
pub const VERSION: u8 = 1;

/// The longest principal a token carries, in bytes.
pub const MAX_PRINCIPAL_LEN: usize = 255;

/// The longest tenant a token carries, in bytes.
pub const MAX_TENANT_LEN: usize = 255;

/// The longest audience a token carries, in bytes.
pub const MAX_AUDIENCE_LEN: usize = 255;

/// The length of a token id, in bytes.
pub const TOKEN_ID_LEN: usize = 16;

/// The length of the signature, in bytes.
pub const TAG_LEN: usize = 32;

const FLAG_TENANT: u8 = 1;
const FLAG_NOT_BEFORE: u8 = 2;
const FLAG_ISSUED_AT: u8 = 4;
const FLAG_ID: u8 = 8;
const FLAG_AUDIENCE: u8 = 16;
const FLAGS: u8 = FLAG_TENANT | FLAG_NOT_BEFORE | FLAG_ISSUED_AT | FLAG_ID | FLAG_AUDIENCE;

/// Version, key id, flags, expiry, principal length and a one-byte principal.
const MIN_BODY_LEN: usize = 1 + 4 + 1 + 8 + 1 + 1;

/// Every field present and as long as it may be.
const MAX_BODY_LEN: usize = 1
    + 4
    + 1
    + 8
    + 8
    + 8
    + TOKEN_ID_LEN
    + 1
    + MAX_PRINCIPAL_LEN
    + 1
    + MAX_TENANT_LEN
    + 1
    + MAX_AUDIENCE_LEN;

/// The longest token, decoded: its body and its tag.
pub(crate) const MAX_RAW_LEN: usize = MAX_BODY_LEN + TAG_LEN;

/// The shortest text that can be a token.
pub const MIN_TOKEN_LEN: usize = b64::encoded_len(MIN_BODY_LEN + TAG_LEN);

/// The longest text that can be a token.
pub const MAX_TOKEN_LEN: usize = b64::encoded_len(MAX_RAW_LEN);

/// Why a set of claims could not be built.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClaimsError {
    /// The principal is empty or longer than [`MAX_PRINCIPAL_LEN`].
    Principal,
    /// The tenant is empty or longer than [`MAX_TENANT_LEN`].
    Tenant,
    /// The audience is empty or longer than [`MAX_AUDIENCE_LEN`].
    Audience,
}

impl fmt::Display for ClaimsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClaimsError::Principal => {
                write!(f, "a principal must be 1 to {MAX_PRINCIPAL_LEN} bytes long")
            }
            ClaimsError::Tenant => {
                write!(f, "a tenant must be 1 to {MAX_TENANT_LEN} bytes long")
            }
            ClaimsError::Audience => {
                write!(f, "an audience must be 1 to {MAX_AUDIENCE_LEN} bytes long")
            }
        }
    }
}

impl std::error::Error for ClaimsError {}

/// The id of one token, by which it can be revoked before it expires.
///
/// Sixteen bytes, chosen by whoever issues the token and never given to two
/// tokens: draw them from the operating system's random number generator,
/// as for a version 4 UUID. An id is not secret; it is written in the token
/// in the clear.
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenId([u8; TOKEN_ID_LEN]);

impl TokenId {
    /// The id made of these bytes.
    pub const fn new(bytes: [u8; TOKEN_ID_LEN]) -> TokenId {
        TokenId(bytes)
    }

    /// Draws a fresh 128-bit random token identifier from `entropy`.
    ///
    /// Production callers pass [`zr_base::OsEntropy`]; deterministic
    /// simulations pass [`zr_base::SimRng`].
    pub fn generate(entropy: &dyn Entropy) -> Result<TokenId, EntropyError> {
        let mut bytes = [0u8; TOKEN_ID_LEN];
        entropy.fill_bytes(&mut bytes)?;
        Ok(TokenId(bytes))
    }

    /// The bytes of the id.
    pub const fn as_bytes(&self) -> &[u8; TOKEN_ID_LEN] {
        &self.0
    }
}

impl fmt::Display for TokenId {
    /// The bytes in lower-case hexadecimal, 32 digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenId({self})")
    }
}

/// What a token says about its bearer.
///
/// Claims can only be built within the format's limits, so issuing a token
/// for them cannot fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    principal: Vec<u8>,
    tenant: Option<Vec<u8>>,
    expires: Timestamp,
    not_before: Option<Timestamp>,
    issued_at: Option<Timestamp>,
    id: Option<TokenId>,
    audience: Option<Vec<u8>>,
}

impl Claims {
    /// Claims for `principal`, good until `expires` (exclusive), with no
    /// tenant and no not-before time.
    ///
    /// The principal must be 1 to [`MAX_PRINCIPAL_LEN`] bytes. It cannot be
    /// empty because an empty principal is how a message with no identity is
    /// told apart from one with an identity.
    pub fn new(principal: impl Into<Vec<u8>>, expires: Timestamp) -> Result<Claims, ClaimsError> {
        let principal = principal.into();
        if principal.is_empty() || principal.len() > MAX_PRINCIPAL_LEN {
            return Err(ClaimsError::Principal);
        }
        Ok(Claims {
            principal,
            tenant: None,
            expires,
            not_before: None,
            issued_at: None,
            id: None,
            audience: None,
        })
    }

    /// Names the tenant the bearer belongs to. It must be 1 to
    /// [`MAX_TENANT_LEN`] bytes.
    pub fn with_tenant(mut self, tenant: impl Into<Vec<u8>>) -> Result<Claims, ClaimsError> {
        let tenant = tenant.into();
        if tenant.is_empty() || tenant.len() > MAX_TENANT_LEN {
            return Err(ClaimsError::Tenant);
        }
        self.tenant = Some(tenant);
        Ok(self)
    }

    /// Sets the time before which the token is not yet valid (inclusive).
    pub fn with_not_before(mut self, not_before: Timestamp) -> Claims {
        self.not_before = Some(not_before);
        self
    }

    /// Sets the time the token is issued at. A cap on lifetimes
    /// ([`TokenAuth::max_lifetime`](crate::TokenAuth::max_lifetime)) is
    /// measured from it.
    pub fn with_issued_at(mut self, issued_at: Timestamp) -> Claims {
        self.issued_at = Some(issued_at);
        self
    }

    /// Gives the token an id, by which it can be revoked on its own
    /// ([`TokenAuth::revoke`](crate::TokenAuth::revoke)).
    pub fn with_id(mut self, id: TokenId) -> Claims {
        self.id = Some(id);
        self
    }

    /// Names the listener the token is meant for: it is refused by every
    /// listener that is not given this name
    /// ([`TokenAuth::audience`](crate::TokenAuth::audience)). It must be 1
    /// to [`MAX_AUDIENCE_LEN`] bytes.
    pub fn with_audience(mut self, audience: impl Into<Vec<u8>>) -> Result<Claims, ClaimsError> {
        let audience = audience.into();
        if audience.is_empty() || audience.len() > MAX_AUDIENCE_LEN {
            return Err(ClaimsError::Audience);
        }
        self.audience = Some(audience);
        Ok(self)
    }

    /// Who the bearer is. Never empty.
    pub fn principal(&self) -> &[u8] {
        &self.principal
    }

    /// The tenant the bearer belongs to, if the token names one.
    pub fn tenant(&self) -> Option<&[u8]> {
        self.tenant.as_deref()
    }

    /// The first moment at which the token is no longer valid.
    pub fn expires(&self) -> Timestamp {
        self.expires
    }

    /// The first moment at which the token is valid, if it has one.
    pub fn not_before(&self) -> Option<Timestamp> {
        self.not_before
    }

    /// The time the token was issued at, if it says.
    pub fn issued_at(&self) -> Option<Timestamp> {
        self.issued_at
    }

    /// The token's id, if it has one.
    pub fn id(&self) -> Option<TokenId> {
        self.id
    }

    /// The listener the token is meant for, if it names one.
    pub fn audience(&self) -> Option<&[u8]> {
        self.audience.as_deref()
    }

    /// Appends the body for these claims, signed by key `id`.
    fn write_body(&self, id: u32, out: &mut Vec<u8>) {
        let mut flags = 0;
        if self.tenant.is_some() {
            flags |= FLAG_TENANT;
        }
        if self.not_before.is_some() {
            flags |= FLAG_NOT_BEFORE;
        }
        if self.issued_at.is_some() {
            flags |= FLAG_ISSUED_AT;
        }
        if self.id.is_some() {
            flags |= FLAG_ID;
        }
        if self.audience.is_some() {
            flags |= FLAG_AUDIENCE;
        }
        out.push(VERSION);
        out.extend_from_slice(&id.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(&self.expires.0.to_be_bytes());
        if let Some(not_before) = self.not_before {
            out.extend_from_slice(&not_before.0.to_be_bytes());
        }
        if let Some(issued_at) = self.issued_at {
            out.extend_from_slice(&issued_at.0.to_be_bytes());
        }
        if let Some(id) = self.id {
            out.extend_from_slice(id.as_bytes());
        }
        for text in [
            Some(&self.principal),
            self.tenant.as_ref(),
            self.audience.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            out.push(text.len() as u8);
            out.extend_from_slice(text);
        }
    }
}

/// The claims of a token whose signature has been checked, read in place
/// from its decoded bytes: what the check judges without copying anything.
#[derive(Clone, Copy, Debug)]
pub(crate) struct View<'a> {
    pub(crate) principal: &'a [u8],
    pub(crate) tenant: Option<&'a [u8]>,
    pub(crate) audience: Option<&'a [u8]>,
    pub(crate) id: Option<TokenId>,
    pub(crate) expires: Timestamp,
    pub(crate) not_before: Option<Timestamp>,
    pub(crate) issued_at: Option<Timestamp>,
    /// The id of the key it was signed with.
    pub(crate) key: u32,
}

impl<'a> View<'a> {
    /// Parses a body whose signature has been checked. `None` if it is not
    /// exactly one well-formed body.
    fn parse(body: &'a [u8]) -> Option<View<'a>> {
        let mut rest = body;
        let version = take(&mut rest, 1)?[0];
        if version != VERSION {
            return None;
        }
        let key = u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?);
        let flags = take(&mut rest, 1)?[0];
        if flags & !FLAGS != 0 {
            return None;
        }
        let expires = Timestamp(take_u64(&mut rest)?);
        let not_before = take_time(&mut rest, flags & FLAG_NOT_BEFORE != 0)?;
        let issued_at = take_time(&mut rest, flags & FLAG_ISSUED_AT != 0)?;
        let id = if flags & FLAG_ID != 0 {
            Some(TokenId(take(&mut rest, TOKEN_ID_LEN)?.try_into().ok()?))
        } else {
            None
        };
        let principal = take_text(&mut rest)?;
        let tenant = take_optional_text(&mut rest, flags & FLAG_TENANT != 0)?;
        let audience = take_optional_text(&mut rest, flags & FLAG_AUDIENCE != 0)?;
        if !rest.is_empty() {
            return None;
        }
        Some(View {
            principal,
            tenant,
            audience,
            id,
            expires,
            not_before,
            issued_at,
            key,
        })
    }

    /// Whether the token is good at `wall`, give or take `leeway`
    /// nanoseconds: refused as expired from `expires + leeway` on, as not
    /// valid yet before `not_before - leeway`, and as issued later than now
    /// when its issue time is past `wall + leeway`. The sums do not wrap.
    pub(crate) fn check_times(&self, wall: Timestamp, leeway: u64) -> Result<(), TokenError> {
        if wall.0 >= self.expires.0.saturating_add(leeway) {
            return Err(TokenError::Expired);
        }
        if self
            .not_before
            .is_some_and(|not_before| wall.0.saturating_add(leeway) < not_before.0)
        {
            return Err(TokenError::NotYetValid);
        }
        if self
            .issued_at
            .is_some_and(|issued| wall.0.saturating_add(leeway) < issued.0)
        {
            return Err(TokenError::IssuedLater);
        }
        Ok(())
    }

    /// The claims, copied out.
    fn to_claims(self) -> Claims {
        Claims {
            principal: self.principal.to_vec(),
            tenant: self.tenant.map(<[u8]>::to_vec),
            expires: self.expires,
            not_before: self.not_before,
            issued_at: self.issued_at,
            id: self.id,
            audience: self.audience.map(<[u8]>::to_vec),
        }
    }
}

/// Takes `n` bytes off the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if rest.len() < n {
        return None;
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Some(head)
}

/// Takes a big-endian `u64` off the front of `rest`.
fn take_u64(rest: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take(rest, 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

/// Takes a time off the front of `rest` if `present`. The outer `None` says
/// the body ended too soon.
fn take_time(rest: &mut &[u8], present: bool) -> Option<Option<Timestamp>> {
    if !present {
        return Some(None);
    }
    Some(Some(Timestamp(take_u64(rest)?)))
}

/// Takes a one-byte length and that many bytes off the front of `rest`. A
/// zero length is not allowed.
fn take_text<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = take(rest, 1)?[0] as usize;
    if len == 0 {
        return None;
    }
    take(rest, len)
}

/// [`take_text`] if `present`. The outer `None` says the body is not well
/// formed.
fn take_optional_text<'a>(rest: &mut &'a [u8], present: bool) -> Option<Option<&'a [u8]>> {
    if !present {
        return Some(None);
    }
    Some(Some(take_text(rest)?))
}

/// Why a token was not accepted.
///
/// The variants are for the server's own logs and metrics. What a client is
/// told should say less; see [`TokenAuth`](crate::TokenAuth).
///
/// [`verify`] gives the first six. The last four are the rules of a
/// listener, which [`TokenAuth`](crate::TokenAuth) applies to a genuine
/// token.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    /// The text is not a token: wrong length, not canonical base64url, an
    /// unknown version, or a body that does not parse.
    Malformed,
    /// The token names a key id that is not in the key set.
    UnknownKey,
    /// The signature does not match the body under the key the token names.
    BadSignature,
    /// The token was genuine and its expiry time has passed.
    Expired,
    /// The token is genuine and its not-before time has not come yet.
    NotYetValid,
    /// The token is genuine and says it was issued later than now, by
    /// more than the leeway.
    IssuedLater,
    /// The token is genuine and names an audience that is not the name of
    /// the listener it came to, or the listener has no name.
    WrongAudience,
    /// The token is genuine and its id has been revoked.
    Revoked,
    /// The token is genuine and lives longer than the cap allows: from its
    /// issue time to its expiry, or from now to its expiry.
    TooLongLived,
    /// The token is genuine and lacks a claim the check requires: an id, an
    /// issue time, or an audience on a listener that has a name.
    MissingClaims,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TokenError::Malformed => "not a well-formed token",
            TokenError::UnknownKey => "the token names an unknown key",
            TokenError::BadSignature => "the token's signature does not match",
            TokenError::Expired => "the token has expired",
            TokenError::NotYetValid => "the token is not valid yet",
            TokenError::IssuedLater => "the token says it was issued later than now",
            TokenError::WrongAudience => "the token is meant for another listener",
            TokenError::Revoked => "the token's id is revoked",
            TokenError::TooLongLived => "the token lives longer than the cap allows",
            TokenError::MissingClaims => "the token lacks a claim the check requires",
        })
    }
}

impl std::error::Error for TokenError {}

/// Issues a token for `claims`, signed with the current key of `keys`.
pub fn issue(keys: &Keys, claims: &Claims) -> String {
    let (id, key) = keys.current_key();
    let mut body = Vec::with_capacity(MAX_RAW_LEN);
    claims.write_body(id, &mut body);
    sign(key, body)
}

/// Signs a body and returns the token text.
fn sign(key: &hmac::Key, mut body: Vec<u8>) -> String {
    let tag = hmac::sign(key, &body);
    body.extend_from_slice(tag.as_ref());
    let mut text = String::new();
    b64::encode(&body, &mut text);
    text
}

/// Checks a token against `keys` at wall-clock time `wall` and returns its
/// claims.
///
/// The token is accepted if it is well formed, names a key in `keys`, carries
/// that key's signature, and `wall` is at or after its not-before time and
/// before its expiry. The signature is compared in constant time.
///
/// Any input is safe: the text is length-checked before it is decoded, it is
/// decoded on the stack, and nothing here panics.
///
/// The claims beside the principal are read and returned, not judged: an
/// audience, a revoked id or a long lifetime does not stop a token here.
/// [`TokenAuth`](crate::TokenAuth) judges them.
pub fn verify(keys: &Keys, token: &[u8], wall: Timestamp) -> Result<Claims, TokenError> {
    let mut raw = [0u8; MAX_RAW_LEN];
    let view = open(keys, token, &mut raw)?;
    view.check_times(wall, 0)?;
    Ok(view.to_claims())
}

/// Decodes a token into `raw`, checks its signature and reads its claims in
/// place. The times are not looked at.
pub(crate) fn open<'a>(
    keys: &Keys,
    token: &[u8],
    raw: &'a mut [u8; MAX_RAW_LEN],
) -> Result<View<'a>, TokenError> {
    if token.len() < MIN_TOKEN_LEN || token.len() > MAX_TOKEN_LEN {
        return Err(TokenError::Malformed);
    }
    #[cfg(test)]
    work::decoded();
    let len = b64::decode(token, raw).ok_or(TokenError::Malformed)?;
    if len < MIN_BODY_LEN + TAG_LEN {
        return Err(TokenError::Malformed);
    }
    let raw: &'a [u8] = &raw[..len];
    let (body, tag) = raw.split_at(len - TAG_LEN);
    if body[0] != VERSION {
        return Err(TokenError::Malformed);
    }
    let id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
    let key = keys.get(id).ok_or(TokenError::UnknownKey)?;
    #[cfg(test)]
    work::signed();
    hmac::verify(key, body, tag).map_err(|_| TokenError::BadSignature)?;
    View::parse(body).ok_or(TokenError::Malformed)
}

/// What checking tokens has cost the thread of the test that asks, so that
/// a test can tell a token that was turned away unread from one that was
/// decoded and had its signature computed. Compiled into the crate's own
/// tests only.
#[cfg(test)]
pub(crate) mod work {
    use std::cell::Cell;

    thread_local! {
        static DECODES: Cell<u64> = const { Cell::new(0) };
        static SIGNATURES: Cell<u64> = const { Cell::new(0) };
    }

    /// A token's text is about to be decoded.
    pub(crate) fn decoded() {
        DECODES.with(|count| count.set(count.get() + 1));
    }

    /// A token's signature is about to be computed.
    pub(crate) fn signed() {
        SIGNATURES.with(|count| count.set(count.get() + 1));
    }

    /// How many tokens this thread has decoded, and how many signatures it
    /// has computed to check one.
    pub(crate) fn done() -> (u64, u64) {
        (DECODES.with(Cell::get), SIGNATURES.with(Cell::get))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [0x5A; 32];
    const NOW: Timestamp = Timestamp(1_000);
    const LATER: Timestamp = Timestamp(2_000);

    fn keys() -> Keys {
        Keys::new(1, &SECRET).unwrap()
    }

    /// A token whose body is `body` exactly, with a valid signature.
    fn signed(body: &[u8]) -> String {
        let keys = keys();
        sign(keys.current_key().1, body.to_vec())
    }

    /// The body `issue` would write for `claims` under key 1.
    fn body_of(claims: &Claims) -> Vec<u8> {
        let mut body = Vec::new();
        claims.write_body(1, &mut body);
        body
    }

    fn full() -> Claims {
        Claims::new("alice", LATER)
            .unwrap()
            .with_tenant("acme")
            .unwrap()
            .with_not_before(Timestamp(500))
    }

    #[test]
    fn limits_are_what_the_documentation_says() {
        assert_eq!(MIN_BODY_LEN, 16);
        assert_eq!(MAX_BODY_LEN, 814);
        assert_eq!(MIN_TOKEN_LEN, 64);
        assert_eq!(MAX_TOKEN_LEN, 1_128);
    }

    #[test]
    fn the_new_claims_are_laid_out_as_documented() {
        let claims = full()
            .with_issued_at(Timestamp(400))
            .with_id(TokenId::new([0xEE; TOKEN_ID_LEN]))
            .with_audience("orders")
            .unwrap();
        let body = body_of(&claims);
        let mut want = vec![0x01, 0, 0, 0, 1, 0x1F];
        want.extend_from_slice(&2_000u64.to_be_bytes());
        want.extend_from_slice(&500u64.to_be_bytes());
        want.extend_from_slice(&400u64.to_be_bytes());
        want.extend_from_slice(&[0xEE; TOKEN_ID_LEN]);
        want.push(5);
        want.extend_from_slice(b"alice");
        want.push(4);
        want.extend_from_slice(b"acme");
        want.push(6);
        want.extend_from_slice(b"orders");
        assert_eq!(body, want);

        // Each new claim alone sets its own bit and nothing else.
        let plain = || Claims::new("bob", Timestamp(9)).unwrap();
        for (claims, bit, field) in [
            (
                plain().with_issued_at(Timestamp(3)),
                FLAG_ISSUED_AT,
                3u64.to_be_bytes().to_vec(),
            ),
            (
                plain().with_id(TokenId::new([7; TOKEN_ID_LEN])),
                FLAG_ID,
                vec![7; TOKEN_ID_LEN],
            ),
        ] {
            let mut want = vec![0x01, 0, 0, 0, 1, bit];
            want.extend_from_slice(&9u64.to_be_bytes());
            want.extend_from_slice(&field);
            want.push(3);
            want.extend_from_slice(b"bob");
            assert_eq!(body_of(&claims), want);
        }
        let mut want = vec![0x01, 0, 0, 0, 1, FLAG_AUDIENCE];
        want.extend_from_slice(&9u64.to_be_bytes());
        want.push(3);
        want.extend_from_slice(b"bob");
        want.push(1);
        want.push(b'x');
        assert_eq!(body_of(&plain().with_audience("x").unwrap()), want);
    }

    #[test]
    fn a_token_id_shows_as_hexadecimal() {
        let mut bytes = [0u8; TOKEN_ID_LEN];
        bytes[0] = 0xAB;
        bytes[15] = 0x01;
        let id = TokenId::new(bytes);
        assert_eq!(id.to_string(), "ab000000000000000000000000000001");
        assert_eq!(
            format!("{id:?}"),
            "TokenId(ab000000000000000000000000000001)"
        );
        assert_eq!(id.as_bytes(), &bytes);
    }

    #[test]
    fn the_times_give_and_take_the_leeway_without_wrapping() {
        let claims = Claims::new("p", Timestamp(1_000))
            .unwrap()
            .with_not_before(Timestamp(500));
        let mut raw = [0u8; MAX_RAW_LEN];
        let token = issue(&keys(), &claims);
        let view = open(&keys(), token.as_bytes(), &mut raw).unwrap();
        assert_eq!(view.check_times(Timestamp(1_009), 10), Ok(()));
        assert_eq!(
            view.check_times(Timestamp(1_010), 10),
            Err(TokenError::Expired)
        );
        assert_eq!(view.check_times(Timestamp(490), 10), Ok(()));
        assert_eq!(
            view.check_times(Timestamp(489), 10),
            Err(TokenError::NotYetValid)
        );
        assert_eq!(
            view.check_times(Timestamp(u64::MAX), u64::MAX),
            Err(TokenError::Expired)
        );
        assert_eq!(view.check_times(Timestamp(0), u64::MAX), Ok(()));
    }

    #[test]
    fn body_layout_is_exactly_as_documented() {
        let body = body_of(&full());
        let mut want = vec![0x01, 0, 0, 0, 1, 0x03];
        want.extend_from_slice(&2_000u64.to_be_bytes());
        want.extend_from_slice(&500u64.to_be_bytes());
        want.push(5);
        want.extend_from_slice(b"alice");
        want.push(4);
        want.extend_from_slice(b"acme");
        assert_eq!(body, want);

        let plain = body_of(&Claims::new("bob", Timestamp(9)).unwrap());
        let mut want = vec![0x01, 0, 0, 0, 1, 0x00];
        want.extend_from_slice(&9u64.to_be_bytes());
        want.push(3);
        want.extend_from_slice(b"bob");
        assert_eq!(plain, want);
    }

    #[test]
    fn the_tag_is_hmac_sha256_of_the_body() {
        let keys = keys();
        let token = issue(&keys, &full());
        let mut raw = [0u8; MAX_RAW_LEN];
        let len = b64::decode(token.as_bytes(), &mut raw).unwrap();
        let (body, tag) = raw[..len].split_at(len - TAG_LEN);
        assert_eq!(body, body_of(&full()));
        let want = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &SECRET), body);
        assert_eq!(tag, want.as_ref());
    }

    #[test]
    fn claims_enforce_their_limits() {
        assert_eq!(Claims::new("", LATER).err(), Some(ClaimsError::Principal));
        assert!(Claims::new(vec![b'p'; MAX_PRINCIPAL_LEN], LATER).is_ok());
        assert_eq!(
            Claims::new(vec![b'p'; MAX_PRINCIPAL_LEN + 1], LATER).err(),
            Some(ClaimsError::Principal)
        );
        let claims = Claims::new("p", LATER).unwrap();
        assert_eq!(
            claims.clone().with_tenant("").err(),
            Some(ClaimsError::Tenant)
        );
        assert!(
            claims
                .clone()
                .with_tenant(vec![b't'; MAX_TENANT_LEN])
                .is_ok()
        );
        assert_eq!(
            claims.with_tenant(vec![b't'; MAX_TENANT_LEN + 1]).err(),
            Some(ClaimsError::Tenant)
        );
    }

    #[test]
    fn the_largest_claims_fill_the_largest_token() {
        let keys = keys();
        let claims = Claims::new(vec![0xFF; MAX_PRINCIPAL_LEN], Timestamp(u64::MAX))
            .unwrap()
            .with_tenant(vec![0x00; MAX_TENANT_LEN])
            .unwrap()
            .with_not_before(Timestamp(0))
            // Issued no later than the time it is verified at.
            .with_issued_at(Timestamp(u64::MAX - 1))
            .with_id(TokenId::new([0xFF; TOKEN_ID_LEN]))
            .with_audience(vec![0x80; MAX_AUDIENCE_LEN])
            .unwrap();
        let token = issue(&keys, &claims);
        assert_eq!(token.len(), MAX_TOKEN_LEN);
        assert_eq!(
            verify(&keys, token.as_bytes(), Timestamp(u64::MAX - 1)),
            Ok(claims)
        );

        let smallest = Claims::new("p", LATER).unwrap();
        let token = issue(&keys, &smallest);
        assert_eq!(token.len(), MIN_TOKEN_LEN);
        assert_eq!(verify(&keys, token.as_bytes(), NOW), Ok(smallest));
    }

    #[test]
    fn a_signed_body_that_is_well_formed_verifies() {
        let token = signed(&body_of(&full()));
        assert_eq!(verify(&keys(), token.as_bytes(), NOW), Ok(full()));
    }

    #[test]
    fn a_signed_body_with_unknown_flags_is_malformed() {
        for bit in 5..8 {
            let mut body = body_of(&full());
            body[5] |= 1 << bit;
            assert_eq!(
                verify(&keys(), signed(&body).as_bytes(), NOW),
                Err(TokenError::Malformed),
                "flag bit {bit} accepted"
            );
        }
    }

    #[test]
    fn a_signed_body_that_sets_a_new_flag_without_its_field_is_malformed() {
        for flag in [FLAG_ISSUED_AT, FLAG_ID, FLAG_AUDIENCE] {
            let mut body = body_of(&full());
            body[5] |= flag;
            assert_eq!(
                verify(&keys(), signed(&body).as_bytes(), NOW),
                Err(TokenError::Malformed),
                "flag {flag} accepted without its field"
            );
        }
        // An audience flag followed by a zero length.
        let mut body = body_of(&full());
        body[5] |= FLAG_AUDIENCE;
        body.push(0);
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );
    }

    #[test]
    fn a_signed_body_with_every_claim_cut_short_is_malformed_at_every_length() {
        let claims = full()
            .with_issued_at(Timestamp(400))
            .with_id(TokenId::new([0xEE; TOKEN_ID_LEN]))
            .with_audience("orders")
            .unwrap();
        let body = body_of(&claims);
        assert_eq!(verify(&keys(), signed(&body).as_bytes(), NOW), Ok(claims));
        for cut in 0..body.len() {
            assert_eq!(
                verify(&keys(), signed(&body[..cut]).as_bytes(), NOW),
                Err(TokenError::Malformed),
                "body cut to {cut} bytes verified"
            );
        }
    }

    #[test]
    fn a_signed_body_with_another_version_is_malformed() {
        for version in [0u8, 2, 0xFF] {
            let mut body = body_of(&full());
            body[0] = version;
            assert_eq!(
                verify(&keys(), signed(&body).as_bytes(), NOW),
                Err(TokenError::Malformed)
            );
        }
    }

    #[test]
    fn a_signed_body_with_trailing_bytes_is_malformed() {
        let mut body = body_of(&full());
        body.push(0);
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );
    }

    #[test]
    fn a_signed_body_with_a_zero_length_is_malformed() {
        // No tenant, no not-before: the principal length is at offset 14.
        let mut body = body_of(&Claims::new("p", LATER).unwrap());
        body[14] = 0;
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );

        // A tenant flag followed by a zero tenant length.
        let mut body = body_of(&Claims::new("pp", LATER).unwrap());
        body[5] = FLAG_TENANT;
        body.push(0);
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );
    }

    #[test]
    fn a_signed_body_cut_short_is_malformed_at_every_length() {
        let body = body_of(&full());
        for cut in 0..body.len() {
            let token = signed(&body[..cut]);
            assert_eq!(
                verify(&keys(), token.as_bytes(), NOW),
                Err(TokenError::Malformed),
                "body cut to {cut} bytes verified"
            );
        }
    }

    #[test]
    fn a_signed_body_whose_lengths_overrun_is_malformed() {
        let mut body = body_of(&Claims::new("alice", LATER).unwrap());
        body[14] = 200;
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );

        let mut body = body_of(&full());
        let tenant_len_at = body.len() - 5;
        body[tenant_len_at] = 99;
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );
    }

    /// Replaces the character before the last with another one from the
    /// alphabet. That character always carries six used bits of the
    /// signature, so the text stays canonical and the signature changes.
    fn spoil_signature(token: String) -> Vec<u8> {
        let mut token = token.into_bytes();
        let at = token.len() - 2;
        token[at] = if token[at] == b'A' { b'B' } else { b'A' };
        token
    }

    #[test]
    fn the_signature_is_checked_before_the_claims_are_read() {
        // A body that would be malformed, with a signature that is wrong:
        // the answer must be about the signature.
        let mut body = body_of(&full());
        body[5] = 0xFF;
        assert_eq!(
            verify(&keys(), signed(&body).as_bytes(), NOW),
            Err(TokenError::Malformed)
        );
        assert_eq!(
            verify(&keys(), &spoil_signature(signed(&body)), NOW),
            Err(TokenError::BadSignature)
        );

        // An expired body with a wrong signature is not called expired.
        let old = body_of(&Claims::new("alice", Timestamp(10)).unwrap());
        assert_eq!(
            verify(&keys(), signed(&old).as_bytes(), NOW),
            Err(TokenError::Expired)
        );
        assert_eq!(
            verify(&keys(), &spoil_signature(signed(&old)), NOW),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn expiry_wins_over_not_before_when_both_fail() {
        let claims = Claims::new("alice", Timestamp(100))
            .unwrap()
            .with_not_before(Timestamp(900));
        let token = issue(&keys(), &claims);
        assert_eq!(
            verify(&keys(), token.as_bytes(), Timestamp(500)),
            Err(TokenError::Expired)
        );
    }
}
