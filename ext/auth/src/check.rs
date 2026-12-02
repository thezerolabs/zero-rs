//! The authentication check: a token in, a principal out.

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Message, Verdict};

use crate::failures::{DEFAULT_FAILURE_LIMIT, DEFAULT_MAX_SOURCES, FailureLimit, Failures, Source};
use crate::keys::Keys;
use crate::token::{self, TokenError};

/// What a client is told when it presented no credential.
const DETAIL_MISSING: &str = "credential required";
/// What a client is told when its credential was genuine and has expired.
const DETAIL_EXPIRED: &str = "expired credential";
/// What a client is told about every other failure.
const DETAIL_INVALID: &str = "invalid credential";
/// What a client is told when its credential was not read, because too many
/// credentials from its host have failed.
const DETAIL_TOO_MANY: &str = "too many failed credentials";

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
/// * A credential from a host whose credentials have failed too often is
///   refused with [`RefusalCode::RateLimited`] before it is read. See
///   "Failed credentials" below.
///
/// The credential may be the token alone or the token after the word
/// `Bearer` and one space, in any letter case, which is how an HTTP
/// `Authorization` header carries it.
///
/// The time a token is checked against is [`CheckCtx::wall`]; this check
/// never reads a clock. All it keeps from one message to the next is the
/// count of failed credentials, so every edge core can have its own clone.
///
/// # Failed credentials
///
/// Telling that a token is forged costs a decode and an HMAC, so a host
/// could keep a core busy with tokens that fail. Every credential this check
/// refuses is therefore counted against the host it came from: all of the
/// peer's IPv4 address, or the first 64 bits of its IPv6 address, as
/// [`ConnInfo::peer`](zr_gateway::ConnInfo::peer) gives it. A host may have
/// [`FailureLimit::burst`] credentials fail at once and
/// [`FailureLimit::per_second`] a second from then on; that is 100 and 10
/// ([`DEFAULT_FAILURE_LIMIT`]) unless [`TokenAuth::failure_limit`] says
/// otherwise. The time is [`CheckCtx::now`].
///
/// A host past its limit has its next credential refused with
/// [`RefusalCode::RateLimited`] and the detail "too many failed
/// credentials", before the token is decoded and before any signature is
/// computed. `retry_after_ms` says when a credential will be read again.
/// A credential turned away like this is not counted, so sending more of
/// them does not put that moment off.
///
/// A good credential from a host that is being turned away is turned away
/// with the rest, because telling it from a bad one is the very work being
/// refused. Hosts behind one address share its count, so one of them can
/// hold the others up, but only for as long as it goes on failing: with the
/// limit as it comes, a credential is read again a tenth of a second after
/// the last failure, and a good one passes and takes nothing from the count.
/// A message with no credential is neither counted nor turned away.
///
/// Counts are kept for at most [`TokenAuth::source_limit`] hosts, which is
/// [`DEFAULT_MAX_SOURCES`] unless [`TokenAuth::max_sources`] says otherwise,
/// in a table made once, when the first credential fails. Only a host that
/// has failed has a place in it. When the table is full, a host that fails
/// for the first time takes the place of one that has all its failures
/// back. If none has, the failure goes uncounted and the host's credentials
/// go on being read: a full table never turns away a host it holds no count
/// for.
///
/// Each clone counts on its own, so a host is allowed the limit on every
/// edge core its connections land on. Connections made in memory all come
/// from one address and share one count.
///
/// # Expiry
///
/// Saying "expired credential" gives nothing away. The expiry is written in
/// the token in the clear, so whoever holds a token can read it. The
/// signature is checked first, so the detail is never given for a token that
/// was not issued, and it tells a client that a new token will do.
///
/// # Services
///
/// A token names no service: it is good wherever its key verifies tokens.
/// Give each service its own secrets, and a token issued for one is refused
/// by the others. A field naming the service would do less. With HMAC, a
/// service that verifies tokens can also make them, so services that share
/// a secret could each make tokens for the other, whatever the field said.
///
/// # Revoking tokens
///
/// A token is good until it expires. A key removed from [`Keys`] no longer
/// verifies any token it signed. To refuse a single token or principal
/// before then, add a check of your own to
/// [`Slot::Authenticate`](zr_gateway::Slot::Authenticate) after this one.
/// Checks in one slot run in the order they were added, so it sees the
/// principal and tenant this check set, and the credential itself. Like
/// every check, it must decide from memory and never wait.
///
/// ```
/// use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
/// use zr_core::{Refusal, RefusalCode, Timestamp};
/// use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Slot, Verdict};
///
/// /// Refuses the principals on a list.
/// struct Revoked(Vec<&'static str>);
///
/// impl Check for Revoked {
///     fn name(&self) -> &'static str {
///         "revoked"
///     }
///
///     fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
///         if self.0.iter().any(|p| p.as_bytes() == &message.principal[..]) {
///             let refusal = Refusal::new(RefusalCode::Unauthorized, "revoked credential");
///             return Verdict::Refuse(refusal);
///         }
///         Verdict::Pass
///     }
/// }
///
/// let keys = Keys::new(1, &[7u8; 32]).unwrap();
/// let mut checks = Checks::new()
///     .with(Slot::Authenticate, Box::new(TokenAuth::new(keys.clone())))
///     .with(Slot::Authenticate, Box::new(Revoked(vec!["mallory"])));
/// let conn = ConnInfo::memory(1);
/// let ctx = CheckCtx { conn: &conn, now: 0, wall: Timestamp(1_000) };
/// let mut send = |name: &str| {
///     let token = issue(&keys, &Claims::new(name, Timestamp(2_000)).unwrap());
///     let mut message = Message::query(1, "q", "key", "").with_credential(token);
///     checks.run(&mut message, &ctx)
/// };
/// assert_eq!(send("alice"), Verdict::Pass);
/// assert!(matches!(send("mallory"), Verdict::Refuse(_)));
/// ```
#[derive(Clone, Debug)]
pub struct TokenAuth {
    keys: Keys,
    anonymous: bool,
    failures: Failures,
}

impl TokenAuth {
    /// A check that requires a valid token on every message, and holds
    /// [`DEFAULT_FAILURE_LIMIT`] against each of up to
    /// [`DEFAULT_MAX_SOURCES`] hosts.
    pub fn new(keys: Keys) -> TokenAuth {
        TokenAuth {
            keys,
            anonymous: false,
            failures: Failures::new(Some(DEFAULT_FAILURE_LIMIT), DEFAULT_MAX_SOURCES),
        }
    }

    /// Sets whether a message with an empty credential passes, with an empty
    /// principal. A credential that is present but not valid is refused
    /// either way.
    pub fn allow_anonymous(mut self, allow: bool) -> TokenAuth {
        self.anonymous = allow;
        self
    }

    /// Sets how many failed credentials one host may present. With `None`
    /// they are not counted and every credential is read. The counts made
    /// so far are forgotten.
    ///
    /// A limit with a rate of zero never gives a failure back: a host whose
    /// credentials have failed `burst` times is turned away from then on.
    /// Such a host also keeps its place in the table for good, so once
    /// [`TokenAuth::source_limit`] hosts have failed, no further host is
    /// counted.
    pub fn failure_limit(mut self, limit: Option<FailureLimit>) -> TokenAuth {
        self.failures = Failures::new(limit, self.failures.max());
        self
    }

    /// Sets how many hosts failed credentials are counted for, from 1 to
    /// [`MAX_SOURCES`](crate::MAX_SOURCES); a number outside that range is
    /// brought into it. A host takes 44 bytes, all set aside when the first
    /// credential fails. The counts made so far are forgotten.
    pub fn max_sources(mut self, max: usize) -> TokenAuth {
        self.failures = Failures::new(self.failures.limit(), max);
        self
    }

    /// The number of hosts a count of failed credentials is kept for right
    /// now.
    pub fn sources(&self) -> usize {
        self.failures.len()
    }

    /// The most hosts a count of failed credentials is kept for.
    pub fn source_limit(&self) -> usize {
        self.failures.max()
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
        // The count is looked at before the token is, so that a host past
        // its limit costs a lookup and nothing else (DX11501).
        let source = Source::of(ctx.conn.peer.ip());
        if let Some(retry_after_ms) = self.failures.turned_away(source, ctx.now) {
            let mut refusal = Refusal::new(RefusalCode::RateLimited, DETAIL_TOO_MANY);
            refusal.retry_after_ms = retry_after_ms;
            return Verdict::Refuse(refusal);
        }
        let error = match token::verify(&self.keys, bare(&message.credential), ctx.wall) {
            Ok(claims) => {
                let (principal, tenant) = claims.into_identity();
                message.principal = principal.into();
                if let Some(tenant) = tenant {
                    message.tenant = tenant.into();
                }
                return Verdict::Pass;
            }
            Err(error) => error,
        };
        self.failures.count(source, ctx.now);
        match error {
            TokenError::Expired => refuse(DETAIL_EXPIRED),
            _ => refuse(DETAIL_INVALID),
        }
    }

    /// True: the check decides from the credential, the connection and the
    /// two times, and sets nothing but the principal and the tenant, so the
    /// messages of a batch that share a credential have it checked once
    /// (D262). The count of failed credentials is the one thing kept between
    /// messages, and a batch's shared credential is counted as it is
    /// checked: once (DX11504).
    fn credential_only(&self) -> bool {
        true
    }

    /// What [`allow_anonymous`](TokenAuth::allow_anonymous) was set to: a
    /// listener with this check lets anonymous messages in on purpose, so
    /// the tenant check may give one the tenant of its server name.
    fn allows_anonymous(&self) -> bool {
        self.anonymous
    }
}

#[cfg(test)]
mod tests {
    use zr_core::{Nanos, Timestamp};
    use zr_gateway::ConnInfo;

    use super::*;
    use crate::token::{Claims, issue, work};

    const SECRET: [u8; 32] = [0x11; 32];
    const OTHER_SECRET: [u8; 32] = [0x22; 32];
    const WALL: Timestamp = Timestamp(1_000_000);
    const LATER: Timestamp = Timestamp(2_000_000);

    fn keys() -> Keys {
        Keys::new(1, &SECRET).unwrap()
    }

    /// A token that is well formed and names key 1, signed with a secret
    /// the server does not hold. Telling that it is not genuine takes
    /// decoding it and computing its signature.
    fn forged() -> String {
        let claims = Claims::new("alice", LATER).unwrap();
        issue(&Keys::new(1, &OTHER_SECRET).unwrap(), &claims)
    }

    /// One query with `credential`, from the address `peer`, at monotonic
    /// time `now`.
    fn send(auth: &mut TokenAuth, credential: &str, peer: &str, now: Nanos) -> Verdict {
        let mut conn = ConnInfo::memory(1);
        conn.peer = peer.parse().unwrap();
        let ctx = CheckCtx {
            conn: &conn,
            now,
            wall: WALL,
        };
        let mut message = Message::query(1, "q", "key", "").with_credential(credential.to_string());
        auth.check(&mut message, &ctx)
    }

    #[test]
    fn a_source_that_keeps_sending_forged_tokens_is_turned_away_as_rate_limited() {
        let mut auth = TokenAuth::new(keys());
        let forged = forged();
        let mut limited = 0;
        for _ in 0..1_000 {
            match send(&mut auth, &forged, "192.0.2.1:4000", 0) {
                Verdict::Refuse(refusal) if refusal.code == RefusalCode::RateLimited => {
                    limited += 1;
                }
                Verdict::Refuse(refusal) => assert_eq!(refusal.code, RefusalCode::Unauthorized),
                Verdict::Pass => panic!("a forged token passed"),
            }
        }
        assert!(
            limited > 0,
            "1,000 forged tokens came from one address at one moment, and not one of them was \
             turned away for coming too fast"
        );
    }

    #[test]
    fn turning_a_source_away_takes_no_decode_and_no_signature() {
        let mut auth = TokenAuth::new(keys());
        let forged = forged();
        for _ in 0..999 {
            assert!(matches!(
                send(&mut auth, &forged, "192.0.2.1:4000", 0),
                Verdict::Refuse(_)
            ));
        }
        let (decodes, signatures) = work::done();
        assert!(matches!(
            send(&mut auth, &forged, "192.0.2.1:4000", 0),
            Verdict::Refuse(_)
        ));
        assert_eq!(
            work::done(),
            (decodes, signatures),
            "the thousandth forged token from one address was decoded and had its signature \
             computed, after {decodes} decodes and {signatures} signatures for the 999 before it"
        );
    }

    #[test]
    fn only_a_well_formed_token_under_a_known_key_costs_a_signature() {
        let mut auth = TokenAuth::new(keys());
        let cost = |auth: &mut TokenAuth, credential: &str, peer: &str| {
            let (decodes, signatures) = work::done();
            assert!(matches!(
                send(auth, credential, peer, 0),
                Verdict::Refuse(_)
            ));
            let (decoded, signed) = work::done();
            (decoded - decodes, signed - signatures)
        };
        // A text too short or too long to be a token is not decoded.
        assert_eq!(cost(&mut auth, "garbage", "192.0.2.1:1"), (0, 0));
        assert_eq!(cost(&mut auth, &"A".repeat(4_000), "192.0.2.2:1"), (0, 0));
        // A token under a key the server does not know is decoded, and no
        // signature is computed.
        let claims = Claims::new("alice", LATER).unwrap();
        let unknown = issue(&Keys::new(9, &SECRET).unwrap(), &claims);
        assert_eq!(cost(&mut auth, &unknown, "192.0.2.3:1"), (1, 0));
        // A forged token under a known key costs both, and so does a
        // genuine one that has expired.
        assert_eq!(cost(&mut auth, &forged(), "192.0.2.4:1"), (1, 1));
        let expired = issue(&keys(), &Claims::new("alice", Timestamp(10)).unwrap());
        assert_eq!(cost(&mut auth, &expired, "192.0.2.5:1"), (1, 1));
    }

    #[test]
    fn a_flood_of_forged_tokens_costs_no_more_signatures_than_the_limit_allows() {
        let mut auth = TokenAuth::new(keys());
        let forged = forged();
        let (decodes, signatures) = work::done();
        // Ten seconds of 10,000 forged tokens a second from one address.
        for sent in 0..100_000u64 {
            assert!(matches!(
                send(&mut auth, &forged, "192.0.2.1:4000", sent * 100_000),
                Verdict::Refuse(_)
            ));
        }
        // The first hundred are read, and one more each tenth of a second
        // from then on.
        let (decoded, signed) = work::done();
        assert_eq!((decoded - decodes, signed - signatures), (199, 199));
    }

    #[test]
    fn a_good_token_from_a_source_being_turned_away_is_not_read_either() {
        let mut auth = TokenAuth::new(keys());
        let forged = forged();
        let good = issue(&keys(), &Claims::new("alice", LATER).unwrap());
        let turned_away = |verdict: Verdict| match verdict {
            Verdict::Refuse(refusal) if refusal.code == RefusalCode::RateLimited => {
                Some(refusal.retry_after_ms)
            }
            _ => None,
        };
        while turned_away(send(&mut auth, &forged, "192.0.2.1:4000", 0)).is_none() {}
        let before = work::done();
        let wait_ms = turned_away(send(&mut auth, &good, "192.0.2.1:4000", 0))
            .expect("a good token was read while its source was being turned away");
        assert_eq!(work::done(), before);
        // After the wait the refusal named, it is read, and it passes.
        let later = wait_ms as Nanos * 1_000_000;
        assert_eq!(
            send(&mut auth, &good, "192.0.2.1:4000", later),
            Verdict::Pass
        );
        assert_eq!(work::done(), (before.0 + 1, before.1 + 1));
    }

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
