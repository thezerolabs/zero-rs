//! The authentication check: a token in, a principal out.

use std::any::Any;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use zr_core::{Refusal, RefusalCode, Timestamp};
use zr_gateway::{
    ChangeRefusal, Changed, Check, CheckCtx, Ends, Freshness, Grant, Hold, Message, RetireKey,
    Revocation, Revoke, Unrevoke, Verdict,
};

use crate::failures::{DEFAULT_FAILURE_LIMIT, DEFAULT_MAX_SOURCES, FailureLimit, Failures, Source};
use crate::keys::Keys;
use crate::revoked::{FOREVER, RevokeError, Revoked};
use crate::token::{
    self, MAX_AUDIENCE_LEN, MAX_PRINCIPAL_LEN, MAX_RAW_LEN, TokenError, TokenId, View,
};

/// The most listeners a [`TokenAuth`] keeps a name for.
pub const MAX_AUDIENCES: usize = 64;

/// The longest leeway a [`TokenAuth`] takes: five minutes. Clocks kept by
/// any time service agree far closer than that, and every nanosecond of
/// leeway is time a token passes after it expired.
pub const MAX_LEEWAY: Duration = Duration::from_secs(300);

/// What a client is told when it presented no credential.
const DETAIL_MISSING: &str = "credential required";
/// What a client is told when its credential was genuine and has expired.
const DETAIL_EXPIRED: &str = "expired credential";
/// What a client is told when its credential was genuine and its id has
/// been revoked.
const DETAIL_REVOKED: &str = "revoked credential";
/// What a client is told when its credential was genuine and meant for
/// another listener.
const DETAIL_AUDIENCE: &str = "credential for another audience";
/// What a client is told when its credential was genuine and lives longer
/// than the cap allows.
const DETAIL_TOO_LONG: &str = "credential lives too long";
/// What a client is told when its credential was genuine and lacks a claim
/// this check requires.
const DETAIL_UNCLAIMED: &str = "credential without the required claims";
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
/// * A genuine token is then held to the rules below: the claims it must
///   carry, its audience, the revoked ids and the cap on its lifetime. Each
///   refusal says which, since the signature has been checked by then and
///   the claims are written in the token in the clear.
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
/// # The claims a token must carry
///
/// By default ([`TokenAuth::require_claims`]) a token must carry an id
/// ([`Claims::with_id`](crate::Claims::with_id)) and the time it was issued
/// ([`Claims::with_issued_at`](crate::Claims::with_issued_at)), and, on a
/// listener that has a name, an audience. A genuine token without them is
/// refused with the detail "credential without the required claims". Without
/// an id a token cannot be revoked short of removing its key, and without an
/// issue time its lifetime cannot be capped. Tokens made by zero-rs 0.2 carry
/// neither: a server that must take them until they expire sets
/// `require_claims(false)`, and the claims a token does carry are still
/// checked.
///
/// # Audiences
///
/// [`TokenAuth::audience`] names the listener at an address. A token that
/// names an audience passes only on a listener of that name, and is refused
/// with "credential for another audience" elsewhere, including on a listener
/// with no name. The listener is found by the address the connection was
/// made to ([`ConnInfo::local`](zr_gateway::ConnInfo::local)).
///
/// An audience keeps a token issued for one service from being taken by
/// another that verifies with the same key. It does not keep services that
/// share a secret apart from each other: with HMAC, whoever verifies tokens
/// can also make them, for any audience. Give each service its own secrets
/// for that.
///
/// # Revoking tokens
///
/// [`TokenAuth::revoke`] refuses the token with an id, with the detail
/// "revoked credential", for as long as a token that passed when the check
/// took the revoke could still pass: with a cap on lifetimes
/// ([`TokenAuth::max_lifetime`]), until the cap and twice the leeway have
/// passed; without one, until [`TokenAuth::unrevoke`] takes it back, since
/// such a token may live for ever. Every clone of the check works this out alike from what it
/// holds and the time it takes the revoke, so it needs to hear of nothing
/// another clone saw. Up to [`MAX_REVOKED`](crate::MAX_REVOKED) ids are
/// held. A key removed from [`Keys`] no longer verifies any token it signed.
/// Each clone of the check holds its own set, so a revocation must reach
/// every edge core's clone.
///
/// # Changes while the server runs
///
/// Every edge core holds a clone of the check, so new keys and revoked ids
/// are sent to each as a change ([`Check::change`]), which an edge core
/// applies between its rounds of work: the check takes [`Keys`], which
/// replace the keys it holds as [`TokenAuth::set_keys`] would, a
/// [`Revoke`], which it holds as [`TokenAuth::revoke`] would, and an
/// [`Unrevoke`], which it takes as [`TokenAuth::unrevoke`] would. The server
/// sends them to every edge core and waits for each to apply them.
/// Verifying a token takes no lock for it, and reads nothing another thread
/// writes.
///
/// A subscription lives on after the message that made it, so the check
/// also says what it granted that message ([`Check::grant`]): the time from
/// which the token is refused, which is its expiry plus the leeway, its id,
/// and the id of the key it was signed with. A subscription made under a
/// token ends when the token expires, when its id is revoked, and when its
/// key is removed ([`Check::holds`]).
///
/// To refuse a principal rather than a token, add a check of your own to
/// [`Slot::Authenticate`](zr_gateway::Slot::Authenticate) after this one.
/// Checks in one slot run in the order they were added, so it sees the
/// principal and tenant this check set, and the credential itself. Like
/// every check, it must decide from memory and never wait.
///
/// ```
/// use zero_rs_auth::{Claims, Keys, TokenAuth, issue};
/// use zero_rs_auth::token::TokenId;
/// use zr_core::{Refusal, RefusalCode, Timestamp};
/// use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Slot, Verdict};
///
/// /// Refuses the principals on a list.
/// struct Barred(Vec<&'static str>);
///
/// impl Check for Barred {
///     fn name(&self) -> &'static str {
///         "barred"
///     }
///
///     fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
///         if self.0.iter().any(|p| p.as_bytes() == &message.principal[..]) {
///             let refusal = Refusal::new(RefusalCode::Unauthorized, "barred");
///             return Verdict::Refuse(refusal);
///         }
///         Verdict::Pass
///     }
/// }
///
/// let keys = Keys::new(1, &[7u8; 32]).unwrap();
/// let mut checks = Checks::new()
///     .with(Slot::Authenticate, Box::new(TokenAuth::new(keys.clone())))
///     .with(Slot::Authenticate, Box::new(Barred(vec!["mallory"])));
/// let conn = ConnInfo::memory(1);
/// let ctx = CheckCtx { conn: &conn, now: 0, wall: Timestamp(1_000) };
/// let mut send = |name: &str| {
///     let claims = Claims::new(name, Timestamp(2_000))
///         .unwrap()
///         .with_id(TokenId::new([name.len() as u8; 16]))
///         .with_issued_at(Timestamp(900));
///     let token = issue(&keys, &claims);
///     let mut message = Message::query(1, "q", "key", "").with_credential(token);
///     checks.run(&mut message, &ctx)
/// };
/// assert_eq!(send("alice"), Verdict::Pass);
/// assert!(matches!(send("mallory"), Verdict::Refuse(_)));
/// ```
///
/// # Lifetimes and clocks
///
/// [`TokenAuth::max_lifetime`] caps how long a token may live: from its issue
/// time to its expiry, and from now to its expiry, so that a token which says
/// it was issued earlier than it was gains nothing. A token that says it was
/// issued later than now is refused. [`TokenAuth::leeway`] lets a token be
/// taken that long after its expiry, that long before its not-before time,
/// and with an issue time up to that long from now, for an issuer whose
/// clock differs from the server's; it is at most [`MAX_LEEWAY`]. Both are
/// unset by default: times are compared exactly, and lifetimes are not
/// capped.
///
/// # Cost
///
/// The rules read the token where it was decoded, on the stack, and the
/// check's own memory: a few compares, a scan of the named listeners when
/// the token names an audience or the listener's name is required, and one
/// lookup in the revoked ids when the token has an id and some are revoked,
/// and a binary search of the retired keys when some are. Once a server has
/// given it a [`Freshness`], each token costs one relaxed load of the word
/// the server shares and a compare, before anything else. Nothing is
/// locked, nothing else shared is read, and nothing is allocated beyond the
/// principal and the tenant the message is given.
#[derive(Clone, Debug)]
pub struct TokenAuth {
    keys: Keys,
    anonymous: bool,
    trust_client_certs: bool,
    failures: Failures,
    require_claims: bool,
    max_lifetime: Option<u64>,
    leeway: u64,
    audiences: Vec<(SocketAddr, Vec<u8>)>,
    revoked: Revoked,
    /// What the last message checked was granted, if it passed with a
    /// token.
    last: Option<Grant>,
    /// The ids of the keys retired for good, sorted: see
    /// [`TokenAuth::retire_key`].
    retired: Vec<u32>,
    /// Whether this node's copy of the revokes is fresh enough to verify a
    /// token, once the server has said how to tell: see [`Freshness`].
    fresh: Option<Freshness>,
}

/// Why a listener could not be given a name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AudienceError {
    /// The name is empty or longer than
    /// [`MAX_AUDIENCE_LEN`].
    Name,
    /// [`MAX_AUDIENCES`] listeners have a name already.
    Full,
}

impl fmt::Display for AudienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AudienceError::Name => {
                write!(
                    f,
                    "a listener's name must be 1 to {MAX_AUDIENCE_LEN} bytes long"
                )
            }
            AudienceError::Full => write!(f, "{MAX_AUDIENCES} listeners have a name already"),
        }
    }
}

impl std::error::Error for AudienceError {}

/// Why a leeway was not taken.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeewayError {
    /// The leeway is longer than [`MAX_LEEWAY`].
    TooLong,
}

impl fmt::Display for LeewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeewayError::TooLong => write!(
                f,
                "a leeway may be at most {} seconds",
                MAX_LEEWAY.as_secs()
            ),
        }
    }
}

impl std::error::Error for LeewayError {}

/// Why [`TokenAuth::set_keys`] turned keys down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetKeysError {
    /// The keys bind the id of a key this check holds to another secret.
    /// A token names its key by id, so the subscriptions made under tokens
    /// the held key signed would stay as if nothing had changed, and the
    /// key would never be refused as removed. A new secret takes a new id.
    Rebound(u32),
    /// The keys hold a key under an id retired for good
    /// ([`TokenAuth::retire_key`]). A new key takes a new id.
    Retired(u32),
}

impl fmt::Display for SetKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetKeysError::Rebound(id) => write!(
                f,
                "key {id} is held with another secret: give the new secret a new id"
            ),
            SetKeysError::Retired(id) => write!(
                f,
                "key {id} was retired for good: give the new key a new id"
            ),
        }
    }
}

impl std::error::Error for SetKeysError {}

/// A duration in nanoseconds, as far as a `u64` holds it.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl TokenAuth {
    /// A check that requires a valid token on every message, with an id
    /// and an issue time, and holds [`DEFAULT_FAILURE_LIMIT`] against each of
    /// up to [`DEFAULT_MAX_SOURCES`] hosts.
    pub fn new(keys: Keys) -> TokenAuth {
        TokenAuth {
            keys,
            anonymous: false,
            trust_client_certs: false,
            failures: Failures::new(Some(DEFAULT_FAILURE_LIMIT), DEFAULT_MAX_SOURCES),
            require_claims: true,
            max_lifetime: None,
            leeway: 0,
            audiences: Vec::new(),
            revoked: Revoked::default(),
            last: None,
            retired: Vec::new(),
            fresh: None,
        }
    }

    /// Sets whether a token must carry an id and an issue time, and an
    /// audience on a listener that has a name. True by default; see "The
    /// claims a token must carry" above. With `false`, a token without them
    /// passes, and the claims a token does carry are still checked.
    pub fn require_claims(mut self, require: bool) -> TokenAuth {
        self.require_claims = require;
        self
    }

    /// Caps how long a token may live: a token whose expiry is more than
    /// `cap` after its issue time, or more than `cap` plus the leeway after
    /// the time it is checked at, is refused with "credential lives too
    /// long". `None`, the default, sets no cap.
    ///
    /// Set a cap where tokens are revoked: it bounds how long a revoked id
    /// is held. Without one a token may live for ever, so a revoked id is
    /// held until it is unrevoked, and ids revoked over the life of the
    /// server fill the table ([`TokenAuth::revoke`]).
    pub fn max_lifetime(mut self, cap: Option<Duration>) -> TokenAuth {
        self.max_lifetime = cap.map(nanos);
        self
    }

    /// Lets a token pass for `leeway` after its expiry and from `leeway`
    /// before its not-before time, and lets it say it was issued up to
    /// `leeway` from now, for an issuer whose clock is not the server's.
    /// Zero, the default, compares the times exactly. A revoke takes a
    /// token's expiry as long as the token could still pass, so for the
    /// leeway after it, and holds the id as much longer
    /// ([`TokenAuth::revoke`]).
    ///
    /// # Errors
    ///
    /// [`LeewayError::TooLong`] for a leeway longer than [`MAX_LEEWAY`].
    pub fn leeway(mut self, leeway: Duration) -> Result<TokenAuth, LeewayError> {
        if leeway > MAX_LEEWAY {
            return Err(LeewayError::TooLong);
        }
        self.leeway = nanos(leeway);
        Ok(self)
    }

    /// Names the listener at `listener`: a token that names an audience
    /// passes on it only if the audience is `name`. A listener whose address
    /// has an unspecified IP (`0.0.0.0` or `::`) is every address with its
    /// port, and one with an unspecified IP and port 0 is every listener;
    /// the more exact name wins. Naming a listener again replaces its name.
    ///
    /// The address is the one a connection was made to, as the server sees
    /// it. A listener that matches no name has none: a token that names an
    /// audience is refused there, and one that names none is taken. To leave
    /// no listener without a name, name every listener with port 0.
    pub fn audience(
        mut self,
        listener: SocketAddr,
        name: impl Into<Vec<u8>>,
    ) -> Result<TokenAuth, AudienceError> {
        let name = name.into();
        if name.is_empty() || name.len() > MAX_AUDIENCE_LEN {
            return Err(AudienceError::Name);
        }
        if let Some((_, held)) = self.audiences.iter_mut().find(|(at, _)| *at == listener) {
            *held = name;
            return Ok(self);
        }
        if self.audiences.len() >= MAX_AUDIENCES {
            return Err(AudienceError::Full);
        }
        self.audiences.push((listener, name));
        Ok(self)
    }

    /// Revokes the token with id `id`: it is refused from now on, with
    /// "revoked credential", for as long as a token that passes at `now`
    /// could still pass. `until` is that token's expiry, or a later time;
    /// the id is held at least until `until` plus the leeway.
    ///
    /// How long that is does not rest on the time given, nor on whether this
    /// check sees the token, so every clone of the check, on every edge
    /// core, holds the id as long:
    ///
    /// - With a cap on lifetimes ([`TokenAuth::max_lifetime`]), a token that
    ///   passes at `now` expires by `now` plus the cap plus the leeway, and
    ///   passes until a leeway after that. The id is held until then, or
    ///   until `until` plus the leeway if that is later, and forgotten at a
    ///   later call once it has passed. A token that cannot pass at `now`,
    ///   because it says it was issued later than `now` plus the leeway, or
    ///   carries no issue time where none is required and expires later than
    ///   `now` plus the cap plus the leeway, is held only until `until` plus
    ///   the leeway: give its own expiry.
    /// - Without a cap a token may live for ever, so the id is held until
    ///   [`TokenAuth::unrevoke`] takes it back, whatever `until` is.
    ///
    /// # Errors
    ///
    /// [`RevokeError::Passed`] when `until` plus the leeway is not later
    /// than `now`: a token that expired then cannot pass now, so the time
    /// is not its expiry. [`RevokeError::Full`] when
    /// [`MAX_REVOKED`](crate::MAX_REVOKED) ids are held and none of them has
    /// run out by `now`; without a cap none does.
    pub fn revoke(
        &mut self,
        id: TokenId,
        until: Timestamp,
        now: Timestamp,
    ) -> Result<(), RevokeError> {
        if until.0.saturating_add(self.leeway) <= now.0 {
            return Err(RevokeError::Passed);
        }
        let until = match self.max_lifetime {
            // No token that passes now expires later than this, and the
            // table holds the id for the leeway after the time it is given.
            Some(cap) => until.max(Timestamp(
                now.0.saturating_add(cap).saturating_add(self.leeway),
            )),
            None => FOREVER,
        };
        self.revoked.insert(id, until, now, self.leeway)
    }

    /// Refuses the token with id `id` while the wall clock is before
    /// `end`, a revoke read back from the server's log with the end the
    /// server gave it ([`Hold`]). Never fails: when
    /// [`MAX_REVOKED`](crate::MAX_REVOKED) ids are held, of those and this
    /// one the id whose time ends first is not held. An end that is not
    /// later than `now` holds nothing, and holding an id again keeps the
    /// later end.
    pub fn hold(&mut self, id: TokenId, end: Timestamp, now: Timestamp) {
        // The table holds an id for the leeway after its time; the end
        // given already counts it.
        let until = if end == FOREVER {
            FOREVER
        } else {
            Timestamp(end.0.saturating_sub(self.leeway))
        };
        self.revoked.hold(id, until, now, self.leeway);
    }

    /// Retires the key with id `key` for good: every token it signed is
    /// refused from now on, as one signed with an unknown key, the key is
    /// dropped if it is held and is not the current one, and keys that hold
    /// it again are turned down ([`SetKeysError::Retired`]). Only the id is
    /// kept. Whether it was not retired already.
    pub fn retire_key(&mut self, key: u32) -> bool {
        let Err(at) = self.retired.binary_search(&key) else {
            return false;
        };
        self.retired.insert(at, key);
        if self.keys.current() != key {
            let _ = self.keys.remove(key);
        }
        true
    }

    /// Takes the token with id `id` again, if its id is held: it passes
    /// from then on, if it passes otherwise. Whether the id was held.
    pub fn unrevoke(&mut self, id: TokenId) -> bool {
        self.revoked.remove(&id)
    }

    /// Replaces the keys tokens are verified against with `keys`. A key
    /// held now and left out of `keys` is removed: tokens it signed are
    /// refused, and so are the grants made under them ([`Check::holds`]).
    ///
    /// The secrets are told apart by a tag each key makes of one fixed
    /// message, made here and dropped; no secret is read or kept.
    ///
    /// # Errors
    ///
    /// [`SetKeysError::Rebound`] when `keys` binds the id of a key held now
    /// to another secret, and [`SetKeysError::Retired`] when they hold a
    /// key under an id retired for good; the keys held stay as they were.
    pub fn set_keys(&mut self, keys: Keys) -> Result<(), SetKeysError> {
        if let Some(id) = self.keys.rebound(&keys) {
            return Err(SetKeysError::Rebound(id));
        }
        if let Some(id) = keys.ids().find(|id| self.retired.binary_search(id).is_ok()) {
            return Err(SetKeysError::Retired(id));
        }
        self.keys = keys;
        Ok(())
    }

    /// The number of revoked ids held.
    pub fn revoked(&self) -> usize {
        self.revoked.len()
    }

    /// Sets whether a verified client certificate name on the connection
    /// ([`ConnInfo::verified_name`](zr_gateway::ConnInfo::verified_name)) is
    /// accepted as a credential when a message carries no bearer token.
    ///
    /// Off by default. When enabled, a message without a bearer token passes
    /// with `principal` set to the typed `VerifiedName` display form
    /// (`dns:...`, `email:...`, `uri:...`, or `cn:...`), keeping name kinds
    /// distinct so a common name cannot match an email, DNS, or URI principal.
    /// A bearer token sent on the same message always takes precedence and is
    /// never fallen back from when invalid, expired, or revoked.
    pub fn trust_client_certs(mut self, trust: bool) -> TokenAuth {
        self.trust_client_certs = trust;
        self
    }

    /// Sets whether a message with an empty credential passes, with an empty
    /// principal. A credential that is present but not valid is refused
    /// either way.
    ///
    /// What an anonymous message may do is then up to the checks after this
    /// one, such as an [`Acl`](crate::Acl), and to the application: a
    /// subscribe that passes them is put to `App::admit` with the empty
    /// caller, which an application that guards keys there must refuse
    /// where anonymous clients are not to follow.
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

    /// The name of the listener at `local`, if it has one: the listener at
    /// exactly that address, or else one at every address with its port, or
    /// else one at every address and every port. An IPv4 address that
    /// arrives mapped into IPv6 is the IPv4 address.
    fn audience_of(&self, local: SocketAddr) -> Option<&[u8]> {
        let ip = local.ip().to_canonical();
        let named = |matches: &dyn Fn(&SocketAddr) -> bool| {
            self.audiences
                .iter()
                .find(|(at, _)| matches(at))
                .map(|(_, name)| &name[..])
        };
        named(&|at| at.ip().to_canonical() == ip && at.port() == local.port())
            .or_else(|| named(&|at| at.ip().is_unspecified() && at.port() == local.port()))
            .or_else(|| named(&|at| at.ip().is_unspecified() && at.port() == 0))
    }

    /// Holds a genuine token to the rules of this check, in this order: its
    /// times, the claims it must carry, its audience, the revoked ids and
    /// the cap on its lifetime.
    fn judge(&self, view: &View<'_>, ctx: &CheckCtx<'_>) -> Result<(), TokenError> {
        if !self.retired.is_empty() && self.retired.binary_search(&view.key).is_ok() {
            return Err(TokenError::UnknownKey);
        }
        view.check_times(ctx.wall, self.leeway)?;
        let named =
            if view.audience.is_some() || (self.require_claims && !self.audiences.is_empty()) {
                self.audience_of(ctx.conn.local)
            } else {
                None
            };
        if self.require_claims
            && (view.id.is_none()
                || view.issued_at.is_none()
                || (named.is_some() && view.audience.is_none()))
        {
            return Err(TokenError::MissingClaims);
        }
        if let Some(audience) = view.audience
            && named != Some(audience)
        {
            return Err(TokenError::WrongAudience);
        }
        if let Some(id) = &view.id
            && self.revoked.contains(id)
        {
            return Err(TokenError::Revoked);
        }
        if let Some(cap) = self.max_lifetime {
            let lived = view
                .issued_at
                .is_some_and(|issued| view.expires.0.saturating_sub(issued.0) > cap);
            let left = view.expires.0.saturating_sub(ctx.wall.0) > cap.saturating_add(self.leeway);
            if lived || left {
                return Err(TokenError::TooLongLived);
            }
        }
        Ok(())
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
        self.last = None;
        if message.credential.is_empty() {
            if self.trust_client_certs
                && let Some(name) = ctx.conn.verified_name.as_deref()
            {
                let raw = name.as_str();
                if raw.is_empty() || raw.chars().any(char::is_control) {
                    return refuse(DETAIL_INVALID);
                }
                let typed = name.to_string();
                if typed.len() > MAX_PRINCIPAL_LEN {
                    return refuse(DETAIL_INVALID);
                }
                message.principal = typed.into_bytes().into();
                return Verdict::Pass;
            }
            if !self.anonymous {
                return refuse(DETAIL_MISSING);
            }
            message.principal.clear();
            return Verdict::Pass;
        }
        // A node that cannot vouch for its copy of the revokes verifies no
        // token: one relaxed load and a compare. Not counted against the
        // source, which did nothing wrong.
        if let Some(fresh) = &self.fresh
            && !fresh.fresh(ctx.now)
        {
            return Verdict::Refuse(fresh.refusal());
        }
        // The count is looked at before the token is, so that a host past
        // its limit costs a lookup and nothing else (DX11501).
        let source = Source::of(ctx.conn.peer.ip());
        if let Some(retry_after_ms) = self.failures.turned_away(source, ctx.now) {
            let mut refusal = Refusal::new(RefusalCode::RateLimited, DETAIL_TOO_MANY);
            refusal.retry_after_ms = retry_after_ms;
            return Verdict::Refuse(refusal);
        }
        let mut raw = [0u8; MAX_RAW_LEN];
        let judged = token::open(&self.keys, bare(&message.credential), &mut raw)
            .and_then(|view| self.judge(&view, ctx).map(|()| view));
        let error = match judged {
            Ok(view) => {
                message.principal = view.principal.to_vec().into();
                if let Some(tenant) = view.tenant {
                    message.tenant = tenant.to_vec().into();
                }
                self.last = Some(
                    Grant::new(
                        Timestamp(view.expires.0.saturating_add(self.leeway)),
                        view.id.map(|id| *id.as_bytes()),
                    )
                    .with_key(view.key),
                );
                return Verdict::Pass;
            }
            Err(error) => error,
        };
        self.failures.count(source, ctx.now);
        refuse(match error {
            TokenError::Expired => DETAIL_EXPIRED,
            TokenError::Revoked => DETAIL_REVOKED,
            TokenError::WrongAudience => DETAIL_AUDIENCE,
            TokenError::TooLongLived => DETAIL_TOO_LONG,
            TokenError::MissingClaims => DETAIL_UNCLAIMED,
            _ => DETAIL_INVALID,
        })
    }

    /// True: the check decides from the credential, the connection (the
    /// host it came from and the address it was made to) and the two times,
    /// and sets nothing but the principal and the tenant, so the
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

    /// For the last message that passed with a token: the time from which
    /// the token is refused as expired, its expiry plus the leeway, its id
    /// if it has one, and the id of the key it was signed with. Nothing for
    /// one that passed without a credential.
    fn grant(&self) -> Option<Grant> {
        self.last
    }

    /// Takes [`Keys`], which replace the keys tokens are verified against
    /// as [`TokenAuth::set_keys`] would, a [`Revoke`], whose id is refused
    /// from `wall` on as [`TokenAuth::revoke`] would refuse it, and an
    /// [`Unrevoke`], whose id is taken again as [`TokenAuth::unrevoke`]
    /// would. Each is refused with its reason, and nothing of it applied:
    /// keys that bind a held id to another secret
    /// ([`ChangeRefusal::Rebound`]), a revoke whose time has passed
    /// ([`ChangeRefusal::Passed`]), and one that cannot be held, because
    /// [`MAX_REVOKED`](crate::MAX_REVOKED) ids are held and none has run
    /// out ([`ChangeRefusal::Full`]). An unrevoke is applied whether or not
    /// the id is held, so that one that did not reach every edge core can
    /// be sent again. Keys that hold a key under a retired id are refused
    /// ([`ChangeRefusal::Retired`]).
    ///
    /// What the server reads back from its log is never refused: a
    /// [`Hold`], held as [`TokenAuth::hold`] holds it, and a [`RetireKey`],
    /// retired as [`TokenAuth::retire_key`] retires it. A [`Freshness`]
    /// gates every token from then on: while it says the node's copy of the
    /// revokes is not fresh, a message with a token is refused
    /// `Unavailable` with its retry hint, before the token is read.
    ///
    /// Keys that remove some, and a retired key, say that the subscriptions
    /// made under those keys may end ([`Ends::Keys`]). Every other change
    /// says [`Ends::Nothing`]: adding keys or unrevoking an id drops no
    /// grant, and the gateway finds the subscriptions under a revoked or
    /// held id by the id itself.
    fn change(&mut self, change: &dyn Any, wall: Timestamp) -> Changed {
        if let Some(keys) = change.downcast_ref::<Keys>() {
            let removed: Vec<u32> = self.keys.ids().filter(|&id| !keys.contains(id)).collect();
            return match self.set_keys(keys.clone()) {
                Ok(()) if removed.is_empty() => Changed::Applied(Ends::Nothing),
                Ok(()) => Changed::Applied(Ends::Keys(removed)),
                Err(SetKeysError::Rebound(key)) => Changed::Refused(ChangeRefusal::Rebound { key }),
                Err(SetKeysError::Retired(key)) => Changed::Refused(ChangeRefusal::Retired { key }),
            };
        }
        if let Some(revoke) = change.downcast_ref::<Revoke>() {
            return match self.revoke(TokenId::new(revoke.id), revoke.until, wall) {
                Ok(()) => Changed::Applied(Ends::Nothing),
                Err(RevokeError::Full) => Changed::Refused(ChangeRefusal::Full),
                Err(RevokeError::Passed) => Changed::Refused(ChangeRefusal::Passed),
            };
        }
        if let Some(unrevoke) = change.downcast_ref::<Unrevoke>() {
            self.unrevoke(TokenId::new(unrevoke.id));
            return Changed::Applied(Ends::Nothing);
        }
        if let Some(hold) = change.downcast_ref::<Hold>() {
            self.hold(TokenId::new(hold.id), hold.end, wall);
            return Changed::Applied(Ends::Nothing);
        }
        if let Some(retire) = change.downcast_ref::<RetireKey>() {
            self.retire_key(retire.key);
            return Changed::Applied(Ends::Keys(vec![retire.key]));
        }
        if let Some(fresh) = change.downcast_ref::<Freshness>() {
            self.fresh = Some(fresh.clone());
            return Changed::Applied(Ends::Nothing);
        }
        Changed::NotMine
    }

    /// The cap on lifetimes and the leeway: a revoke kept in the server's
    /// log is held as long as [`TokenAuth::revoke`] holds one.
    fn revocation(&self) -> Option<Revocation> {
        Some(Revocation::new(self.max_lifetime, self.leeway))
    }

    /// False for a grant whose key this check no longer has or has
    /// retired, or whose id it has revoked: the subscriptions made under
    /// that token end. Lookups in the keys, the retired keys and the
    /// revoked ids, with no allocation.
    fn holds(&self, grant: &Grant) -> bool {
        grant
            .key
            .is_none_or(|key| self.keys.contains(key) && self.retired.binary_search(&key).is_err())
            && grant
                .id
                .is_none_or(|id| !self.revoked.contains(&TokenId::new(id)))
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
        let claims = Claims::new("alice", LATER)
            .unwrap()
            .with_id(TokenId::new([0xA1; 16]))
            .with_issued_at(WALL);
        let good = issue(&keys(), &claims);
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
