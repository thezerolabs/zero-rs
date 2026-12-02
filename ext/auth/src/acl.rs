//! The authorisation check: a static table of who may send what.

use std::fmt;
use std::ops::BitOr;

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Kind, Message, Verdict};

/// The most rules an [`Acl`] holds.
pub const MAX_RULES: usize = 1024;

/// The longest principal, name or name prefix a rule may hold, in bytes.
pub const MAX_PATTERN_LEN: usize = 255;

/// Which senders a rule covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// Every message, including one with no principal.
    Anyone,
    /// Every message that has a principal, whoever it is.
    Authenticated,
    /// Messages from exactly this principal.
    Principal(Vec<u8>),
}

impl Who {
    /// Exactly this principal.
    pub fn principal(principal: impl Into<Vec<u8>>) -> Who {
        Who::Principal(principal.into())
    }

    fn covers(&self, principal: &[u8]) -> bool {
        match self {
            Who::Anyone => true,
            Who::Authenticated => !principal.is_empty(),
            Who::Principal(want) => want.as_slice() == principal,
        }
    }
}

/// Which message names a rule covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Names {
    /// Every name, including the empty one.
    Any,
    /// Exactly this name.
    Exact(Vec<u8>),
    /// Every name that starts with these bytes.
    Prefix(Vec<u8>),
}

impl Names {
    /// Exactly this name.
    pub fn exact(name: impl Into<Vec<u8>>) -> Names {
        Names::Exact(name.into())
    }

    /// Every name that starts with `prefix`.
    pub fn prefix(prefix: impl Into<Vec<u8>>) -> Names {
        Names::Prefix(prefix.into())
    }

    fn covers(&self, name: &[u8]) -> bool {
        match self {
            Names::Any => true,
            Names::Exact(want) => want.as_slice() == name,
            Names::Prefix(prefix) => name.starts_with(prefix),
        }
    }
}

/// A set of message kinds.
///
/// Sets combine with `|`: `Kinds::COMMAND | Kinds::QUERY`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Kinds(u8);

impl Kinds {
    /// Commands.
    pub const COMMAND: Kinds = Kinds(1);
    /// Queries.
    pub const QUERY: Kinds = Kinds(1 << 1);
    /// Signals.
    pub const SIGNAL: Kinds = Kinds(1 << 2);
    /// Requests to subscribe.
    pub const SUBSCRIBE: Kinds = Kinds(1 << 3);
    /// Requests to end a subscription.
    pub const UNSUBSCRIBE: Kinds = Kinds(1 << 4);
    /// Every kind.
    pub const ALL: Kinds = Kinds(0b1_1111);

    /// The set holding only `kind`.
    pub const fn of(kind: Kind) -> Kinds {
        match kind {
            Kind::Command => Kinds::COMMAND,
            Kind::Query => Kinds::QUERY,
            Kind::Signal => Kinds::SIGNAL,
            Kind::Subscribe => Kinds::SUBSCRIBE,
            Kind::Unsubscribe => Kinds::UNSUBSCRIBE,
        }
    }

    /// Whether `kind` is in the set.
    pub const fn contains(self, kind: Kind) -> bool {
        self.0 & Kinds::of(kind).0 != 0
    }
}

impl BitOr for Kinds {
    type Output = Kinds;

    fn bitor(self, other: Kinds) -> Kinds {
        Kinds(self.0 | other.0)
    }
}

/// Why a rule was not added to an [`Acl`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AclError {
    /// The table already holds [`MAX_RULES`] rules.
    Full,
    /// A principal, name or prefix is longer than [`MAX_PATTERN_LEN`].
    TooLong,
    /// The rule names an empty principal. Use [`Who::Anyone`] to cover
    /// messages without one.
    EmptyPrincipal,
    /// The rule names no kind but [`Kinds::UNSUBSCRIBE`].
    Unsubscribe,
    /// The rule names an empty tenant, or one that holds the byte `0x1F`.
    Tenant,
}

impl fmt::Display for AclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AclError::Full => write!(f, "the table already holds {MAX_RULES} rules"),
            AclError::TooLong => write!(
                f,
                "a principal, name or prefix is longer than {MAX_PATTERN_LEN} bytes"
            ),
            AclError::EmptyPrincipal => f.write_str("a rule cannot name an empty principal"),
            AclError::Unsubscribe => f.write_str("a rule cannot be on UNSUBSCRIBE alone"),
            AclError::Tenant => f.write_str("a rule cannot name an empty tenant or one with 0x1F"),
        }
    }
}

impl std::error::Error for AclError {}

/// One rule of an [`Acl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    who: Who,
    kinds: Kinds,
    names: Names,
    /// The local port the rule holds on, or `None` for every port.
    port: Option<u16>,
    /// The tenant the rule holds for, or `None` for every tenant.
    tenant: Option<Vec<u8>>,
    /// The start of the keys the rule holds for, or `None` for every key.
    keys: Option<Vec<u8>>,
}

impl Rule {
    /// A rule: `who` may send messages of `kinds` named by `names`.
    pub fn new(who: Who, kinds: Kinds, names: Names) -> Rule {
        Rule {
            who,
            kinds,
            names,
            port: None,
            tenant: None,
            keys: None,
        }
    }

    /// The rule holds on the local port `port` only.
    pub fn on_port(mut self, port: u16) -> Rule {
        self.port = Some(port);
        self
    }

    /// The rule holds for messages of `tenant` only.
    pub fn tenant(mut self, tenant: impl Into<Vec<u8>>) -> Rule {
        self.tenant = Some(tenant.into());
        self
    }

    /// The rule holds for keys that start with `prefix` only.
    pub fn key_prefix(mut self, prefix: impl Into<Vec<u8>>) -> Rule {
        self.keys = Some(prefix.into());
        self
    }
}

/// A static table of who may send which messages. Belongs in
/// [`Slot::Authorize`](zr_gateway::Slot::Authorize).
///
/// Every rule allows something: the senders it covers may send messages of
/// the kinds it lists whose name it covers. A message passes if any rule
/// allows it. There are no rules that deny, so the order of the rules never
/// matters, and a table with no rules refuses everything.
///
/// A message that no rule allows is refused with
/// [`RefusalCode::Forbidden`]. The refusal says nothing about the table.
///
/// The principal compared is the one an authentication check put on the
/// message; an empty principal means nobody was authenticated. A name is the
/// message's `name`, compared as bytes. Subscriptions usually have an empty
/// name, which [`Names::Any`] and an empty prefix cover. A request to store a
/// blob comes as a command named `zr.blob.store`, and a request to load one
/// as a query named `zr.blob.load`, so a table allows them only if a rule
/// covers those names.
///
/// A rule added with [`Acl::allow_on`] holds on one local port only: for
/// messages that came in on a connection to that port, the port of
/// [`ConnInfo::local`](zr_gateway::ConnInfo::local). That lets in what a
/// listener needs that cannot authenticate its clients, without letting it
/// in on every other listener. SMTP is one: its clients send no credential,
/// so a server that takes mail must let anyone store a blob and send
/// `smtp.message`, and should do so only on the port it takes mail on.
///
/// ```
/// use zero_rs_auth::{Acl, Kinds, Names, Who};
/// use zr_gateway::Kind;
///
/// let acl = Acl::new()
///     .allow_on(25, Who::Anyone, Kinds::COMMAND, Names::exact("zr.blob.store"))
///     .unwrap()
///     .allow_on(25, Who::Anyone, Kinds::COMMAND, Names::exact("smtp.message"))
///     .unwrap()
///     .allow(Who::Authenticated, Kinds::ALL, Names::Any)
///     .unwrap();
/// assert!(acl.permits_on(25, b"", Kind::Command, b"zr.blob.store"));
/// assert!(!acl.permits_on(443, b"", Kind::Command, b"zr.blob.store"));
/// assert!(acl.permits_on(443, b"alice", Kind::Command, b"zr.blob.store"));
/// ```
///
/// Only the port is compared, not the address: a QUIC listener bound to
/// every address reports that address, not the one the client reached. So
/// such a rule holds for every protocol the server serves on that port, and
/// on every address. Connections that exist only in memory have port 0.
///
/// The table is fixed once built and holds at most [`MAX_RULES`] rules. A
/// message is compared with each rule in turn. The table keeps no state
/// between messages, so every edge core can have its own clone.
#[derive(Clone, Debug, Default)]
pub struct Acl {
    rules: Vec<Rule>,
}

impl Acl {
    /// A table with no rules. It refuses every message.
    pub fn new() -> Acl {
        Acl::default()
    }

    /// Adds a rule: `who` may send messages of `kinds` named by `names`.
    pub fn allow(self, who: Who, kinds: Kinds, names: Names) -> Result<Acl, AclError> {
        self.add(who, kinds, names, None)
    }

    /// Adds a rule that holds on one local port only: `who` may send
    /// messages of `kinds` named by `names` when they come in on a
    /// connection to `port`. It has the limits of [`Acl::allow`] and counts
    /// towards [`MAX_RULES`].
    pub fn allow_on(
        self,
        port: u16,
        who: Who,
        kinds: Kinds,
        names: Names,
    ) -> Result<Acl, AclError> {
        self.add(who, kinds, names, Some(port))
    }

    /// Adds `rule`.
    pub fn allow_rule(self, rule: Rule) -> Result<Acl, AclError> {
        let Rule {
            who,
            kinds,
            names,
            port,
            ..
        } = rule;
        self.add(who, kinds, names, port)
    }

    fn add(
        mut self,
        who: Who,
        kinds: Kinds,
        names: Names,
        port: Option<u16>,
    ) -> Result<Acl, AclError> {
        if self.rules.len() >= MAX_RULES {
            return Err(AclError::Full);
        }
        if let Who::Principal(principal) = &who {
            if principal.is_empty() {
                return Err(AclError::EmptyPrincipal);
            }
            if principal.len() > MAX_PATTERN_LEN {
                return Err(AclError::TooLong);
            }
        }
        if let Names::Exact(pattern) | Names::Prefix(pattern) = &names
            && pattern.len() > MAX_PATTERN_LEN
        {
            return Err(AclError::TooLong);
        }
        self.rules.push(Rule {
            who,
            kinds,
            names,
            port,
            tenant: None,
            keys: None,
        });
        Ok(self)
    }

    /// Whether `principal` may send a message of `kind` named `name`,
    /// whatever port it comes in on. Rules that hold on one port only do not
    /// count; [`Acl::permits_on`] asks about a port.
    pub fn permits(&self, principal: &[u8], kind: Kind, name: &[u8]) -> bool {
        self.matches(None, principal, kind, name)
    }

    /// Whether `principal` may send a message of `kind` named `name` on a
    /// connection to the local port `port`. This is what the check asks.
    pub fn permits_on(&self, port: u16, principal: &[u8], kind: Kind, name: &[u8]) -> bool {
        self.matches(Some(port), principal, kind, name)
    }

    fn matches(&self, port: Option<u16>, principal: &[u8], kind: Kind, name: &[u8]) -> bool {
        self.rules.iter().any(|rule| {
            rule.port.is_none_or(|want| port == Some(want))
                && rule.kinds.contains(kind)
                && rule.who.covers(principal)
                && rule.names.covers(name)
        })
    }

    /// The number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the table has no rules, and so refuses everything.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Check for Acl {
    fn name(&self) -> &'static str {
        "acl"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        let port = ctx.conn.local.port();
        if self.permits_on(port, &message.principal, message.kind, &message.name) {
            Verdict::Pass
        } else {
            Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "not allowed"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [Kind; 5] = [
        Kind::Command,
        Kind::Query,
        Kind::Signal,
        Kind::Subscribe,
        Kind::Unsubscribe,
    ];

    #[test]
    fn kind_sets_hold_exactly_what_was_put_in() {
        for kind in KINDS {
            let set = Kinds::of(kind);
            for other in KINDS {
                assert_eq!(set.contains(other), other == kind);
            }
            assert!(Kinds::ALL.contains(kind));
        }
        let both = Kinds::COMMAND | Kinds::SUBSCRIBE;
        assert!(both.contains(Kind::Command));
        assert!(both.contains(Kind::Subscribe));
        assert!(!both.contains(Kind::Query));
        assert_eq!(
            Kinds::COMMAND | Kinds::QUERY | Kinds::SIGNAL | Kinds::SUBSCRIBE | Kinds::UNSUBSCRIBE,
            Kinds::ALL
        );
    }

    #[test]
    fn an_empty_table_permits_nothing() {
        let acl = Acl::new();
        assert!(acl.is_empty());
        for kind in KINDS {
            assert!(!acl.permits(b"", kind, b""));
            assert!(!acl.permits(b"root", kind, b"anything"));
        }
    }

    #[test]
    fn who_distinguishes_anyone_authenticated_and_exact() {
        assert!(Who::Anyone.covers(b""));
        assert!(Who::Anyone.covers(b"alice"));
        assert!(!Who::Authenticated.covers(b""));
        assert!(Who::Authenticated.covers(b"alice"));
        let alice = Who::principal("alice");
        assert!(alice.covers(b"alice"));
        assert!(!alice.covers(b"alic"));
        assert!(!alice.covers(b"alice2"));
        assert!(!alice.covers(b"Alice"));
        assert!(!alice.covers(b""));
    }

    #[test]
    fn names_match_exactly_or_by_prefix() {
        assert!(Names::Any.covers(b""));
        assert!(Names::Any.covers(b"x"));
        let exact = Names::exact("orders.create");
        assert!(exact.covers(b"orders.create"));
        assert!(!exact.covers(b"orders.create2"));
        assert!(!exact.covers(b"orders.creat"));
        assert!(!exact.covers(b""));
        let prefix = Names::prefix("orders.");
        assert!(prefix.covers(b"orders."));
        assert!(prefix.covers(b"orders.create"));
        assert!(!prefix.covers(b"orders"));
        assert!(!prefix.covers(b"xorders.create"));
        assert!(Names::prefix("").covers(b""));
        assert!(Names::prefix("").covers(b"anything"));
        assert!(Names::exact("").covers(b""));
        assert!(!Names::exact("").covers(b"x"));
    }

    #[test]
    fn rules_have_limits() {
        let long = vec![b'x'; MAX_PATTERN_LEN + 1];
        let fits = vec![b'x'; MAX_PATTERN_LEN];
        assert_eq!(
            Acl::new()
                .allow(Who::principal(long.clone()), Kinds::ALL, Names::Any)
                .err(),
            Some(AclError::TooLong)
        );
        assert_eq!(
            Acl::new()
                .allow(Who::Anyone, Kinds::ALL, Names::exact(long.clone()))
                .err(),
            Some(AclError::TooLong)
        );
        assert_eq!(
            Acl::new()
                .allow(Who::Anyone, Kinds::ALL, Names::prefix(long))
                .err(),
            Some(AclError::TooLong)
        );
        assert_eq!(
            Acl::new()
                .allow(Who::principal(""), Kinds::ALL, Names::Any)
                .err(),
            Some(AclError::EmptyPrincipal)
        );
        let acl = Acl::new()
            .allow(Who::principal(fits.clone()), Kinds::ALL, Names::exact(fits))
            .unwrap();
        assert_eq!(acl.len(), 1);
    }

    #[test]
    fn a_rule_for_one_port_counts_only_when_asked_about_that_port() {
        let acl = Acl::new()
            .allow_on(
                25,
                Who::Anyone,
                Kinds::COMMAND,
                Names::exact("smtp.message"),
            )
            .unwrap()
            .allow(Who::Authenticated, Kinds::QUERY, Names::Any)
            .unwrap();
        assert!(acl.permits_on(25, b"", Kind::Command, b"smtp.message"));
        assert!(!acl.permits_on(26, b"", Kind::Command, b"smtp.message"));
        assert!(!acl.permits_on(0, b"", Kind::Command, b"smtp.message"));
        // Asked about no port, only rules that hold on every port count.
        assert!(!acl.permits(b"", Kind::Command, b"smtp.message"));
        assert!(acl.permits(b"alice", Kind::Query, b"x"));
        assert!(acl.permits_on(25, b"alice", Kind::Query, b"x"));
        assert!(acl.permits_on(0, b"alice", Kind::Query, b"x"));
    }

    #[test]
    fn a_rule_for_one_port_has_the_same_limits() {
        let long = vec![b'x'; MAX_PATTERN_LEN + 1];
        assert_eq!(
            Acl::new()
                .allow_on(25, Who::principal(""), Kinds::ALL, Names::Any)
                .err(),
            Some(AclError::EmptyPrincipal)
        );
        assert_eq!(
            Acl::new()
                .allow_on(25, Who::Anyone, Kinds::ALL, Names::prefix(long))
                .err(),
            Some(AclError::TooLong)
        );
        let mut acl = Acl::new();
        for port in 0..MAX_RULES {
            acl = acl
                .allow_on(port as u16, Who::Anyone, Kinds::QUERY, Names::Any)
                .unwrap();
        }
        assert_eq!(
            acl.allow_on(1, Who::Anyone, Kinds::ALL, Names::Any).err(),
            Some(AclError::Full)
        );
    }

    #[test]
    fn the_table_is_bounded() {
        let mut acl = Acl::new();
        for i in 0..MAX_RULES {
            acl = acl
                .allow(
                    Who::Authenticated,
                    Kinds::QUERY,
                    Names::exact(format!("q{i}")),
                )
                .unwrap();
        }
        assert_eq!(acl.len(), MAX_RULES);
        assert!(acl.permits(b"u", Kind::Query, b"q0"));
        assert!(acl.permits(b"u", Kind::Query, format!("q{}", MAX_RULES - 1).as_bytes()));
        assert_eq!(
            acl.allow(Who::Anyone, Kinds::ALL, Names::Any).err(),
            Some(AclError::Full)
        );
    }
}
