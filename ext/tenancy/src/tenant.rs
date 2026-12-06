//! The tenant check: every message leaves with a tenant, or is refused.

use std::collections::BTreeMap;

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Lineup, Message, Verdict};

use crate::error::ConfigError;
use crate::key::{SEPARATOR, valid_tenant};

/// The most principals a [`TenantCheck`] maps to tenants.
pub const MAX_PRINCIPALS: usize = 65_536;

/// The most server names a [`TenantCheck`] maps to tenants.
pub const MAX_SERVER_NAMES: usize = 4_096;

/// The longest principal that can be mapped to a tenant, in bytes.
pub const MAX_PRINCIPAL_LEN: usize = 255;

/// The longest server name that can be mapped to a tenant, in bytes: the
/// longest name the domain name system allows.
pub const MAX_SERVER_NAME_LEN: usize = 255;

/// What a client is told when no source gives its message a tenant.
const DETAIL_MISSING: &str = "tenant required";
/// What a client is told when its message carries an unusable tenant name.
const DETAIL_INVALID: &str = "invalid tenant";
/// What a client that sent no credential is told where anonymous use is
/// not meant: what an authentication check tells it.
const DETAIL_NO_CREDENTIAL: &str = "credential required";

/// Which messages may take their tenant from the server name the client
/// asked for. See [`TenantCheck`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerNameRule {
    /// A server name that maps to a tenant gives that tenant to a message
    /// whose principal the table maps to that same tenant, to a message
    /// without a principal where a check declares
    /// [`Check::authenticates_without_principal`], and to a message without
    /// a principal and without a credential where anonymous use is meant:
    /// see [`TenantCheck::allow_anonymous`]. A message whose credential
    /// names that same tenant keeps it. Any other message that comes with
    /// that server name is refused, a message with a credential but no
    /// principal among them. The default.
    #[default]
    Checked,
    /// A server name gives its tenant to any message that neither its
    /// credential nor the principal table gives one, whoever sent it. This
    /// lets any principal reach a tenant by asking for its server name, and
    /// is meant only for a deployment whose principals may all use every
    /// tenant.
    Anyone,
}

/// Makes sure every message has a tenant. Belongs in
/// [`Slot::Tenant`](zr_gateway::Slot::Tenant).
///
/// The tenant comes from the first of these that gives one:
///
/// 1. the tenant already on the message, which is the one an authentication
///    check took from the credential;
/// 2. the server name the client asked for when it connected
///    ([`ConnInfo::server_name`](zr_gateway::ConnInfo::server_name)),
///    through the table filled with
///    [`server_name`](TenantCheck::server_name), compared without regard to
///    ASCII letter case, when the [rule](ServerNameRule) lets it;
/// 3. the message's principal, through the table filled with
///    [`principal`](TenantCheck::principal); a message without a principal
///    never matches;
/// 4. the [default tenant](TenantCheck::default_tenant), if one is set.
///
/// Under [`ServerNameRule::Checked`], the default, a server name in the
/// table gives its tenant only to an anonymous message, one without a
/// principal and without a credential, where anonymous use is meant (see
/// [`allow_anonymous`](TenantCheck::allow_anonymous)), or to one whose
/// principal the table maps to the same tenant; a message from any other
/// principal that comes with that server name is refused, rather than
/// given its principal's tenant or the default, since the client asked for
/// a tenant it may not have. So is a message with a credential that no check turned into a
/// principal, as when the listener has no authentication check or one
/// passes a credential without naming its sender: such a message is not
/// anonymous, and nothing says it may have the tenant, unless a check of
/// the edge core declares [`Check::authenticates_without_principal`] (for
/// example, a check that verifies a client certificate on the connection
/// without setting `principal`). A server name that
/// is not in the table gives nothing, and the principal and the default
/// are looked at as before. A tenant a credential names is held to the same
/// rule: it is taken unless the server name is in the table for another
/// tenant, and then the message is refused. Under
/// [`ServerNameRule::Anyone`] the principal table comes before the server
/// name, the server name gives its tenant to any message the table does not
/// know, and the tenant a credential names is taken whatever the server
/// name: the rule of earlier versions.
///
/// A host name that serves every tenant should not be in the table: a
/// message that comes with it is then given its tenant by its credential,
/// the principal table or the default, as if no server name were known.
///
/// An anonymous message that comes with a server name in the table where
/// anonymous use is not meant is refused as a missing credential is, with
/// [`RefusalCode::Unauthorized`] and the detail `credential required`.
/// Any other message that none of the sources gives a tenant, or that the
/// rule refuses, is refused with [`RefusalCode::Forbidden`] and the detail
/// `tenant required`. So is a message whose tenant is not a
/// [valid tenant name](crate::valid_tenant): longer than
/// [`MAX_TENANT_LEN`](crate::MAX_TENANT_LEN) bytes or containing the
/// separator byte `0x1F`. That rule holds whether or not keys are isolated,
/// so a tenant name that passed this check is always safe to put in front of
/// a key.
///
/// # Key isolation
///
/// Unless [`isolate_keys(false)`](TenantCheck::isolate_keys) is set, the
/// check rewrites the routing key of every message that passes, of every
/// kind, to the tenant, the byte `0x1F`, and the key the client sent. Two
/// tenants then never share a routing key, a topic or a partition's worth
/// of state, whatever keys their clients choose.
/// [`split_key`](crate::split_key) gives the two parts back. The key grows
/// by the length of the tenant name plus one byte.
///
/// The gateway keeps the key a client subscribed with: the client ends the
/// subscription with that key, and the pushes and lag notices it gets name
/// it, not the rewritten one.
///
/// The check must run once for each message: running it twice puts the
/// tenant in front twice.
///
/// The tables are fixed once built and bounded by [`MAX_PRINCIPALS`] and
/// [`MAX_SERVER_NAMES`]. The check keeps no state between messages, so every
/// edge core can have its own clone.
#[derive(Clone, Debug)]
pub struct TenantCheck {
    principals: BTreeMap<Vec<u8>, Vec<u8>>,
    server_names: BTreeMap<Vec<u8>, Vec<u8>>,
    default: Option<Vec<u8>>,
    isolate: bool,
    rule: ServerNameRule,
    /// Whether anonymous use was allowed or refused here; unset leaves it
    /// to the other checks.
    anonymous: Option<bool>,
    /// What the checks of the edge core are, as last told.
    lineup: Lineup,
}

impl Default for TenantCheck {
    fn default() -> TenantCheck {
        TenantCheck::new()
    }
}

impl TenantCheck {
    /// A check with empty tables, no default tenant, key isolation on and
    /// [`ServerNameRule::Checked`]. As it stands it passes only messages
    /// whose tenant was set by authentication.
    pub fn new() -> TenantCheck {
        TenantCheck {
            principals: BTreeMap::new(),
            server_names: BTreeMap::new(),
            default: None,
            isolate: true,
            rule: ServerNameRule::Checked,
            anonymous: None,
            lineup: Lineup::default(),
        }
    }

    /// Maps a principal to a tenant. Mapping the same principal again
    /// replaces the earlier tenant.
    pub fn principal(
        mut self,
        principal: impl Into<Vec<u8>>,
        tenant: impl Into<Vec<u8>>,
    ) -> Result<TenantCheck, ConfigError> {
        let principal = principal.into();
        if principal.is_empty() || principal.len() > MAX_PRINCIPAL_LEN {
            return Err(ConfigError::Principal);
        }
        let tenant = checked(tenant.into())?;
        if self.principals.len() >= MAX_PRINCIPALS && !self.principals.contains_key(&principal) {
            return Err(ConfigError::Full);
        }
        self.principals.insert(principal, tenant);
        Ok(self)
    }

    /// Maps a server name to a tenant. Names are compared without regard to
    /// ASCII letter case. Mapping the same name again replaces the earlier
    /// tenant.
    pub fn server_name(
        mut self,
        name: &str,
        tenant: impl Into<Vec<u8>>,
    ) -> Result<TenantCheck, ConfigError> {
        if name.is_empty() || name.len() > MAX_SERVER_NAME_LEN {
            return Err(ConfigError::ServerName);
        }
        let name = name.to_ascii_lowercase().into_bytes();
        let tenant = checked(tenant.into())?;
        if self.server_names.len() >= MAX_SERVER_NAMES && !self.server_names.contains_key(&name) {
            return Err(ConfigError::Full);
        }
        self.server_names.insert(name, tenant);
        Ok(self)
    }

    /// Sets the tenant given to messages that get none any other way.
    pub fn default_tenant(
        mut self,
        tenant: impl Into<Vec<u8>>,
    ) -> Result<TenantCheck, ConfigError> {
        self.default = Some(checked(tenant.into())?);
        Ok(self)
    }

    /// Sets whether the tenant is put in front of every routing key. It is
    /// on unless turned off here.
    pub fn isolate_keys(mut self, isolate: bool) -> TenantCheck {
        self.isolate = isolate;
        self
    }

    /// Sets which messages may take their tenant from the server name.
    /// [`ServerNameRule::Checked`] unless set here.
    pub fn server_names(mut self, rule: ServerNameRule) -> TenantCheck {
        self.rule = rule;
        self
    }

    /// Sets whether a message without a principal and without a credential
    /// may take the tenant of the server name it came with, under
    /// [`ServerNameRule::Checked`]. Once set, this setting decides, whatever
    /// the other checks of the edge core say: `false` refuses such a message
    /// even where another check lets anonymous messages in. Unset, the
    /// default, it is left to the others: such a message may take the
    /// name's tenant where another check says it lets anonymous messages in
    /// on purpose ([`Check::allows_anonymous`]), as
    /// `TokenAuth::allow_anonymous(true)` does, and is refused where none
    /// does. A refused one is refused as a missing credential is, with
    /// [`RefusalCode::Unauthorized`] and `credential required`: a tenant is
    /// never given because a line of configuration is missing.
    ///
    /// Where server names are mapped to tenants and no check of the edge
    /// core authenticates, and anonymous messages are not let in, every
    /// message that comes with such a name would be refused, and a server
    /// refuses to start (see [`Check::misconfigured`]): add an
    /// authentication check, or allow anonymous use here.
    pub fn allow_anonymous(mut self, allow: bool) -> TenantCheck {
        self.anonymous = Some(allow);
        self
    }

    /// Whether anonymous use is meant: as set here, or, if nothing was set
    /// here, as another check says.
    fn anonymous_meant(&self) -> bool {
        self.anonymous.unwrap_or(self.lineup.anonymous)
    }

    /// The tenant the tables give a message with this principal on a
    /// connection that asked for this server name, if any.
    fn lookup(&self, principal: &[u8], server_name: &str) -> Option<&[u8]> {
        let named = self.by_server_name(server_name);
        let found = match (self.rule, named) {
            (ServerNameRule::Anyone, _) => self.by_principal(principal).or(named),
            (ServerNameRule::Checked, None) => self.by_principal(principal),
            (ServerNameRule::Checked, Some(named)) if principal.is_empty() => {
                // An empty principal takes the name's tenant only where a
                // check vouches for unnamed senders or anonymous use is
                // meant, and is given no other.
                return (self.lineup.authenticates_without_principal || self.anonymous_meant())
                    .then_some(named);
            }
            // A principal that asked for a tenant it may not have is given
            // no other.
            (ServerNameRule::Checked, Some(named)) => {
                return self
                    .by_principal(principal)
                    .filter(|mapped| *mapped == named);
            }
        };
        found.or(self.default.as_deref())
    }

    fn by_principal(&self, principal: &[u8]) -> Option<&[u8]> {
        if principal.is_empty() {
            return None;
        }
        self.principals.get(principal).map(Vec::as_slice)
    }

    fn by_server_name(&self, name: &str) -> Option<&[u8]> {
        let name = name.as_bytes();
        if name.is_empty() || name.len() > MAX_SERVER_NAME_LEN {
            return None;
        }
        let mut lower = [0u8; MAX_SERVER_NAME_LEN];
        let lower = &mut lower[..name.len()];
        lower.copy_from_slice(name);
        lower.make_ascii_lowercase();
        self.server_names.get(&*lower).map(Vec::as_slice)
    }
}

/// The tenant name, if it is one.
fn checked(tenant: Vec<u8>) -> Result<Vec<u8>, ConfigError> {
    if valid_tenant(&tenant) {
        Ok(tenant)
    } else {
        Err(ConfigError::Tenant)
    }
}

fn refuse(detail: &str) -> Verdict {
    Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, detail))
}

impl Check for TenantCheck {
    fn name(&self) -> &'static str {
        "tenant"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        if message.tenant.is_empty() {
            if self.rule == ServerNameRule::Checked
                && message.principal.is_empty()
                && self.by_server_name(&ctx.conn.server_name).is_some()
                && !self.lineup.authenticates_without_principal
            {
                if !message.credential.is_empty() {
                    // A message that came with a credential is not
                    // anonymous, even when no check said who sent it, so
                    // the name it asked for gives it no tenant.
                    return refuse(DETAIL_MISSING);
                }
                if !self.anonymous_meant() {
                    return Verdict::Refuse(Refusal::new(
                        RefusalCode::Unauthorized,
                        DETAIL_NO_CREDENTIAL,
                    ));
                }
            }
            match self.lookup(&message.principal, &ctx.conn.server_name) {
                Some(tenant) => message.tenant = tenant.to_vec().into(),
                None => return refuse(DETAIL_MISSING),
            }
        } else if !valid_tenant(&message.tenant) {
            return refuse(DETAIL_INVALID);
        } else if self.rule == ServerNameRule::Checked
            && self
                .by_server_name(&ctx.conn.server_name)
                .is_some_and(|named| named != &message.tenant[..])
        {
            // The client asked for a tenant its credential does not give it.
            return refuse(DETAIL_MISSING);
        }
        if self.isolate {
            let mut key = Vec::with_capacity(message.tenant.len() + 1 + message.key.len());
            key.extend_from_slice(&message.tenant);
            key.push(SEPARATOR);
            key.extend_from_slice(&message.key);
            message.key = key.into();
        }
        Verdict::Pass
    }

    fn joined(&mut self, lineup: Lineup) {
        self.lineup = lineup;
    }

    fn misconfigured(&self) -> Option<String> {
        let refuses_all = self.rule == ServerNameRule::Checked
            && !self.server_names.is_empty()
            && !self.anonymous_meant()
            && !self.lineup.authenticates
            && !self.lineup.authenticates_without_principal;
        refuses_all.then(|| {
            "the tenant check maps server names to tenants, and no check authenticates the \
             messages that come with them or lets them in as anonymous, so every one of them \
             would be refused: add an authentication check in Slot::Authenticate, or call \
             allow_anonymous(true) on the tenant check to give a name's tenant to clients that \
             send no credential"
                .to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::MAX_TENANT_LEN;

    #[test]
    fn settings_are_validated() {
        let long = vec![b'x'; 256];
        assert_eq!(
            TenantCheck::new().principal("", "acme").err(),
            Some(ConfigError::Principal)
        );
        assert_eq!(
            TenantCheck::new().principal(long.clone(), "acme").err(),
            Some(ConfigError::Principal)
        );
        assert_eq!(
            TenantCheck::new().principal("alice", "").err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            TenantCheck::new().principal("alice", "ac\x1Fme").err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            TenantCheck::new().principal("alice", long.clone()).err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            TenantCheck::new().server_name("", "acme").err(),
            Some(ConfigError::ServerName)
        );
        assert_eq!(
            TenantCheck::new()
                .server_name(&"x".repeat(MAX_SERVER_NAME_LEN + 1), "acme")
                .err(),
            Some(ConfigError::ServerName)
        );
        assert_eq!(
            TenantCheck::new().server_name("a.example", "\x1F").err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            TenantCheck::new().default_tenant("").err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            TenantCheck::new().default_tenant(long).err(),
            Some(ConfigError::Tenant)
        );
        assert!(
            TenantCheck::new()
                .principal(vec![b'p'; MAX_PRINCIPAL_LEN], vec![b't'; MAX_TENANT_LEN])
                .is_ok()
        );
        assert!(
            TenantCheck::new()
                .server_name(&"x".repeat(MAX_SERVER_NAME_LEN), "acme")
                .is_ok()
        );
    }

    #[test]
    fn the_principal_table_is_bounded() {
        let mut check = TenantCheck::new();
        for i in 0..MAX_PRINCIPALS {
            check = check.principal(format!("p{i}"), "acme").unwrap();
        }
        assert_eq!(check.principals.len(), MAX_PRINCIPALS);
        // A principal already present can still be mapped again.
        let check = check.principal("p0", "globex").unwrap();
        assert_eq!(check.lookup(b"p0", ""), Some(&b"globex"[..]));
        assert_eq!(
            check.principal("one-more", "acme").err(),
            Some(ConfigError::Full)
        );
    }

    #[test]
    fn the_server_name_table_is_bounded() {
        let mut check = TenantCheck::new().allow_anonymous(true);
        for i in 0..MAX_SERVER_NAMES {
            check = check
                .server_name(&format!("t{i}.example.com"), "acme")
                .unwrap();
        }
        assert_eq!(check.server_names.len(), MAX_SERVER_NAMES);
        let check = check.server_name("T0.Example.Com", "globex").unwrap();
        assert_eq!(check.server_names.len(), MAX_SERVER_NAMES);
        assert_eq!(check.lookup(b"", "t0.example.com"), Some(&b"globex"[..]));
        assert_eq!(
            check.server_name("one-more.example.com", "acme").err(),
            Some(ConfigError::Full)
        );
    }

    #[test]
    fn lookup_follows_the_documented_order() {
        let check = TenantCheck::new()
            .principal("alice", "from-principal")
            .unwrap()
            .server_name("acme.example.com", "from-server-name")
            .unwrap()
            .default_tenant("from-default")
            .unwrap()
            .server_names(ServerNameRule::Anyone);
        assert_eq!(
            check.lookup(b"alice", "acme.example.com"),
            Some(&b"from-principal"[..])
        );
        assert_eq!(
            check.lookup(b"bob", "acme.example.com"),
            Some(&b"from-server-name"[..])
        );
        assert_eq!(
            check.lookup(b"", "acme.example.com"),
            Some(&b"from-server-name"[..])
        );
        assert_eq!(
            check.lookup(b"bob", "other.example.com"),
            Some(&b"from-default"[..])
        );
        assert_eq!(check.lookup(b"", ""), Some(&b"from-default"[..]));
        assert_eq!(
            TenantCheck::new().lookup(b"alice", "acme.example.com"),
            None
        );
    }

    #[test]
    fn under_the_checked_rule_a_server_name_and_a_principal_must_agree() {
        let check = TenantCheck::new()
            .principal("alice", "acme")
            .unwrap()
            .server_name("acme.example.com", "acme")
            .unwrap()
            .server_name("globex.example.com", "globex")
            .unwrap()
            .default_tenant("public")
            .unwrap()
            .allow_anonymous(true);
        assert_eq!(check.rule, ServerNameRule::Checked);
        // A principal, a server name, and the tenant the tables give them.
        type Case<'a> = (&'a [u8], &'a str, Option<&'a [u8]>);
        let cases: [Case<'_>; 10] = [
            (b"alice", "acme.example.com", Some(b"acme")),
            (b"alice", "ACME.example.com", Some(b"acme")),
            (b"alice", "globex.example.com", None),
            (b"alice", "other.example.com", Some(b"acme")),
            (b"alice", "", Some(b"acme")),
            (b"mallory", "globex.example.com", None),
            (b"mallory", "other.example.com", Some(b"public")),
            (b"", "globex.example.com", Some(b"globex")),
            (b"", "other.example.com", Some(b"public")),
            (b"", "", Some(b"public")),
        ];
        for (principal, server_name, tenant) in cases {
            assert_eq!(
                check.lookup(principal, server_name),
                tenant,
                "{:?} on {server_name:?}",
                String::from_utf8_lossy(principal)
            );
        }
        // The rule of earlier versions, for every case that differs.
        let anyone = check.server_names(ServerNameRule::Anyone);
        assert_eq!(
            anyone.lookup(b"alice", "globex.example.com"),
            Some(&b"acme"[..])
        );
        assert_eq!(
            anyone.lookup(b"mallory", "globex.example.com"),
            Some(&b"globex"[..])
        );
    }

    #[test]
    fn server_names_ignore_ascii_case_and_nothing_else() {
        let check = TenantCheck::new()
            .server_name("Acme.Example.COM", "acme")
            .unwrap();
        for name in ["acme.example.com", "ACME.EXAMPLE.COM", "aCmE.eXaMpLe.cOm"] {
            assert_eq!(check.by_server_name(name), Some(&b"acme"[..]), "{name}");
        }
        for name in [
            "",
            "acme.example.com.",
            "acme.example.co",
            "xacme.example.com",
            " acme.example.com",
        ] {
            assert_eq!(check.by_server_name(name), None, "{name:?}");
        }
        // A name too long to be in the table is not looked up at all.
        assert_eq!(check.by_server_name(&"a".repeat(100_000)), None);
    }

    #[test]
    fn lookup_gives_an_anonymous_message_the_tenant_of_a_name_only_where_it_is_meant() {
        let mut check = TenantCheck::new()
            .server_name("globex.example.com", "globex")
            .unwrap()
            .default_tenant("public")
            .unwrap();
        assert_eq!(check.lookup(b"", "globex.example.com"), None);
        assert_eq!(check.lookup(b"", "other.example.com"), Some(&b"public"[..]));
        // Told that nothing lets anonymous messages in, and then that an
        // authentication check does not, it still gives nothing.
        let mut lineup = Lineup::default();
        check.joined(lineup);
        assert_eq!(check.lookup(b"", "globex.example.com"), None);
        lineup.authenticates = true;
        check.joined(lineup);
        assert_eq!(check.lookup(b"", "globex.example.com"), None);
        lineup.anonymous = true;
        check.joined(lineup);
        assert_eq!(
            check.lookup(b"", "globex.example.com"),
            Some(&b"globex"[..])
        );
        let allowed = TenantCheck::new()
            .server_name("globex.example.com", "globex")
            .unwrap()
            .allow_anonymous(true);
        assert_eq!(
            allowed.lookup(b"", "globex.example.com"),
            Some(&b"globex"[..])
        );
        // A check that authenticates without setting a principal also lets
        // an empty principal take the name's tenant, even when anonymous
        // use is explicitly refused.
        let mut unnamed = TenantCheck::new()
            .server_name("globex.example.com", "globex")
            .unwrap()
            .allow_anonymous(false);
        let mut lineup = Lineup::default();
        lineup.authenticates_without_principal = true;
        unnamed.joined(lineup);
        assert_eq!(
            unnamed.lookup(b"", "globex.example.com"),
            Some(&b"globex"[..])
        );
    }
}
