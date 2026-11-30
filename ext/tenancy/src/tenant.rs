//! The tenant check: every message leaves with a tenant, or is refused.

use std::collections::BTreeMap;

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Message, Verdict};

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

/// Makes sure every message has a tenant. Belongs in
/// [`Slot::Tenant`](zr_gateway::Slot::Tenant).
///
/// The tenant comes from the first of these that gives one:
///
/// 1. the tenant already on the message, which is the one an authentication
///    check took from the credential;
/// 2. the message's principal, through the table filled with
///    [`principal`](TenantCheck::principal); a message without a principal
///    never matches;
/// 3. the server name the client asked for when it connected
///    ([`ConnInfo::server_name`](zr_gateway::ConnInfo::server_name)),
///    through the table filled with
///    [`server_name`](TenantCheck::server_name), compared without regard to
///    ASCII letter case;
/// 4. the [default tenant](TenantCheck::default_tenant), if one is set.
///
/// A message that none of them gives a tenant is refused with
/// [`RefusalCode::Forbidden`]. So is a message whose tenant is not a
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
}

impl Default for TenantCheck {
    fn default() -> TenantCheck {
        TenantCheck::new()
    }
}

impl TenantCheck {
    /// A check with empty tables, no default tenant and key isolation on.
    /// As it stands it passes only messages whose tenant was set by
    /// authentication.
    pub fn new() -> TenantCheck {
        TenantCheck {
            principals: BTreeMap::new(),
            server_names: BTreeMap::new(),
            default: None,
            isolate: true,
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

    /// The tenant the tables give a message with this principal on a
    /// connection that asked for this server name, if any.
    fn lookup(&self, principal: &[u8], server_name: &str) -> Option<&[u8]> {
        self.by_principal(principal)
            .or_else(|| self.by_server_name(server_name))
            .or(self.default.as_deref())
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
            match self.lookup(&message.principal, &ctx.conn.server_name) {
                Some(tenant) => message.tenant = tenant.to_vec().into(),
                None => return refuse(DETAIL_MISSING),
            }
        } else if !valid_tenant(&message.tenant) {
            return refuse(DETAIL_INVALID);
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
        let mut check = TenantCheck::new();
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
            .unwrap();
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
}
