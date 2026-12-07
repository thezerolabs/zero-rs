//! Tenant names, and routing keys that carry one.
//!
//! An isolated routing key is the tenant's name, one separator byte, and
//! the key the client sent:
//!
//! ```text
//! <tenant> 0x1F <key>
//! ```
//!
//! A tenant name never contains the separator, so the first separator in an
//! isolated key always ends the tenant, whatever bytes the client's key
//! holds. Two tenants can therefore never produce the same isolated key, and
//! a client cannot pick a key that lands in another tenant's space.
//!
//! With [`zr_core::PartitionRule::Prefix`], choosing `separator: SEPARATOR`
//! with `fields: 1` places every key of one tenant on the same partition,
//! while `fields: 2` places keys sharing `<tenant> 0x1F <scope>` together.
//! This crate imposes neither rule.

/// The byte between the tenant and the rest of an isolated routing key: the
/// ASCII unit separator.
pub const SEPARATOR: u8 = 0x1F;

/// The longest tenant name, in bytes.
pub const MAX_TENANT_LEN: usize = 255;

/// Whether `tenant` can be a tenant name: 1 to [`MAX_TENANT_LEN`] bytes,
/// none of them [`SEPARATOR`].
pub fn valid_tenant(tenant: &[u8]) -> bool {
    !tenant.is_empty() && tenant.len() <= MAX_TENANT_LEN && !tenant.contains(&SEPARATOR)
}

/// The isolated routing key for `key` under `tenant`: the tenant, the
/// separator, then the key unchanged.
///
/// Returns `None` if `tenant` is not a [valid tenant name](valid_tenant).
pub fn join_key(tenant: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if !valid_tenant(tenant) {
        return None;
    }
    let mut joined = Vec::with_capacity(tenant.len() + 1 + key.len());
    joined.extend_from_slice(tenant);
    joined.push(SEPARATOR);
    joined.extend_from_slice(key);
    Some(joined)
}

/// Splits an isolated routing key into the tenant and the key the client
/// sent. It is the inverse of [`join_key`].
///
/// The split is at the first separator. Returns `None` if the key has no
/// separator, or if what stands before it is not a
/// [valid tenant name](valid_tenant): empty or too long.
pub fn split_key(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = key.iter().position(|byte| *byte == SEPARATOR)?;
    let (tenant, rest) = (&key[..at], &key[at + 1..]);
    if !valid_tenant(tenant) {
        return None;
    }
    Some((tenant, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_names_have_limits() {
        assert!(valid_tenant(b"a"));
        assert!(valid_tenant(b"acme"));
        assert!(valid_tenant(&[0x00, 0xFF, 0x1E, 0x20]));
        assert!(valid_tenant(&[b'x'; MAX_TENANT_LEN]));
        assert!(!valid_tenant(b""));
        assert!(!valid_tenant(&[b'x'; MAX_TENANT_LEN + 1]));
        assert!(!valid_tenant(&[SEPARATOR]));
        assert!(!valid_tenant(b"ac\x1Fme"));
        assert!(!valid_tenant(b"\x1Facme"));
        assert!(!valid_tenant(b"acme\x1F"));
    }

    #[test]
    fn join_puts_the_tenant_and_a_separator_in_front() {
        assert_eq!(join_key(b"acme", b"k"), Some(b"acme\x1Fk".to_vec()));
        assert_eq!(join_key(b"acme", b""), Some(b"acme\x1F".to_vec()));
        assert_eq!(join_key(b"", b"k"), None);
        assert_eq!(join_key(b"ac\x1Fme", b"k"), None);
        assert_eq!(join_key(&[b'x'; MAX_TENANT_LEN + 1], b"k"), None);
    }

    #[test]
    fn split_is_the_inverse_of_join() {
        let tenants: [&[u8]; 4] = [b"a", b"acme", &[0x00, 0xFF], &[b'x'; MAX_TENANT_LEN]];
        let keys: [&[u8]; 6] = [
            b"",
            b"k",
            b"order-17",
            b"\x1F",
            b"a\x1Fb\x1Fc",
            &[0x00, 0x1F, 0xFF, 0x1F],
        ];
        for tenant in tenants {
            for key in keys {
                let joined = join_key(tenant, key).unwrap();
                assert_eq!(joined.len(), tenant.len() + 1 + key.len());
                assert_eq!(split_key(&joined), Some((tenant, key)));
            }
        }
    }

    #[test]
    fn split_refuses_keys_that_were_never_joined() {
        assert_eq!(split_key(b""), None);
        assert_eq!(split_key(b"no-separator"), None);
        assert_eq!(split_key(b"\x1Fkey"), None);
        assert_eq!(split_key(b"\x1F"), None);
        let mut long = vec![b'x'; MAX_TENANT_LEN + 1];
        long.push(SEPARATOR);
        long.extend_from_slice(b"key");
        assert_eq!(split_key(&long), None);
    }

    #[test]
    fn split_stops_at_the_first_separator() {
        assert_eq!(split_key(b"a\x1Fb\x1Fc"), Some((&b"a"[..], &b"b\x1Fc"[..])));
        assert_eq!(split_key(b"a\x1F"), Some((&b"a"[..], &b""[..])));
        assert_eq!(split_key(b"a\x1F\x1F"), Some((&b"a"[..], &b"\x1F"[..])));
    }

    #[test]
    fn different_tenants_never_share_a_key() {
        // The pairs below would collide under plain concatenation.
        let pairs: [[&[u8]; 4]; 3] = [
            [b"ab", b"c", b"a", b"bc"],
            [b"a", b"", b"a", b"\x1F"],
            [b"a", b"b\x1Fc", b"a\x00", b"b\x1Fc"],
        ];
        for [tenant_a, key_a, tenant_b, key_b] in pairs {
            assert_ne!(join_key(tenant_a, key_a), join_key(tenant_b, key_b));
        }
    }
}
