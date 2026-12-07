//! Whose blob a name is: everyone's, or one tenant's.
//!
//! # Shared
//!
//! Under [`BlobScope::Shared`] a blob is named by the SHA-256 of its content
//! and its length. Whoever knows a name can read the blob, and the same
//! content is stored once, whoever stored it.
//!
//! # Tenant-keyed
//!
//! Under [`BlobScope::TenantKeyed`] each tenant names blobs in a space of
//! its own. With HMAC meaning HMAC-SHA-256 (RFC 2104):
//!
//! * the tenant's key is `K = HMAC(secret, tenant)`;
//! * the digest of a blob is `D = HMAC(K, sha256 || len)`, where `sha256`
//!   is the SHA-256 of the content and `len` its length as eight
//!   little-endian bytes;
//! * the name's first 16 bytes are `D[0..16]`, and its last 16 bytes are
//!   the tag `HMAC(K, D[0..16] || len)[0..16]`.
//!
//! The length in the name is the content's, as under shared naming.
//!
//! A name carries its own tag, so a store tells whether a name can be one
//! of a tenant's from the name alone, before it looks at the disk, and in
//! the same time whatever the name: a name from another tenant's space, one
//! made up, and a shared name from before keying are all turned away alike,
//! and nothing on the disk is touched for them. Without the secret, no
//! tenant can make a name that passes the check, its own or another's,
//! except by storing the content.
//!
//! The same content stored by two tenants is stored twice, once under each
//! name. Within one tenant it is stored once.
//!
//! The file of a blob holds the SHA-256 of its content in its header in
//! both scopes, so the format does not change. Under tenant keying a read
//! checks that the name is the one the header's SHA-256 and length give for
//! the tenant.
//!
//! Changing the secret changes every name: blobs stored under the old one
//! stay on the disk but can no longer be read by name.

use std::fmt;

use sha2::{Digest, Sha256};
use zr_core::BlobRef;

/// The fewest bytes a secret may have.
pub const MIN_SECRET_BYTES: usize = 16;

/// How a blob store names blobs. See the [module documentation](self).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BlobScope {
    /// One space for everyone: a blob is named by the SHA-256 of its
    /// content and its length, and a name works as a capability. This is
    /// how every store named blobs before tenant keying, and the default.
    #[default]
    Shared,
    /// A space for each tenant, with names derived from the content by a
    /// key of the tenant's.
    TenantKeyed {
        /// The secret the tenants' keys are derived from.
        secret: BlobSecret,
    },
}

impl BlobScope {
    /// The namer of `tenant`'s blobs.
    pub(crate) fn namer(&self, tenant: &[u8]) -> Namer {
        match self {
            BlobScope::Shared => Namer::Shared,
            BlobScope::TenantKeyed { secret } => Namer::Keyed(hmac(&secret.0, &[tenant])),
        }
    }

    /// Whether the scope is one a store can work with.
    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            BlobScope::TenantKeyed { secret } if secret.0.len() < MIN_SECRET_BYTES => Err(format!(
                "the secret of a tenant-keyed blob store is {} bytes, and must be at least \
                 {MIN_SECRET_BYTES}",
                secret.0.len()
            )),
            _ => Ok(()),
        }
    }

    /// Check value sent in peer blob replication offers: `0` in the shared
    /// scope, and a non-zero 64-bit keyed tag of the secret when tenant-keyed.
    pub(crate) fn check_value(&self) -> u64 {
        match self {
            BlobScope::Shared => 0,
            BlobScope::TenantKeyed { secret } => {
                let tag = hmac(&secret.0, &[b"zr-blob-scope-v1"]);
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&tag[..8]);
                let value = u64::from_le_bytes(raw);
                if value == 0 { 1 } else { value }
            }
        }
    }
}

/// The secret a tenant-keyed store derives names from. It should be 32
/// random bytes, kept like a key: anyone who holds it can name any
/// tenant's blobs.
///
/// Its `Debug` form does not show it.
#[derive(Clone)]
pub struct BlobSecret(Vec<u8>);

impl BlobSecret {
    /// A secret of these bytes. A store refuses one shorter than
    /// [`MIN_SECRET_BYTES`].
    pub fn new(bytes: impl Into<Vec<u8>>) -> BlobSecret {
        BlobSecret(bytes.into())
    }
}

impl fmt::Debug for BlobSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobSecret(..)")
    }
}

impl PartialEq for BlobSecret {
    /// Compares in a time that depends on the lengths only.
    fn eq(&self, other: &BlobSecret) -> bool {
        self.0.len() == other.0.len() && same(&self.0, &other.0)
    }
}

impl Eq for BlobSecret {}

/// Names the blobs of one tenant, or of everyone.
#[derive(Clone)]
pub(crate) enum Namer {
    Shared,
    /// The tenant's key.
    Keyed([u8; 32]),
}

impl Namer {
    /// The name of the content `content`: its SHA-256 and its length.
    pub(crate) fn name(&self, content: &BlobRef) -> BlobRef {
        match self {
            Namer::Shared => *content,
            Namer::Keyed(key) => {
                let len = content.len.to_le_bytes();
                let digest = hmac(key, &[&content.hash, &len]);
                let mut hash = [0u8; 32];
                hash[..16].copy_from_slice(&digest[..16]);
                let tag = hmac(key, &[&hash[..16], &len]);
                hash[16..].copy_from_slice(&tag[..16]);
                BlobRef {
                    hash,
                    len: content.len,
                }
            }
        }
    }

    /// The tenant's key, which stands for the tenant in the counts a store
    /// keeps for each tenant; `None` under shared naming, where a blob is
    /// no tenant's.
    pub(crate) fn key(&self) -> Option<[u8; 32]> {
        match self {
            Namer::Shared => None,
            Namer::Keyed(key) => Some(*key),
        }
    }

    /// Whether `name` can be a name this namer gives, judged from the name
    /// alone, in a time that does not depend on it.
    pub(crate) fn admits(&self, name: &BlobRef) -> bool {
        match self {
            Namer::Shared => true,
            Namer::Keyed(key) => {
                let tag = hmac(key, &[&name.hash[..16], &name.len.to_le_bytes()]);
                same(&tag[..16], &name.hash[16..])
            }
        }
    }
}

/// Whether two slices of the same length are equal, in a time that does
/// not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut differ = 0u8;
    for (x, y) in a.iter().zip(b) {
        differ |= x ^ y;
    }
    std::hint::black_box(differ) == 0 && a.len() == b.len()
}

/// HMAC-SHA-256 of the concatenation of `parts`, keyed by `key` (RFC 2104).
pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hmac_matches_the_rfc_4231_test_vectors() {
        // Every test case of RFC 4231 but the fifth, whose output is cut
        // short; the last two have keys longer than a block.
        let cases: [(Vec<u8>, Vec<u8>, &str); 6] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                unhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                vec![0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                vec![0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than \
                  block-size data. The key needs to be hashed before being used by the \
                  HMAC algorithm."
                    .to_vec(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, data, expected) in cases {
            assert_eq!(hex(&hmac(&key, &[&data])), expected);
            // The message may come in pieces.
            let (a, b) = data.split_at(data.len() / 3);
            assert_eq!(hex(&hmac(&key, &[a, &[], b])), expected);
        }
    }

    fn keyed(secret: &[u8]) -> BlobScope {
        BlobScope::TenantKeyed {
            secret: BlobSecret::new(secret),
        }
    }

    fn content(byte: u8, len: u64) -> BlobRef {
        BlobRef {
            hash: [byte; 32],
            len,
        }
    }

    #[test]
    fn a_tenant_keyed_name_is_the_tag_and_digest_the_module_describes() {
        let secret = [7u8; 32];
        let scope = keyed(&secret);
        let blob = content(3, 1234);
        let key = hmac(&secret, &[b"tenant-a"]);
        let digest = hmac(&key, &[&blob.hash, &1234u64.to_le_bytes()]);
        let tag = hmac(&key, &[&digest[..16], &1234u64.to_le_bytes()]);
        let name = scope.namer(b"tenant-a").name(&blob);
        assert_eq!(&name.hash[..16], &digest[..16]);
        assert_eq!(&name.hash[16..], &tag[..16]);
        assert_eq!(name.len, 1234);
    }

    #[test]
    fn each_tenant_names_in_a_space_of_its_own() {
        let scope = keyed(&[9u8; 32]);
        let a = scope.namer(b"a");
        let b = scope.namer(b"b");
        let none = scope.namer(b"");
        let blob = content(1, 10);
        let name = a.name(&blob);
        assert_eq!(a.name(&blob), name, "the same content, the same name");
        assert_ne!(name, blob, "not the content's own hash");
        assert!(a.admits(&name));
        for other in [&b, &none] {
            assert_ne!(other.name(&blob), name);
            assert!(!other.admits(&name), "another tenant's name is turned away");
            assert!(other.admits(&other.name(&blob)));
        }
        assert!(!a.admits(&blob), "a shared name is turned away");
        assert!(!a.admits(&content(0, 0)));
        let mut longer = name;
        longer.len += 1;
        assert!(!a.admits(&longer), "the tag covers the length");
        let mut touched = name;
        touched.hash[0] ^= 1;
        assert!(!a.admits(&touched));
        assert_ne!(
            keyed(&[8u8; 32]).namer(b"a").name(&blob),
            name,
            "another secret, other names"
        );
        // Shared naming is the content's own name and admits anything.
        assert_eq!(BlobScope::Shared.namer(b"a").name(&blob), blob);
        assert!(BlobScope::Shared.namer(b"a").admits(&name));
    }

    #[test]
    fn the_secret_is_never_shown_and_must_be_long_enough() {
        let scope = keyed(b"0123456789abcdef-very-secret");
        let shown = format!("{scope:?}");
        assert!(!shown.contains("very-secret"), "{shown}");
        assert!(shown.contains("BlobSecret(..)"), "{shown}");
        assert!(scope.check().is_ok());
        assert!(keyed(&[1u8; MIN_SECRET_BYTES - 1]).check().is_err());
        assert!(BlobScope::Shared.check().is_ok());
        assert_eq!(BlobSecret::new(vec![1, 2]), BlobSecret::new(vec![1, 2]));
        assert_ne!(BlobSecret::new(vec![1, 2]), BlobSecret::new(vec![1, 3]));
        assert_ne!(BlobSecret::new(vec![1, 2]), BlobSecret::new(vec![1]));
    }
}
