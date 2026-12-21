//! Decryption hooks shared across the engine, runtime, and sealing extensions
//! for observer catch-up and live delta delivery.

use crate::id::NamespaceId;

/// Outcome returned by [`PayloadDecryptor::decrypt_outcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptOutcome {
    /// Decrypted plaintext bytes.
    Plaintext(Vec<u8>),
    /// Cryptographically erased fact or record (`ZRE1` marker or destroyed
    /// scope key) to skip during catch-up without error.
    Erased,
}

/// Optional decryption hook invoked when reading encrypted key-scoped payloads
/// during observer delivery or catch-up replay.
pub trait PayloadDecryptor: Send + Sync {
    /// Decrypts `ciphertext` for `(cursor, namespace_id, key)` into plaintext
    /// bytes.
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String>;

    /// Decrypts `ciphertext` into [`DecryptOutcome::Plaintext`], or returns
    /// [`DecryptOutcome::Erased`] when `ciphertext` begins with the `ZRE1`
    /// in-place erasure magic (or when overridden by a key-store-aware
    /// decryptor for a tombstoned scope key).
    fn decrypt_outcome(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        if ciphertext.starts_with(b"ZRE1") {
            return Ok(DecryptOutcome::Erased);
        }
        self.decrypt(cursor, namespace_id, key, ciphertext)
            .map(DecryptOutcome::Plaintext)
    }

    /// Decrypts a single fact at `(fact_index, fact_count)` within the record
    /// at `(cursor, namespace_id, key)`. Defaults to [`Self::decrypt_outcome`]
    /// for decryptors that do not bind per-fact position into associated data.
    fn decrypt_fact_outcome(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        _fact_index: u32,
        _fact_count: u32,
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        self.decrypt_outcome(cursor, namespace_id, key, ciphertext)
    }
}

impl<F> PayloadDecryptor for F
where
    F: Fn(u64, NamespaceId, &[u8], &[u8]) -> Result<Vec<u8>, String> + Send + Sync,
{
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        (self)(cursor, namespace_id, key, ciphertext)
    }
}

/// Pass-through decryptor that returns bytes unchanged.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoopDecryptor;

impl PayloadDecryptor for NoopDecryptor {
    fn decrypt(
        &self,
        _cursor: u64,
        _namespace_id: NamespaceId,
        _key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        Ok(ciphertext.to_vec())
    }
}
