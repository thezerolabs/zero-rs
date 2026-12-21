//! [`PayloadDecryptor`] implementation backed by a [`KeyRing`] for opening
//! sealed facts during observer delivery and catch-up replay.

use zr_base::{DecryptOutcome, NamespaceId, PayloadDecryptor};
use zr_core::{CodecCtx, DecodeOutcome, Lsn, PartitionId, Position};

use crate::envelope::{self, AadContext};
use crate::keys::KeyRing;

/// [`PayloadDecryptor`] that opens AEAD-sealed facts using a [`KeyRing`].
///
/// Opens envelope v3, v2, and (when permitted by [`KeyRing::allows_v1`]) v1
/// facts via [`envelope::open_with_context`], returning
/// [`DecryptOutcome::Erased`] when the sealing key has been cryptographically
/// erased or when `ciphertext` carries an in-place `ZRE1` erasure marker.
#[derive(Clone)]
pub struct KeyRingPayloadDecryptor {
    keys: KeyRing,
    partition: PartitionId,
}

impl KeyRingPayloadDecryptor {
    /// Creates a fact decryptor for partition `0` backed by `keys`.
    pub fn new(keys: KeyRing) -> Self {
        Self::for_partition(keys, 0)
    }

    /// Creates a fact decryptor scoped to `partition` backed by `keys`.
    pub fn for_partition(keys: KeyRing, partition: PartitionId) -> Self {
        Self { keys, partition }
    }

    /// The key ring used to open sealed facts.
    pub fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// The partition bound into envelope v2 AAD checks.
    pub fn partition(&self) -> PartitionId {
        self.partition
    }
}

impl std::fmt::Debug for KeyRingPayloadDecryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRingPayloadDecryptor")
            .field("partition", &self.partition)
            .finish_non_exhaustive()
    }
}

impl PayloadDecryptor for KeyRingPayloadDecryptor {
    fn decrypt(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        match self.decrypt_outcome(cursor, namespace_id, key, ciphertext)? {
            DecryptOutcome::Plaintext(plain) => Ok(plain),
            DecryptOutcome::Erased => Err("fact was cryptographically erased".to_string()),
        }
    }

    fn decrypt_outcome(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        self.decrypt_fact_outcome(cursor, namespace_id, key, 0, 1, ciphertext)
    }

    fn decrypt_fact_outcome(
        &self,
        cursor: u64,
        _namespace_id: NamespaceId,
        key: &[u8],
        fact_index: u32,
        fact_count: u32,
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        if ciphertext.starts_with(b"ZRE1") {
            return Ok(DecryptOutcome::Erased);
        }
        let ctx = CodecCtx::new(
            self.partition,
            key,
            Position {
                partition: self.partition,
                lsn: Lsn(cursor),
            },
        )
        .with_fact_position(fact_index, fact_count);
        match envelope::open_with_context(&self.keys, AadContext::Fact(ctx), ciphertext) {
            Ok(DecodeOutcome::Value(plain)) => Ok(DecryptOutcome::Plaintext(plain)),
            Ok(DecodeOutcome::Erased { .. }) => Ok(DecryptOutcome::Erased),
            Ok(_) => Err("unsupported sealed fact decode outcome".to_string()),
            Err(err) => Err(err.to_string()),
        }
    }
}
