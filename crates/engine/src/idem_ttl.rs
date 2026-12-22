//! Engine-facing adapter over `zr-state`'s TTL-bounded [`TtlIdempotencyStore`].
//!
//! [`EngineTtlIdem`] binds a [`TtlIdempotencyStore`] to a [`StateStore`] backing
//! store and translates `zr-core` command coordinates (`NamespaceId`,
//! [`IdemKey`], routing key, optional caller scope, [`Lsn`], and [`Timestamp`])
//! into fixed 32-byte spillover keys with deterministic millisecond TTL
//! enforcement.

use zr_base::NamespaceId;
use zr_core::{IdemKey, Lsn, StateStore, StoreError, Timestamp};
pub use zr_state::idem_store::{
    CountingBloomFilter, DEFAULT_BLOOM_PARTITIONS, DEFAULT_BLOOM_SLICE_COUNTERS,
    DEFAULT_IDEM_MAX_REPLY_BYTES, DEFAULT_IDEM_RAM_CAPACITY, DEFAULT_IDEM_RAM_MAX_BYTES,
    DEFAULT_IDEM_TTL_MS, IDEM_EXP_END, IDEM_EXP_KEY_LEN, IDEM_EXP_PREFIX, IDEM_KEY_LEN,
    IDEM_KEY_PREFIX, IDEM_TABLE_ID, IdemHit, TtlIdemConfig, TtlIdemStats, TtlIdempotencyStore,
    derive_idem_key_32, idem_table_spec,
};

/// Converts a nanosecond [`Timestamp`] to whole milliseconds.
#[inline]
pub const fn timestamp_to_ms(ts: Timestamp) -> u64 {
    ts.0 / 1_000_000
}

/// Engine-level TTL-bounded idempotency store backed by a `zr-state`
/// [`StateStore`].
#[derive(Debug)]
pub struct EngineTtlIdem<S: StateStore> {
    store: S,
    inner: TtlIdempotencyStore,
}

impl<S: StateStore> EngineTtlIdem<S> {
    /// Creates a new engine TTL idempotency store over `store`, automatically
    /// recovering any persisted idempotency entries and Bloom counts when
    /// `store` already holds state (`position > 0`).
    pub fn new(store: S, config: TtlIdemConfig) -> Self {
        let mut inner = TtlIdempotencyStore::new(config);
        if store.position().0 > 0 {
            let _ = inner.recover(&store, 0);
        }
        Self { store, inner }
    }

    /// Rebuilds the in-RAM counting Bloom filter from persisted `zr-state`
    /// spillover entries after a restart, returning the count of unexpired
    /// entries found.
    pub fn recover(&mut self, now: Timestamp) -> Result<usize, StoreError> {
        self.inner.recover(&self.store, timestamp_to_ms(now))
    }

    /// Looks up a command's cached reply for `(namespace_id, idem_key, routing_key, scope)`
    /// at `now`. Returns `Ok(None)` when absent or expired past TTL.
    pub fn lookup(
        &mut self,
        namespace_id: NamespaceId,
        idem_key: IdemKey,
        routing_key: &[u8],
        scope: Option<&[u8]>,
        now: Timestamp,
    ) -> Result<Option<IdemHit>, StoreError> {
        let key_32 = derive_idem_key_32(idem_key, routing_key, scope);
        self.lookup_key32(namespace_id, key_32, now)
    }

    /// Looks up a pre-derived 32-byte idempotency key for `namespace_id` at `now`.
    #[doc(hidden)]
    pub fn lookup_key32(
        &mut self,
        namespace_id: NamespaceId,
        key_32: [u8; 32],
        now: Timestamp,
    ) -> Result<Option<IdemHit>, StoreError> {
        self.inner
            .get(&mut self.store, namespace_id, key_32, timestamp_to_ms(now))
    }

    /// Read-only duplicate check without mutating RAM or `zr-state`.
    pub fn peek(
        &self,
        namespace_id: NamespaceId,
        idem_key: IdemKey,
        routing_key: &[u8],
        scope: Option<&[u8]>,
        now: Timestamp,
    ) -> Result<Option<IdemHit>, StoreError> {
        let key_32 = derive_idem_key_32(idem_key, routing_key, scope);
        self.inner
            .peek(&self.store, namespace_id, key_32, timestamp_to_ms(now))
    }

    /// Remembers a command's reply using the configured default TTL.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit namespace, idempotency key, routing key, scope, LSN, reply, and timestamp"
    )]
    pub fn remember(
        &mut self,
        namespace_id: NamespaceId,
        idem_key: IdemKey,
        routing_key: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let key_32 = derive_idem_key_32(idem_key, routing_key, scope);
        self.inner.record(
            &mut self.store,
            namespace_id,
            key_32,
            lsn,
            reply,
            timestamp_to_ms(now),
        )
    }

    /// Remembers a command's reply with an explicit `ttl_ms`.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit namespace, idempotency key, routing key, scope, LSN, reply, timestamp, and TTL"
    )]
    pub fn remember_with_ttl(
        &mut self,
        namespace_id: NamespaceId,
        idem_key: IdemKey,
        routing_key: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
        now: Timestamp,
        ttl_ms: u64,
    ) -> Result<(), StoreError> {
        let key_32 = derive_idem_key_32(idem_key, routing_key, scope);
        self.inner.record_with_ttl(
            &mut self.store,
            namespace_id,
            key_32,
            lsn,
            reply,
            timestamp_to_ms(now),
            ttl_ms,
        )
    }

    /// Remembers a batch of `(namespace_id, idem_key, routing_key, scope, lsn, reply)`
    /// entries at `now` using the configured default TTL.
    pub fn remember_batch<'a, I>(&mut self, now: Timestamp, entries: I) -> Result<usize, StoreError>
    where
        I: IntoIterator<
            Item = (
                NamespaceId,
                IdemKey,
                &'a [u8],
                Option<&'a [u8]>,
                Lsn,
                &'a [u8],
            ),
        >,
    {
        let now_ms = timestamp_to_ms(now);
        self.inner.record_batch(
            &mut self.store,
            now_ms,
            entries
                .into_iter()
                .map(|(ns, idem_key, routing_key, scope, lsn, reply)| {
                    (
                        ns,
                        derive_idem_key_32(idem_key, routing_key, scope),
                        lsn,
                        reply,
                    )
                }),
        )
    }

    /// Remembers a batch of pre-derived `(namespace_id, key_32, lsn, reply)`
    /// entries at `now` using the configured default TTL.
    #[doc(hidden)]
    pub fn remember_key32_batch<'a, I>(
        &mut self,
        now: Timestamp,
        entries: I,
    ) -> Result<usize, StoreError>
    where
        I: IntoIterator<Item = (NamespaceId, [u8; 32], Lsn, &'a [u8])>,
    {
        self.inner
            .record_batch(&mut self.store, timestamp_to_ms(now), entries)
    }

    /// Returns the active [`TtlIdemConfig`].
    #[inline]
    pub const fn config(&self) -> TtlIdemConfig {
        self.inner.config()
    }

    /// Reclaims up to `max_entries` expired spillover entries at `now`.
    pub fn expire_batch(
        &mut self,
        now: Timestamp,
        max_entries: usize,
    ) -> Result<usize, StoreError> {
        self.inner
            .expire_batch(&mut self.store, timestamp_to_ms(now), max_entries)
    }

    /// Live entries currently held in the hot RAM ring.
    #[inline]
    pub const fn ram_len(&self) -> usize {
        self.inner.ram_len()
    }

    /// Configured hot RAM ring capacity.
    #[inline]
    pub const fn ram_capacity(&self) -> usize {
        self.inner.ram_capacity()
    }

    /// Spilled expiry records currently tracked in `zr-state`.
    #[inline]
    pub const fn spilled_count(&self) -> u64 {
        self.inner.spilled_count()
    }

    /// Total cached reply bytes currently held inside the hot RAM ring.
    #[inline]
    pub const fn ram_reply_bytes(&self) -> usize {
        self.inner.ram_reply_bytes()
    }

    /// Estimated bounded RAM footprint in bytes.
    pub fn estimated_ram_bytes(&self) -> usize {
        self.inner.estimated_ram_bytes()
    }

    /// Cumulative lookup, spillover, and expiration counters.
    #[inline]
    pub const fn stats(&self) -> TtlIdemStats {
        self.inner.stats()
    }

    /// Shared access to the underlying `zr-state` store.
    #[inline]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Mutable access to the underlying `zr-state` store.
    #[inline]
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Consumes this wrapper and returns the underlying `zr-state` store.
    #[inline]
    pub fn into_store(self) -> S {
        self.store
    }
}

#[cfg(test)]
mod tests {
    use zr_state::MemStore;

    use super::*;

    #[test]
    fn engine_ttl_idem_enforces_namespace_and_scope_isolation_and_ttl() {
        let store = MemStore::new(&[idem_table_spec(IDEM_TABLE_ID)]);
        let cfg = TtlIdemConfig {
            table: IDEM_TABLE_ID,
            ram_capacity: 2,
            ttl_ms: 500,
            bloom_partitions: 4,
            bloom_slice_counters: 128,
            ..TtlIdemConfig::default()
        };
        let mut idem = EngineTtlIdem::new(store, cfg);
        let ns1 = NamespaceId::new(1);
        let ns2 = NamespaceId::new(2);
        let t0 = Timestamp(1_000_000_000); // 1000 ms

        idem.remember(
            ns1,
            IdemKey(7),
            b"acct-1",
            Some(b"alice"),
            Lsn(1),
            b"r1",
            t0,
        )
        .unwrap();
        idem.remember(
            ns2,
            IdemKey(7),
            b"acct-1",
            Some(b"alice"),
            Lsn(2),
            b"r2",
            t0,
        )
        .unwrap();
        idem.remember(ns1, IdemKey(8), b"acct-2", Some(b"bob"), Lsn(3), b"r3", t0)
            .unwrap();
        // First entry spilled to zr-state.
        assert_eq!(idem.ram_len(), 2);
        assert_eq!(idem.spilled_count(), 1);

        let inside = Timestamp(1_400_000_000); // 1400 ms (< 1500 ms)
        let h1 = idem
            .lookup(ns1, IdemKey(7), b"acct-1", Some(b"alice"), inside)
            .unwrap()
            .unwrap();
        assert_eq!(h1.reply, b"r1");
        assert!(h1.from_spillover);

        // Different scope must not match.
        assert!(
            idem.lookup(ns1, IdemKey(7), b"acct-1", Some(b"mallory"), inside)
                .unwrap()
                .is_none()
        );

        let h2 = idem
            .lookup(ns2, IdemKey(7), b"acct-1", Some(b"alice"), inside)
            .unwrap()
            .unwrap();
        assert_eq!(h2.reply, b"r2");
        assert!(!h2.from_spillover);

        // Past TTL (1600 ms >= 1500 ms).
        let after = Timestamp(1_600_000_000);
        assert!(
            idem.lookup(ns1, IdemKey(7), b"acct-1", Some(b"alice"), after)
                .unwrap()
                .is_none()
        );
        assert!(
            idem.lookup(ns2, IdemKey(7), b"acct-1", Some(b"alice"), after)
                .unwrap()
                .is_none()
        );
    }
}
