//! The wrapper that seals what an application stores.

use std::fmt;

use zr_core::{
    Admit, App, ApplyCtx, BlobRef, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn,
    PartitionId, Publish, QueryCtx, ReadSet, SnapshotCtx, StateRead, TableSpec, Timer,
};

use crate::envelope::{self, AadContext, Kind, OpenError, OpenV2Error, SealError, SealV2Error};
use crate::keys::KeyRing;
use crate::nonce::{CounterNonces, NonceSource, SeedError};

/// An application whose stored bytes are encrypted.
///
/// `Sealed<A>` is an [`App`] that behaves exactly like the application `A`
/// it wraps. Its commands, queries, facts, replies, answers, rejections and
/// state are `A`'s own types, and every decision is `A`'s. Only the bytes
/// that are stored differ:
///
/// | what `A` writes in | is sealed as | and opened before `A` reads it in |
/// |---|---|---|
/// | [`encode_fact`](App::encode_fact) | [`Kind::Fact`] | [`decode_fact`](App::decode_fact) |
/// | [`encode_reply`](App::encode_reply) | [`Kind::Reply`] | [`decode_reply`](App::decode_reply) |
/// | [`snapshot`](App::snapshot) | [`Kind::Snapshot`] | [`restore`](App::restore) |
///
/// The sealed form is laid out in the [`envelope`] module. `Sealed` writes
/// version-3 envelopes authenticated against the context the engine passes to
/// each method (`(partition, position, fact_index, fact_count, key)` for
/// facts; `(partition, position, key)` for replies; `(partition, position)`
/// for snapshots) and opens version-1 (when permitted by `KeyStore::allows_v1`),
/// version-2, and version-3 envelopes. `A` writes each
/// item into an empty buffer, whatever buffer `Sealed` is handed, so that
/// it reaches no byte outside its own item. The engine hands every buffer
/// empty: `A` writes into that buffer itself, the header is put in front of
/// the plaintext and sealing happens where the bytes lie, so it costs no
/// allocation once the buffer has the room. Handed a buffer that holds
/// bytes already, `A` writes into a buffer of its own, which is then sealed
/// onto the end. Opening allocates once, for the plaintext.
///
/// Every other method of the trait goes straight to `A`. In particular,
/// what crosses the network is not sealed: commands and queries arrive as
/// the client sent them, and answers, rejections and the items
/// [`publish`](App::publish) sends to subscribers leave as `A` wrote them.
///
/// # What stays in the clear
///
/// Only the three kinds of bytes in the table are sealed. The engine stores
/// more than that beside them: routing keys, times, idempotency keys, and
/// the keys and payloads of timers. An application that must keep those
/// secret has to keep secrets out of them.
///
/// # Replies in server mode
///
/// The log keeps each reply as [`encode_reply`](App::encode_reply) writes
/// it, which `Sealed` seals. What a client is sent is written by
/// [`encode_client_reply`](App::encode_client_reply) instead, which `Sealed`
/// hands to `A`: clients get replies in the clear, as `A` writes them, and
/// so does a client that repeats a command and is answered from the log.
/// Keeping a reply secret on its way to the client is the work of TLS.
/// [`Sealed::open_reply_with_context`] opens the copy in the log (and
/// [`Sealed::open`] with [`Kind::Reply`] opens version-1 copies).
///
/// # Keys and nonces
///
/// The [`KeyRing`] is fixed when the application is built; to rotate, start
/// the process with a ring whose current key is the new one and which still
/// holds the old ones. Nonces come from a [`NonceSource`].
/// [`seeded_by_os`](Sealed::seeded_by_os) takes them from a source seeded by
/// the operating system; read the [`nonce`](crate::nonce) module before
/// seeding one any other way.
///
/// # Seeds chosen by a test
///
/// `Sealed::new` and `Sealed::seeded_by` take nonce randomness from the
/// caller, so that a test can repeat what it sealed byte for byte. A program
/// that chose its own seed or RNG could repeat nonces under one key, so both
/// are built only for the tests of this crate and, with the `testing` feature,
/// for the tests of others:
#[cfg_attr(not(feature = "testing"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "testing", doc = "```")]
/// use zero_rs_seal::nonce::NONCE_LEN;
/// use zero_rs_seal::{KeyRing, Sealed};
///
/// // Without the `testing` feature, this does not compile.
/// fn repeatable<A: zr_core::App>(app: A, keys: KeyRing) -> Sealed<A> {
///     Sealed::new(app, keys, [0x5E; NONCE_LEN])
/// }
/// ```
///
/// `Sealed::seeded_by` is likewise gated behind `testing`:
#[cfg_attr(not(feature = "testing"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "testing", doc = "```")]
/// use zr_base::SimRng;
/// use zero_rs_seal::{KeyRing, Sealed};
///
/// // Without the `testing` feature, this does not compile.
/// fn repeatable_rng<A: zr_core::App>(app: A, keys: KeyRing) -> Sealed<A> {
///     Sealed::seeded_by(app, keys, &SimRng::new(1)).unwrap()
/// }
/// ```
///
/// # Panics
///
/// [`encode_fact`](App::encode_fact) and
/// [`encode_reply`](App::encode_reply) have no way to report a failure, and
/// storing a fact or a reply unsealed, or leaving it out, would be worse
/// than stopping. They panic if sealing fails: if the nonce source has run
/// out, or the plaintext is longer than the cipher can seal, which is more
/// than sixty gigabytes for either cipher. [`snapshot`](App::snapshot)
/// returns `false` in those cases, as if `A` had no snapshots, and leaves
/// the buffer as it found it.
///
/// None of the three panics for what `A` does to the buffer it is handed:
/// an encoder of `A` that clears, shortens or overwrites it changes only its
/// own item, as it would in a bare `A`.
///
/// Opening never panics. Bytes that are damaged, cut short, sealed with a
/// key that is not in the ring or sealed as another kind give a
/// [`CodecError`].
#[derive(Clone)]
pub struct Sealed<A: App, N: NonceSource = CounterNonces> {
    inner: A,
    keys: KeyRing,
    nonces: N,
}

impl<A: App> Sealed<A> {
    /// For tests only: wraps `inner` with nonces started at a seed the
    /// caller chooses. A running application uses
    /// [`seeded_by_os`](Sealed::seeded_by_os). It is built for the tests of
    /// this crate, and with the `testing` feature for the tests of others,
    /// and never otherwise.
    ///
    /// Seals with the current key of `keys` and takes nonces from a new
    /// [`CounterNonces`] started at `seed`, so that a test can repeat what it
    /// sealed byte for byte.
    ///
    /// Outside a test, `seed` would have to be twelve bytes drawn from the
    /// operating system's random number generator, drawn again every time the
    /// process starts, or nonces repeat under the same key and both secrecy
    /// and authenticity are lost. See the [`nonce`](crate::nonce) module for
    /// why. [`seeded_by_os`](Sealed::seeded_by_os) draws them itself, and
    /// reports when it cannot.
    #[cfg(any(test, feature = "testing"))]
    pub fn new(inner: A, keys: KeyRing, seed: [u8; crate::nonce::NONCE_LEN]) -> Sealed<A> {
        Sealed::with_nonces(inner, keys, CounterNonces::new(seed))
    }

    /// Wraps `inner`, sealing with the current key of `keys` and taking
    /// nonces from a new [`CounterNonces`] whose seed is drawn from `entropy`.
    ///
    /// Built only under `cfg(test)` or the `testing` feature so production
    /// callers cannot supply a weak or fixed entropy source by mistake. Use
    /// [`Sealed::seeded_by_os`] or [`Sealed::seeded_by_os_strict`] in
    /// production; deterministic tests pass `zr_base::SimRng`.
    ///
    /// # Errors
    ///
    /// [`SeedError`] if `entropy` fails to produce a seed.
    #[cfg(any(test, feature = "testing"))]
    pub fn seeded_by(
        inner: A,
        keys: KeyRing,
        entropy: &dyn zr_base::Entropy,
    ) -> Result<Sealed<A>, SeedError> {
        Ok(Sealed::with_nonces(
            inner,
            keys,
            CounterNonces::seeded_by(entropy)?,
        ))
    }

    /// Wraps `inner`, sealing with the current key of `keys` and taking
    /// nonces from a new [`CounterNonces`] whose seed is drawn from the
    /// operating system's random number generator. This is the usual way to
    /// build one, once each time the process starts.
    ///
    /// # Errors
    ///
    /// [`SeedError`] if the generator cannot be read.
    pub fn seeded_by_os(inner: A, keys: KeyRing) -> Result<Sealed<A>, SeedError> {
        Ok(Sealed::with_nonces(
            inner,
            keys,
            CounterNonces::seeded_by_os()?,
        ))
    }

    /// Same as [`Sealed::seeded_by_os`], but calls [`KeyRing::forbid_v1`] on
    /// `keys` so legacy version-1 envelopes are refused everywhere.
    ///
    /// # Errors
    ///
    /// [`SeedError`] if the generator cannot be read.
    pub fn seeded_by_os_strict(inner: A, mut keys: KeyRing) -> Result<Sealed<A>, SeedError> {
        keys.forbid_v1();
        Sealed::seeded_by_os(inner, keys)
    }
}

impl<A: App, N: NonceSource> Sealed<A, N> {
    /// Wraps `inner`, sealing with the current key of `keys` and taking
    /// nonces from `nonces`. Pass an [`Arc`](std::sync::Arc) of a source to
    /// share it between several applications that use the same keys.
    pub fn with_nonces(inner: A, keys: KeyRing, nonces: N) -> Sealed<A, N> {
        Sealed {
            inner,
            keys,
            nonces,
        }
    }

    /// Same as [`Sealed::with_nonces`], but calls [`KeyRing::forbid_v1`] on
    /// `keys` so legacy version-1 envelopes are refused everywhere.
    pub fn with_nonces_strict(inner: A, mut keys: KeyRing, nonces: N) -> Sealed<A, N> {
        keys.forbid_v1();
        Sealed::with_nonces(inner, keys, nonces)
    }

    /// The wrapped application.
    pub fn inner(&self) -> &A {
        &self.inner
    }

    /// Gives the wrapped application back.
    pub fn into_inner(self) -> A {
        self.inner
    }

    /// The keys in use.
    pub fn keys(&self) -> &KeyRing {
        &self.keys
    }

    /// The source nonces are taken from.
    pub fn nonces(&self) -> &N {
        &self.nonces
    }

    /// Seals `plain` as a version-1 item of `kind` and appends the sealed form
    /// to `out`. On an error nothing is appended.
    ///
    /// Kept for compatibility with version-1 items; [`App`] methods seal
    /// version-2 envelopes bound to their context.
    pub fn seal(&self, kind: Kind, plain: &[u8], out: &mut Vec<u8>) -> Result<(), SealError> {
        envelope::seal(&self.keys, &self.nonces, kind, plain, out)
    }

    /// Opens version-1 sealed bytes of `kind` and returns what the wrapped
    /// application wrote.
    ///
    /// To open version-2 items (or both versions), use
    /// [`Sealed::open_fact_with_context`], [`Sealed::open_reply_with_context`],
    /// or [`Sealed::open_snapshot_with_context`].
    pub fn open(&self, kind: Kind, sealed: &[u8]) -> Result<Vec<u8>, OpenError> {
        envelope::open(&self.keys, kind, sealed)
    }

    /// Seals encoded fact bytes in a version-2 envelope bound to `ctx`.
    pub fn seal_fact_v2(
        &self,
        ctx: CodecCtx<'_>,
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SealV2Error> {
        envelope::seal_v2(&self.keys, &self.nonces, AadContext::Fact(ctx), plain, out)
    }

    /// Opens a version-1 or version-2 sealed fact in context `ctx`.
    pub fn open_fact_with_context(
        &self,
        ctx: CodecCtx<'_>,
        sealed: &[u8],
    ) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
        envelope::open_with_context(&self.keys, AadContext::Fact(ctx), sealed)
    }

    /// Seals encoded reply bytes in a version-2 envelope bound to `ctx`.
    pub fn seal_reply_v2(
        &self,
        ctx: CodecCtx<'_>,
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SealV2Error> {
        envelope::seal_v2(&self.keys, &self.nonces, AadContext::Reply(ctx), plain, out)
    }

    /// Opens a version-1 or version-2 sealed reply in context `ctx`.
    pub fn open_reply_with_context(
        &self,
        ctx: CodecCtx<'_>,
        sealed: &[u8],
    ) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
        envelope::open_with_context(&self.keys, AadContext::Reply(ctx), sealed)
    }

    /// Seals snapshot bytes in a version-2 envelope bound to `ctx`.
    pub fn seal_snapshot_v2(
        &self,
        ctx: SnapshotCtx,
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SealV2Error> {
        envelope::seal_snapshot_v2(&self.keys, &self.nonces, ctx, plain, out)
    }

    /// Opens a version-1 or version-2 sealed snapshot in context `ctx`.
    pub fn open_snapshot_with_context(
        &self,
        ctx: SnapshotCtx,
        sealed: &[u8],
    ) -> Result<Vec<u8>, OpenV2Error> {
        envelope::open_snapshot_with_context(&self.keys, ctx, sealed)
    }

    /// Runs `encode`, which writes a plaintext into the empty buffer it is
    /// handed and says whether it wrote one, and appends to `out` what it
    /// wrote, sealed in a version-3 envelope bound to `ctx`. Returns what
    /// `encode` returned; when that is `false`, or on an error from the cipher
    /// or context validation, `out` is left as it was.
    fn sealing_v3(
        &self,
        ctx: AadContext<'_>,
        out: &mut Vec<u8>,
        encode: impl FnOnce(&mut Vec<u8>) -> bool,
    ) -> Result<bool, SealV2Error> {
        if out.is_empty() {
            let draft = envelope::begin_v3_in_front(&self.keys, &self.nonces, ctx)?;
            if !encode(out) {
                out.clear();
                return Ok(false);
            }
            envelope::finish_v2_in_front(draft, out)?;
            return Ok(true);
        }
        let draft = envelope::begin_v3(&self.keys, &self.nonces, ctx, out)?;
        let mut plain = Vec::new();
        if !encode(&mut plain) {
            envelope::abandon_v2(draft, out);
            return Ok(false);
        }
        out.extend_from_slice(&plain);
        envelope::finish_v2(draft, out)?;
        Ok(true)
    }
}

impl<A: App + fmt::Debug, N: NonceSource> fmt::Debug for Sealed<A, N> {
    /// Shows the wrapped application and the ids of the keys, never the
    /// keys themselves.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("inner", &self.inner)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// Stops because a fact or a reply could not be sealed.
#[cold]
fn cannot_seal(what: &str, error: SealV2Error) -> ! {
    panic!("{what} could not be sealed: {error}")
}

impl<A: App, N: NonceSource> App for Sealed<A, N> {
    type Command = A::Command;
    type Query = A::Query;
    type Fact = A::Fact;
    type Reply = A::Reply;
    type Answer = A::Answer;
    type Rejection = A::Rejection;
    type State = A::State;

    fn init(&self, partition: PartitionId) -> Self::State {
        self.inner.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        self.inner.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        self.inner.apply(state, fact, ctx)
    }

    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        self.inner.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        self.inner.publish(key, fact, out);
    }

    fn on_timer(&self, state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        self.inner.on_timer(state, timer)
    }

    const TRACKS_BLOBS: bool = A::TRACKS_BLOBS;

    fn blob_refs(&self, fact: &Self::Fact, out: &mut Vec<BlobRef>) {
        self.inner.blob_refs(fact, out)
    }

    fn tables(&self) -> &[TableSpec] {
        self.inner.tables()
    }

    fn prefetch(&self, command: &Self::Command, key: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch(command, key, reads)
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.inner.route_key(placement_key)
    }

    fn admit(
        &self,
        state: &Self::State,
        key: &[u8],
        caller: &[u8],
        after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        self.inner.admit(state, key, caller, after, store)
    }

    fn prefetch_query(&self, query: &Self::Query, key: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch_query(query, key, reads)
    }

    fn prefetch_admit(&self, key: &[u8], caller: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch_admit(key, caller, reads)
    }

    fn apply_reads(&self, fact: &Self::Fact, reads: &mut ReadSet) {
        self.inner.apply_reads(fact, reads)
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut zr_core::TimerPlan) {
        self.inner.apply_timers(fact, key, timers)
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let sealed = self.sealing_v3(AadContext::Fact(*ctx), out, |out| {
            self.inner.encode_fact(fact, ctx, out);
            true
        });
        if let Err(error) = sealed {
            cannot_seal("a fact", error);
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        match envelope::open_with_context(&self.keys, AadContext::Fact(*ctx), bytes)? {
            DecodeOutcome::Value(plain) => self.inner.decode_fact(&plain, ctx),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unsupported decode outcome")),
        }
    }

    fn has_sealed_facts(&self) -> bool {
        true
    }

    fn open_fact_bytes(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        match envelope::open_with_context(&self.keys, AadContext::Fact(*ctx), bytes)? {
            DecodeOutcome::Value(plain) => {
                if self.inner.has_sealed_facts() {
                    self.inner.open_fact_bytes(&plain, ctx)
                } else {
                    Ok(DecodeOutcome::Value(plain))
                }
            }
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unsupported decode outcome")),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let sealed = self.sealing_v3(AadContext::Reply(*ctx), out, |out| {
            self.inner.encode_reply(reply, ctx, out);
            true
        });
        if let Err(error) = sealed {
            cannot_seal("a reply", error);
        }
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        match envelope::open_with_context(&self.keys, AadContext::Reply(*ctx), bytes)? {
            DecodeOutcome::Value(plain) => self.inner.decode_reply(&plain, ctx),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unsupported decode outcome")),
        }
    }

    fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        // The plaintext is written into a buffer that holds nothing else,
        // so sealing fails only on invalid context, missing/erased key,
        // want of a nonce, or length overflow.
        self.sealing_v3(AadContext::Snapshot(ctx), out, |out| {
            self.inner.snapshot(state, ctx, out)
        })
        .unwrap_or(false)
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        let plain = envelope::open_snapshot_with_context(&self.keys, ctx, bytes)?;
        self.inner.restore(&plain, ctx)
    }

    fn erases<'a>(&self, fact: &'a Self::Fact) -> Option<&'a [u8]> {
        self.inner.erases(fact)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Self::Command, CodecError> {
        self.inner.decode_command(name, payload)
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Self::Query, CodecError> {
        self.inner.decode_query(name, payload)
    }

    /// The wrapped application's own form, in the clear: what is sealed is
    /// what is stored, not what a client is sent.
    fn encode_client_reply(&self, reply: &Self::Reply, out: &mut Vec<u8>) {
        self.inner.encode_client_reply(reply, out)
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        self.inner.encode_answer(answer, out)
    }

    fn encode_rejection(&self, rejection: &Self::Rejection, out: &mut Vec<u8>) {
        self.inner.encode_rejection(rejection, out)
    }
}
