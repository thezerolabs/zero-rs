//! A sink that is given the facts of a sealed application opened.

use zr_core::{
    CodecCtx, Committed, DecodeOutcome, Lsn, PartitionId, Position, Sink, SinkError, SinkEvent,
};

use crate::envelope::{self, AadContext};
use crate::keys::KeyRing;

/// Wraps a [`Sink`] so that it is given the facts of a
/// [`Sealed`](crate::Sealed) application opened.
///
/// The engine hands a sink each fact as the log keeps it, and under
/// `Sealed` the log keeps facts sealed: a sink that writes them out exports
/// ciphertext. Wrapped in an `OpeningSink` with the application's
/// [`KeyRing`], it is given each fact's bytes as the wrapped application
/// encoded them, before sealing. Everything else about a record (its
/// partition, position, time and routing key) is handed on as it is; none
/// of it is sealed.
///
/// A batch is opened whole before any of it is handed on. If a fact does
/// not open (it was sealed under a key that is not in the ring, it is
/// damaged, or it was never sealed), nothing of the batch is handed on and
/// [`Sink::deliver`] fails with the partition and position of that record,
/// so the follower tries the batch again later and the sink's position
/// stays where it was. A fact is never handed on sealed, and never skipped.
/// To export facts sealed under a key that was rotated out, keep that key
/// in the ring given here.
///
/// A fact that never opens, a damaged one or one whose key is gone, so
/// holds the export of its partition at that position for good: every try
/// fails the same way. The operator sees it where the runtime reports what
/// is wrong with each follower: the error names the fact, its record's
/// position and partition, and how many batches this sink has refused so
/// far, a count that keeps rising while the export is held. The export
/// goes on once the sink is made again with a ring that opens the fact;
/// a fact that is damaged has to be dealt with by hand, since dropping it
/// from the export is not this sink's to decide.
///
/// ```
/// use zero_rs_seal::{Algorithm, KeyRing, OpeningSink};
/// # use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError};
/// # struct Files;
/// # impl Sink for Files {
/// #     fn name(&self) -> &str { "files" }
/// #     fn position(&mut self, _: PartitionId) -> Result<Lsn, SinkError> { Ok(Lsn(0)) }
/// #     fn deliver(&mut self, _: &[Committed<'_>]) -> Result<(), SinkError> { Ok(()) }
/// # }
///
/// let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &[7u8; 32]).unwrap();
/// // The same ring the application is sealed with, and the sink that
/// // writes the facts out.
/// let sink = OpeningSink::new(Files, keys);
/// # let _ = sink;
/// ```
///
/// Opening allocates the plaintext of each fact, as
/// [`decode_fact`](zr_core::App::decode_fact) under `Sealed` does. The
/// plaintexts of a batch are kept until the wrapped sink returns and are
/// then freed as they are, not overwritten first, so the opened text can
/// stay in freed memory until the allocator hands that memory out again;
/// so can whatever the wrapped sink copies. A fact that fails to open
/// leaves no text of its own: the decryption overwrites its output with
/// zeros before it reports the failure. The facts of the batch opened
/// before it are freed as they are too.
pub struct OpeningSink<S: Sink> {
    inner: S,
    keys: KeyRing,
    refused: u64,
}

impl<S: Sink> OpeningSink<S> {
    /// `inner`, given facts opened with `keys`.
    pub fn new(inner: S, keys: KeyRing) -> OpeningSink<S> {
        OpeningSink {
            inner,
            keys,
            refused: 0,
        }
    }

    /// The sink this one hands the opened facts to.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// The ring the facts are opened with.
    pub fn keys(&self) -> &KeyRing {
        &self.keys
    }
}

impl<S: Sink> Sink for OpeningSink<S> {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        self.inner.position(partition)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut opened = Vec::with_capacity(batch.len());
        for record in batch {
            let mut facts = Vec::with_capacity(record.facts.len());
            let ctx = CodecCtx::new(
                record.partition,
                record.key,
                Position {
                    partition: record.partition,
                    lsn: record.lsn,
                },
            );
            let fact_count = record.facts.len() as u32;
            for (i, fact) in record.facts.iter().enumerate() {
                let fact_ctx = ctx.with_fact_position(i as u32, fact_count);
                let plain = match envelope::open_with_context(
                    &self.keys,
                    AadContext::Fact(fact_ctx),
                    fact,
                ) {
                    Ok(DecodeOutcome::Value(plain)) => plain,
                    Ok(DecodeOutcome::Erased { by }) => {
                        self.refused = self.refused.saturating_add(1);
                        return Err(SinkError(format!(
                            "fact {i} of the record at position {} of partition {} was erased at \
                             partition {} lsn {}; batches refused so far: {}",
                            record.lsn.0, record.partition, by.partition, by.lsn.0, self.refused
                        )));
                    }
                    Ok(_) => {
                        self.refused = self.refused.saturating_add(1);
                        return Err(SinkError(format!(
                            "fact {i} of the record at position {} of partition {} returned an \
                             unsupported decode outcome; batches refused so far: {}",
                            record.lsn.0, record.partition, self.refused
                        )));
                    }
                    Err(error) => {
                        self.refused = self.refused.saturating_add(1);
                        return Err(SinkError(format!(
                            "fact {i} of the record at position {} of partition {} does not \
                             open: {error}; batches refused so far: {}",
                            record.lsn.0, record.partition, self.refused
                        )));
                    }
                };
                facts.push(plain);
            }
            opened.push(facts);
        }
        let plain: Vec<Committed<'_>> = batch
            .iter()
            .zip(&opened)
            .map(|(record, facts)| {
                Committed::new(
                    record.partition,
                    record.lsn,
                    record.at,
                    record.key,
                    facts.iter().map(Vec::as_slice).collect(),
                )
            })
            .collect();
        self.inner.deliver(&plain)
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.inner.event(event)
    }
}
