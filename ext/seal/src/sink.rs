//! A sink that is given the facts of a sealed application opened.

use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError};

use crate::envelope::{self, Kind};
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
/// stays where it was. A fact is never handed on sealed. To export facts
/// sealed under a key that was rotated out, keep that key in the ring given
/// here.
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
/// [`decode_fact`](zr_core::App::decode_fact) under `Sealed` does.
pub struct OpeningSink<S: Sink> {
    inner: S,
    keys: KeyRing,
}

impl<S: Sink> OpeningSink<S> {
    /// `inner`, given facts opened with `keys`.
    pub fn new(inner: S, keys: KeyRing) -> OpeningSink<S> {
        OpeningSink { inner, keys }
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
            for (i, fact) in record.facts.iter().enumerate() {
                let plain = envelope::open(&self.keys, Kind::Fact, fact).map_err(|error| {
                    SinkError(format!(
                        "fact {i} of the record at position {} of partition {} does not open: \
                         {error}",
                        record.lsn.0, record.partition
                    ))
                })?;
                facts.push(plain);
            }
            opened.push(facts);
        }
        let plain: Vec<Committed<'_>> = batch
            .iter()
            .zip(&opened)
            .map(|(record, facts)| Committed {
                partition: record.partition,
                lsn: record.lsn,
                at: record.at,
                key: record.key,
                facts: facts.iter().map(Vec::as_slice).collect(),
            })
            .collect();
        self.inner.deliver(&plain)
    }
}
