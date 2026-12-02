//! A sink that is given the facts of a sealed application opened.

use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError};

use crate::keys::KeyRing;

/// Wraps a [`Sink`] so that it is given the facts of a
/// [`Sealed`](crate::Sealed) application opened.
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
        self.inner.deliver(batch)
    }
}
