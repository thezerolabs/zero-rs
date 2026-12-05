//! Reading data at rest back on a schedule, to find damage while it can
//! still be put right: a scrub.

/// Reads a store's data at rest back, a bounded step at a time, and checks
/// it against the store's own checksums.
///
/// A scrubber is made once, when the store is opened
/// ([`Log::scrubber`](crate::Log::scrubber),
/// [`BlobStore::scrubber`](crate::BlobStore::scrubber)), and moved to the
/// thread that steps it, which lends it a bounded share of its time. It
/// reads through handles of its own and changes nothing: it never cuts,
/// rewrites, repairs or pins what it reads, and it takes no lock the store's
/// writer takes.
///
/// Damage is reported once: a part of the store found damaged is not read
/// again while the scrubber lives, unless the store puts something else in
/// its place. A part the store lets go of while it is being read (a segment
/// of a log released, a blob removed) is no damage: the scrub leaves it and
/// counts it as skipped.
pub trait Scrub: Send {
    /// Reads and checks about `max_bytes` more, and says what it found.
    ///
    /// A step checks whole units of the store's format (a batch of a log, a
    /// chunk of a blob). It stops at the first unit that takes it to
    /// `max_bytes` or past, and checks one unit at least, however large. It
    /// stops at the first damage it finds, and at the end of a pass.
    fn step(&mut self, max_bytes: u64) -> ScrubStep;
}

/// What one step of a scrub did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubStep {
    /// The bytes it read and checked.
    pub checked: u64,
    /// Whether it ended a pass: every part there was to check when the pass
    /// began has been checked, found damaged or found gone. The next step
    /// begins the next pass.
    pub passed: bool,
    /// The parts it found gone part of the way through: let go of by the
    /// store while the scrub read them. They are not damage.
    pub skipped: u64,
    /// The damage it found, if any.
    pub damage: Option<ScrubDamage>,
}

/// Damage a scrub found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubDamage {
    /// The file the damage is in, by its name in the store: a segment of a
    /// log, or the file of a blob, whose name is the blob's. A blob's name
    /// may be all it takes to read it, so whoever shows this to others
    /// shows it with care.
    pub unit: String,
    /// Where in that file, in bytes from its start: where the unit of the
    /// format that failed its check begins.
    pub offset: u64,
    /// What failed, in words.
    pub why: String,
    /// The checksum, hash or position the store recorded for what is there,
    /// in hexadecimal, and what was found in its place. Both are empty where
    /// the check is not of such a value, as for padding that is not zero.
    pub expected: String,
    /// See [`ScrubDamage::expected`].
    pub found: String,
}
