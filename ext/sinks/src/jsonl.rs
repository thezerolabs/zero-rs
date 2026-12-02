//! A sink that appends committed records to files of JSON Lines.
//!
//! # The files
//!
//! A sink writes into one directory. Its files are named
//! `<name>-<number>.jsonl`, where the number counts from 1 and is written
//! with at least six digits: `facts-000001.jsonl`, `facts-000002.jsonl` and
//! so on. Beside them lies the sink's lock file, `<name>.lock`, which
//! [`JsonlSink::open`] locks and whose content nothing reads.
//!
//! Every line is one JSON value followed by a line feed (0x0A). There
//! are no spaces between the parts of a line and no other line breaks.
//!
//! The first line of every file is its header:
//!
//! ```text
//! {"positions":[[0,41],[3,7]]}
//! ```
//!
//! It lists, in order of partition, each partition's last position
//! delivered before the file was begun, as `[partition,position]`. It is
//! what lets the sink start again from its newest file alone, so older
//! files can be moved away or deleted at any time. The header of the first
//! file is `{"positions":[]}`.
//!
//! Every other line is one committed record:
//!
//! ```text
//! {"partition":0,"position":42,"time":1764460800000000000,"key":"account-1","facts":["deposited 5",{"b64":"AAEC/w=="}]}
//! ```
//!
//! | field | value |
//! |---|---|
//! | `partition` | the partition the record is in |
//! | `position` | the record's position in that partition's log |
//! | `time` | the time stamped on the record, in nanoseconds since the Unix epoch |
//! | `key` | the routing key of the command that caused the record |
//! | `facts` | the record's facts in order; `[]` for a record with none |
//!
//! All five fields are always present, in this order. The three numbers are
//! whole numbers written in full. `time`, and in principle `position`, can
//! be larger than 2^53, which a reader that keeps numbers as doubles does
//! not hold exactly.
//!
//! A key or a fact is bytes, and is written in one of two ways:
//!
//! * If the bytes are valid UTF-8 and hold no control character (U+0000 to
//!   U+001F and U+007F to U+009F), as a JSON string. In it `"` is written
//!   `\"`, `\` is written `\\`, and the line and paragraph separators are
//!   written `\u2028` and `\u2029`; every other character is written as
//!   itself.
//! * Otherwise as an object with the one member `b64`, holding the bytes in
//!   standard base64 with padding: `{"b64":"AAEC/w=="}`.
//!
//! A reader can tell a record from a header by the `partition` member, and
//! should take only whole lines as records: the end of the newest file may
//! be a line still being written.
//!
//! # Positions, restarts and crashes
//!
//! The position of a partition is the position of its last record in the
//! files. Nothing else records it, so there is no moment at which a record
//! is written and its position is not, or the other way round.
//!
//! The sink reads and writes its files through the storage interface of
//! `zero-rs-io`: [`JsonlSink::open`] works in a directory of the system,
//! and [`JsonlSink::open_in`] in any [`Dir`], such as one on the simulated
//! disk that the tests crash.
//!
//! When it opens, the sink finds the file with the highest number, reads its
//! header and then every line after it. A last line with no line feed is
//! the torn end of a write that a crash interrupted; it is cut off. So is
//! everything from a line that holds a zero byte, which is what a
//! filesystem can leave after a power failure where data was never written
//! and which this sink never writes. What remains is synced before any
//! position is reported.
//!
//! A batch is written and then synced once, and [`Sink::deliver`] returns
//! `Ok` only after the sync. A record at or below its partition's position
//! is left out, so when the engine delivers a record again, as it may, the
//! files still hold it once. Together: across restarts and crashes at any
//! point, every delivered record is in the files exactly once and in
//! order.
//!
//! # Rotation
//!
//! When a batch arrives and the current file holds at least one record and
//! has reached [`JsonlConfig::max_file_bytes`], the next file is begun
//! first. A batch is never split across files, so a file can be larger than
//! the limit by one batch. The new file is written under a temporary name
//! with its header, synced, renamed, and the directory synced, so a file
//! with a final name always has a whole header. A crash on the way leaves
//! either the old file as the newest or the new one, and at worst a
//! `.jsonl.tmp` file that the next rotation overwrites.
//!
//! The sink never deletes a file. Keeping, shipping and removing old files
//! is up to whoever runs it. The newest file has to stay where it is: it is
//! the only record of how far each partition got.
//!
//! # Failures
//!
//! If writing or syncing fails, `deliver` returns the error and nothing of
//! that batch counts as delivered. Bytes written before a failed sync may
//! never reach the disk even if a later sync succeeds, so the sink gives up
//! its file handle and, before it does anything else, cuts the file back to
//! the last length it knows to be durable, reads the files again, and
//! checks that they hold exactly what it delivered. The engine delivers the
//! batch again, and the sink carries on from there. While the files cannot
//! be put right, every call returns an error. Each try cuts the file again,
//! even when it already looks cut: a failed sync can leave the cut itself
//! off the disk. A start cuts the newest file back to its last whole line
//! for the same reason.
//!
//! Reading is strict. A header counts only if it is exactly as this sink
//! writes one, and a complete line only if it is exactly as this sink
//! writes a record, down to the escapes in a string and the padding of
//! base64, with a position above the last of its partition. So whatever the
//! sink counts as delivered is a line any reader of JSON can read. A file
//! that holds anything else, apart from the two kinds of torn end described
//! above, makes `open` fail and is left untouched: it is not this sink's to
//! repair.
//!
//! # Limits
//!
//! * One sink at a time may use a directory and name. Nothing stops a
//!   second one, and two would damage each other's files.
//! * Positions are kept for at most [`JsonlConfig::max_partitions`]
//!   partitions; a record of one more partition is refused.
//! * Memory does not grow with the size of a file, a batch or a line: files
//!   are read and written through fixed buffers.
//! * The directory is synced after a file is created or renamed, unless
//!   the filesystem says it cannot sync a directory. Unix only, as the
//!   storage interface of `zero-rs-io` is.
//! * If the process stops in the moment between a failed sync and the cut
//!   that follows it, and the machine keeps running, the next start can
//!   count lines as delivered that the failing disk never took.
//! * Lines carry no checksum. A byte that changes on the disk after it was
//!   synced is noticed only if the line is then not one this sink writes.
//!   A digit changed in the last position of a partition, or in the header
//!   of a file that holds no record of that partition yet, moves where the
//!   sink resumes: records are then left out, or written again.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError};
use zr_io::{Dir, File, Pending, StdDir, StdOptions, SyncMode, check_name};

use crate::format::{self, HeaderError, RecordLine};

/// The size at which a file is closed and the next begun, unless the
/// configuration says otherwise: 64 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 << 20;

/// The number of partitions a sink keeps positions for, unless the
/// configuration says otherwise.
pub const DEFAULT_MAX_PARTITIONS: usize = 1024;

/// The most partitions any sink keeps positions for.
pub const MAX_PARTITIONS: usize = 65_536;

/// The name of a sink, unless the configuration says otherwise.
pub const DEFAULT_NAME: &str = "facts";

/// The longest name a sink can have, in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// The size of the buffer records are written through.
const WRITE_BUFFER: usize = 64 << 10;

/// The size of the buffer a file is read through at the start.
const READ_BUFFER: usize = 64 << 10;

/// What the name of a sink's lock file ends with: `facts.lock` for a sink
/// named `facts`.
const LOCK_SUFFIX: &str = ".lock";

/// Where and how a [`JsonlSink`] writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonlConfig {
    /// The directory the files are kept in. It is created if it is missing.
    /// A sink opened with [`JsonlSink::open_in`] is given its directory, and
    /// uses this only to say in an error which files it means.
    pub dir: PathBuf,
    /// The sink's name, which is also the first part of every file name.
    /// One to [`MAX_NAME_LEN`] ASCII letters, digits, `_`, `.` and `-`,
    /// starting with a letter or a digit. Default: [`DEFAULT_NAME`].
    pub name: String,
    /// The size in bytes at which a file is closed and the next begun.
    /// Default: [`DEFAULT_MAX_FILE_BYTES`].
    pub max_file_bytes: u64,
    /// The most partitions the sink keeps positions for, from 1 to
    /// [`MAX_PARTITIONS`]. Default: [`DEFAULT_MAX_PARTITIONS`].
    pub max_partitions: usize,
}

impl JsonlConfig {
    /// A configuration that writes into `dir`, with every other setting at
    /// its default.
    pub fn new(dir: impl Into<PathBuf>) -> JsonlConfig {
        JsonlConfig {
            dir: dir.into(),
            name: DEFAULT_NAME.to_string(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_partitions: DEFAULT_MAX_PARTITIONS,
        }
    }

    /// The name of the file with this number: `facts-000001.jsonl` for
    /// number 1 of a sink named `facts`.
    pub fn file_name(&self, number: u64) -> String {
        format!("{}-{:06}.jsonl", self.name, number)
    }

    /// The path of the file with this number.
    pub fn file_path(&self, number: u64) -> PathBuf {
        self.dir.join(self.file_name(number))
    }

    /// The name of the lock file: `facts.lock` for a sink named `facts`. It
    /// does not end in `.jsonl`, so it is never taken for one of the files.
    fn lock_name(&self) -> String {
        format!("{}{LOCK_SUFFIX}", self.name)
    }

    /// The number of the file with this name, if it is one of this sink's.
    fn number_of(&self, file_name: &str) -> Option<u64> {
        let digits = file_name
            .strip_prefix(self.name.as_str())?
            .strip_prefix('-')?
            .strip_suffix(".jsonl")?;
        if digits.len() < 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let number: u64 = digits.parse().ok()?;
        (number > 0 && self.file_name(number) == file_name).then_some(number)
    }

    fn validate(&self) -> Result<(), SinkError> {
        let name = self.name.as_bytes();
        let name_ok = !name.is_empty()
            && name.len() <= MAX_NAME_LEN
            && name[0].is_ascii_alphanumeric()
            && name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'));
        if !name_ok {
            return Err(SinkError(format!(
                "a sink's name must be 1 to {MAX_NAME_LEN} letters, digits, '_', '.' or '-', \
                 starting with a letter or a digit"
            )));
        }
        if self.max_partitions == 0 || self.max_partitions > MAX_PARTITIONS {
            return Err(SinkError(format!(
                "max_partitions must be between 1 and {MAX_PARTITIONS}"
            )));
        }
        Ok(())
    }
}

/// What the files are known to hold. All of it has been synced.
#[derive(Debug)]
struct Durable {
    /// The last position delivered for each partition.
    positions: BTreeMap<PartitionId, Lsn>,
    /// The number of the file being written.
    number: u64,
    /// The length of that file.
    len: u64,
    /// The number of records in that file.
    records: u64,
}

/// A sink that appends one line of JSON per committed record to numbered
/// files in a directory.
///
/// See the [module documentation](self) for the format of the files and for
/// what happens at a restart, at a crash and when the disk fails.
///
/// One sink serves any number of partitions, up to
/// [`JsonlConfig::max_partitions`]. To give it to the followers of several
/// partitions, wrap it in a [`Shared`](crate::Shared).
pub struct JsonlSink {
    config: JsonlConfig,
    /// The directory the files are in.
    dir: Arc<dyn Dir>,
    durable: Durable,
    /// The file being written, at its end. `None` after a failure, until
    /// the files have been read again.
    writer: Option<BufWriter<Appender>>,
    /// For the batch in hand: whether each record is new.
    fresh: Vec<bool>,
    /// For the batch in hand: the position it brings each partition to.
    reached: BTreeMap<PartitionId, Lsn>,
    /// How many records were given again and left out.
    repeats: u64,
    /// The lock file, locked for as long as the sink lives, for a sink
    /// opened by its path.
    lock: Option<fs::File>,
}

impl JsonlSink {
    /// Opens the sink: creates the directory and the first file if they are
    /// missing, takes the lock of the directory and name, and then finds the
    /// newest file, reads how far each partition got, and cuts off a torn
    /// end.
    ///
    /// The lock is an exclusive lock on the file `<name>.lock` in the
    /// directory, which is created if it is missing and never removed. The
    /// sink holds it until it is dropped. Another sink of the same name in
    /// the same directory, in this process or any other, is refused while
    /// it is held.
    ///
    /// Fails if the configuration is not valid, if another sink holds the
    /// lock, if the files cannot be read or written, or if the newest file
    /// is not one this sink wrote; such a file is left untouched.
    pub fn open(config: JsonlConfig) -> Result<JsonlSink, SinkError> {
        config.validate()?;
        make_dir(&config.dir)?;
        let lock = lock(&config)?;
        let options = StdOptions {
            sync: SyncMode::Full,
            uring: false,
            ..StdOptions::default()
        };
        let dir = StdDir::open(&config.dir, options)
            .map_err(|error| failed("open", &config.dir, error))?;
        JsonlSink::start(Arc::new(PathDir(dir)), config, Some(lock))
    }

    /// Opens the sink in `dir`, as [`JsonlSink::open`] does in
    /// [`JsonlConfig::dir`]. That path then only names the files in errors.
    ///
    /// No lock is taken: a [`Dir`] has no way to lock. Whoever opens a sink
    /// this way makes sure that no other sink of the same name uses the same
    /// directory while it does.
    pub fn open_in(dir: Arc<dyn Dir>, config: JsonlConfig) -> Result<JsonlSink, SinkError> {
        config.validate()?;
        JsonlSink::start(dir, config, None)
    }

    fn start(
        dir: Arc<dyn Dir>,
        config: JsonlConfig,
        lock: Option<fs::File>,
    ) -> Result<JsonlSink, SinkError> {
        let (durable, file) = recover(&*dir, &config, true)?;
        Ok(JsonlSink {
            config,
            dir,
            durable,
            writer: Some(BufWriter::with_capacity(WRITE_BUFFER, file)),
            fresh: Vec::new(),
            reached: BTreeMap::new(),
            repeats: 0,
            lock,
        })
    }

    /// The configuration the sink was opened with.
    pub fn config(&self) -> &JsonlConfig {
        &self.config
    }

    /// The number of the file being written.
    pub fn file_number(&self) -> u64 {
        self.durable.number
    }

    /// How many records were given to this sink again after it had them,
    /// and left out of the files.
    pub fn repeats(&self) -> u64 {
        self.repeats
    }

    /// Makes sure the file is open. After a failure this is where the files
    /// are put right and read again.
    fn ready(&mut self) -> Result<(), SinkError> {
        if self.writer.is_some() {
            return Ok(());
        }
        // Bytes written since the last sync that returned may never reach
        // the disk, even if a later sync succeeds. They go before anything
        // in the file is believed.
        cut_back(
            &*self.dir,
            &self.config,
            self.durable.number,
            self.durable.len,
        )?;
        let (found, file) = recover(&*self.dir, &self.config, false)?;
        if found.positions != self.durable.positions {
            return Err(SinkError(format!(
                "the files of sink {} in {} no longer hold what was delivered to it",
                self.config.name,
                self.config.dir.display()
            )));
        }
        self.durable = found;
        self.writer = Some(BufWriter::with_capacity(WRITE_BUFFER, file));
        Ok(())
    }

    /// Works out which records of a batch are new and where the batch
    /// brings each partition. Returns the number of new records.
    fn plan(&mut self, batch: &[Committed<'_>]) -> Result<usize, SinkError> {
        self.fresh.clear();
        self.reached.clear();
        let mut new_partitions = 0;
        let mut new_records = 0;
        for record in batch {
            let known = self.durable.positions.get(&record.partition).copied();
            let last = match self.reached.get(&record.partition) {
                Some(reached) => *reached,
                None => known.unwrap_or(Lsn::ZERO),
            };
            if record.lsn <= last {
                self.fresh.push(false);
                continue;
            }
            if self.reached.insert(record.partition, record.lsn).is_none() && known.is_none() {
                new_partitions += 1;
                if self.durable.positions.len() + new_partitions > self.config.max_partitions {
                    return Err(SinkError(format!(
                        "sink {} keeps positions for at most {} partitions, \
                         and partition {} would be one more",
                        self.config.name, self.config.max_partitions, record.partition
                    )));
                }
            }
            self.fresh.push(true);
            new_records += 1;
        }
        Ok(new_records)
    }

    /// Begins the next file.
    fn rotate(&mut self) -> Result<(), SinkError> {
        let next = self.durable.number.checked_add(1).ok_or_else(|| {
            SinkError(format!(
                "sink {} has run out of file numbers",
                self.config.name
            ))
        })?;
        // Whether or not the new file comes to be, the files are read again
        // before anything more is written. Nothing is waiting in the writer
        // between batches.
        self.writer = None;
        create(&*self.dir, &self.config, next, &self.durable.positions)?;
        self.ready()
    }

    /// Gives up the open file after a failed write or sync.
    fn fail(&mut self, error: io::Error) -> SinkError {
        if let Some(writer) = self.writer.take() {
            // Taken apart, the writer drops what it still held instead of
            // writing it.
            let (mut end, _unwritten) = writer.into_parts();
            // What reached the file since the last sync is cut off now if
            // that works. It is cut off again, and that time checked,
            // before the file is next used.
            let _ = end.file.set_len(self.durable.len);
        }
        failed(
            "write to",
            &self.config.file_path(self.durable.number),
            error,
        )
    }
}

impl Sink for JsonlSink {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        self.ready()?;
        Ok(self
            .durable
            .positions
            .get(&partition)
            .copied()
            .unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.ready()?;
        let new_records = self.plan(batch)?;
        if new_records > 0 {
            if self.durable.records > 0 && self.durable.len >= self.config.max_file_bytes {
                self.rotate()?;
            }
            let written = match self.writer.as_mut() {
                Some(writer) => append(writer, batch, &self.fresh),
                None => Err(io::Error::other("the file is not open")),
            };
            let written = match written {
                Ok(written) => written,
                Err(error) => return Err(self.fail(error)),
            };
            // Only now, with the sync behind it, does the batch count.
            self.durable.len += written;
            self.durable.records += new_records as u64;
            self.durable.positions.append(&mut self.reached);
        }
        self.repeats += (batch.len() - new_records) as u64;
        Ok(())
    }
}

impl fmt::Debug for JsonlSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlSink")
            .field("config", &self.config)
            .field("durable", &self.durable)
            .field("open", &self.writer.is_some())
            .field("repeats", &self.repeats)
            .field("locked", &self.lock.is_some())
            .finish_non_exhaustive()
    }
}

/// The directory of a sink opened by its path: the directory of the system,
/// except that it sees every name in it and not only those of files. So a
/// directory or a link under the name of one of the sink's files is in the
/// sink's way, as a file would be, instead of passed over.
struct PathDir(Arc<StdDir>);

impl Dir for PathDir {
    fn list(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.0.path())? {
            if let Ok(name) = entry?.file_name().into_string() {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        check_name(name)?;
        match fs::symlink_metadata(self.0.path().join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.0.begin_prepare(name, len)
    }
}

/// The end of the file being written. Whatever is written to it goes after
/// what the file held.
struct Appender {
    file: Box<dyn File>,
    /// Where the next byte goes.
    at: u64,
}

impl Write for Appender {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write_at(self.at, bytes)?;
        self.at += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads a file from its start.
struct Reader<'a> {
    file: &'a dyn File,
    /// Where the next byte comes from.
    at: u64,
}

impl Read for Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read_at(self.at, out)?;
        self.at += read as u64;
        Ok(read)
    }
}

/// Writes the new records of a batch to the file and syncs it. Returns the
/// number of bytes written.
fn append(
    writer: &mut BufWriter<Appender>,
    batch: &[Committed<'_>],
    fresh: &[bool],
) -> io::Result<u64> {
    let mut out = Counted {
        inner: &mut *writer,
        written: 0,
    };
    for (record, fresh) in batch.iter().zip(fresh) {
        if *fresh {
            format::write_record(&mut out, record)?;
        }
    }
    let written = out.written;
    writer.flush()?;
    writer.get_mut().file.sync()?;
    Ok(written)
}

/// A writer that counts the bytes it passes on.
struct Counted<'a, W> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn failed(what: &str, path: &Path, error: io::Error) -> SinkError {
    SinkError(format!("could not {what} {}: {error}", path.display()))
}

/// Creates the directory if it is missing, with any directories above it
/// that are missing too.
fn make_dir(dir: &Path) -> Result<(), SinkError> {
    // The directories that are about to be made, deepest first.
    let mut missing = Vec::new();
    let mut at = dir;
    while !at.is_dir() {
        missing.push(at);
        match at.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => at = parent,
            _ => break,
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|error| failed("create", dir, error))?;
    // Each new directory's name, so that it outlasts a power failure.
    for made in missing {
        let parent = match made.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let synced = fs::File::open(parent).and_then(|parent| parent.sync_all());
        cannot_sync_dir(synced).map_err(|error| failed("sync", parent, error))?;
    }
    Ok(())
}

/// Takes the lock of the sink's directory and name: an exclusive lock on
/// its lock file, held for as long as the file returned is open. The lock
/// belongs to the open file and not to the process, so a second sink in the
/// same process is refused as one in another process is.
fn lock(config: &JsonlConfig) -> Result<fs::File, SinkError> {
    let path = config.dir.join(config.lock_name());
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|error| failed("open", &path, error))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(SinkError(format!(
            "another sink named {} is using {}: it holds the lock file {}",
            config.name,
            config.dir.display(),
            path.display()
        ))),
        Err(fs::TryLockError::Error(error)) => Err(failed("lock", &path, error)),
    }
}

/// Some filesystems cannot sync a directory, and need not.
fn cannot_sync_dir(synced: io::Result<()>) -> io::Result<()> {
    match synced {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        synced => synced,
    }
}

/// Makes the names in the directory durable, so that a file created or
/// renamed there is still there after a power failure.
fn sync_dir(dir: &dyn Dir, config: &JsonlConfig) -> Result<(), SinkError> {
    cannot_sync_dir(dir.sync()).map_err(|error| failed("sync", &config.dir, error))
}

/// The highest number among the sink's files in its directory.
fn newest(dir: &dyn Dir, config: &JsonlConfig) -> Result<Option<u64>, SinkError> {
    let names = dir
        .list()
        .map_err(|error| failed("list", &config.dir, error))?;
    Ok(names.iter().filter_map(|name| config.number_of(name)).max())
}

/// Creates the file with this number, holding only its header, so that it
/// either exists whole under its name or not at all.
fn create(
    dir: &dyn Dir,
    config: &JsonlConfig,
    number: u64,
    positions: &BTreeMap<PartitionId, Lsn>,
) -> Result<(), SinkError> {
    let name = config.file_name(number);
    let path = config.file_path(number);
    match dir.exists(&name) {
        Ok(false) => {}
        Ok(true) => {
            return Err(SinkError(format!(
                "{} is in the way of the sink's next file",
                path.display()
            )));
        }
        Err(error) => return Err(failed("look for", &path, error)),
    }
    let mut header = Vec::new();
    format::write_header(&mut header, positions)
        .map_err(|error| failed("write the header of", &path, error))?;
    let tmp = format!("{name}.tmp");
    let tmp_path = config.dir.join(&tmp);
    // What an earlier try left under the temporary name is replaced.
    match dir.remove(&tmp) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(failed("remove", &tmp_path, error));
        }
        _ => {}
    }
    dir.create(&tmp)
        .and_then(|mut file| {
            file.write_at(0, &header)?;
            file.sync()
        })
        .map_err(|error| failed("write", &tmp_path, error))?;
    dir.rename(&tmp, &name)
        .map_err(|error| failed("name", &path, error))?;
    sync_dir(dir, config)
}

/// Cuts the file with this number back to `len`, the length it is known to
/// hold durably.
fn cut_back(dir: &dyn Dir, config: &JsonlConfig, number: u64, len: u64) -> Result<(), SinkError> {
    let path = config.file_path(number);
    let mut file = dir
        .open(&config.file_name(number))
        .map_err(|error| failed("open", &path, error))?;
    let actual = file
        .len()
        .map_err(|error| failed("measure", &path, error))?;
    if actual < len {
        return Err(SinkError(format!(
            "{} is shorter than what was delivered into it",
            path.display()
        )));
    }
    // The cut is made even when the file is no longer than that. A cut
    // that a failed sync covered may not have reached the disk, and a sync
    // that succeeds later says nothing about it. Made again, it is synced
    // like any other change.
    file.set_len(len)
        .map_err(|error| failed("cut back", &path, error))?;
    file.sync().map_err(|error| failed("sync", &path, error))
}

/// Finds the newest file, reads it, and cuts off a torn end. With
/// `create_first`, a directory that holds no file of this sink gets the
/// first one.
///
/// Returns what the files hold and the end of the newest file.
fn recover(
    dir: &dyn Dir,
    config: &JsonlConfig,
    create_first: bool,
) -> Result<(Durable, Appender), SinkError> {
    let number = match newest(dir, config)? {
        Some(number) => number,
        None if create_first => {
            create(dir, config, 1, &BTreeMap::new())?;
            1
        }
        None => {
            return Err(SinkError(format!(
                "the files of sink {} are gone from {}",
                config.name,
                config.dir.display()
            )));
        }
    };
    let path = config.file_path(number);
    let mut file = dir
        .open(&config.file_name(number))
        .map_err(|error| failed("open", &path, error))?;
    let reader = Reader {
        file: &*file,
        at: 0,
    };
    let scanned = scan(reader, &path, config.max_partitions)?;
    // A torn end is cut off. The cut is made when there is none too: what
    // an earlier start cut off may still be on the disk, as in `cut_back`.
    let cut = match scanned.torn {
        true => "cut the torn end off",
        false => "cut back",
    };
    file.set_len(scanned.len)
        .map_err(|error| failed(cut, &path, error))?;
    // Lines found here may come from a process that stopped before it
    // synced them. From now on they count as delivered, so they are made
    // durable first, and so is the file's name.
    file.sync().map_err(|error| failed("sync", &path, error))?;
    sync_dir(dir, config)?;
    let durable = Durable {
        positions: scanned.positions,
        number,
        len: scanned.len,
        records: scanned.records,
    };
    let end = Appender {
        file,
        at: scanned.len,
    };
    Ok((durable, end))
}

/// What reading a file found.
#[derive(Debug)]
struct Scanned {
    /// The last position of each partition, from the header and the records.
    positions: BTreeMap<PartitionId, Lsn>,
    /// The length of the header and the whole records after it.
    len: u64,
    /// The number of records.
    records: u64,
    /// Whether anything follows that must be cut off.
    torn: bool,
}

/// What is kept of a line while it goes by: where a reader of records is in
/// it, however long it is.
struct Line {
    record: RecordLine,
    len: u64,
    /// Whether it holds a zero byte, which no line this sink writes does.
    zero: bool,
}

impl Line {
    fn new() -> Line {
        Line {
            record: RecordLine::new(),
            len: 0,
            zero: false,
        }
    }

    /// Takes the next bytes of the line.
    fn push(&mut self, bytes: &[u8]) {
        self.record.push(bytes);
        self.zero = self.zero || bytes.contains(&0);
        self.len += bytes.len() as u64;
    }

    /// The partition and position, if the line is exactly a record as this
    /// sink writes one.
    fn record(&self) -> Option<(PartitionId, Lsn)> {
        self.record.record()
    }
}

/// Reads a file from its start: the header, then every line after it. The
/// path is only used to say which file an error is about.
///
/// Memory use does not depend on the size of the file or of its lines.
fn scan<R: Read>(file: R, path: &Path, max_partitions: usize) -> Result<Scanned, SinkError> {
    let read = |error| failed("read", path, error);
    let mut reader = BufReader::with_capacity(READ_BUFFER, file);

    let mut header = Vec::new();
    (&mut reader)
        .take(format::header_max_len(max_partitions))
        .read_until(b'\n', &mut header)
        .map_err(read)?;
    if header.pop() != Some(b'\n') {
        return Err(SinkError(format!(
            "{} does not begin with a header line that fits {max_partitions} partitions",
            path.display()
        )));
    }
    let mut positions = match format::parse_header(&header, max_partitions) {
        Ok(positions) => positions,
        Err(HeaderError::Malformed) => {
            return Err(SinkError(format!(
                "{} does not begin with a header this sink wrote",
                path.display()
            )));
        }
        Err(HeaderError::TooManyPartitions) => return Err(too_many(path, max_partitions)),
    };

    // How much of the file has been taken from the reader.
    let mut taken = header.len() as u64 + 1;
    let mut len = taken;
    let mut records = 0u64;
    let mut torn = false;
    let mut line = Line::new();
    'file: loop {
        loop {
            match reader.fill_buf() {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(read(error)),
            }
        }
        let buffer = reader.buffer();
        if buffer.is_empty() {
            break;
        }
        let mut used = 0;
        while used < buffer.len() {
            let rest = &buffer[used..];
            let Some(at) = rest.iter().position(|byte| *byte == b'\n') else {
                line.push(rest);
                break;
            };
            line.push(&rest[..at]);
            used += at + 1;
            let whole = match line.record() {
                Some((partition, lsn)) => advance(&mut positions, partition, lsn, max_partitions)
                    .map_err(|TooMany| too_many(path, max_partitions))?,
                None => false,
            };
            if whole {
                records += 1;
                len = taken + used as u64;
            } else if line.zero {
                // Never written by this sink: a hole a power failure left
                // in what had not been synced. It and all after it go.
                torn = true;
                break 'file;
            } else {
                return Err(SinkError(format!(
                    "line {} of {} is not a record this sink wrote; the file was left as it is",
                    records + 2,
                    path.display()
                )));
            }
            line = Line::new();
        }
        let consumed = buffer.len();
        reader.consume(consumed);
        taken += consumed as u64;
    }
    // A last line with no line feed is the torn end of a write.
    if line.len > 0 {
        torn = true;
    }
    Ok(Scanned {
        positions,
        len,
        records,
        torn,
    })
}

/// The file holds more partitions than the sink may keep.
struct TooMany;

fn too_many(path: &Path, max_partitions: usize) -> SinkError {
    SinkError(format!(
        "{} holds more than the {max_partitions} partitions this sink may keep",
        path.display()
    ))
}

/// Moves a partition's position up to that of the next record read from a
/// file. Returns whether the record is in order: above its partition's last
/// position.
fn advance(
    positions: &mut BTreeMap<PartitionId, Lsn>,
    partition: PartitionId,
    lsn: Lsn,
    max_partitions: usize,
) -> Result<bool, TooMany> {
    if let Some(last) = positions.get_mut(&partition) {
        let in_order = lsn > *last;
        if in_order {
            *last = lsn;
        }
        return Ok(in_order);
    }
    if lsn == Lsn::ZERO {
        return Ok(false);
    }
    if positions.len() >= max_partitions {
        return Err(TooMany);
    }
    positions.insert(partition, lsn);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;
    use zr_core::Timestamp;

    /// A record that owns its bytes.
    struct Rec {
        partition: PartitionId,
        lsn: u64,
        key: Vec<u8>,
        facts: Vec<Vec<u8>>,
    }

    fn rec(partition: PartitionId, lsn: u64, key: &str, facts: &[&str]) -> Rec {
        Rec {
            partition,
            lsn,
            key: key.as_bytes().to_vec(),
            facts: facts.iter().map(|fact| fact.as_bytes().to_vec()).collect(),
        }
    }

    fn committed(rec: &Rec) -> Committed<'_> {
        Committed {
            partition: rec.partition,
            lsn: Lsn(rec.lsn),
            at: Timestamp(1_764_460_800_000_000_000 + rec.lsn),
            key: &rec.key,
            facts: rec.facts.iter().map(Vec::as_slice).collect(),
        }
    }

    fn lines(records: &[Rec]) -> Vec<u8> {
        let mut out = Vec::new();
        for record in records {
            format::write_record(&mut out, &committed(record)).unwrap();
        }
        out
    }

    fn positions(pairs: &[(PartitionId, u64)]) -> BTreeMap<PartitionId, Lsn> {
        pairs
            .iter()
            .map(|(partition, lsn)| (*partition, Lsn(*lsn)))
            .collect()
    }

    /// The bytes of a file with this header and these records, and where
    /// each of its lines ends, the header's end first.
    fn file(header: &[(PartitionId, u64)], records: &[Rec]) -> (Vec<u8>, Vec<usize>) {
        let mut bytes = Vec::new();
        format::write_header(&mut bytes, &positions(header)).unwrap();
        let mut ends = vec![bytes.len()];
        for record in records {
            bytes.extend_from_slice(&lines(std::slice::from_ref(record)));
            ends.push(bytes.len());
        }
        (bytes, ends)
    }

    const HEADER: [(PartitionId, u64); 2] = [(0, 41), (3, 7)];

    fn sample() -> Vec<Rec> {
        vec![
            rec(0, 42, "account-1", &["deposited 5"]),
            rec(1, 1, "", &[]),
            rec(3, 8, "k", &["a", "b", "c"]),
            rec(0, 43, "account-2", &["two\nlines"]),
            rec(1, 2, "say \"hi\"", &["back\\slash", ""]),
            rec(7, 5, "late", &["first seen at five"]),
            rec(0, 50, "skip", &[]),
        ]
    }

    /// The positions after the header and the first `whole` records.
    fn expected(records: &[Rec], whole: usize) -> BTreeMap<PartitionId, Lsn> {
        let mut positions = positions(&HEADER);
        for record in &records[..whole] {
            positions.insert(record.partition, Lsn(record.lsn));
        }
        positions
    }

    fn name() -> &'static Path {
        Path::new("facts-000001.jsonl")
    }

    /// Checks what reading the first `cut` bytes of the sample file found.
    fn check_cut(found: Result<Scanned, SinkError>, cut: usize, records: &[Rec], ends: &[usize]) {
        if cut < ends[0] {
            assert!(found.is_err(), "cut at {cut}");
            return;
        }
        let found = found.unwrap_or_else(|error| panic!("cut at {cut}: {error}"));
        let whole = ends.iter().filter(|end| **end <= cut).count() - 1;
        assert_eq!(found.len, ends[whole] as u64, "cut at {cut}");
        assert_eq!(found.records, whole as u64, "cut at {cut}");
        assert_eq!(found.torn, cut > ends[whole], "cut at {cut}");
        assert_eq!(found.positions, expected(records, whole), "cut at {cut}");
    }

    /// What holds of every reading that did not fail, whatever was read.
    fn check_sound(found: &Scanned, input: &[u8], max_partitions: usize) {
        let len = found.len as usize;
        assert!(len <= input.len());
        assert_eq!(input[len - 1], b'\n');
        assert_eq!(found.torn, len < input.len());
        assert!(found.positions.len() <= max_partitions);
        // What is kept reads back whole, and as the same.
        let again = scan(&input[..len], name(), max_partitions).unwrap();
        assert!(!again.torn);
        assert_eq!(again.len, found.len);
        assert_eq!(again.records, found.records);
        assert_eq!(again.positions, found.positions);
    }

    #[test]
    fn a_whole_file_is_read() {
        let records = sample();
        let (bytes, _) = file(&HEADER, &records);
        let found = scan(&bytes[..], name(), 16).unwrap();
        assert_eq!(found.positions, expected(&records, records.len()));
        assert_eq!(
            found.positions,
            positions(&[(0, 50), (1, 2), (3, 8), (7, 5)])
        );
        assert_eq!(found.len, bytes.len() as u64);
        assert_eq!(found.records, records.len() as u64);
        assert!(!found.torn);

        let (bytes, _) = file(&[], &[]);
        let found = scan(&bytes[..], name(), 1).unwrap();
        assert!(found.positions.is_empty());
        assert_eq!((found.len, found.records, found.torn), (17, 0, false));
    }

    #[test]
    fn every_truncation_is_read_up_to_its_last_whole_line() {
        let records = sample();
        let (bytes, ends) = file(&HEADER, &records);
        for cut in 0..=bytes.len() {
            let found = scan(&bytes[..cut], name(), 16);
            if let Ok(found) = &found {
                check_sound(found, &bytes[..cut], 16);
            }
            check_cut(found, cut, &records, &ends);
        }
    }

    /// Hands out its bytes a few at a time, and now and then says it was
    /// interrupted, as a reader may.
    struct Trickle<'a> {
        bytes: &'a [u8],
        rng: Rng,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.rng.chance(1, 5) {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let count = (self.rng.range(1, 9) as usize)
                .min(self.bytes.len())
                .min(out.len());
            out[..count].copy_from_slice(&self.bytes[..count]);
            self.bytes = &self.bytes[count..];
            Ok(count)
        }
    }

    #[test]
    fn a_file_read_in_small_pieces_is_read_the_same() {
        let records = sample();
        let (bytes, ends) = file(&HEADER, &records);
        let mut rng = Rng::new(0x51CE);
        for _ in 0..6 {
            for cut in 0..=bytes.len() {
                let reader = Trickle {
                    bytes: &bytes[..cut],
                    rng: rng.fork(),
                };
                check_cut(scan(reader, name(), 16), cut, &records, &ends);
            }
        }
    }

    #[test]
    fn long_lines_are_read_without_being_held() {
        let mut rng = Rng::new(0x10_46);
        let mut text = vec![0u8; 200_000];
        rng.fill(&mut text);
        for byte in &mut text {
            *byte = b'a' + *byte % 26;
        }
        let mut raw = vec![0u8; 150_001];
        rng.fill(&mut raw);
        let records = vec![
            Rec {
                partition: 0,
                lsn: 1,
                key: b"long text".to_vec(),
                facts: vec![text.clone(), text[..70_000].to_vec()],
            },
            rec(1, 1, "short", &["between"]),
            Rec {
                partition: 0,
                lsn: 2,
                key: raw[..300].to_vec(),
                facts: vec![raw],
            },
            rec(1, 2, "short", &["after"]),
        ];
        let (bytes, ends) = file(&[], &records);
        assert!(ends[1] - ends[0] > 4 * READ_BUFFER);
        assert!(ends[3] - ends[2] > 3 * READ_BUFFER);
        let found = scan(&bytes[..], name(), 2).unwrap();
        assert_eq!(found.positions, positions(&[(0, 2), (1, 2)]));
        assert_eq!((found.len, found.records), (bytes.len() as u64, 4));
        assert!(!found.torn);
        // Cut anywhere, including inside the long lines.
        for _ in 0..300 {
            let cut = rng.range(ends[0] as u64, bytes.len() as u64) as usize;
            let found = scan(&bytes[..cut], name(), 2).unwrap();
            let whole = ends.iter().filter(|end| **end <= cut).count() - 1;
            assert_eq!(found.len, ends[whole] as u64);
            assert_eq!(found.records, whole as u64);
            assert_eq!(found.torn, cut > ends[whole]);
        }
    }

    #[test]
    fn an_endless_line_is_read_in_bounded_memory() {
        // A header that never ends is given up on, not gathered.
        let endless = io::repeat(b'x');
        assert!(scan(endless, name(), 16).is_err());
        let endless = (&b"{\"positions\":["[..]).chain(io::repeat(b'1'));
        assert!(scan(endless, name(), 16).is_err());

        // A last line of any length is a torn end.
        let (bytes, _) = file(&HEADER, &sample());
        let torn = (&bytes[..]).chain(io::repeat(b'x').take(8 << 20));
        let found = scan(torn, name(), 16).unwrap();
        assert!(found.torn);
        assert_eq!(found.len, bytes.len() as u64);
        assert_eq!(found.records, 7);

        // A whole line of any length that is no record is refused.
        let bad = (&bytes[..])
            .chain(io::repeat(b'x').take(8 << 20))
            .chain(&b"\n"[..]);
        assert!(scan(bad, name(), 16).is_err());
    }

    #[test]
    fn a_hole_of_zero_bytes_and_all_after_it_is_a_torn_end() {
        let records = sample();
        let (bytes, ends) = file(&HEADER, &records);
        for at in ends[0]..bytes.len() {
            for width in [1, 2, 7, 64, 4096] {
                let mut holed = bytes.clone();
                let end = (at + width).min(holed.len());
                holed[at..end].fill(0);
                let found = scan(&holed[..], name(), 16)
                    .unwrap_or_else(|error| panic!("hole of {width} at {at}: {error}"));
                check_sound(&found, &holed, 16);
                let whole = ends.iter().filter(|end| **end <= at).count() - 1;
                assert!(found.torn);
                assert_eq!(found.len, ends[whole] as u64, "hole of {width} at {at}");
                assert_eq!(found.positions, expected(&records, whole));
            }
        }
        // Zero bytes added after whole lines, with or without a line feed.
        for tail in [
            &b"\0"[..],
            b"\0\0\0\0\n",
            b"\0\n{\"partition\":9",
            b"\n\0\n",
        ] {
            let mut grown = bytes.clone();
            grown.extend_from_slice(tail);
            match scan(&grown[..], name(), 16) {
                Ok(found) => {
                    assert!(found.torn);
                    assert_eq!(found.len, bytes.len() as u64);
                }
                // An empty line comes first in the last one, and is refused.
                Err(_) => assert_eq!(tail, b"\n\0\n"),
            }
        }
        // A hole in the header is not a torn end: nothing can be read.
        for at in 0..ends[0] {
            let mut holed = bytes.clone();
            holed[at] = 0;
            assert!(scan(&holed[..], name(), 16).is_err());
        }
    }

    #[test]
    fn a_whole_line_that_is_not_a_record_is_refused() {
        let records = sample();
        let (bytes, _) = file(&HEADER, &records);
        let bad: [&[u8]; 36] = [
            b"\n",
            b"{}\n",
            b"null\n",
            b" \n",
            // A second header.
            b"{\"positions\":[]}\n",
            // A position that does not rise: the same, and lower.
            b"{\"partition\":0,\"position\":50,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            b"{\"partition\":3,\"position\":2,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            // No record has position zero.
            b"{\"partition\":9,\"position\":0,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            // Not as this sink writes it.
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]} \n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]}\r\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\t\",\"facts\":[]}\n",
            b"{\"partition\":0, \"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":051,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            b"{\"position\":51,\"partition\":0,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\"}\n",
            b"{\"partition\":4294967296,\"position\":1,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
            // Right at both ends, and not in between.
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"a\"b\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\xFF\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\xC3\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\x7F\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\\/\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\\u0041\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":null,\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":{\"b64\":\"QQ==\"},\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":{\"b64\":\"/w=\"},\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":{\"b64\":\"/x==\"},\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":{\"b64\":\"/w==\",\"x\":1},\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1.5,\"key\":\"\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":-1,\"key\":\"\",\"facts\":[]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[\"a\",]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[,\"a\"]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[\"a\"\"b\"]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[1]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[[]]}\n",
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]}{\"partition\":0,\"position\":52,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
        ];
        for line in bad {
            let mut grown = bytes.clone();
            grown.extend_from_slice(line);
            let error = scan(&grown[..], name(), 16).unwrap_err();
            assert!(
                error.0.contains("line 9 of facts-000001.jsonl"),
                "{error}: {}",
                String::from_utf8_lossy(line)
            );
            // The same line is refused wherever it stands.
            let mut between = grown.clone();
            between.extend_from_slice(&lines(&[rec(0, 60, "after", &[])]));
            assert!(scan(&between[..], name(), 16).is_err());
        }
        // The line that follows them all in order is taken.
        let mut grown = bytes.clone();
        grown.extend_from_slice(
            b"{\"partition\":0,\"position\":51,\"time\":1,\"key\":\"\",\"facts\":[]}\n",
        );
        let found = scan(&grown[..], name(), 16).unwrap();
        assert_eq!(found.records, 8);
        assert_eq!(found.positions[&0], Lsn(51));
    }

    #[test]
    fn a_file_with_too_many_partitions_is_refused() {
        let records = sample();
        let (bytes, _) = file(&HEADER, &records);
        // Four partitions in all: two in the header, two more in records.
        assert!(scan(&bytes[..], name(), 4).is_ok());
        for max_partitions in 1..4 {
            let error = scan(&bytes[..], name(), max_partitions).unwrap_err();
            assert!(error.0.contains("partitions"), "{error}");
        }
        // A header as long as the limit allows is read, and one entry more
        // is refused, wherever the limit is.
        for max_partitions in [1usize, 2, 100, 1024] {
            let fits: Vec<(PartitionId, u64)> = (0..max_partitions as u32)
                .map(|i| (u32::MAX - i, u64::MAX))
                .collect();
            let (bytes, _) = file(&fits, &[]);
            let found = scan(&bytes[..], name(), max_partitions).unwrap();
            assert_eq!(found.positions.len(), max_partitions);
            let over: Vec<(PartitionId, u64)> = (0..max_partitions as u32 + 1)
                .map(|i| (u32::MAX - i, u64::MAX))
                .collect();
            let (bytes, _) = file(&over, &[]);
            assert!(scan(&bytes[..], name(), max_partitions).is_err());
        }
    }

    #[test]
    fn a_reader_that_fails_is_an_error() {
        struct Broken<'a> {
            bytes: &'a [u8],
        }
        impl Read for Broken<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.bytes.is_empty() {
                    return Err(io::Error::other("the disk said no"));
                }
                let count = self.bytes.len().min(out.len()).min(5);
                out[..count].copy_from_slice(&self.bytes[..count]);
                self.bytes = &self.bytes[count..];
                Ok(count)
            }
        }
        let (bytes, _) = file(&HEADER, &sample());
        for cut in 0..=bytes.len() {
            let error = scan(
                Broken {
                    bytes: &bytes[..cut],
                },
                name(),
                16,
            )
            .unwrap_err();
            assert!(error.0.contains("the disk said no"), "{error}");
        }
    }

    #[test]
    fn any_one_changed_byte_is_read_without_harm() {
        let records = vec![
            rec(0, 42, "k1", &["fact"]),
            rec(5, 1, "", &[]),
            rec(0, 43, "k2", &["a", "b\tc"]),
        ];
        let (bytes, _) = file(&HEADER, &records);
        let (mut read, mut refused) = (0, 0);
        for at in 0..bytes.len() {
            for value in 0..=255u8 {
                if value == bytes[at] {
                    continue;
                }
                let mut changed = bytes.clone();
                changed[at] = value;
                match scan(&changed[..], name(), 16) {
                    Ok(found) => {
                        check_sound(&found, &changed, 16);
                        read += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
        }
        // Some changes leave a file this sink could have written, such as
        // another letter in a key; many do not.
        assert!(read > 1_000, "{read}");
        assert!(refused > 1_000, "{refused}");
    }

    #[test]
    fn garbage_is_read_without_harm() {
        let mut rng = Rng::new(0x6A2B_A6E5);
        let records = sample();
        let (bytes, ends) = file(&HEADER, &records);
        let mut read = 0;
        for round in 0..6_000 {
            let mut input = match round % 4 {
                // Nothing but noise.
                0 => Vec::new(),
                // Noise after a header.
                1 => bytes[..ends[0]].to_vec(),
                // Noise after whole records.
                2 => bytes[..ends[rng.below(ends.len() as u64) as usize]].to_vec(),
                // A whole file with a piece of it overwritten by noise.
                _ => bytes.clone(),
            };
            if round % 4 == 3 {
                let at = rng.below(input.len() as u64) as usize;
                let end = (at + rng.range(1, 12) as usize).min(input.len());
                rng.fill(&mut input[at..end]);
            } else {
                let mut noise = vec![0u8; rng.below(200) as usize];
                rng.fill(&mut noise);
                if rng.chance(1, 2) {
                    // Noise that can be printed holds no zero byte, so as a
                    // whole line it is refused, not cut off.
                    for byte in &mut noise {
                        *byte = 0x20 + *byte % 0x5F;
                    }
                }
                if rng.chance(1, 2) {
                    noise.push(b'\n');
                }
                input.extend_from_slice(&noise);
            }
            let max_partitions = rng.range(1, 6) as usize;
            if let Ok(found) = scan(&input[..], name(), max_partitions) {
                check_sound(&found, &input, max_partitions);
                read += 1;
            }
        }
        // Enough of the rounds got past the header to mean something.
        assert!(read > 500, "{read}");
    }

    #[test]
    fn a_line_is_followed_in_pieces_of_any_size() {
        let text = b"{\"partition\":12,\"position\":34,\"time\":5,\"key\":\"k\",\"facts\":[]}";
        let mut line = Line::new();
        for byte in text {
            assert_eq!(line.record(), None);
            line.push(std::slice::from_ref(byte));
        }
        assert_eq!(line.record(), Some((12, Lsn(34))));
        assert_eq!(line.len, 60);
        line.push(b"");
        assert_eq!(line.record(), Some((12, Lsn(34))));
        line.push(b"}");
        assert_eq!(line.record(), None);
        assert!(!line.zero);

        let mut line = Line::new();
        line.push(b"{\"partition\":12,\"position\":34,\"time\":5,\"key\":\"");
        line.push(&[b'k'; 1000]);
        line.push(b"\",\"facts\":[]");
        assert_eq!(line.record(), None);
        line.push(b"}");
        assert_eq!(line.record(), Some((12, Lsn(34))));
        assert_eq!(line.len, 1059);
        // A zero byte is remembered, and the line is no record with it.
        line.push(b"\0");
        assert_eq!(line.record(), None);
        assert!(line.zero);
        assert_eq!(line.len, 1060);

        // A zero byte in a line that was no record already is seen too.
        let mut line = Line::new();
        line.push(b"not a record");
        assert!(!line.zero);
        line.push(b"at all\0");
        assert!(line.zero);
        assert_eq!(line.record(), None);
    }

    #[test]
    fn file_names_have_one_form() {
        let config = JsonlConfig::new("somewhere");
        assert_eq!(config.file_name(1), "facts-000001.jsonl");
        assert_eq!(config.file_name(42), "facts-000042.jsonl");
        assert_eq!(config.file_name(999_999), "facts-999999.jsonl");
        assert_eq!(config.file_name(1_000_000), "facts-1000000.jsonl");
        assert_eq!(
            config.file_path(7),
            Path::new("somewhere").join("facts-000007.jsonl")
        );
        for number in [1, 9, 10, 999_999, 1_000_000, 123_456_789_012, u64::MAX] {
            assert_eq!(config.number_of(&config.file_name(number)), Some(number));
        }
        for other in [
            "",
            "facts",
            "facts-.jsonl",
            "facts-1.jsonl",
            "facts-00001.jsonl",
            "facts-000000.jsonl",
            "facts-0000001.jsonl",
            "facts-00000a.jsonl",
            "facts-+00001.jsonl",
            "facts--00001.jsonl",
            "facts-000001.json",
            "facts-000001.jsonl.tmp",
            "facts-000001.jsonl ",
            " facts-000001.jsonl",
            "Facts-000001.jsonl",
            "facts_000001.jsonl",
            "facts-eu-000001.jsonl",
            "other-000001.jsonl",
            "facts-18446744073709551616.jsonl",
            "facts-99999999999999999999999.jsonl",
        ] {
            assert_eq!(config.number_of(other), None, "{other}");
        }
        // A name that ends like a number does not confuse two sinks.
        let mut dotted = JsonlConfig::new("somewhere");
        dotted.name = "facts-eu".to_string();
        assert_eq!(dotted.number_of("facts-eu-000001.jsonl"), Some(1));
        assert_eq!(dotted.number_of("facts-000001.jsonl"), None);
    }

    #[test]
    fn the_lock_file_is_never_one_of_the_files() {
        for name in ["facts", "a", "a-000001", "facts.jsonl", "x-000001.jsonl"] {
            let mut config = JsonlConfig::new("somewhere");
            config.name = name.to_string();
            assert!(config.validate().is_ok(), "{name}");
            let lock = config.lock_name();
            assert_eq!(lock, format!("{name}.lock"));
            assert_eq!(config.number_of(&lock), None, "{lock}");
            // Nor is it one of another sink's, whatever that one is named.
            for other in ["facts", "a", "a-000001", "facts.jsonl", "x"] {
                let mut other_config = JsonlConfig::new("somewhere");
                other_config.name = other.to_string();
                assert_eq!(other_config.number_of(&lock), None, "{lock} {other}");
            }
        }
    }

    #[test]
    fn a_configuration_is_checked() {
        let good = JsonlConfig::new("somewhere");
        assert!(good.validate().is_ok());
        assert_eq!(good.name, "facts");
        assert_eq!(good.max_file_bytes, 64 << 20);
        assert_eq!(good.max_partitions, 1024);

        for name in ["a", "0", "facts.v2-old_1", &"n".repeat(MAX_NAME_LEN)] {
            let mut config = good.clone();
            config.name = name.to_string();
            assert!(config.validate().is_ok(), "{name}");
        }
        for name in [
            "",
            ".hidden",
            "-dash",
            "_under",
            "a/b",
            "a\\b",
            "a b",
            "..",
            "caf\u{e9}",
            "a\n",
            &"n".repeat(MAX_NAME_LEN + 1),
        ] {
            let mut config = good.clone();
            config.name = name.to_string();
            assert!(config.validate().is_err(), "{name:?}");
        }
        for (max_partitions, ok) in [
            (0, false),
            (1, true),
            (MAX_PARTITIONS, true),
            (MAX_PARTITIONS + 1, false),
            (usize::MAX, false),
        ] {
            let mut config = good.clone();
            config.max_partitions = max_partitions;
            assert_eq!(config.validate().is_ok(), ok, "{max_partitions}");
        }
        // Any size limit is allowed, also none at all.
        for max_file_bytes in [0, 1, u64::MAX] {
            let mut config = good.clone();
            config.max_file_bytes = max_file_bytes;
            assert!(config.validate().is_ok());
        }
    }

    /// A fresh directory for one test, beside the test program in the
    /// build's own directory.
    fn scratch(test: &str) -> PathBuf {
        let program = std::env::current_exe().unwrap();
        let dir = program
            .parent()
            .unwrap()
            .join("zero-rs-sinks-unit")
            .join(test);
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        dir
    }

    fn deliver(sink: &mut JsonlSink, records: &[Rec]) -> Result<(), SinkError> {
        let batch: Vec<Committed<'_>> = records.iter().map(committed).collect();
        sink.deliver(&batch)
    }

    /// A sink with two records delivered, the path of its file, and what
    /// the file holds.
    fn delivered(test: &str) -> (JsonlSink, PathBuf, Vec<u8>) {
        let mut sink = JsonlSink::open(JsonlConfig::new(scratch(test))).unwrap();
        deliver(
            &mut sink,
            &[rec(0, 1, "a", &["one"]), rec(0, 2, "b", &["two"])],
        )
        .unwrap();
        let path = sink.config.file_path(sink.durable.number);
        let held = fs::read(&path).unwrap();
        assert_eq!(sink.durable.len, held.len() as u64);
        assert_eq!(sink.durable.records, 2);
        (sink, path, held)
    }

    fn next_batch() -> [Rec; 2] {
        [rec(0, 3, "c", &["three"]), rec(0, 4, "d", &["four"])]
    }

    #[test]
    fn a_failed_write_leaves_nothing_of_its_batch_behind() {
        let (mut sink, path, held) = delivered("failed-write");

        // The next batch reaches the file, and then the sync fails.
        let writer = sink.writer.as_mut().unwrap();
        writer.write_all(&lines(&next_batch())).unwrap();
        writer.flush().unwrap();
        assert!(fs::read(&path).unwrap().len() > held.len());
        let error = sink.fail(io::Error::other("the disk said no"));
        assert!(error.0.contains("the disk said no"), "{error}");
        assert!(error.0.contains("facts-000001.jsonl"), "{error}");
        assert!(sink.writer.is_none());
        assert_eq!(fs::read(&path).unwrap(), held);

        // None of it counts, and the batch goes in when it comes again.
        assert_eq!(sink.position(0).unwrap(), Lsn(2));
        assert!(sink.writer.is_some());
        deliver(&mut sink, &next_batch()).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(4));
        let mut whole = held.clone();
        whole.extend_from_slice(&lines(&next_batch()));
        assert_eq!(fs::read(&path).unwrap(), whole);
        assert_eq!(sink.durable.len, whole.len() as u64);
        assert_eq!(sink.repeats(), 0);
    }

    #[test]
    fn what_a_failed_write_left_in_the_file_is_cut_before_the_file_is_used() {
        let (mut sink, path, held) = delivered("failed-write-left-behind");
        let _ = sink.fail(io::Error::other("the disk said no"));

        // As if the file could not be cut when the write failed: whole
        // lines that were never synced, and a torn one.
        let mut left = lines(&next_batch());
        left.extend_from_slice(b"{\"partition\":0,\"position\":5,\"ti");
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&left).unwrap();
        drop(file);

        // They do not count as delivered, whole as they are.
        assert_eq!(sink.position(0).unwrap(), Lsn(2));
        assert_eq!(fs::read(&path).unwrap(), held);
        deliver(&mut sink, &next_batch()).unwrap();
        let mut whole = held.clone();
        whole.extend_from_slice(&lines(&next_batch()));
        assert_eq!(fs::read(&path).unwrap(), whole);
    }

    #[test]
    fn bytes_still_waiting_when_a_write_fails_are_dropped() {
        let (mut sink, path, held) = delivered("failed-write-waiting");
        let writer = sink.writer.as_mut().unwrap();
        writer.write_all(&lines(&next_batch())).unwrap();
        assert_eq!(fs::read(&path).unwrap(), held);
        let _ = sink.fail(io::Error::other("the disk said no"));
        assert_eq!(fs::read(&path).unwrap(), held);

        deliver(&mut sink, &[rec(1, 1, "other", &["partition"])]).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(2));
        assert_eq!(sink.position(1).unwrap(), Lsn(1));
        let mut whole = held.clone();
        whole.extend_from_slice(&lines(&[rec(1, 1, "other", &["partition"])]));
        assert_eq!(fs::read(&path).unwrap(), whole);
    }

    #[test]
    fn the_sink_stays_stopped_while_its_files_do_not_hold_what_it_delivered() {
        let (mut sink, path, held) = delivered("failed-write-files-changed");
        let _ = sink.fail(io::Error::other("the disk said no"));

        // Shorter than what was delivered.
        fs::write(&path, &held[..held.len() - 1]).unwrap();
        let error = sink.position(0).unwrap_err();
        assert!(error.0.contains("shorter"), "{error}");
        let error = deliver(&mut sink, &next_batch()).unwrap_err();
        assert!(error.0.contains("shorter"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), &held[..held.len() - 1]);

        // As long, and holding other records.
        let (mut other, _) = file(&[], &[rec(0, 1, "a", &["one"]), rec(1, 1, "b", &["two"])]);
        other.extend_from_slice(&lines(&[rec(1, 2, "padding", &["to be long enough"])]));
        assert!(other.len() > held.len());
        fs::write(&path, &other).unwrap();
        let error = sink.position(0).unwrap_err();
        assert!(error.0.contains("no longer hold"), "{error}");
        assert!(deliver(&mut sink, &next_batch()).is_err());

        // Gone.
        fs::remove_file(&path).unwrap();
        assert!(sink.position(0).is_err());
        assert!(deliver(&mut sink, &next_batch()).is_err());
        assert!(!path.exists());

        // Put right, it carries on where it was.
        fs::write(&path, &held).unwrap();
        assert_eq!(sink.position(0).unwrap(), Lsn(2));
        deliver(&mut sink, &next_batch()).unwrap();
        let mut whole = held.clone();
        whole.extend_from_slice(&lines(&next_batch()));
        assert_eq!(fs::read(&path).unwrap(), whole);
    }

    #[test]
    fn the_length_kept_is_the_length_of_the_file() {
        let mut config = JsonlConfig::new(scratch("length-kept"));
        config.max_file_bytes = 300;
        let mut sink = JsonlSink::open(config).unwrap();
        let mut rng = Rng::new(0x1E46);
        let mut next = [1u64; 3];
        for _ in 0..40 {
            let partition = rng.below(3) as usize;
            let count = rng.range(1, 4);
            let batch: Vec<Rec> = (0..count)
                .map(|i| {
                    let mut fact = vec![0u8; rng.below(40) as usize];
                    rng.fill(&mut fact);
                    Rec {
                        partition: partition as PartitionId,
                        lsn: next[partition] + i,
                        key: format!("key-{partition}").into_bytes(),
                        facts: vec![fact],
                    }
                })
                .collect();
            next[partition] += count;
            deliver(&mut sink, &batch).unwrap();
            let path = sink.config.file_path(sink.durable.number);
            assert_eq!(sink.durable.len, fs::metadata(&path).unwrap().len());
        }
        assert!(sink.file_number() > 3);
        for (partition, next) in next.iter().enumerate() {
            assert_eq!(
                sink.position(partition as PartitionId).unwrap(),
                Lsn(next - 1)
            );
        }
    }
}
