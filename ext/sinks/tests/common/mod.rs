//! What the tests of the sinks share: records that own their bytes, fresh
//! directories, a writer and a reader of the file format that owe nothing
//! to the sink's own, and a directory that does not sync what it says it
//! does.

// Each test program uses its own part of this module.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError, Timestamp};
use zr_io::{Dir, File, IoBuf, Pending, StdDir, StdOptions, SyncMode};

/// A time to stamp on records: the start of the last day of November 2025.
pub const TIME: u64 = 1_764_460_800_000_000_000;

/// A committed record that owns its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub partition: PartitionId,
    pub lsn: u64,
    pub at: u64,
    pub key: Vec<u8>,
    pub facts: Vec<Vec<u8>>,
}

impl Rec {
    /// A record with this key and these facts.
    pub fn new(partition: PartitionId, lsn: u64, key: &[u8], facts: &[&[u8]]) -> Rec {
        Rec {
            partition,
            lsn,
            at: TIME + lsn,
            key: key.to_vec(),
            facts: facts.iter().map(|fact| fact.to_vec()).collect(),
        }
    }

    /// A record whose key and one fact say which record it is.
    pub fn plain(partition: PartitionId, lsn: u64) -> Rec {
        Rec::new(
            partition,
            lsn,
            format!("key-{partition}-{lsn}").as_bytes(),
            &[format!("fact {lsn} of partition {partition}").as_bytes()],
        )
    }

    /// The record as a sink is given it.
    pub fn committed(&self) -> Committed<'_> {
        Committed {
            partition: self.partition,
            lsn: Lsn(self.lsn),
            at: Timestamp(self.at),
            key: &self.key,
            facts: self.facts.iter().map(Vec::as_slice).collect(),
        }
    }
}

/// Plain records of one partition with these positions.
pub fn run(partition: PartitionId, positions: std::ops::RangeInclusive<u64>) -> Vec<Rec> {
    positions.map(|lsn| Rec::plain(partition, lsn)).collect()
}

/// Delivers records to a sink as one batch.
pub fn deliver<S: Sink + ?Sized>(sink: &mut S, records: &[Rec]) -> Result<(), SinkError> {
    let batch: Vec<Committed<'_>> = records.iter().map(Rec::committed).collect();
    sink.deliver(&batch)
}

/// The path of a directory for one test, with nothing there yet. It lies in
/// the directory the build keeps for tests.
pub fn fresh_dir(group: &str, test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("zero-rs-sinks")
        .join(group)
        .join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    dir
}

/// The unit a sink pads its batches and headers to in `dir`, on this
/// machine: the write unit of the directory's files, 4 KiB at least.
pub fn unit_in(dir: &Path) -> u64 {
    let options = StdOptions {
        sync: SyncMode::Full,
        uring: false,
        ..StdOptions::default()
    };
    let unit = StdDir::open(dir, options).unwrap().write_unit();
    unit.max(zr_io::MIN_WRITE_UNIT) as u64
}

/// The text of a file a sink wrote, without its padding: the spaces before
/// the line feed of its header and of the last line of each batch. Checks
/// that every line that ends with spaces ends on a multiple of `unit`.
pub fn unpadded(bytes: &[u8], unit: u64) -> String {
    let text = std::str::from_utf8(bytes).expect("a file of a sink is text");
    let mut out = String::with_capacity(text.len());
    let mut end = 0u64;
    for line in text.split_inclusive('\n') {
        end += line.len() as u64;
        match line.strip_suffix('\n') {
            Some(body) if body.ends_with(' ') => {
                assert!(
                    end.is_multiple_of(unit),
                    "spaces end a line at {end}, not on a multiple of {unit}"
                );
                out.push_str(body.trim_end_matches(' '));
                out.push('\n');
            }
            _ => out.push_str(line),
        }
    }
    out
}

/// `text`, which begins at byte `start` of a file, padded as a sink pads a
/// batch or a header: spaces before the line feed of its last line, so that
/// it ends on a multiple of `unit`.
pub fn padded(text: &str, start: u64, unit: u64) -> String {
    let body = text.strip_suffix('\n').expect("whole lines");
    let end = start + text.len() as u64;
    let spaces = end.next_multiple_of(unit) - end;
    format!("{body}{}\n", " ".repeat(spaces as usize))
}

/// The text of the file `file` of a sink in `dir`, without its padding, as
/// [`unpadded`] gives it.
pub fn text_of(dir: &Path, file: &str) -> String {
    unpadded(&fs::read(dir.join(file)).unwrap(), unit_in(dir))
}

/// Adds bytes to the end of a file, as a write that was never synced would.
pub fn append(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(bytes).unwrap();
}

/// The names of everything in a directory, sorted.
pub fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// What stands before the checksum at the end of every line of a file that
/// carries checksums.
const CHECKSUM: &str = ",\"crc32c\":\"";

/// A whole line of the form before checksums, as the same line with its
/// checksum: the member `crc32c` last, holding the CRC-32C of the bytes
/// before it in eight hexadecimal digits.
fn with_checksum(plain: &str) -> String {
    let body = plain
        .strip_suffix("}\n")
        .unwrap_or_else(|| panic!("not a whole line: {plain}"));
    let crc = zr_base::crc32c(body.as_bytes());
    format!("{body}{CHECKSUM}{crc:08x}\"}}\n")
}

/// A line that carries a checksum, with or without its line feed, as the
/// line without it, after checking that the checksum is the CRC-32C of the
/// bytes before it, written as this test expects. Spaces after the closing
/// brace, which pad the last line of a batch to the write unit, are dropped
/// first, as any reader of JSON drops them.
pub fn unchecked(line: &str) -> String {
    let (body, feed) = match line.strip_suffix('\n') {
        Some(body) => (body, "\n"),
        None => (line, ""),
    };
    let body = body.trim_end_matches(' ');
    let at = body
        .rfind(CHECKSUM)
        .unwrap_or_else(|| panic!("no checksum in {line}"));
    let digits = body[at + CHECKSUM.len()..]
        .strip_suffix("\"}")
        .unwrap_or_else(|| panic!("the checksum does not end the line {line}"));
    assert_eq!(digits.len(), 8, "{line}");
    assert!(
        digits
            .bytes()
            .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit)),
        "{line}"
    );
    let crc = u32::from_str_radix(digits, 16).unwrap();
    assert_eq!(
        crc,
        zr_base::crc32c(&body.as_bytes()[..at]),
        "the checksum of {line}"
    );
    format!("{}}}{feed}", &body[..at])
}

/// The line a record should become, put together the slow and obvious way.
pub fn line(rec: &Rec) -> String {
    with_checksum(&line_before_checksums(rec))
}

/// The line a record became in a file written before lines carried
/// checksums.
pub fn line_before_checksums(rec: &Rec) -> String {
    let facts: Vec<String> = rec.facts.iter().map(|fact| value(fact)).collect();
    format!(
        "{{\"partition\":{},\"position\":{},\"time\":{},\"key\":{},\"facts\":[{}]}}\n",
        rec.partition,
        rec.lsn,
        rec.at,
        value(&rec.key),
        facts.join(",")
    )
}

/// The lines a run of records should become.
pub fn lines(records: &[Rec]) -> String {
    records.iter().map(line).collect()
}

/// The lines a run of records became before lines carried checksums.
pub fn lines_before_checksums(records: &[Rec]) -> String {
    records.iter().map(line_before_checksums).collect()
}

/// The header line of a file begun when the partitions were at these
/// positions.
pub fn header(positions: &BTreeMap<PartitionId, u64>) -> String {
    with_checksum(&header_before_checksums(positions))
}

/// The header line of a file written before lines carried checksums.
pub fn header_before_checksums(positions: &BTreeMap<PartitionId, u64>) -> String {
    let entries: Vec<String> = positions
        .iter()
        .map(|(partition, lsn)| format!("[{partition},{lsn}]"))
        .collect();
    format!("{{\"positions\":[{}]}}\n", entries.join(","))
}

/// A key or a fact as it should be written.
fn value(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => {
            let escaped = text
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029");
            format!("\"{escaped}\"")
        }
        _ => format!("{{\"b64\":\"{}\"}}", base64(bytes)),
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, one bit at a time.
pub fn base64(bytes: &[u8]) -> String {
    let bits: Vec<bool> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1 == 1))
        .collect();
    let mut out = String::new();
    for six in bits.chunks(6) {
        let mut index = 0;
        for place in 0..6 {
            index = index << 1 | usize::from(six.get(place).copied().unwrap_or(false));
        }
        out.push(char::from(ALPHABET[index]));
    }
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Reads standard base64 with padding, and takes nothing else.
pub fn unbase64(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "{text}");
    let groups = bytes.len() / 4;
    let mut out = Vec::new();
    for (index, group) in bytes.chunks(4).enumerate() {
        let padding = group.iter().rev().take_while(|byte| **byte == b'=').count();
        assert!(padding <= 2, "{text}");
        assert!(padding == 0 || index == groups - 1, "{text}");
        let mut bits: u32 = 0;
        for byte in &group[..4 - padding] {
            let digit = ALPHABET
                .iter()
                .position(|letter| letter == byte)
                .unwrap_or_else(|| panic!("not base64: {text}"));
            bits = bits << 6 | digit as u32;
        }
        bits <<= 6 * padding as u32;
        let three = [(bits >> 16) as u8, (bits >> 8) as u8, bits as u8];
        // The bits that stand for no byte are zero.
        assert!(three[3 - padding..].iter().all(|byte| *byte == 0), "{text}");
        out.extend_from_slice(&three[..3 - padding]);
    }
    out
}

/// The members of a line that carries a checksum, in order of name, after
/// checking that the line is one JSON object and its checksum a string.
fn members_with_checksum(line: &str) -> Vec<String> {
    let value: Value =
        serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
    let object = value.as_object().expect("a line is an object");
    assert!(object["crc32c"].is_string(), "{line}");
    let mut members: Vec<String> = object.keys().cloned().collect();
    members.sort_unstable();
    members
}

/// Reads one record's line, with its checksum, the way any reader of JSON
/// would, and checks the checksum.
pub fn decode(line: &str) -> Rec {
    assert_eq!(
        members_with_checksum(line),
        ["crc32c", "facts", "key", "partition", "position", "time"],
        "{line}"
    );
    decode_before_checksums(&unchecked(line))
}

/// Reads the line of a record written before lines carried checksums the
/// way any reader of JSON would.
pub fn decode_before_checksums(line: &str) -> Rec {
    let value: Value =
        serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
    let object = value.as_object().expect("a record is an object");
    let mut members: Vec<&str> = object.keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["facts", "key", "partition", "position", "time"],
        "{line}"
    );
    Rec {
        partition: PartitionId::try_from(object["partition"].as_u64().unwrap()).unwrap(),
        lsn: object["position"].as_u64().unwrap(),
        at: object["time"].as_u64().unwrap(),
        key: bytes_of(&object["key"]),
        facts: object["facts"]
            .as_array()
            .expect("the facts are an array")
            .iter()
            .map(bytes_of)
            .collect(),
    }
}

/// The bytes a key or a fact stands for.
fn bytes_of(value: &Value) -> Vec<u8> {
    match value {
        Value::String(text) => text.as_bytes().to_vec(),
        Value::Object(object) => {
            assert_eq!(object.len(), 1, "{value}");
            unbase64(object["b64"].as_str().expect("base64 is a string"))
        }
        other => panic!("neither a string nor base64: {other}"),
    }
}

/// Reads a header line, with its checksum, the way any reader of JSON
/// would, and checks the checksum.
pub fn decode_header(line: &str) -> BTreeMap<PartitionId, u64> {
    assert_eq!(
        members_with_checksum(line),
        ["crc32c", "positions"],
        "{line}"
    );
    decode_header_before_checksums(&unchecked(line))
}

/// Reads the header line of a file written before lines carried checksums
/// the way any reader of JSON would.
pub fn decode_header_before_checksums(line: &str) -> BTreeMap<PartitionId, u64> {
    let value: Value =
        serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
    let object = value.as_object().expect("a header is an object");
    assert_eq!(object.len(), 1, "{line}");
    let mut positions = BTreeMap::new();
    let mut last = None;
    for entry in object["positions"].as_array().expect("an array") {
        let pair = entry.as_array().expect("a pair");
        assert_eq!(pair.len(), 2, "{line}");
        let partition = PartitionId::try_from(pair[0].as_u64().unwrap()).unwrap();
        assert!(last < Some(partition), "partitions in order: {line}");
        last = Some(partition);
        positions.insert(partition, pair[1].as_u64().unwrap());
    }
    positions
}

/// What one file of a sink holds: the positions in its header, and its
/// records. The file must be whole: text, every line ended.
pub fn read_file(path: &Path) -> (BTreeMap<PartitionId, u64>, Vec<Rec>) {
    parse_file(&fs::read(path).unwrap(), &path.display().to_string())
}

/// What a file of a sink holds, from its bytes, as [`read_file`] reads it.
/// `what` names the file in a failure. A file whose header carries a
/// checksum has one on every line, and a file whose header does not has
/// none.
pub fn parse_file(bytes: &[u8], what: &str) -> (BTreeMap<PartitionId, u64>, Vec<Rec>) {
    let text = std::str::from_utf8(bytes).unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(text.ends_with('\n'), "{what} ends in a whole line");
    let mut lines = text.lines();
    let first = lines.next().expect("a file has a header");
    if first.contains(CHECKSUM) {
        (decode_header(first), lines.map(decode).collect())
    } else {
        (
            decode_header_before_checksums(first),
            lines.map(decode_before_checksums).collect(),
        )
    }
}

/// The number in the name of a file of the sink called `name`, if it is
/// one.
pub fn number_of(name: &str, file: &str) -> Option<u64> {
    let digits = file
        .strip_prefix(name)?
        .strip_prefix('-')?
        .strip_suffix(".jsonl")?;
    digits.parse().ok()
}

/// The numbers and paths of the files of the sink called `name` in a
/// directory, lowest number first.
pub fn numbered(dir: &Path, name: &str) -> Vec<(u64, PathBuf)> {
    let mut files: Vec<(u64, PathBuf)> = names(dir)
        .into_iter()
        .filter_map(|file| Some((number_of(name, &file)?, dir.join(&file))))
        .collect();
    files.sort();
    files
}

/// Every record in the files of a sink, oldest file first.
///
/// Checks on the way that the files are numbered without a gap, that each
/// header says where every partition was when its file was begun, and that
/// the positions of every partition rise.
pub fn read_sink(dir: &Path, name: &str) -> Vec<Rec> {
    let files = numbered(dir, name);
    assert!(!files.is_empty(), "no files of {name} in {}", dir.display());
    let files: Vec<(u64, Vec<u8>)> = files
        .iter()
        .map(|(number, path)| (*number, fs::read(path).unwrap()))
        .collect();
    read_files(&files)
}

/// Every record in these files of a sink, given by number and content,
/// lowest number first. Checks what [`read_sink`] checks.
pub fn read_files(files: &[(u64, Vec<u8>)]) -> Vec<Rec> {
    assert!(!files.is_empty(), "a sink has a file");
    let mut positions: Option<BTreeMap<PartitionId, u64>> = None;
    let mut records = Vec::new();
    for (expected_number, (number, bytes)) in (files[0].0..).zip(files) {
        assert_eq!(*number, expected_number, "files are numbered in turn");
        let (header, found) = parse_file(bytes, &format!("file {number}"));
        match &positions {
            Some(positions) => assert_eq!(&header, positions, "header of file {number}"),
            None if *number == 1 => assert!(header.is_empty(), "the first header is empty"),
            None => {}
        }
        let mut now = header;
        for record in found {
            let last = now.insert(record.partition, record.lsn);
            assert!(
                last < Some(record.lsn),
                "partition {} went from {last:?} to {}",
                record.partition,
                record.lsn
            );
            records.push(record);
        }
        positions = Some(now);
    }
    records
}

/// The records of one partition among these, in the order they stand.
pub fn of_partition(records: &[Rec], partition: PartitionId) -> Vec<Rec> {
    records
        .iter()
        .filter(|record| record.partition == partition)
        .cloned()
        .collect()
}

/// A directory whose files, once opened again, say a sync succeeded
/// without syncing. A file it creates is synced: the sink's headers reach
/// the disk, and none of its records do.
pub struct UnsyncedDir(pub Arc<dyn Dir>);

impl Dir for UnsyncedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(UnsyncedFile(self.0.open(name)?)))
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

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.0.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.0.lock_anywhere(name)
    }
}

/// A file whose sync does nothing and says it succeeded.
pub struct UnsyncedFile(Box<dyn File>);

impl File for UnsyncedFile {
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }

    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.0.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.0.poll_write_sync()
    }
}
