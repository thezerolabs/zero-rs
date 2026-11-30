//! The text of the files: how a record becomes a line, and how a header and
//! the line of a record are read back.
//!
//! The format itself is described in the [`jsonl`](crate::jsonl) module.
//! Reading is strict: only exactly what this module writes is taken for a
//! header or for the line of a record.

use std::collections::BTreeMap;
use std::io::{self, Write};

use zr_core::{Committed, Lsn, PartitionId};

const HEADER_OPEN: &[u8] = b"{\"positions\":[";
const HEADER_CLOSE: &[u8] = b"]}";

/// The bytes of the longest entry of a header, with its comma:
/// `[4294967295,18446744073709551615],`.
const HEADER_ENTRY_MAX: u64 = 34;

// The fixed text of the line of a record, in the order it comes.
const RECORD_OPEN: &[u8] = b"{\"partition\":";
const RECORD_POSITION: &[u8] = b",\"position\":";
const RECORD_TIME: &[u8] = b",\"time\":";
const RECORD_KEY: &[u8] = b",\"key\":";
const RECORD_FACTS: &[u8] = b",\"facts\":[";
const RECORD_CLOSE: &[u8] = b"]}";

// What stands around bytes written in base64.
const BASE64_OPEN: &[u8] = b"{\"b64\":\"";
const BASE64_CLOSE: &[u8] = b"\"}";

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// The escapes of the line separator and the paragraph separator. A JSON
// string may hold the two as they are, but some tools that split text into
// lines break at them.
const LINE_SEPARATOR: &[u8] = b"\\u2028";
const PARAGRAPH_SEPARATOR: &[u8] = b"\\u2029";

/// What the two escapes share after their backslash.
const SEPARATOR_ESCAPE: &[u8] = b"u202";

/// The length of the longest header line a file with at most
/// `max_partitions` partitions can have, counting its line feed.
pub(crate) fn header_max_len(max_partitions: usize) -> u64 {
    (HEADER_OPEN.len() + HEADER_CLOSE.len() + 1) as u64 + HEADER_ENTRY_MAX * max_partitions as u64
}

/// Writes the header line of a file begun when the last positions delivered
/// were `positions`.
pub(crate) fn write_header<W: Write>(
    out: &mut W,
    positions: &BTreeMap<PartitionId, Lsn>,
) -> io::Result<()> {
    out.write_all(HEADER_OPEN)?;
    for (index, (partition, lsn)) in positions.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        write!(out, "[{},{}]", partition, lsn.0)?;
    }
    out.write_all(HEADER_CLOSE)?;
    out.write_all(b"\n")
}

/// Why a header line could not be read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum HeaderError {
    /// It is not a header this crate writes.
    Malformed,
    /// It lists more partitions than the sink is allowed to keep.
    TooManyPartitions,
}

/// Reads a header line, given without its line feed. Only exactly what
/// [`write_header`] writes is accepted.
pub(crate) fn parse_header(
    line: &[u8],
    max_partitions: usize,
) -> Result<BTreeMap<PartitionId, Lsn>, HeaderError> {
    let malformed = || HeaderError::Malformed;
    let mut positions = BTreeMap::new();
    let mut rest = line.strip_prefix(HEADER_OPEN).ok_or_else(malformed)?;
    if rest == HEADER_CLOSE {
        return Ok(positions);
    }
    let mut last: Option<PartitionId> = None;
    loop {
        rest = rest.strip_prefix(b"[").ok_or_else(malformed)?;
        let (partition, after) = number(rest).ok_or_else(malformed)?;
        let partition = PartitionId::try_from(partition).map_err(|_| malformed())?;
        rest = after.strip_prefix(b",").ok_or_else(malformed)?;
        let (lsn, after) = number(rest).ok_or_else(malformed)?;
        rest = after.strip_prefix(b"]").ok_or_else(malformed)?;
        if lsn == 0 || last.is_some_and(|last| partition <= last) {
            return Err(malformed());
        }
        if positions.len() >= max_partitions {
            return Err(HeaderError::TooManyPartitions);
        }
        positions.insert(partition, Lsn(lsn));
        last = Some(partition);
        if rest == HEADER_CLOSE {
            return Ok(positions);
        }
        rest = rest.strip_prefix(b",").ok_or_else(malformed)?;
    }
}

/// Reads a whole number written the one way this crate writes it: decimal
/// digits with no sign and no leading zero. Returns it and what follows.
fn number(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let digits = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 || digits > 20 || (digits > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut value: u64 = 0;
    for byte in &bytes[..digits] {
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some((value, &bytes[digits..]))
}

/// Writes one record as a line.
pub(crate) fn write_record<W: Write>(out: &mut W, record: &Committed<'_>) -> io::Result<()> {
    out.write_all(RECORD_OPEN)?;
    write!(out, "{}", record.partition)?;
    out.write_all(RECORD_POSITION)?;
    write!(out, "{}", record.lsn.0)?;
    out.write_all(RECORD_TIME)?;
    write!(out, "{}", record.at.0)?;
    out.write_all(RECORD_KEY)?;
    write_bytes(out, record.key)?;
    out.write_all(RECORD_FACTS)?;
    for (index, fact) in record.facts.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        write_bytes(out, fact)?;
    }
    out.write_all(RECORD_CLOSE)?;
    out.write_all(b"\n")
}

/// Writes a key or a fact: as a string if it is text, in base64 if not.
fn write_bytes<W: Write>(out: &mut W, bytes: &[u8]) -> io::Result<()> {
    match text(bytes) {
        Some(text) => write_string(out, text),
        None => {
            out.write_all(BASE64_OPEN)?;
            write_base64(out, bytes)?;
            out.write_all(BASE64_CLOSE)
        }
    }
}

/// The bytes as text, if they are valid UTF-8 with no control character.
fn text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(text)
}

/// Writes text that holds no control character as a JSON string.
fn write_string<W: Write>(out: &mut W, text: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let mut written = 0;
    for (at, character) in text.char_indices() {
        let escaped: &[u8] = match character {
            '"' => b"\\\"",
            '\\' => b"\\\\",
            '\u{2028}' => LINE_SEPARATOR,
            '\u{2029}' => PARAGRAPH_SEPARATOR,
            _ => continue,
        };
        out.write_all(&text.as_bytes()[written..at])?;
        out.write_all(escaped)?;
        written = at + character.len_utf8();
    }
    out.write_all(&text.as_bytes()[written..])?;
    out.write_all(b"\"")
}

/// Writes bytes in standard base64 with padding.
fn write_base64<W: Write>(out: &mut W, bytes: &[u8]) -> io::Result<()> {
    // Whole groups of three bytes, so padding can only end the last block.
    const GROUPS: usize = 256;
    let mut block = [0u8; 4 * GROUPS];
    for chunk in bytes.chunks(3 * GROUPS) {
        let mut len = 0;
        for group in chunk.chunks(3) {
            let first = group[0];
            let second = group.get(1).copied().unwrap_or(0);
            let third = group.get(2).copied().unwrap_or(0);
            block[len] = BASE64[usize::from(first >> 2)];
            block[len + 1] = BASE64[usize::from((first & 0x03) << 4 | second >> 4)];
            block[len + 2] = if group.len() > 1 {
                BASE64[usize::from((second & 0x0F) << 2 | third >> 6)]
            } else {
                b'='
            };
            block[len + 3] = if group.len() > 2 {
                BASE64[usize::from(third & 0x3F)]
            } else {
                b'='
            };
            len += 4;
        }
        out.write_all(&block[..len])?;
    }
    Ok(())
}

/// The six bits a letter of base64 stands for.
fn base64_value(letter: u8) -> Option<u32> {
    let value = match letter {
        b'A'..=b'Z' => letter - b'A',
        b'a'..=b'z' => letter - b'a' + 26,
        b'0'..=b'9' => letter - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// A decoder of UTF-8 that is given one byte at a time.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Utf8 {
    /// How many more bytes the character being read has.
    need: u8,
    /// The bits of that character read so far.
    point: u32,
    /// The least code point a character of its length may stand for.
    least: u32,
}

/// What a byte given to a [`Utf8`] made.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Decoded {
    /// A character that is not whole yet.
    More,
    /// A whole character.
    Char(char),
    /// Bytes that are not UTF-8. The decoder is of no use after them.
    Invalid,
}

impl Utf8 {
    const fn new() -> Utf8 {
        Utf8 {
            need: 0,
            point: 0,
            least: 0,
        }
    }

    /// Whether no character is half read.
    fn whole(&self) -> bool {
        self.need == 0
    }

    fn push(&mut self, byte: u8) -> Decoded {
        if self.need == 0 {
            let (need, bits, least) = match byte {
                0x00..=0x7F => return Decoded::Char(char::from(byte)),
                0xC2..=0xDF => (1, byte & 0x1F, 0x80),
                0xE0..=0xEF => (2, byte & 0x0F, 0x800),
                0xF0..=0xF4 => (3, byte & 0x07, 0x1_0000),
                _ => return Decoded::Invalid,
            };
            *self = Utf8 {
                need,
                point: u32::from(bits),
                least,
            };
            return Decoded::More;
        }
        if byte & 0xC0 != 0x80 {
            return Decoded::Invalid;
        }
        self.point = self.point << 6 | u32::from(byte & 0x3F);
        self.need -= 1;
        if self.need > 0 {
            return Decoded::More;
        }
        // A character written with more bytes than it needs is not UTF-8,
        // nor is half of a surrogate pair, nor anything past the last code
        // point.
        if self.point < self.least {
            return Decoded::Invalid;
        }
        match char::from_u32(self.point) {
            Some(character) => Decoded::Char(character),
            None => Decoded::Invalid,
        }
    }
}

/// Watches the bytes that base64 stands for, to tell whether they are text
/// that would have been written as a string instead.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Plain {
    utf8: Utf8,
    text: bool,
}

impl Plain {
    const fn new() -> Plain {
        Plain {
            utf8: Utf8::new(),
            text: true,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.text {
            self.text = match self.utf8.push(byte) {
                Decoded::More => true,
                Decoded::Char(character) => !character.is_control(),
                Decoded::Invalid => false,
            };
        }
    }

    /// Whether the bytes so far are text with no control character.
    fn is_text(&self) -> bool {
        self.text && self.utf8.whole()
    }
}

/// Which number of a record a reader is in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Field {
    Partition,
    Position,
    Time,
}

/// Whether a value being read is the key or one of the facts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Of {
    Key,
    Fact,
}

impl Of {
    /// Where a reader is after the whole of such a value.
    fn after(self) -> State {
        match self {
            Of::Key => State::Fixed {
                text: RECORD_FACTS,
                at: 0,
                then: Then::FirstFact,
            },
            Of::Fact => State::AfterFact,
        }
    }
}

/// What comes when a run of fixed text is through.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Then {
    Number(Field),
    Value(Of),
    FirstFact,
    Base64(Of),
    Separator(Of),
    After(Of),
    End,
}

impl Then {
    /// Where a reader is once the fixed text is through.
    fn state(self) -> State {
        match self {
            Then::Number(field) => State::Number {
                field,
                value: 0,
                digits: 0,
            },
            Then::Value(of) => State::Value { of },
            Then::FirstFact => State::FirstFact,
            Then::Base64(of) => State::Base64 {
                of,
                bits: 0,
                count: 0,
                pads: 0,
                plain: Plain::new(),
            },
            Then::Separator(of) => State::Separator { of },
            Then::After(of) => of.after(),
            Then::End => State::End,
        }
    }
}

/// Where in a line a reader is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum State {
    /// In fixed text, of which `text[at]` comes next.
    Fixed {
        text: &'static [u8],
        at: usize,
        then: Then,
    },
    /// In a number of which `digits` digits are read.
    Number {
        field: Field,
        value: u64,
        digits: u8,
    },
    /// Before a key or a fact.
    Value { of: Of },
    /// After the bracket that opens the facts.
    FirstFact,
    /// In a string.
    Text { of: Of, utf8: Utf8 },
    /// After a backslash in a string.
    Escape { of: Of },
    /// Before the last digit of the escape of a separator.
    Separator { of: Of },
    /// In base64. The group being read has `count` letters so far, `pads`
    /// of them padding, and `bits` holds what its letters stand for. Once a
    /// padded group is through, `pads` stays above zero.
    Base64 {
        of: Of,
        bits: u32,
        count: u8,
        pads: u8,
        plain: Plain,
    },
    /// After a fact.
    AfterFact,
    /// After the whole line.
    End,
    /// In a line that is not the line of a record.
    Bad,
}

/// Where a reader is after the first byte of a key or a fact.
fn value(of: Of, byte: u8) -> State {
    match byte {
        b'"' => State::Text {
            of,
            utf8: Utf8::new(),
        },
        b'{' => State::Fixed {
            text: BASE64_OPEN,
            at: 1,
            then: Then::Base64(of),
        },
        _ => State::Bad,
    }
}

/// Whether a string holds this character as it is. The quote and the
/// backslash are seen to before a character gets here.
fn in_string(character: char) -> bool {
    !character.is_control() && character != '\u{2028}' && character != '\u{2029}'
}

/// Reads the line of one record as it goes by, and tells at its end whether
/// it is exactly a line that [`write_record`] writes.
///
/// The line is given in pieces of any size, without its line feed. However
/// long it is, the reader keeps only where in the line it is.
#[derive(Copy, Clone, Debug)]
pub(crate) struct RecordLine {
    state: State,
    partition: PartitionId,
    lsn: Lsn,
}

impl RecordLine {
    /// A reader at the start of a line.
    pub(crate) fn new() -> RecordLine {
        RecordLine {
            state: State::Fixed {
                text: RECORD_OPEN,
                at: 0,
                then: Then::Number(Field::Partition),
            },
            partition: 0,
            lsn: Lsn::ZERO,
        }
    }

    /// Takes the next bytes of the line.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.state == State::Bad {
                return;
            }
            self.step(*byte);
        }
    }

    /// The partition and position of the record, if the bytes taken so far
    /// are the whole of a line as this crate writes it.
    pub(crate) fn record(&self) -> Option<(PartitionId, Lsn)> {
        (self.state == State::End).then_some((self.partition, self.lsn))
    }

    fn step(&mut self, byte: u8) {
        self.state = match self.state {
            State::Fixed { text, at, then } => {
                if text[at] != byte {
                    State::Bad
                } else if at + 1 < text.len() {
                    State::Fixed {
                        text,
                        at: at + 1,
                        then,
                    }
                } else {
                    then.state()
                }
            }
            State::Number {
                field,
                value,
                digits,
            } => match byte {
                // No number is written with a zero before it.
                b'0'..=b'9' if digits == 1 && value == 0 => State::Bad,
                b'0'..=b'9' => {
                    let digit = u64::from(byte - b'0');
                    match value
                        .checked_mul(10)
                        .and_then(|value| value.checked_add(digit))
                    {
                        Some(value) => State::Number {
                            field,
                            value,
                            digits: digits + 1,
                        },
                        None => State::Bad,
                    }
                }
                _ if digits == 0 => State::Bad,
                _ => self.after_number(field, value, byte),
            },
            State::Value { of } => value(of, byte),
            State::FirstFact if byte == b']' => State::Fixed {
                text: RECORD_CLOSE,
                at: 1,
                then: Then::End,
            },
            State::FirstFact => value(Of::Fact, byte),
            State::Text { of, mut utf8 } => match byte {
                b'"' if utf8.whole() => of.after(),
                b'\\' if utf8.whole() => State::Escape { of },
                _ => match utf8.push(byte) {
                    Decoded::More => State::Text { of, utf8 },
                    Decoded::Char(character) if in_string(character) => State::Text { of, utf8 },
                    _ => State::Bad,
                },
            },
            State::Escape { of } => match byte {
                b'"' | b'\\' => State::Text {
                    of,
                    utf8: Utf8::new(),
                },
                b'u' => State::Fixed {
                    text: SEPARATOR_ESCAPE,
                    at: 1,
                    then: Then::Separator(of),
                },
                _ => State::Bad,
            },
            State::Separator { of } => match byte {
                b'8' | b'9' => State::Text {
                    of,
                    utf8: Utf8::new(),
                },
                _ => State::Bad,
            },
            State::Base64 {
                of,
                bits,
                count,
                pads,
                mut plain,
            } => match (byte, count, pads) {
                // Bytes that are text are written as a string, never so.
                (b'"', 0, _) if !plain.is_text() => State::Fixed {
                    text: BASE64_CLOSE,
                    at: 1,
                    then: Then::After(of),
                },
                // Padding ends the last group, which stands for one byte or
                // for two. The bits it holds beyond them are zero.
                (b'=', 2, 0) => State::Base64 {
                    of,
                    bits,
                    count: 3,
                    pads: 1,
                    plain,
                },
                (b'=', 3, 1) if bits & 0b1111 == 0 => {
                    plain.push((bits >> 4) as u8);
                    State::Base64 {
                        of,
                        bits: 0,
                        count: 0,
                        pads: 2,
                        plain,
                    }
                }
                (b'=', 3, 0) if bits & 0b11 == 0 => {
                    plain.push((bits >> 10) as u8);
                    plain.push((bits >> 2) as u8);
                    State::Base64 {
                        of,
                        bits: 0,
                        count: 0,
                        pads: 1,
                        plain,
                    }
                }
                (_, _, 0) => match base64_value(byte) {
                    Some(six) if count < 3 => State::Base64 {
                        of,
                        bits: bits << 6 | six,
                        count: count + 1,
                        pads,
                        plain,
                    },
                    Some(six) => {
                        let bits = bits << 6 | six;
                        plain.push((bits >> 16) as u8);
                        plain.push((bits >> 8) as u8);
                        plain.push(bits as u8);
                        State::Base64 {
                            of,
                            bits: 0,
                            count: 0,
                            pads,
                            plain,
                        }
                    }
                    None => State::Bad,
                },
                _ => State::Bad,
            },
            State::AfterFact => match byte {
                b',' => State::Value { of: Of::Fact },
                b']' => State::Fixed {
                    text: RECORD_CLOSE,
                    at: 1,
                    then: Then::End,
                },
                _ => State::Bad,
            },
            State::End | State::Bad => State::Bad,
        };
    }

    /// Where the reader is after the byte that follows a number.
    fn after_number(&mut self, field: Field, value: u64, byte: u8) -> State {
        let (text, then) = match field {
            Field::Partition => {
                let Ok(partition) = PartitionId::try_from(value) else {
                    return State::Bad;
                };
                self.partition = partition;
                (RECORD_POSITION, Then::Number(Field::Position))
            }
            Field::Position => {
                self.lsn = Lsn(value);
                (RECORD_TIME, Then::Number(Field::Time))
            }
            Field::Time => (RECORD_KEY, Then::Value(Of::Key)),
        };
        if byte == text[0] {
            State::Fixed { text, at: 1, then }
        } else {
            State::Bad
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;
    use zr_core::Timestamp;

    fn line(partition: PartitionId, lsn: u64, at: u64, key: &[u8], facts: &[&[u8]]) -> String {
        let record = Committed {
            partition,
            lsn: Lsn(lsn),
            at: Timestamp(at),
            key,
            facts: facts.to_vec(),
        };
        let mut out = Vec::new();
        write_record(&mut out, &record).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn encoded(bytes: &[u8]) -> String {
        let mut out = Vec::new();
        write_bytes(&mut out, bytes).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn base64(bytes: &[u8]) -> String {
        let mut out = Vec::new();
        write_base64(&mut out, bytes).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_record_is_one_line_with_its_fields_in_order() {
        assert_eq!(
            line(
                3,
                42,
                1_764_460_800_000_000_000,
                b"account-1",
                &[b"opened", b"deposited 5"]
            ),
            "{\"partition\":3,\"position\":42,\"time\":1764460800000000000,\
             \"key\":\"account-1\",\"facts\":[\"opened\",\"deposited 5\"]}\n"
        );
        assert_eq!(
            line(0, 1, 0, b"", &[]),
            "{\"partition\":0,\"position\":1,\"time\":0,\"key\":\"\",\"facts\":[]}\n"
        );
        assert_eq!(
            line(u32::MAX, u64::MAX, u64::MAX, &[0, 1, 2], &[&[0xFF]]),
            "{\"partition\":4294967295,\"position\":18446744073709551615,\
             \"time\":18446744073709551615,\"key\":{\"b64\":\"AAEC\"},\
             \"facts\":[{\"b64\":\"/w==\"}]}\n"
        );
    }

    #[test]
    fn text_is_a_string_with_only_what_must_be_escaped() {
        assert_eq!(encoded(b""), "\"\"");
        assert_eq!(encoded(b"plain text"), "\"plain text\"");
        assert_eq!(encoded(b"say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(encoded(b"a\\b"), "\"a\\\\b\"");
        assert_eq!(encoded(b"\"\\\"\\"), "\"\\\"\\\\\\\"\\\\\"");
        assert_eq!(encoded(b"a/b <tag> & 'x'"), "\"a/b <tag> & 'x'\"");
        assert_eq!(encoded("gr\u{fc}\u{df}e".as_bytes()), "\"gr\u{fc}\u{df}e\"");
        assert_eq!(
            encoded("\u{65e5}\u{672c}\u{8a9e} \u{1f600}".as_bytes()),
            "\"\u{65e5}\u{672c}\u{8a9e} \u{1f600}\""
        );
        assert_eq!(
            encoded("a\u{2028}b\u{2029}c".as_bytes()),
            "\"a\\u2028b\\u2029c\""
        );
        // A fact that is itself JSON is still text, so it is a string.
        assert_eq!(
            encoded(b"{\"b64\":\"AAEC\"}"),
            "\"{\\\"b64\\\":\\\"AAEC\\\"}\""
        );
    }

    #[test]
    fn anything_else_is_base64() {
        // Control characters, including the ones a string could escape.
        assert_eq!(encoded(b"a\nb"), "{\"b64\":\"YQpi\"}");
        assert_eq!(encoded(b"a\tb"), "{\"b64\":\"YQli\"}");
        assert_eq!(encoded(b"\0"), "{\"b64\":\"AA==\"}");
        assert_eq!(encoded(b"tenant\x1Fkey"), "{\"b64\":\"dGVuYW50H2tleQ==\"}");
        assert_eq!(encoded(b"\x7F"), "{\"b64\":\"fw==\"}");
        assert_eq!(encoded("\u{85}".as_bytes()), "{\"b64\":\"woU=\"}");
        assert_eq!(encoded("\u{9f}".as_bytes()), "{\"b64\":\"wp8=\"}");
        // Not UTF-8.
        assert_eq!(encoded(&[0xFF]), "{\"b64\":\"/w==\"}");
        assert_eq!(encoded(&[0xC3]), "{\"b64\":\"ww==\"}");
        assert_eq!(encoded(&[b'a', 0xC3, 0x28]), "{\"b64\":\"YcMo\"}");
        assert_eq!(encoded(&[0xED, 0xA0, 0x80]), "{\"b64\":\"7aCA\"}");
        assert_eq!(encoded(&[0xFB, 0xEF, 0xBE]), "{\"b64\":\"++++\"}");
        assert_eq!(encoded(&[0xFF, 0xFF, 0xFF]), "{\"b64\":\"////\"}");
    }

    #[test]
    fn base64_matches_the_standard_examples() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    /// Base64 the slow and obvious way, one bit at a time.
    fn base64_by_bits(bytes: &[u8]) -> String {
        let mut out = String::new();
        let bits: Vec<bool> = bytes
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1 == 1))
            .collect();
        for six in bits.chunks(6) {
            let mut index = 0;
            for position in 0..6 {
                index = index << 1 | usize::from(six.get(position).copied().unwrap_or(false));
            }
            out.push(char::from(BASE64[index]));
        }
        while !out.len().is_multiple_of(4) {
            out.push('=');
        }
        out
    }

    #[test]
    fn base64_is_right_at_every_length_around_a_block() {
        let bytes: Vec<u8> = (0..2_400u32).map(|i| (i * 7 + i / 256) as u8).collect();
        for len in (0..40)
            .chain(760..780)
            .chain(1_530..1_545)
            .chain(2_300..2_400)
        {
            assert_eq!(
                base64(&bytes[..len]),
                base64_by_bits(&bytes[..len]),
                "{len}"
            );
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64(&all), base64_by_bits(&all));
    }

    #[test]
    fn a_header_reads_back() {
        let mut positions = BTreeMap::new();
        let mut out = Vec::new();
        write_header(&mut out, &positions).unwrap();
        assert_eq!(out, b"{\"positions\":[]}\n");
        assert_eq!(
            parse_header(&out[..out.len() - 1], 8),
            Ok(positions.clone())
        );

        positions.insert(7, Lsn(3));
        positions.insert(0, Lsn(41));
        positions.insert(u32::MAX, Lsn(u64::MAX));
        let mut out = Vec::new();
        write_header(&mut out, &positions).unwrap();
        assert_eq!(
            out,
            b"{\"positions\":[[0,41],[7,3],[4294967295,18446744073709551615]]}\n"
        );
        assert_eq!(parse_header(&out[..out.len() - 1], 3), Ok(positions));
        assert_eq!(
            parse_header(&out[..out.len() - 1], 2),
            Err(HeaderError::TooManyPartitions)
        );
        assert!(out.len() as u64 <= header_max_len(3));
    }

    #[test]
    fn the_longest_header_fits_its_limit() {
        // The longest entries there are, as many as the limit allows.
        let count = 50u32;
        let positions: BTreeMap<PartitionId, Lsn> =
            (0..count).map(|i| (u32::MAX - i, Lsn(u64::MAX))).collect();
        let mut out = Vec::new();
        write_header(&mut out, &positions).unwrap();
        assert!(out.len() as u64 <= header_max_len(count as usize));
        assert!(out.len() as u64 > header_max_len(count as usize - 1));
    }

    #[test]
    fn only_a_header_this_crate_writes_is_accepted() {
        let bad: [&[u8]; 22] = [
            b"",
            b"{}",
            b"{\"positions\":[]",
            b"{\"positions\":[]} ",
            b" {\"positions\":[]}",
            b"{\"positions\": []}",
            b"{\"positions\":[[0,1]",
            b"{\"positions\":[[0,1],]}",
            b"{\"positions\":[,[0,1]]}",
            b"{\"positions\":[[0,1][1,1]]}",
            b"{\"positions\":[[0, 1]]}",
            b"{\"positions\":[[0]]}",
            b"{\"positions\":[[0,1,2]]}",
            // A position of zero is never written.
            b"{\"positions\":[[0,0]]}",
            // Leading zeros and signs.
            b"{\"positions\":[[00,1]]}",
            b"{\"positions\":[[0,01]]}",
            b"{\"positions\":[[-1,1]]}",
            // Out of range.
            b"{\"positions\":[[4294967296,1]]}",
            b"{\"positions\":[[0,18446744073709551616]]}",
            // Partitions out of order or repeated.
            b"{\"positions\":[[2,1],[1,1]]}",
            b"{\"positions\":[[1,1],[1,2]]}",
            b"{\"partition\":0,\"position\":1,\"time\":0,\"key\":\"\",\"facts\":[]}",
        ];
        for line in bad {
            assert_eq!(
                parse_header(line, 16),
                Err(HeaderError::Malformed),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    /// What a reader makes of a line given to it in one piece.
    fn read(line: &[u8]) -> Option<(PartitionId, Lsn)> {
        let mut reader = RecordLine::new();
        reader.push(line);
        reader.record()
    }

    /// A record as it is written, without its line feed.
    fn written(partition: PartitionId, lsn: u64, at: u64, key: &[u8], facts: &[&[u8]]) -> Vec<u8> {
        let mut text = line(partition, lsn, at, key, facts).into_bytes();
        assert_eq!(text.pop(), Some(b'\n'));
        text
    }

    /// Keys and facts of every kind there is.
    fn values() -> Vec<Vec<u8>> {
        vec![
            b"".to_vec(),
            b"k".to_vec(),
            b"account-1".to_vec(),
            b"say \"hi\"".to_vec(),
            b"back\\slash".to_vec(),
            b"\"".to_vec(),
            b"\\".to_vec(),
            b"\\\"\\\\\"".to_vec(),
            b"{\"b64\":\"AAEC\"}".to_vec(),
            // Text that looks like an escape.
            b"\\u2028 \\n \\".to_vec(),
            "gr\u{fc}\u{df}e".as_bytes().to_vec(),
            "\u{65e5}\u{672c}\u{8a9e} \u{1f600}".as_bytes().to_vec(),
            "a\u{2028}b\u{2029}c".as_bytes().to_vec(),
            "\u{a0}\u{7ff}\u{800}\u{2027}\u{202a}\u{ffff}\u{10000}\u{10ffff}"
                .as_bytes()
                .to_vec(),
            // Bytes that are not text, of every length that pads differently.
            vec![0],
            vec![0, 1],
            vec![0, 1, 2],
            vec![0, 1, 2, 3],
            b"a\nb".to_vec(),
            b"tenant\x1Fkey".to_vec(),
            vec![0x7F],
            "\u{85}".as_bytes().to_vec(),
            vec![0xFF],
            vec![0xFF, 0xFF],
            vec![0xFF, 0xFF, 0xFF],
            vec![0xC3],
            vec![b'a', 0xC3, 0x28],
            vec![0xED, 0xA0, 0x80],
            vec![0xF4, 0x90, 0x80, 0x80],
            // A character cut short.
            vec![b'a', 0xE2, 0x80],
        ]
    }

    #[test]
    fn every_line_this_crate_writes_is_read() {
        for (partition, lsn, at) in [
            (0, 1, 0),
            (3, 42, 1_764_460_800_000_000_000),
            (10, 100, 1_000),
            (u32::MAX, u64::MAX, u64::MAX),
        ] {
            let text = written(partition, lsn, at, b"key", &[b"fact"]);
            assert_eq!(read(&text), Some((partition, Lsn(lsn))));
        }
        // The reader says what position a line has, also when it is one no
        // record has.
        assert_eq!(read(&written(0, 0, 0, b"", &[])), Some((0, Lsn(0))));

        let values = values();
        for (index, key) in values.iter().enumerate() {
            let first = &values[(index + 7) % values.len()];
            let last = &values[(index + 13) % values.len()];
            let lists: [Vec<&[u8]>; 4] = [
                vec![],
                vec![first],
                vec![first, key],
                vec![first, key, last, first],
            ];
            for facts in lists {
                let partition = index as PartitionId;
                let lsn = index as u64 + 1;
                let text = written(partition, lsn, 5, key, &facts);
                assert_eq!(
                    read(&text),
                    Some((partition, Lsn(lsn))),
                    "{}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }

    #[test]
    fn a_line_reads_the_same_in_pieces_and_no_part_of_it_is_a_record() {
        let values = values();
        let facts: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let text = written(7, 99, 1_764_460_800_000_000_000, b"key \"quoted\"", &facts);

        let mut reader = RecordLine::new();
        for byte in &text {
            assert_eq!(reader.record(), None);
            reader.push(std::slice::from_ref(byte));
        }
        assert_eq!(reader.record(), Some((7, Lsn(99))));
        reader.push(b"");
        assert_eq!(reader.record(), Some((7, Lsn(99))));
        // Nothing may follow the end, and nothing mends a line after that.
        for more in [&b"}"[..], b" ", b"\n", b"]}", b"\0", b",", b"x"] {
            let mut longer = reader;
            longer.push(more);
            assert_eq!(longer.record(), None);
            longer.push(&text);
            assert_eq!(longer.record(), None);
        }

        for cut in 0..=text.len() {
            let mut reader = RecordLine::new();
            reader.push(&text[..cut]);
            assert_eq!(reader.record().is_some(), cut == text.len());
            reader.push(&text[cut..]);
            assert_eq!(reader.record(), Some((7, Lsn(99))));
        }
        let mut rng = Rng::new(0x9A7C);
        for _ in 0..200 {
            let mut reader = RecordLine::new();
            let mut rest = &text[..];
            while !rest.is_empty() {
                let count = (rng.range(1, 40) as usize).min(rest.len());
                reader.push(&rest[..count]);
                rest = &rest[count..];
            }
            assert_eq!(reader.record(), Some((7, Lsn(99))));
        }
    }

    #[test]
    fn only_the_line_of_a_record_this_crate_writes_is_read() {
        let good = "{\"partition\":0,\"position\":1,\"time\":2,\"key\":\"k\",\
                    \"facts\":[\"f\",{\"b64\":\"/w==\"}]}";
        assert_eq!(read(good.as_bytes()), Some((0, Lsn(1))));
        for other in ["", "{", "{}", "[]", "null", "{\"positions\":[]}", "\"k\""] {
            assert_eq!(read(other.as_bytes()), None, "{other}");
        }

        // Each of these is the line above with one part of it replaced.
        let facts = ",\"facts\":[\"f\",{\"b64\":\"/w==\"}]";
        let changes: &[(&str, &str)] = &[
            // A field left out, moved, renamed, repeated or added.
            ("\"partition\":0,", ""),
            ("\"position\":1,", ""),
            ("\"time\":2,", ""),
            ("\"key\":\"k\",", ""),
            (facts, ""),
            (
                "\"partition\":0,\"position\":1",
                "\"position\":1,\"partition\":0",
            ),
            ("\"position\":1,\"time\":2", "\"time\":2,\"position\":1"),
            ("\"partition\"", "\"Partition\""),
            ("\"partition\"", "\"part\""),
            ("\"partition\"", "partition"),
            ("\"position\"", "\"lsn\""),
            ("\"time\"", "\"at\""),
            ("\"key\"", "\"keys\""),
            ("\"facts\"", "\"fact\""),
            ("\"partition\":0,", "\"partition\":0,\"partition\":0,"),
            ("\"time\":2,", "\"time\":2,\"more\":3,"),
            ("]}", "],\"more\":3}"),
            // Space, which a reader of JSON would allow.
            ("{\"partition\"", " {\"partition\""),
            ("{\"partition\"", "{ \"partition\""),
            ("\"partition\":0", "\"partition\": 0"),
            ("\"partition\":0", "\"partition\" :0"),
            ("0,\"position\"", "0, \"position\""),
            ("0,\"position\"", "0 ,\"position\""),
            ("\"facts\":[", "\"facts\": ["),
            ("\"facts\":[", "\"facts\":[ "),
            ("\"f\",{", "\"f\", {"),
            ("\"f\",{", "\"f\" ,{"),
            ("{\"b64\"", "{ \"b64\""),
            ("\"b64\":\"", "\"b64\": \""),
            ("\"/w==\"}", "\"/w==\" }"),
            ("]}", " ]}"),
            ("]}", "] }"),
            ("]}", "]} "),
            ("]}", "]}\t"),
            ("]}", "]}\r"),
            ("]}", "]}\n"),
            // A number in any form but the one.
            ("\"partition\":0", "\"partition\":"),
            ("\"partition\":0", "\"partition\":00"),
            ("\"partition\":0", "\"partition\":01"),
            ("\"partition\":0", "\"partition\":-0"),
            ("\"partition\":0", "\"partition\":+0"),
            ("\"partition\":0", "\"partition\":0.0"),
            ("\"partition\":0", "\"partition\":0e0"),
            ("\"partition\":0", "\"partition\":\"0\""),
            ("\"partition\":0", "\"partition\":x"),
            ("\"partition\":0", "\"partition\":null"),
            ("\"partition\":0", "\"partition\":4294967296"),
            ("\"partition\":0", "\"partition\":18446744073709551616"),
            ("\"position\":1", "\"position\":"),
            ("\"position\":1", "\"position\":01"),
            ("\"position\":1", "\"position\":-1"),
            ("\"position\":1", "\"position\":1.0"),
            ("\"position\":1", "\"position\":0x1"),
            ("\"position\":1", "\"position\":18446744073709551616"),
            ("\"position\":1", "\"position\":99999999999999999999"),
            ("\"position\":1", "\"position\":100000000000000000000"),
            ("\"time\":2", "\"time\":"),
            ("\"time\":2", "\"time\":02"),
            ("\"time\":2", "\"time\":2.5"),
            ("\"time\":2", "\"time\":2e3"),
            ("\"time\":2", "\"time\":\"2\""),
            ("\"time\":2", "\"time\":true"),
            ("\"time\":2", "\"time\":18446744073709551616"),
            // A key that is not a string as this crate writes one.
            ("\"key\":\"k\"", "\"key\":"),
            ("\"key\":\"k\"", "\"key\":k"),
            ("\"key\":\"k\"", "\"key\":\"k"),
            ("\"key\":\"k\"", "\"key\":k\""),
            ("\"key\":\"k\"", "\"key\":'k'"),
            ("\"key\":\"k\"", "\"key\":\"k\"k\""),
            ("\"key\":\"k\"", "\"key\":\"k\"\"k\""),
            ("\"key\":\"k\"", "\"key\":null"),
            ("\"key\":\"k\"", "\"key\":1"),
            ("\"key\":\"k\"", "\"key\":[\"k\"]"),
            ("\"key\":\"k\"", "\"key\":{}"),
            // Escapes this crate never writes, though JSON has them.
            ("\"key\":\"k\"", "\"key\":\"\\k\""),
            ("\"key\":\"k\"", "\"key\":\"\\/\""),
            ("\"key\":\"k\"", "\"key\":\"\\n\""),
            ("\"key\":\"k\"", "\"key\":\"\\t\""),
            ("\"key\":\"k\"", "\"key\":\"\\b\""),
            ("\"key\":\"k\"", "\"key\":\"\\u\""),
            ("\"key\":\"k\"", "\"key\":\"\\u0041\""),
            ("\"key\":\"k\"", "\"key\":\"\\u202\""),
            ("\"key\":\"k\"", "\"key\":\"\\u2027\""),
            ("\"key\":\"k\"", "\"key\":\"\\u202A\""),
            ("\"key\":\"k\"", "\"key\":\"\\u202a\""),
            ("\"key\":\"k\"", "\"key\":\"\\u3028\""),
            ("\"key\":\"k\"", "\"key\":\"\\U2028\""),
            ("\"key\":\"k\"", "\"key\":\"\\u0085\""),
            ("\"key\":\"k\"", "\"key\":\"\\\""),
            // Characters this crate writes escaped, or not as a string.
            ("\"key\":\"k\"", "\"key\":\"\u{2028}\""),
            ("\"key\":\"k\"", "\"key\":\"\u{2029}\""),
            ("\"key\":\"k\"", "\"key\":\"\u{85}\""),
            ("\"key\":\"k\"", "\"key\":\"\u{9f}\""),
            ("\"key\":\"k\"", "\"key\":\"\u{7f}\""),
            ("\"key\":\"k\"", "\"key\":\"\t\""),
            ("\"key\":\"k\"", "\"key\":\"\u{1f}\""),
            ("\"key\":\"k\"", "\"key\":\"\0\""),
            // Base64 of text, which is written as a string.
            ("\"key\":\"k\"", "\"key\":{\"b64\":\"\"}"),
            ("\"key\":\"k\"", "\"key\":{\"b64\":\"aw==\"}"),
            ("\"/w==\"", "\"Zm8=\""),
            ("\"/w==\"", "\"Zm9v\""),
            ("\"/w==\"", "\"w7w=\""),
            // Base64 that is not standard, padded and exact.
            ("\"/w==\"", "\"/w=\""),
            ("\"/w==\"", "\"/w\""),
            ("\"/w==\"", "\"/w===\""),
            ("\"/w==\"", "\"/w====\""),
            ("\"/w==\"", "\"/x==\""),
            ("\"/w==\"", "\"/+==\""),
            ("\"/w==\"", "\"_w==\""),
            ("\"/w==\"", "\"-w==\""),
            ("\"/w==\"", "\"/w==/w==\""),
            ("\"/w==\"", "\"/w==AAAA\""),
            ("\"/w==\"", "\"=/w=\""),
            ("\"/w==\"", "\"/=w=\""),
            ("\"/w==\"", "\"/w=A\""),
            ("\"/w==\"", "\"/\""),
            ("\"/w==\"", "\"/===\""),
            ("\"/w==\"", "\"====\""),
            ("\"/w==\"", "\"//9=\""),
            ("\"/w==\"", "\"//8\""),
            ("\"/w==\"", "\"//8==\""),
            ("\"/w==\"", "\"//8=/w==\""),
            ("\"/w==\"", "\"/w ==\""),
            ("\"/w==\"", "\"/w==\\n\""),
            ("\"/w==\"", "\"/w\\u003d=\""),
            ("\"/w==\"", "/w=="),
            ("\"/w==\"", "[255]"),
            // Something else around it.
            ("{\"b64\":\"/w==\"}", "{\"B64\":\"/w==\"}"),
            ("{\"b64\":\"/w==\"}", "{\"b64\":\"/w==\",\"b64\":\"/w==\"}"),
            ("{\"b64\":\"/w==\"}", "{\"b64\":\"/w==\",}"),
            ("{\"b64\":\"/w==\"}", "{\"b64\":\"/w==\"}}"),
            ("{\"b64\":\"/w==\"}", "{\"b64\":\"/w==\""),
            ("{\"b64\":\"/w==\"}", "{\"hex\":\"ff\"}"),
            ("{\"b64\":\"/w==\"}", "{}"),
            ("{\"b64\":\"/w==\"}", "[\"/w==\"]"),
            // A list of facts that is not one.
            ("[\"f\",", "[,\"f\","),
            ("\"/w==\"}]", "\"/w==\"},]"),
            ("\"f\",{", "\"f\"{"),
            ("\"f\",{", "\"f\",,{"),
            ("\"f\",{", "\"f\";{"),
            ("\"f\",{", "\"f\":{"),
            ("[\"f\"", "[[\"f\"]"),
            ("[\"f\"", "[1"),
            ("[\"f\"", "[null"),
            ("[\"f\"", "[f"),
            ("\"facts\":[", "\"facts\":"),
            ("\"facts\":[", "\"facts\":[["),
            (facts, ",\"facts\":\"f\""),
            (facts, ",\"facts\":null"),
            (facts, ",\"facts\":{}"),
            (facts, ",\"facts\":["),
            (facts, ",\"facts\":]"),
            // An end that is not the end.
            ("]}", "}"),
            ("]}", "]"),
            ("]}", "]]}"),
            ("]}", "]}}"),
            ("]}", "]}]}"),
            ("]}", "]},"),
            ("]}", "]}{}"),
        ];
        for (part, other) in changes {
            assert_eq!(good.matches(part).count(), 1, "{part}");
            let bad = good.replace(part, other);
            assert_eq!(read(bad.as_bytes()), None, "{bad}");
        }
        // Two lines run together, as when a line feed is lost.
        assert_eq!(read(format!("{good}{good}").as_bytes()), None);
    }

    /// The line above with these bytes for its key.
    fn with_key(key: &[u8]) -> Vec<u8> {
        let mut text = b"{\"partition\":0,\"position\":1,\"time\":2,\"key\":\"".to_vec();
        text.extend_from_slice(key);
        text.extend_from_slice(b"\",\"facts\":[]}");
        text
    }

    #[test]
    fn a_string_holds_utf8_and_nothing_else() {
        let good: &[&[u8]] = &[
            b"",
            b" ",
            b"~",
            b"k",
            &[0xC2, 0xA0],
            &[0xDF, 0xBF],
            &[0xE0, 0xA0, 0x80],
            &[0xE2, 0x80, 0xA7],
            &[0xE2, 0x80, 0xAA],
            &[0xED, 0x9F, 0xBF],
            &[0xEE, 0x80, 0x80],
            &[0xEF, 0xBF, 0xBF],
            &[0xF0, 0x90, 0x80, 0x80],
            &[0xF4, 0x8F, 0xBF, 0xBF],
        ];
        for key in good {
            assert_eq!(read(&with_key(key)), Some((0, Lsn(1))), "{key:x?}");
            // What is read is what is written for those bytes.
            assert_eq!(with_key(key), written(0, 1, 2, key, &[]), "{key:x?}");
        }
        let bad: &[&[u8]] = &[
            // Bytes that begin no character, or that only go on with one.
            &[0x80],
            &[0xBF],
            &[0xF8, 0x88, 0x80, 0x80, 0x80],
            &[0xFE],
            &[0xFF],
            // Characters cut short.
            &[0xC3],
            &[0xC3, 0x28],
            &[0xE2, 0x80],
            &[0xE2, 0x28, 0x80],
            &[0xF0, 0x9F, 0x98],
            &[0xF0, 0x9F, 0x98, 0x28],
            // Characters written with more bytes than they need.
            &[0xC0, 0x80],
            &[0xC1, 0xBF],
            &[0xE0, 0x80, 0x80],
            &[0xE0, 0x9F, 0xBF],
            &[0xF0, 0x80, 0x80, 0x80],
            &[0xF0, 0x8F, 0xBF, 0xBF],
            // Halves of surrogate pairs, and past the last code point.
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xBF, 0xBF],
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF5, 0x80, 0x80, 0x80],
            // Control characters, which make bytes base64 instead.
            &[0x00],
            &[0x01],
            &[0x1F],
            &[0x7F],
            &[0xC2, 0x80],
            &[0xC2, 0x9F],
            // The two separators as they are.
            &[0xE2, 0x80, 0xA8],
            &[0xE2, 0x80, 0xA9],
        ];
        for key in bad {
            assert_eq!(read(&with_key(key)), None, "{key:x?}");
            // The same in the middle of other text.
            let mut inside = b"before ".to_vec();
            inside.extend_from_slice(key);
            inside.extend_from_slice(b" after");
            assert_eq!(read(&with_key(&inside)), None, "{key:x?}");
        }
    }

    /// The characters a decoder makes of bytes, if they are UTF-8.
    fn decoded(bytes: &[u8]) -> Option<String> {
        let mut utf8 = Utf8::new();
        let mut out = String::new();
        for byte in bytes {
            match utf8.push(*byte) {
                Decoded::More => {}
                Decoded::Char(character) => out.push(character),
                Decoded::Invalid => return None,
            }
        }
        utf8.whole().then_some(out)
    }

    /// Whether the bytes are text, as a watcher of base64 sees them.
    fn watched(bytes: &[u8]) -> bool {
        let mut plain = Plain::new();
        for byte in bytes {
            plain.push(*byte);
        }
        plain.is_text()
    }

    #[test]
    fn utf8_is_decoded_as_the_standard_library_decodes_it() {
        // Every character there is.
        let mut buffer = [0u8; 4];
        for point in 0..=0x10_FFFFu32 {
            let Some(character) = char::from_u32(point) else {
                continue;
            };
            let bytes = character.encode_utf8(&mut buffer).as_bytes();
            let (last, first) = bytes.split_last().unwrap();
            let mut utf8 = Utf8::new();
            for byte in first {
                assert_eq!(utf8.push(*byte), Decoded::More);
                assert!(!utf8.whole());
            }
            assert_eq!(utf8.push(*last), Decoded::Char(character));
            assert!(utf8.whole());
        }

        // Every two bytes, and up to four of the bytes at the edges of what
        // may begin a character or go on with one, in every order.
        let check = |bytes: &[u8]| {
            let expected = std::str::from_utf8(bytes).ok();
            assert_eq!(decoded(bytes).as_deref(), expected, "{bytes:x?}");
            assert_eq!(watched(bytes), text(bytes).is_some(), "{bytes:x?}");
        };
        for first in 0..=255u8 {
            check(&[first]);
            for second in 0..=255u8 {
                check(&[first, second]);
            }
        }
        let edges = [
            0x00, 0x1F, 0x20, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xA8, 0xBF, 0xC0, 0xC1, 0xC2,
            0xDF, 0xE0, 0xE1, 0xE2, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF,
        ];
        for first in edges {
            for second in edges {
                for third in edges {
                    check(&[first, second, third]);
                    for fourth in edges {
                        check(&[first, second, third, fourth]);
                    }
                }
            }
        }
    }

    /// Reads base64 without minding its padding or the bits past its last
    /// byte, as many readers do.
    fn unbase64(text: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let (mut bits, mut count) = (0u32, 0);
        for letter in text.bytes().filter(|letter| *letter != b'=') {
            let six = BASE64.iter().position(|known| *known == letter)?;
            bits = bits << 6 | six as u32;
            count += 1;
            if count == 4 {
                out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
                (bits, count) = (0, 0);
            }
        }
        match count {
            0 => {}
            2 => out.push((bits >> 4) as u8),
            3 => out.extend_from_slice(&[(bits >> 10) as u8, (bits >> 2) as u8]),
            _ => return None,
        }
        Some(out)
    }

    /// The bytes a reader of JSON finds a key or a fact to stand for.
    fn bytes_of(value: &serde_json::Value) -> Option<Vec<u8>> {
        match value {
            serde_json::Value::String(text) => Some(text.as_bytes().to_vec()),
            serde_json::Value::Object(object) if object.len() == 1 => {
                unbase64(object.get("b64")?.as_str()?)
            }
            _ => None,
        }
    }

    /// Reads a line the way any reader of JSON would, and writes the record
    /// found in it the way this crate does.
    fn rewritten(line: &[u8]) -> Option<Vec<u8>> {
        let value: serde_json::Value = serde_json::from_slice(line).ok()?;
        let object = value.as_object()?;
        if object.len() != 5 {
            return None;
        }
        let partition = PartitionId::try_from(object.get("partition")?.as_u64()?).ok()?;
        let lsn = object.get("position")?.as_u64()?;
        let at = object.get("time")?.as_u64()?;
        let key = bytes_of(object.get("key")?)?;
        let facts: Vec<Vec<u8>> = object
            .get("facts")?
            .as_array()?
            .iter()
            .map(bytes_of)
            .collect::<Option<_>>()?;
        let facts: Vec<&[u8]> = facts.iter().map(Vec::as_slice).collect();
        Some(written(partition, lsn, at, &key, &facts))
    }

    /// Checks that a line is read exactly when it is, byte for byte, what
    /// this crate writes for the record a reader of JSON finds in it.
    /// Returns whether it was read.
    fn read_if_written(line: &[u8]) -> bool {
        let read = read(line).is_some();
        let same = rewritten(line).is_some_and(|again| again == line);
        assert_eq!(read, same, "{}", String::from_utf8_lossy(line));
        read
    }

    #[test]
    fn a_line_with_one_byte_wrong_is_read_only_if_it_is_still_what_is_written() {
        let samples = [
            written(0, 1, 2, b"k", &[]),
            written(
                12,
                340,
                1_764_460_800_000_000_000,
                b"say \"hi\"",
                &[b"back\\slash", &[0xFF], b""],
            ),
            written(
                4_000_000_000,
                u64::MAX,
                u64::MAX,
                &[0, 1],
                &[
                    "a\u{2028}\u{2027}\u{a0}\u{1f600}".as_bytes(),
                    &[0, 1, 2, 3, 4, 5],
                ],
            ),
        ];
        let (mut taken, mut refused) = (0u32, 0u32);
        let mut check = |line: &[u8]| {
            if read_if_written(line) {
                taken += 1;
            } else {
                refused += 1;
            }
        };
        for sample in &samples {
            check(sample);
            for at in 0..sample.len() {
                // Cut short, one byte taken out, one byte changed.
                check(&sample[..at]);
                let mut shorter = sample.clone();
                shorter.remove(at);
                check(&shorter);
                for value in 0..=255u8 {
                    let mut changed = sample.clone();
                    changed[at] = value;
                    check(&changed);
                }
            }
            // One byte put in.
            for at in 0..=sample.len() {
                for value in 0..=255u8 {
                    let mut longer = sample.clone();
                    longer.insert(at, value);
                    check(&longer);
                }
            }
        }
        // Another digit or letter leaves a line that could have been
        // written; most other changes do not.
        assert!(taken > 2_000, "{taken}");
        assert!(refused > 100_000, "{refused}");
    }

    #[test]
    fn seeded_records_are_read_and_damaged_ones_only_if_still_what_is_written() {
        let mut rng = Rng::new(0x5EED_11AE);
        let values = values();
        let bytes = |rng: &mut Rng| -> Vec<u8> {
            match rng.below(4) {
                0 => values[rng.below(values.len() as u64) as usize].clone(),
                1 => {
                    let mut raw = vec![0u8; rng.below(40) as usize];
                    rng.fill(&mut raw);
                    raw
                }
                2 => {
                    let alphabet: Vec<char> = "ab \"\\/{}[]:,=\u{e9}\u{2028}\u{20ac}\u{1f600}"
                        .chars()
                        .collect();
                    (0..rng.below(30))
                        .map(|_| alphabet[rng.below(alphabet.len() as u64) as usize])
                        .collect::<String>()
                        .into_bytes()
                }
                _ => format!("{{\"amount\":{},\"note\":\"n\"}}", rng.below(1_000)).into_bytes(),
            }
        };
        let (mut taken, mut refused) = (0u32, 0u32);
        let mut last: Vec<u8> = Vec::new();
        for _ in 0..1_500 {
            let partition = if rng.chance(1, 4) {
                rng.next_u64() as PartitionId
            } else {
                rng.below(8) as PartitionId
            };
            let lsn = if rng.chance(1, 4) {
                rng.next_u64()
            } else {
                rng.below(100_000)
            };
            let key = bytes(&mut rng);
            let facts: Vec<Vec<u8>> = (0..rng.below(5)).map(|_| bytes(&mut rng)).collect();
            let facts: Vec<&[u8]> = facts.iter().map(Vec::as_slice).collect();
            let text = written(partition, lsn, rng.next_u64(), &key, &facts);
            assert_eq!(read(&text), Some((partition, Lsn(lsn))));
            assert!(read_if_written(&text));

            // The same line damaged: a piece of it overwritten by noise, a
            // piece taken out, a piece of the line before put in, cut short.
            let mut damaged = text.clone();
            let at = rng.below(damaged.len() as u64) as usize;
            let end = (at + rng.range(1, 6) as usize).min(damaged.len());
            match rng.below(4) {
                0 => rng.fill(&mut damaged[at..end]),
                1 => {
                    damaged.drain(at..end);
                }
                2 if !last.is_empty() => {
                    let from = rng.below(last.len() as u64) as usize;
                    let to = (from + rng.range(1, 30) as usize).min(last.len());
                    damaged.splice(at..at, last[from..to].iter().copied());
                }
                _ => damaged.truncate(at),
            }
            if read_if_written(&damaged) {
                taken += 1;
            } else {
                refused += 1;
            }
            last = text;
        }
        // Noise in a key can leave a line that could have been written.
        assert!(refused > 1_000, "{refused}");
        assert_eq!(taken + refused, 1_500);
    }

    #[test]
    fn a_reader_keeps_only_where_it_is() {
        // It can be copied, so it holds nothing that grows with a line.
        fn copied<T: Copy>(value: &T) -> T {
            *value
        }
        let mut reader = RecordLine::new();
        reader.push(b"{\"partition\":5,\"position\":6,\"time\":7,\"key\":\"");
        for _ in 0..10_000 {
            reader.push(&[b'k'; 1_000]);
        }
        let mut other = copied(&reader);
        reader.push(b"\",\"facts\":[]}");
        assert_eq!(reader.record(), Some((5, Lsn(6))));
        assert_eq!(other.record(), None);
        other.push(b"\",\"facts\":[{\"b64\":\"");
        for _ in 0..10_000 {
            other.push(b"AAAA////++++0000");
        }
        other.push(b"/w==\"}]}");
        assert_eq!(other.record(), Some((5, Lsn(6))));
    }

    #[test]
    fn numbers_are_read_only_in_their_one_form() {
        assert_eq!(number(b"0"), Some((0, &b""[..])));
        assert_eq!(number(b"0,"), Some((0, &b","[..])));
        assert_eq!(number(b"10]"), Some((10, &b"]"[..])));
        assert_eq!(number(b"18446744073709551615"), Some((u64::MAX, &b""[..])));
        assert_eq!(number(b""), None);
        assert_eq!(number(b"x"), None);
        assert_eq!(number(b"01"), None);
        assert_eq!(number(b"+1"), None);
        assert_eq!(number(b"-1"), None);
        assert_eq!(number(b"18446744073709551616"), None);
        assert_eq!(number(b"99999999999999999999"), None);
        assert_eq!(number(b"100000000000000000000"), None);
    }
}
