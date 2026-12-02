//! Mail data: finding its end and undoing the dot-stuffing (RFC 5321
//! sections 4.1.1.4 and 4.5.2), and checking its lines.
//!
//! Only CR followed by LF ends a line, so `LF . LF` does not end the data
//! and neither does `LF . CR LF`. A CR or an LF on its own, and a line
//! longer than the limit, spoil the message: the reader goes on to the end
//! of the data as before, but nothing more of the content is kept, and the
//! message is turned down there.

/// The content of a message as it arrives, kept only while it fits and
/// while its lines are sound.
pub(crate) struct Body {
    data: Vec<u8>,
    limit: usize,
    /// How many bytes of content have arrived, kept or not.
    seen: usize,
    /// The content outgrew the limit and was dropped.
    over: bool,
    /// The server's memory budget had no room for the content, so it was
    /// dropped.
    starved: bool,
    /// The content has a CR or an LF that is not part of a CRLF.
    bare: bool,
    /// The content has a line longer than the limit on a line.
    long: bool,
}

/// Why the content of a message was not kept. When there is more than one
/// reason, the first of these that holds is the one given.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// It outgrew the limit on the size of a message.
    TooBig,
    /// It has a CR or an LF that is not part of a CRLF.
    BareLineEnding,
    /// It has a line longer than the limit on a line.
    LongLine,
    /// The server's memory budget had no room for it.
    NoRoom,
}

/// What spoils a message's lines.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Fault {
    /// A CR or an LF that is not part of a CRLF.
    Bare,
    /// A line longer than the limit.
    Long,
}

impl Body {
    /// An empty body that keeps at most `limit` bytes.
    pub(crate) fn new(limit: usize) -> Body {
        Body {
            data: Vec::new(),
            limit,
            seen: 0,
            over: false,
            starved: false,
            bare: false,
            long: false,
        }
    }

    /// Whether anything has been found that turns the message down at its
    /// end, so that nothing more of it is to be kept.
    fn dropping(&self) -> bool {
        self.over || self.starved || self.bare || self.long
    }

    /// Notes a fault in the lines, and drops the content kept so far: the
    /// message will be turned down at its end.
    fn spoil(&mut self, fault: Fault) {
        match fault {
            Fault::Bare => self.bare = true,
            Fault::Long => self.long = true,
        }
        self.data = Vec::new();
    }

    /// The bytes of content kept so far.
    pub(crate) fn held(&self) -> usize {
        self.data.len()
    }

    /// By how many bytes the content that has arrived is past the limit.
    pub(crate) fn excess(&self) -> usize {
        self.seen.saturating_sub(self.limit)
    }

    /// Drops the content kept so far, and keeps nothing more: the server
    /// has no room for it. The rest of the message is still read, to find
    /// its end, where it is turned down.
    pub(crate) fn starve(&mut self) {
        if !self.over {
            self.starved = true;
        }
        self.data = Vec::new();
    }

    /// Adds content. Once the content is longer than the limit, what was
    /// kept is dropped and nothing more is kept. Whether it is longer counts
    /// everything that has arrived, kept or not, so that a message is too
    /// large whatever else was found in it first.
    fn push(&mut self, bytes: &[u8]) {
        self.seen = self.seen.saturating_add(bytes.len());
        if self.seen > self.limit && !self.over {
            self.over = true;
            self.data = Vec::new();
        }
        if self.dropping() {
            return;
        }
        let needed = self.data.len() + bytes.len();
        if needed > self.data.capacity() {
            // Grows by doubling, and never past the limit.
            let target = needed
                .max(self.data.capacity().saturating_mul(2))
                .min(self.limit);
            self.data.reserve_exact(target - self.data.len());
        }
        self.data.extend_from_slice(bytes);
    }

    /// The content, or why it was not kept.
    pub(crate) fn into_content(self) -> Result<Vec<u8>, Dropped> {
        if self.over {
            Err(Dropped::TooBig)
        } else if self.bare {
            Err(Dropped::BareLineEnding)
        } else if self.long {
            Err(Dropped::LongLine)
        } else if self.starved {
            Err(Dropped::NoRoom)
        } else {
            Ok(self.data)
        }
    }
}

/// Where the reader is in a line of mail data.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum At {
    /// At the start of a line.
    LineStart,
    /// Inside a line.
    Text,
    /// Inside a line, after a CR that is already part of the content.
    Cr,
    /// After a dot that started a line. The dot is not content.
    Dot,
    /// After a dot that started a line and a CR. Neither is content yet.
    DotCr,
}

/// Reads mail data up to the line that holds a single dot, and takes the
/// first dot off every other line that starts with one. On the way it
/// checks that every CR and LF is part of a CRLF, and that no line is
/// longer than the limit.
pub(crate) struct Unstuffer {
    at: At,
    /// The longest a line of content may be, not counting its CRLF.
    longest: usize,
    /// The bytes of content in the line so far, not counting a CR that may
    /// yet turn out to end it.
    line: usize,
}

impl Unstuffer {
    /// A reader at the start of the first line of the data, which takes
    /// lines of up to `longest` bytes of content, not counting their CRLF.
    pub(crate) fn new(longest: usize) -> Unstuffer {
        Unstuffer {
            at: At::LineStart,
            longest,
            line: 0,
        }
    }

    /// Counts `n` more bytes of content in the line, and notes a line that
    /// has grown too long.
    fn grow(&mut self, n: usize, body: &mut Body) {
        self.line = self.line.saturating_add(n);
        if self.line > self.longest {
            body.spoil(Fault::Long);
        }
    }

    /// Reads `input`, adding the content it holds to `body`. Returns how
    /// much of `input` was read and whether the end of the data was reached;
    /// if it was, what follows it in `input` is left unread.
    ///
    /// Where the data ends does not depend on what is found wrong with it,
    /// nor does what is found depend on how the data is cut into pieces.
    pub(crate) fn feed(&mut self, input: &[u8], body: &mut Body) -> (usize, bool) {
        let mut read = 0;
        while read < input.len() {
            let next = input[read];
            match self.at {
                At::LineStart if next == b'.' => {
                    read += 1;
                    self.at = At::Dot;
                }
                At::LineStart => self.at = At::Text,
                At::Text => {
                    let rest = &input[read..];
                    match rest.iter().position(|&b| b == b'\r' || b == b'\n') {
                        Some(cr) if rest[cr] == b'\r' => {
                            self.grow(cr, body);
                            body.push(&rest[..=cr]);
                            read += cr + 1;
                            self.at = At::Cr;
                        }
                        // A line feed with no CR before it.
                        Some(lf) => {
                            body.spoil(Fault::Bare);
                            self.grow(lf + 1, body);
                            body.push(&rest[..=lf]);
                            read += lf + 1;
                        }
                        None => {
                            self.grow(rest.len(), body);
                            body.push(rest);
                            read = input.len();
                        }
                    }
                }
                At::Cr if next == b'\n' => {
                    body.push(b"\n");
                    read += 1;
                    self.line = 0;
                    self.at = At::LineStart;
                }
                // The CR, already content, has no line feed after it.
                At::Cr => {
                    body.spoil(Fault::Bare);
                    self.grow(1, body);
                    self.at = At::Text;
                }
                At::Dot if next == b'\r' => {
                    read += 1;
                    self.at = At::DotCr;
                }
                // A line that starts with a dot and goes on: the dot goes.
                At::Dot => self.at = At::Text,
                At::DotCr if next == b'\n' => {
                    self.at = At::LineStart;
                    return (read + 1, true);
                }
                // The CR after the dot was not the end of a line after all,
                // and has no line feed after it.
                At::DotCr => {
                    body.spoil(Fault::Bare);
                    self.grow(1, body);
                    body.push(b"\r");
                    self.at = At::Text;
                }
            }
        }
        (read, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The longest line of content, by default.
    const LONGEST: usize = 998;

    /// What came of the data: its content, or why it was dropped.
    type Outcome = Result<Vec<u8>, Dropped>;

    /// Feeds `input` in one piece. Returns what came of the data and what
    /// was left unread after its end, or `None` if the data did not end.
    fn whole(input: &[u8]) -> Option<(Outcome, Vec<u8>)> {
        let mut body = Body::new(usize::MAX);
        let mut reader = Unstuffer::new(LONGEST);
        let (read, ended) = reader.feed(input, &mut body);
        if !ended {
            assert_eq!(read, input.len());
            return None;
        }
        Some((body.into_content(), input[read..].to_vec()))
    }

    /// The same, a byte at a time.
    fn bytewise(input: &[u8]) -> Option<(Outcome, Vec<u8>)> {
        let mut body = Body::new(usize::MAX);
        let mut reader = Unstuffer::new(LONGEST);
        for (i, byte) in input.iter().enumerate() {
            let (read, ended) = reader.feed(std::slice::from_ref(byte), &mut body);
            assert_eq!(read, 1);
            if ended {
                return Some((body.into_content(), input[i + 1..].to_vec()));
            }
        }
        None
    }

    /// What came of `input`, which ends where the data does, read in one
    /// piece and a byte at a time.
    fn outcome(input: &[u8]) -> Outcome {
        let (outcome, rest) = whole(input).unwrap_or_else(|| panic!("no end in {input:?}"));
        assert!(rest.is_empty(), "{input:?}");
        assert_eq!(
            bytewise(input),
            Some((outcome.clone(), Vec::new())),
            "{input:?}"
        );
        outcome
    }

    fn content(input: &[u8]) -> Vec<u8> {
        outcome(input).unwrap_or_else(|why| panic!("{why:?} for {input:?}"))
    }

    /// Why the content of `input` was dropped.
    fn dropped(input: &[u8]) -> Dropped {
        outcome(input).expect_err("the content was kept")
    }

    #[test]
    fn plain_lines() {
        assert_eq!(content(b"hello\r\n.\r\n"), b"hello\r\n");
        assert_eq!(content(b"a\r\nb\r\n\r\nc\r\n.\r\n"), b"a\r\nb\r\n\r\nc\r\n");
        assert_eq!(content(b"\r\n.\r\n"), b"\r\n");
    }

    #[test]
    fn no_content_at_all() {
        assert_eq!(content(b".\r\n"), b"");
    }

    #[test]
    fn leading_dots_are_taken_off() {
        assert_eq!(content(b"..\r\n.\r\n"), b".\r\n");
        assert_eq!(content(b"...\r\n.\r\n"), b"..\r\n");
        assert_eq!(content(b"..hidden\r\n.\r\n"), b".hidden\r\n");
        assert_eq!(content(b".unstuffed\r\n.\r\n"), b"unstuffed\r\n");
        assert_eq!(content(b"a\r\n..\r\n..b\r\n.\r\n"), b"a\r\n.\r\n.b\r\n");
        // Only the first dot of a line is special.
        assert_eq!(
            content(b"a.b\r\na..\r\n. .\r\n.\r\n"),
            b"a.b\r\na..\r\n .\r\n"
        );
    }

    #[test]
    fn only_crlf_ends_a_line() {
        for input in [
            // A dot between bare line feeds or carriage returns ends
            // nothing.
            &b"a\n.\nb\r\n.\r\n"[..],
            b"a\n.\r\nb\r\n.\r\n",
            b"a\r.\rb\r\n.\r\n",
            // A line holding a dot and a bare line feed is not the end
            // either.
            b"a\r\n.\nb\r\n.\r\n",
            b"a\r\n.\rb\r\n.\r\n",
            b"a\r\n.\r\r\n.\r\n",
            b"a\r\n.\r.\r\n.\r\n",
            // Runs of carriage returns before the line feed.
            b"a\r\r\n.\r\n",
            b"\r\r\r\n.\r\n",
        ] {
            // The data ends where it did when these were content, and the
            // CR or LF on its own turns the message down.
            assert_eq!(dropped(input), Dropped::BareLineEnding, "{input:?}");
        }
        assert_eq!(whole(b"a\n.\n"), None);
        assert_eq!(whole(b"a\r\n.\n"), None);
        assert_eq!(whole(b"a\r\n.\r"), None);
        assert_eq!(whole(b"a\r.\r\n"), None);
        assert_eq!(whole(b"a\n.\r\n"), None);
        assert_eq!(whole(b"a.\r\n"), None);
    }

    #[test]
    fn what_follows_the_end_is_left() {
        let (content, rest) = whole(b"a\r\n.\r\nQUIT\r\n").unwrap();
        assert_eq!(content.unwrap(), b"a\r\n");
        assert_eq!(rest, b"QUIT\r\n");
        assert_eq!(
            bytewise(b"a\r\n.\r\nQUIT\r\n"),
            Some((Ok(b"a\r\n".to_vec()), b"QUIT\r\n".to_vec()))
        );
        let (content, rest) = whole(b".\r\n.\r\n").unwrap();
        assert_eq!(content.unwrap(), b"");
        assert_eq!(rest, b".\r\n");
        // The same when the content is dropped.
        let (content, rest) = whole(b"a\nb\r\n.\r\nQUIT\r\n").unwrap();
        assert_eq!(content, Err(Dropped::BareLineEnding));
        assert_eq!(rest, b"QUIT\r\n");
    }

    #[test]
    fn a_line_may_be_as_long_as_the_limit_and_no_longer() {
        let read_all = |input: &[u8]| {
            let mut body = Body::new(usize::MAX);
            let mut reader = Unstuffer::new(5);
            assert_eq!(reader.feed(input, &mut body), (input.len(), true));
            body.into_content()
        };
        assert_eq!(read_all(b"12345\r\n.\r\n"), Ok(b"12345\r\n".to_vec()));
        assert_eq!(read_all(b"123456\r\n.\r\n"), Err(Dropped::LongLine));
        assert_eq!(
            read_all(b"12345\r\n123456\r\n12345\r\n.\r\n"),
            Err(Dropped::LongLine)
        );
        // The dot that is taken off does not count, and the one that stays
        // does.
        assert_eq!(read_all(b".12345\r\n.\r\n"), Ok(b"12345\r\n".to_vec()));
        assert_eq!(read_all(b"..2345\r\n.\r\n"), Ok(b".2345\r\n".to_vec()));
        assert_eq!(read_all(b"..23456\r\n.\r\n"), Err(Dropped::LongLine));
        // Each line counts from its own start.
        assert_eq!(
            read_all(b"12345\r\n12345\r\n\r\n.\r\n"),
            Ok(b"12345\r\n12345\r\n\r\n".to_vec())
        );
        // A CR on its own counts, but it spoils the message anyway.
        assert_eq!(read_all(b"1234\r5\r\n.\r\n"), Err(Dropped::BareLineEnding));
        // With no limit, a line may be as long as the message.
        let mut body = Body::new(usize::MAX);
        let mut reader = Unstuffer::new(usize::MAX);
        reader.feed(&vec![b'x'; 100_000], &mut body);
        assert_eq!(reader.feed(b"\r\n.\r\n", &mut body), (5, true));
        assert_eq!(body.into_content().map(|c| c.len()), Ok(100_002));
    }

    #[test]
    fn every_split_gives_the_same_outcome() {
        let inputs: [(&[u8], Outcome); 4] = [
            (
                b"Subject: x\r\n\r\n..one\r\n...\r\n.three\r\n.\r\nNOOP\r\n",
                Ok(b"Subject: x\r\n\r\n.one\r\n..\r\nthree\r\n".to_vec()),
            ),
            (
                b"Subject: x\r\n\r\n..one\r\n.\rtwo\n.\n\r\r\n...\r\n.three\r\n.\r\nNOOP\r\n",
                Err(Dropped::BareLineEnding),
            ),
            (
                b"Subject: x\r\n\r\n..one\r\n.abcdefghijklmnopqrstuvwxyz\r\n.\r\nNOOP\r\n",
                Err(Dropped::LongLine),
            ),
            (
                b"Subject: x\r\n\r\n..one\r\nabcdefghijklmnopqrstuvwxyz\r\nx\ny\r\n.\r\nNOOP\r\n",
                Err(Dropped::BareLineEnding),
            ),
        ];
        for (input, expected) in inputs {
            for first in 0..=input.len() {
                for second in first..=input.len() {
                    let mut body = Body::new(usize::MAX);
                    let mut reader = Unstuffer::new(16);
                    let mut left = None;
                    let mut offset = 0;
                    for piece in [&input[..first], &input[first..second], &input[second..]] {
                        let (read, ended) = reader.feed(piece, &mut body);
                        if ended {
                            left = Some(input[offset + read..].to_vec());
                            break;
                        }
                        assert_eq!(read, piece.len());
                        offset += piece.len();
                    }
                    let got = (body.into_content(), left.unwrap());
                    let what = format!("{input:?} split at {first} and {second}");
                    assert_eq!(got, (expected.clone(), b"NOOP\r\n".to_vec()), "{what}");
                }
            }
        }
    }

    #[test]
    fn a_fault_in_the_lines_lets_go_of_the_content_at_once() {
        let long = vec![b'x'; 999];
        let bad_ones: [&[u8]; 4] = [b"x\ny", b"x\ry", b"x\r.", &long];
        for bad in bad_ones {
            let mut body = Body::new(usize::MAX);
            let mut reader = Unstuffer::new(LONGEST);
            reader.feed(b"one\r\ntwo\r\n", &mut body);
            assert_eq!(body.held(), 10);
            reader.feed(bad, &mut body);
            assert_eq!(body.held(), 0, "{bad:?}");
            assert_eq!(body.data.capacity(), 0, "{bad:?}");
            // What comes after is not kept, but still counted.
            reader.feed(b"three\r\n", &mut body);
            assert_eq!(body.held(), 0, "{bad:?}");
            assert_eq!(body.seen, 10 + bad.len() + 7, "{bad:?}");
            assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
            assert!(body.into_content().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn too_large_comes_first_then_a_bare_line_ending_then_a_long_line_then_no_room() {
        let run = |limit: usize, starve: bool, input: &[u8]| {
            let mut body = Body::new(limit);
            let mut reader = Unstuffer::new(4);
            if starve {
                body.starve();
            }
            assert_eq!(reader.feed(input, &mut body), (input.len(), true));
            body.into_content()
        };
        let both = b"123456\r\n1\n2\r\n.\r\n";
        assert_eq!(run(5, false, both), Err(Dropped::TooBig));
        assert_eq!(run(5, true, both), Err(Dropped::TooBig));
        assert_eq!(run(100, true, both), Err(Dropped::BareLineEnding));
        assert_eq!(run(100, false, both), Err(Dropped::BareLineEnding));
        let long = b"123456\r\n.\r\n";
        assert_eq!(run(100, true, long), Err(Dropped::LongLine));
        assert_eq!(run(100, true, b"1234\r\n.\r\n"), Err(Dropped::NoRoom));
        // Content let go for want of room is still too large once it has
        // grown past the limit.
        assert_eq!(run(5, true, b"1234\r\n.\r\n"), Err(Dropped::TooBig));
    }

    #[test]
    fn content_past_the_limit_is_dropped() {
        let mut body = Body::new(10);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b"12345678\r\n", &mut body), (10, false));
        assert!(!body.over);
        assert_eq!(body.data.len(), 10);
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content().unwrap(), b"12345678\r\n");

        let mut body = Body::new(10);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b"123456789\r\n", &mut body), (11, false));
        assert!(body.over);
        assert_eq!(body.data.capacity(), 0);
        assert_eq!(reader.feed(&[b'x'; 1000], &mut body), (1000, false));
        assert_eq!(body.data.capacity(), 0);
        assert_eq!(reader.feed(b"\r\n.\r\nNOOP\r\n", &mut body), (5, true));
        assert_eq!(body.into_content(), Err(Dropped::TooBig));

        // Stuffed dots do not count.
        let mut body = Body::new(4);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b"..\r\n.\r\n", &mut body), (7, true));
        assert_eq!(body.into_content().unwrap(), b".\r\n");

        let mut body = Body::new(0);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content().unwrap(), b"");
    }

    #[test]
    fn content_the_server_has_no_room_for_is_dropped_and_its_end_still_found() {
        let mut body = Body::new(100);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b"12345678\r\n", &mut body), (10, false));
        assert_eq!(body.held(), 10);
        body.starve();
        assert_eq!(body.held(), 0);
        assert_eq!(body.data.capacity(), 0);
        assert_eq!(reader.feed(b"more\r\n", &mut body), (6, false));
        assert_eq!(body.held(), 0);
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content(), Err(Dropped::NoRoom));

        // Content that is already too big stays too big.
        let mut body = Body::new(4);
        let mut reader = Unstuffer::new(LONGEST);
        assert_eq!(reader.feed(b"12345678\r\n", &mut body), (10, false));
        body.starve();
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content(), Err(Dropped::TooBig));
    }

    #[test]
    fn the_buffer_never_grows_past_the_limit() {
        let limit = 100_000;
        let mut body = Body::new(limit);
        let mut reader = Unstuffer::new(LONGEST);
        let line = [b'x'; 997];
        let mut most = 0;
        while body.data.len() + 999 <= limit {
            reader.feed(&line, &mut body);
            reader.feed(b"\r\n", &mut body);
            most = most.max(body.data.capacity());
        }
        assert!(!body.over);
        assert!(most <= limit, "{most}");
        assert!(body.data.len() + 999 > limit);
    }

    #[test]
    fn garbage_never_panics_and_content_is_never_longer_than_input() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"\r\n..a\r\n";
        for _ in 0..20_000 {
            let len = (next() % 40) as usize;
            let input: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let one = whole(&input);
            assert_eq!(one, bytewise(&input), "{input:?}");
            if let Some((Ok(content), rest)) = one {
                assert!(content.len() + rest.len() + 3 <= input.len(), "{input:?}");
                assert!(
                    content.is_empty() || content.ends_with(b"\r\n"),
                    "{input:?}"
                );
                // Content that is kept has every CR and LF in a CRLF.
                for (i, &b) in content.iter().enumerate() {
                    match b {
                        b'\r' => assert_eq!(content.get(i + 1), Some(&b'\n'), "{input:?}"),
                        b'\n' => assert!(i > 0 && content[i - 1] == b'\r', "{input:?}"),
                        _ => {}
                    }
                }
            }
        }
    }
}
