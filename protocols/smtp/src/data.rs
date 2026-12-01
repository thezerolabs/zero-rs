//! Mail data: finding its end and undoing the dot-stuffing (RFC 5321
//! sections 4.1.1.4 and 4.5.2).
//!
//! Only CR followed by LF ends a line. A CR or an LF on its own is content
//! like any other byte, so `LF . LF` does not end the data and neither does
//! `LF . CR LF`.

/// The content of a message as it arrives, kept only while it fits.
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
}

/// Why the content of a message was not kept.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// It outgrew the limit on the size of a message.
    TooBig,
    /// The server's memory budget had no room for it.
    NoRoom,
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
        }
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
    /// kept is dropped and nothing more is kept.
    fn push(&mut self, bytes: &[u8]) {
        self.seen = self.seen.saturating_add(bytes.len());
        if self.over || self.starved {
            return;
        }
        let needed = self.data.len() + bytes.len();
        if needed > self.limit {
            self.over = true;
            self.data = Vec::new();
            return;
        }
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
/// first dot off every other line that starts with one.
pub(crate) struct Unstuffer {
    at: At,
}

impl Unstuffer {
    /// A reader at the start of the first line of the data.
    pub(crate) fn new() -> Unstuffer {
        Unstuffer { at: At::LineStart }
    }

    /// Reads `input`, adding the content it holds to `body`. Returns how
    /// much of `input` was read and whether the end of the data was reached;
    /// if it was, what follows it in `input` is left unread.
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
                    match rest.iter().position(|&b| b == b'\r') {
                        Some(cr) => {
                            body.push(&rest[..=cr]);
                            read += cr + 1;
                            self.at = At::Cr;
                        }
                        None => {
                            body.push(rest);
                            read = input.len();
                        }
                    }
                }
                At::Cr if next == b'\n' => {
                    body.push(b"\n");
                    read += 1;
                    self.at = At::LineStart;
                }
                At::Cr => self.at = At::Text,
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
                // The CR after the dot was not the end of a line after all.
                At::DotCr => {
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

    /// Feeds `input` in one piece. Returns the content and what was left
    /// unread after the end of the data, or `None` if the data did not end.
    fn whole(input: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut body = Body::new(usize::MAX);
        let mut reader = Unstuffer::new();
        let (read, ended) = reader.feed(input, &mut body);
        if !ended {
            assert_eq!(read, input.len());
            return None;
        }
        let content = body.into_content().unwrap();
        Some((content, input[read..].to_vec()))
    }

    /// The same, a byte at a time.
    fn bytewise(input: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut body = Body::new(usize::MAX);
        let mut reader = Unstuffer::new();
        for (i, byte) in input.iter().enumerate() {
            let (read, ended) = reader.feed(std::slice::from_ref(byte), &mut body);
            assert_eq!(read, 1);
            if ended {
                let content = body.into_content().unwrap();
                return Some((content, input[i + 1..].to_vec()));
            }
        }
        None
    }

    fn content(input: &[u8]) -> Vec<u8> {
        let (content, rest) = whole(input).unwrap_or_else(|| panic!("no end in {input:?}"));
        assert!(rest.is_empty(), "{input:?}");
        assert_eq!(
            bytewise(input),
            Some((content.clone(), Vec::new())),
            "{input:?}"
        );
        content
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
        // A dot between bare line feeds is content.
        assert_eq!(content(b"a\n.\nb\r\n.\r\n"), b"a\n.\nb\r\n");
        assert_eq!(content(b"a\n.\r\nb\r\n.\r\n"), b"a\n.\r\nb\r\n");
        assert_eq!(content(b"a\r.\rb\r\n.\r\n"), b"a\r.\rb\r\n");
        // A line holding a dot and a bare line feed is not the end either.
        assert_eq!(content(b"a\r\n.\nb\r\n.\r\n"), b"a\r\n\nb\r\n");
        assert_eq!(content(b"a\r\n.\rb\r\n.\r\n"), b"a\r\n\rb\r\n");
        assert_eq!(content(b"a\r\n.\r\r\n.\r\n"), b"a\r\n\r\r\n");
        assert_eq!(content(b"a\r\n.\r.\r\n.\r\n"), b"a\r\n\r.\r\n");
        // Runs of carriage returns before the line feed.
        assert_eq!(content(b"a\r\r\n.\r\n"), b"a\r\r\n");
        assert_eq!(content(b"\r\r\r\n.\r\n"), b"\r\r\r\n");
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
        assert_eq!(content, b"a\r\n");
        assert_eq!(rest, b"QUIT\r\n");
        assert_eq!(
            bytewise(b"a\r\n.\r\nQUIT\r\n"),
            Some((b"a\r\n".to_vec(), b"QUIT\r\n".to_vec()))
        );
        let (content, rest) = whole(b".\r\n.\r\n").unwrap();
        assert_eq!(content, b"");
        assert_eq!(rest, b".\r\n");
    }

    #[test]
    fn every_split_gives_the_same_content() {
        let input = b"Subject: x\r\n\r\n..one\r\n.\rtwo\n.\n\r\r\n...\r\n.three\r\n.\r\nNOOP\r\n";
        let expected = whole(input).unwrap();
        assert_eq!(expected.1, b"NOOP\r\n");
        for first in 0..=input.len() {
            for second in first..=input.len() {
                let mut body = Body::new(usize::MAX);
                let mut reader = Unstuffer::new();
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
                let got = (body.into_content().unwrap(), left.unwrap());
                assert_eq!(got, expected, "split at {first} and {second}");
            }
        }
    }

    #[test]
    fn content_past_the_limit_is_dropped() {
        let mut body = Body::new(10);
        let mut reader = Unstuffer::new();
        assert_eq!(reader.feed(b"12345678\r\n", &mut body), (10, false));
        assert!(!body.over);
        assert_eq!(body.data.len(), 10);
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content().unwrap(), b"12345678\r\n");

        let mut body = Body::new(10);
        let mut reader = Unstuffer::new();
        assert_eq!(reader.feed(b"123456789\r\n", &mut body), (11, false));
        assert!(body.over);
        assert_eq!(body.data.capacity(), 0);
        assert_eq!(reader.feed(&[b'x'; 1000], &mut body), (1000, false));
        assert_eq!(body.data.capacity(), 0);
        assert_eq!(reader.feed(b"\r\n.\r\nNOOP\r\n", &mut body), (5, true));
        assert_eq!(body.into_content(), Err(Dropped::TooBig));

        // Stuffed dots do not count.
        let mut body = Body::new(4);
        let mut reader = Unstuffer::new();
        assert_eq!(reader.feed(b"..\r\n.\r\n", &mut body), (7, true));
        assert_eq!(body.into_content().unwrap(), b".\r\n");

        let mut body = Body::new(0);
        let mut reader = Unstuffer::new();
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content().unwrap(), b"");
    }

    #[test]
    fn content_the_server_has_no_room_for_is_dropped_and_its_end_still_found() {
        let mut body = Body::new(100);
        let mut reader = Unstuffer::new();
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
        let mut reader = Unstuffer::new();
        assert_eq!(reader.feed(b"12345678\r\n", &mut body), (10, false));
        body.starve();
        assert_eq!(reader.feed(b".\r\n", &mut body), (3, true));
        assert_eq!(body.into_content(), Err(Dropped::TooBig));
    }

    #[test]
    fn the_buffer_never_grows_past_the_limit() {
        let limit = 100_000;
        let mut body = Body::new(limit);
        let mut reader = Unstuffer::new();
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
            if let Some((content, rest)) = one {
                assert!(content.len() + rest.len() + 3 <= input.len(), "{input:?}");
                assert!(
                    content.is_empty() || content.ends_with(b"\r\n"),
                    "{input:?}"
                );
            }
        }
    }
}
