//! Command lines out of a stream of bytes.
//!
//! A line ends with CR followed by LF and with nothing else (RFC 5321
//! section 2.3.8). A CR or an LF on its own stays in the line, where the
//! command parser turns the whole line down.

/// How a line ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum LineEnd {
    /// The whole line was kept.
    Complete,
    /// The line was longer than allowed and was not kept.
    TooLong,
}

/// Collects bytes up to the end of a line, keeping at most a set number of
/// them.
pub(crate) struct LineReader {
    /// The line so far. Of a line that is too long, only the last byte.
    buf: Vec<u8>,
    /// The longest line that is kept, counting its CRLF.
    limit: usize,
    too_long: bool,
}

impl LineReader {
    /// A reader for lines of at most `limit` bytes, counting the CRLF.
    pub(crate) fn new(limit: usize) -> LineReader {
        LineReader {
            buf: Vec::new(),
            limit,
            too_long: false,
        }
    }

    /// Changes the longest line kept, counting its CRLF. It applies from the
    /// next line on.
    pub(crate) fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    /// The bytes of the line so far.
    pub(crate) fn held(&self) -> usize {
        self.buf.len()
    }

    /// Reads `input` up to the end of the line. Returns how much of `input`
    /// was read and how the line ended, if it did. After an end, call
    /// [`LineReader::take`] before feeding more.
    pub(crate) fn feed(&mut self, input: &[u8]) -> (usize, Option<LineEnd>) {
        let mut read = 0;
        while read < input.len() {
            let rest = &input[read..];
            let line_feed = rest.iter().position(|&b| b == b'\n');
            let piece = match line_feed {
                Some(at) => &rest[..=at],
                None => rest,
            };
            let before = match piece.len() {
                1 => self.buf.last(),
                n => piece.get(n - 2),
            };
            let ended = line_feed.is_some() && before == Some(&b'\r');
            read += piece.len();
            self.keep(piece);
            if ended {
                let end = if self.too_long {
                    LineEnd::TooLong
                } else {
                    LineEnd::Complete
                };
                return (read, Some(end));
            }
        }
        (read, None)
    }

    /// Adds a piece to the line, or gives the line up as too long.
    fn keep(&mut self, piece: &[u8]) {
        if !self.too_long && self.buf.len() + piece.len() <= self.limit {
            self.buf.extend_from_slice(piece);
            return;
        }
        self.too_long = true;
        // From here on only the last byte matters: it may be the CR of the
        // CRLF that ends the line.
        self.buf.clear();
        self.buf.extend(piece.last());
    }

    /// Takes the line that just ended, without its CRLF, and starts a new
    /// one. Of a line that was too long nothing is left to take.
    pub(crate) fn take(&mut self) -> Vec<u8> {
        let mut line = std::mem::take(&mut self.buf);
        if self.too_long {
            line.clear();
        } else {
            line.truncate(line.len().saturating_sub(2));
        }
        self.too_long = false;
        line
    }

    /// Gives a taken line's buffer back, to be used for the next line.
    pub(crate) fn give_back(&mut self, mut line: Vec<u8>) {
        if self.buf.is_empty() {
            line.clear();
            self.buf = line;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds `input` in pieces of `step` bytes and collects the lines:
    /// `None` stands for a line that was too long. Also returns what was
    /// left of an unfinished line.
    fn lines(limit: usize, input: &[u8], step: usize) -> (Vec<Option<Vec<u8>>>, usize) {
        let mut reader = LineReader::new(limit);
        let mut found = Vec::new();
        for piece in input.chunks(step) {
            let mut read = 0;
            while read < piece.len() {
                let (n, end) = reader.feed(&piece[read..]);
                read += n;
                match end {
                    Some(LineEnd::Complete) => {
                        let line = reader.take();
                        found.push(Some(line.clone()));
                        reader.give_back(line);
                    }
                    Some(LineEnd::TooLong) => {
                        assert!(reader.take().is_empty());
                        found.push(None);
                    }
                    None => assert_eq!(read, piece.len()),
                }
            }
        }
        (found, reader.buf.len())
    }

    fn all(limit: usize, input: &[u8]) -> Vec<Option<Vec<u8>>> {
        let (expected, left) = lines(limit, input, input.len().max(1));
        for step in 1..=input.len().max(1) {
            assert_eq!(
                lines(limit, input, step),
                (expected.clone(), left),
                "step {step}"
            );
        }
        expected
    }

    fn line(text: &[u8]) -> Option<Vec<u8>> {
        Some(text.to_vec())
    }

    #[test]
    fn lines_end_with_crlf() {
        assert_eq!(all(100, b"NOOP\r\n"), [line(b"NOOP")]);
        assert_eq!(
            all(100, b"EHLO a\r\nMAIL FROM:<>\r\n\r\nQUIT\r\n"),
            [
                line(b"EHLO a"),
                line(b"MAIL FROM:<>"),
                line(b""),
                line(b"QUIT")
            ]
        );
        assert_eq!(all(100, b""), []);
        assert_eq!(all(100, b"NOOP"), []);
        assert_eq!(all(100, b"NOOP\r"), []);
    }

    #[test]
    fn a_lone_cr_or_lf_does_not_end_a_line() {
        assert_eq!(all(100, b"a\nb\r\n"), [line(b"a\nb")]);
        assert_eq!(all(100, b"a\rb\r\n"), [line(b"a\rb")]);
        assert_eq!(all(100, b"a\n\rb\r\n"), [line(b"a\n\rb")]);
        assert_eq!(all(100, b"\n\r\n"), [line(b"\n")]);
        assert_eq!(all(100, b"\r\r\n"), [line(b"\r")]);
        assert_eq!(all(100, b"a\n\nb\n"), []);
        assert_eq!(all(100, b"a\r\rb\r"), []);
    }

    #[test]
    fn the_limit_counts_the_crlf() {
        assert_eq!(all(6, b"NOOP\r\n"), [line(b"NOOP")]);
        assert_eq!(all(5, b"NOOP\r\n"), [None]);
        assert_eq!(all(6, b"NOOPX\r\nNOOP\r\n"), [None, line(b"NOOP")]);
        assert_eq!(all(2, b"\r\n"), [line(b"")]);
        assert_eq!(all(1, b"\r\n"), [None]);
        assert_eq!(all(0, b"\r\nx\r\n"), [None, None]);
    }

    #[test]
    fn a_line_that_is_too_long_is_skipped_to_its_end() {
        let mut input = vec![b'x'; 10_000];
        input.extend_from_slice(b"\r\nNOOP\r\n");
        assert_eq!(all(512, &input), [None, line(b"NOOP")]);

        // Lone line feeds and carriage returns inside it do not end it.
        let mut input = vec![b'x'; 600];
        input.extend_from_slice(b"\n\r\r\nQUIT\r\n");
        assert_eq!(all(512, &input), [None, line(b"QUIT")]);
        let mut input = vec![b'x'; 600];
        input.extend_from_slice(b"\nNOOP\n\rQUIT\r\n");
        assert_eq!(all(512, &input), [None]);
    }

    #[test]
    fn nothing_is_kept_of_a_line_that_is_too_long() {
        let mut reader = LineReader::new(512);
        for _ in 0..1000 {
            assert_eq!(reader.feed(&[b'x'; 1000]), (1000, None));
            assert!(reader.buf.len() <= 1);
            assert!(reader.buf.capacity() <= 1024);
        }
        assert_eq!(reader.feed(b"\r\nNOOP\r\n"), (2, Some(LineEnd::TooLong)));
        assert!(reader.take().is_empty());
        assert_eq!(reader.feed(b"NOOP\r\n"), (6, Some(LineEnd::Complete)));
        assert_eq!(reader.take(), b"NOOP");
    }

    #[test]
    fn a_taken_buffer_is_used_again() {
        let mut reader = LineReader::new(512);
        assert_eq!(
            reader.feed(b"MAIL FROM:<a@b.example>\r\nNOOP\r\n"),
            (25, Some(LineEnd::Complete))
        );
        let line = reader.take();
        let capacity = line.capacity();
        reader.give_back(line);
        assert_eq!(reader.feed(b"NOOP\r\n"), (6, Some(LineEnd::Complete)));
        let line = reader.take();
        assert_eq!(line, b"NOOP");
        assert_eq!(line.capacity(), capacity);
    }
}
