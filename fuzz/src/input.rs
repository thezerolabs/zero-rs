//! Reading a fuzz input as a script of choices, and writing one.
//!
//! A target reads its input from the front, one choice at a time: which
//! operation comes next, how many bytes, which of the requests waiting to
//! answer. Past the end every read gives zero or nothing, so every input is
//! a whole script and a short one simply stops early.
//!
//! [`Script`] writes the same encoding, for the seed inputs.

/// A fuzz input, read from the front.
#[derive(Clone, Debug)]
pub struct Input<'a> {
    data: &'a [u8],
}

impl<'a> Input<'a> {
    /// The whole of `data`, unread.
    pub fn new(data: &'a [u8]) -> Input<'a> {
        Input { data }
    }

    /// Whether everything has been read.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The bytes left.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// The next byte, or zero at the end.
    pub fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((&b, rest)) => {
                self.data = rest;
                b
            }
            None => 0,
        }
    }

    /// The next byte read as a yes or a no.
    pub fn bool(&mut self) -> bool {
        self.byte() & 1 == 1
    }

    /// The next two bytes, little-endian.
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.byte(), self.byte()])
    }

    /// The next four bytes, little-endian.
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    /// The next eight bytes, little-endian.
    pub fn u64(&mut self) -> u64 {
        u64::from(self.u32()) | u64::from(self.u32()) << 32
    }

    /// A number below `n`, read from as few bytes as hold `n`: one byte up
    /// to 256, so that a script reads the same however many there are to
    /// choose from. Zero, and nothing read, if `n` is zero.
    pub fn below(&mut self, n: usize) -> usize {
        let raw = if n == 0 {
            return 0;
        } else if n <= 1 << 8 {
            usize::from(self.byte())
        } else if n <= 1 << 16 {
            usize::from(self.u16())
        } else {
            self.u32() as usize
        };
        raw % n
    }

    /// Up to `n` bytes: fewer at the end.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.data.len());
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        head
    }

    /// A piece whose length comes first: one byte below 255, or 255 and
    /// then two bytes.
    pub fn piece(&mut self) -> &'a [u8] {
        let len = match self.byte() {
            255 => usize::from(self.u16()),
            n => usize::from(n),
        };
        self.take(len)
    }

    /// Everything left.
    pub fn rest(&mut self) -> &'a [u8] {
        self.take(self.data.len())
    }
}

/// An input being written, in the encoding [`Input`] reads.
#[derive(Clone, Debug, Default)]
pub struct Script {
    bytes: Vec<u8>,
}

impl Script {
    /// An empty script.
    pub fn new() -> Script {
        Script::default()
    }

    /// One byte.
    pub fn byte(&mut self, b: u8) -> &mut Script {
        self.bytes.push(b);
        self
    }

    /// Two bytes, little-endian.
    pub fn u16(&mut self, v: u16) -> &mut Script {
        self.bytes.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// Four bytes, little-endian.
    pub fn u32(&mut self, v: u32) -> &mut Script {
        self.bytes.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// Eight bytes, little-endian.
    pub fn u64(&mut self, v: u64) -> &mut Script {
        self.bytes.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// Bytes as they are, to be read by [`Input::take`] or [`Input::rest`].
    pub fn raw(&mut self, data: &[u8]) -> &mut Script {
        self.bytes.extend_from_slice(data);
        self
    }

    /// A piece with its length first, as [`Input::piece`] reads it. Longer
    /// pieces are cut to 65,535 bytes.
    pub fn piece(&mut self, data: &[u8]) -> &mut Script {
        let data = &data[..data.len().min(usize::from(u16::MAX))];
        if data.len() < 255 {
            self.bytes.push(data.len() as u8);
        } else {
            self.bytes.push(255);
            self.bytes
                .extend_from_slice(&(data.len() as u16).to_le_bytes());
        }
        self.bytes.extend_from_slice(data);
        self
    }

    /// The input written.
    pub fn build(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// Splits `data` into pieces whose lengths come from the bytes of `pattern`,
/// one after another and then over again, to feed a decoder the same bytes
/// in other pieces. A piece may be empty, but never two in a row, so the
/// pieces always cover `data`.
pub fn split(data: &[u8], pattern: u64) -> Vec<&[u8]> {
    let lens = pattern.to_le_bytes();
    let mut pieces = Vec::new();
    let mut at = 0;
    let mut was_empty = false;
    for &len in lens.iter().cycle() {
        if at == data.len() {
            break;
        }
        let mut len = usize::from(len);
        if len == 0 && was_empty {
            len = 1;
        }
        was_empty = len == 0;
        let end = (at + len).min(data.len());
        pieces.push(&data[at..end]);
        at = end;
    }
    pieces
}

/// The bytes written in hexadecimal in `s`, which may hold spaces.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (b as char).to_digit(16).expect("a hexadecimal digit") as u8)
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_cover_what_was_split() {
        let data: Vec<u8> = (0..=255).collect();
        for pattern in [0, 1, u64::MAX, 0x0300_0001_0000_0702] {
            let pieces = split(&data, pattern);
            assert_eq!(pieces.concat(), data);
            assert!(
                pieces
                    .windows(2)
                    .all(|w| !(w[0].is_empty() && w[1].is_empty()))
            );
        }
        assert!(split(&[], 5).is_empty());
        assert_eq!(hex("00 ff 1a"), [0, 255, 26]);
    }

    #[test]
    fn a_script_reads_back_as_it_was_written() {
        let long = vec![7u8; 300];
        let bytes = Script::new()
            .byte(9)
            .u16(513)
            .u32(70_000)
            .u64(1 << 40)
            .piece(b"abc")
            .piece(&long)
            .raw(b"tail")
            .build();
        let mut input = Input::new(&bytes);
        assert_eq!(input.byte(), 9);
        assert_eq!(input.u16(), 513);
        assert_eq!(input.u32(), 70_000);
        assert_eq!(input.u64(), 1 << 40);
        assert_eq!(input.piece(), b"abc");
        assert_eq!(input.piece(), &long[..]);
        assert_eq!(input.rest(), b"tail");
        assert!(input.is_empty());
        assert_eq!(input.byte(), 0);
        assert_eq!(input.piece(), b"");
        assert_eq!(input.below(10), 0);
    }
}
