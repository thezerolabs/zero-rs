//! A reader of the field sections of HTTP/2 and HTTP/3, to hold the server's
//! decoders to: HPACK header blocks (RFC 7541, with what RFC 9113 section
//! 4.3.1 adds), and QPACK field sections for a decoder whose dynamic table
//! has a capacity of zero (RFC 9204), which is what the server advertises.
//! The differential target `fuzz_hcodec_diff` gives both the same bytes.
//!
//! It reads everything for itself but the Huffman code (RFC 7541 section
//! 5.2 and appendix B): a string marked as Huffman-coded is decoded by the
//! server's own decoder, `zr_hcodec::decode`. A differential target of the
//! Huffman code is a work of its own; here the code is taken as given, so
//! that a disagreement points at the rest of the format.
//!
//! The choices made where the RFCs leave one:
//!
//! - An integer may take at most 5 octets after its prefix and be at most
//!   2^32 - 1 in HPACK, and at most 9 octets and 2^62 - 1 in QPACK (RFC 7541
//!   section 5.1: "Integer encodings that exceed implementation limits -- in
//!   value or octet length -- MUST be treated as decoding errors"; RFC 9204
//!   section 4.1.1 asks for 62 bits).
//! - A list of fields larger than its limit, counted as RFC 7541 section 4.1
//!   counts a table entry, keeps the fields that fit before the limit was
//!   passed; an HPACK block is still read to its end, so that the table stays
//!   as the peer expects it, and the decoder can go on. A QPACK section
//!   larger than its limit is refused.
//! - A dynamic table size update may come only before the first field of a
//!   block (RFC 7541 section 4.2), any number of them, each no larger than
//!   the limit (section 6.3).
//! - Once the limit is lowered below the size the table may now grow to,
//!   the next block must start with a size update to no more than the
//!   lowest limit since the last block (RFC 9113 section 4.3.1, RFC 7541
//!   section 4.2). RFC 9113 says "below the current size of the dynamic
//!   table", which is read here as the size the table may grow to, set by
//!   the last size update, not the size of the entries it holds.

use std::collections::VecDeque;

/// One field: its name and its value.
pub type Field = (Vec<u8>, Vec<u8>);

/// What each field adds to the size of a table or of a list, besides its
/// name and value (RFC 7541 section 4.1, RFC 9204 section 3.2.1).
const OVERHEAD: usize = 32;

/// The size of a field, as a table or a list counts it.
fn size_of(name: &[u8], value: &[u8]) -> usize {
    name.len() + value.len() + OVERHEAD
}

/// The limits of an integer: the most octets after its prefix, and the
/// largest value.
#[derive(Copy, Clone)]
struct IntLimits {
    octets: usize,
    max: u64,
}

const HPACK_INT: IntLimits = IntLimits {
    octets: 5,
    max: u32::MAX as u64,
};

const QPACK_INT: IntLimits = IntLimits {
    octets: 9,
    max: (1 << 62) - 1,
};

/// The bytes being read, and where.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn octet(&mut self) -> Result<u8, &'static str> {
        let b = self.peek().ok_or("the bytes end inside a representation")?;
        self.at += 1;
        Ok(b)
    }

    /// An integer with an `n`-bit prefix (RFC 7541 section 5.1):
    ///
    /// ```text
    /// decode I from the next N bits
    /// if I < 2^N - 1, return I
    /// else
    ///     M = 0
    ///     repeat
    ///         B = next octet
    ///         I = I + (B & 127) * 2^M
    ///         M = M + 7
    ///     while B & 128 == 128
    ///     return I
    /// ```
    fn integer(&mut self, n: u32, limits: IntLimits) -> Result<u64, &'static str> {
        let all_ones = (1u64 << n) - 1;
        let first = u64::from(self.octet()?) & all_ones;
        if first < all_ones {
            return Ok(first);
        }
        let mut i = u128::from(first);
        let mut m = 0;
        let mut octets = 0;
        loop {
            if octets == limits.octets {
                return Err("an integer of more octets than the limit");
            }
            let b = self.octet()?;
            octets += 1;
            i += u128::from(b & 127) << m;
            m += 7;
            if b & 128 == 0 {
                break;
            }
        }
        u64::try_from(i)
            .ok()
            .filter(|&i| i <= limits.max)
            .ok_or("an integer past the limit")
    }

    /// A string literal whose Huffman flag is the bit above an `n`-bit
    /// prefix of its length (RFC 7541 section 5.2, RFC 9204 section 4.1.2).
    fn string(&mut self, n: u32, limits: IntLimits) -> Result<Vec<u8>, &'static str> {
        let huffman = self.peek().is_some_and(|b| b & (1 << n) != 0);
        let len = self.integer(n, limits)?;
        let len = usize::try_from(len).map_err(|_| "a string longer than the bytes")?;
        if self.bytes.len() - self.at < len {
            return Err("a string longer than the bytes");
        }
        let raw = &self.bytes[self.at..self.at + len];
        self.at += len;
        if !huffman {
            return Ok(raw.to_vec());
        }
        let mut plain = Vec::new();
        zr_hcodec::decode(raw, &mut plain)
            .map_err(|_| "a Huffman-coded string that is not valid")?;
        Ok(plain)
    }
}

/// The static table of HPACK (RFC 7541 appendix A), from index 1.
pub const HPACK_STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// The static table of QPACK (RFC 9204 appendix A), from index 0.
pub const QPACK_STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// What reading an HPACK block came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    /// The block was read, and gave these fields.
    Fields(Vec<Field>),
    /// The block was read, and its list was larger than the limit: these
    /// are the fields that came before the limit was passed. The decoder can
    /// go on.
    TooLarge(Vec<Field>),
    /// The block is not valid, for the reason given: a decoding error, after
    /// which the decoder cannot go on (RFC 9113 section 4.3: a connection
    /// error of type `COMPRESSION_ERROR`).
    Broken(&'static str),
}

/// The decoding state of one direction of an HTTP/2 connection (RFC 7541
/// section 2.2).
#[derive(Clone, Debug)]
pub struct Hpack {
    /// The dynamic table, newest first: index 62 is its first entry.
    table: VecDeque<Field>,
    /// The size of the entries.
    size: usize,
    /// The size the table may grow to, as the last size update set it.
    max_size: usize,
    /// The limit on that size: `SETTINGS_HEADER_TABLE_SIZE` as acknowledged.
    limit: usize,
    /// The largest list taken.
    list_limit: usize,
    /// Once the limit is lowered below `max_size`, the lowest limit since,
    /// to which the next block must first update the table.
    required: Option<usize>,
}

impl Hpack {
    /// A decoder with a table that may grow to `limit`, which takes lists of
    /// no more than `list_limit`.
    pub fn new(limit: usize, list_limit: usize) -> Hpack {
        Hpack {
            table: VecDeque::new(),
            size: 0,
            max_size: limit,
            limit,
            list_limit,
            required: None,
        }
    }

    /// The limit on the table's size changes, as when a new
    /// `SETTINGS_HEADER_TABLE_SIZE` is acknowledged.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
        if limit < self.max_size {
            self.required = Some(self.required.map_or(limit, |r| r.min(limit)));
        }
    }

    /// The largest list taken changes.
    pub fn set_list_limit(&mut self, list_limit: usize) {
        self.list_limit = list_limit;
    }

    /// The entries of the dynamic table, newest first.
    pub fn table(&self) -> impl Iterator<Item = &Field> {
        self.table.iter()
    }

    /// The size of the entries.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The size the table may grow to.
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Evicts the oldest entries until the table's size is at most `to`
    /// (RFC 7541 sections 4.3 and 4.4).
    fn evict(&mut self, to: usize) {
        while self.size > to {
            let (name, value) = self
                .table
                .pop_back()
                .expect("a table with a size has entries");
            self.size -= size_of(&name, &value);
        }
    }

    /// Adds an entry (RFC 7541 section 4.4).
    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let size = size_of(&name, &value);
        if size > self.max_size {
            self.evict(0);
            return;
        }
        self.evict(self.max_size - size);
        self.size += size;
        self.table.push_front((name, value));
    }

    /// The field at `index` of the static and dynamic tables (RFC 7541
    /// section 2.3.3).
    fn entry(&self, index: u64) -> Result<Field, &'static str> {
        let index = usize::try_from(index).map_err(|_| "an index past the tables")?;
        if index == 0 {
            return Err("index 0");
        }
        if let Some((name, value)) = HPACK_STATIC.get(index - 1) {
            return Ok((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        }
        self.table
            .get(index - 1 - HPACK_STATIC.len())
            .cloned()
            .ok_or("an index past the tables")
    }

    /// The name and value of a literal representation whose name index has
    /// an `n`-bit prefix (RFC 7541 section 6.2): index 0 means a literal name
    /// follows.
    fn literal(&self, r: &mut Reader<'_>, n: u32) -> Result<Field, &'static str> {
        let index = r.integer(n, HPACK_INT)?;
        let name = if index == 0 {
            r.string(7, HPACK_INT)?
        } else {
            self.entry(index)?.0
        };
        let value = r.string(7, HPACK_INT)?;
        Ok((name, value))
    }

    /// Reads one header block.
    pub fn block(&mut self, bytes: &[u8]) -> Block {
        match self.read_block(bytes) {
            Ok((fields, false)) => Block::Fields(fields),
            Ok((fields, true)) => Block::TooLarge(fields),
            Err(why) => Block::Broken(why),
        }
    }

    fn read_block(&mut self, bytes: &[u8]) -> Result<(Vec<Field>, bool), &'static str> {
        let mut r = Reader { bytes, at: 0 };
        let mut fields = Vec::new();
        let mut list = 0usize;
        let mut too_large = false;
        let mut field_seen = false;
        while let Some(b) = r.peek() {
            let (name, value) = if b & 0x80 != 0 {
                // Indexed header field (section 6.1).
                let index = r.integer(7, HPACK_INT)?;
                self.first_field(&mut field_seen)?;
                self.entry(index)?
            } else if b & 0xc0 == 0x40 {
                // Literal with incremental indexing (section 6.2.1).
                self.first_field(&mut field_seen)?;
                let (name, value) = self.literal(&mut r, 6)?;
                self.insert(name.clone(), value.clone());
                (name, value)
            } else if b & 0xe0 == 0x20 {
                // Dynamic table size update (section 6.3).
                if field_seen {
                    return Err("a size update after a field");
                }
                let size = r.integer(5, HPACK_INT)?;
                let size = usize::try_from(size).map_err(|_| "a size update past the limit")?;
                if size > self.limit {
                    return Err("a size update past the limit");
                }
                if let Some(required) = self.required.take()
                    && size > required
                {
                    return Err("a first size update past the lowered limit");
                }
                self.max_size = size;
                self.evict(size);
                continue;
            } else {
                // Literal without indexing (section 6.2.2) or never indexed
                // (section 6.2.3).
                self.first_field(&mut field_seen)?;
                self.literal(&mut r, 4)?
            };
            list = list.saturating_add(size_of(&name, &value));
            if list > self.list_limit {
                too_large = true;
            } else {
                fields.push((name, value));
            }
        }
        if self.required.is_some() {
            return Err("a block with no size update where a lowered limit needs one");
        }
        Ok((fields, too_large))
    }

    /// Notes a field; the first one may not come while a size update is
    /// still owed.
    fn first_field(&self, field_seen: &mut bool) -> Result<(), &'static str> {
        if !*field_seen && self.required.is_some() {
            return Err("a field before the size update a lowered limit needs");
        }
        *field_seen = true;
        Ok(())
    }
}

/// Reads a QPACK field section for a decoder whose dynamic table has a
/// capacity of zero, holding its size to `max_size` (RFC 9204 section 4.5).
pub fn qpack_section(bytes: &[u8], max_size: usize) -> Result<Vec<Field>, &'static str> {
    let mut r = Reader { bytes, at: 0 };
    // Encoded Required Insert Count (section 4.5.1.1). With a capacity of
    // zero, MaxEntries is zero, so only 0 could have been sent.
    if r.integer(8, QPACK_INT)? != 0 {
        return Err("a Required Insert Count with no dynamic table");
    }
    // Sign and Delta Base (section 4.5.1.2): a Sign of 1 needs a Required
    // Insert Count above the Delta Base.
    let sign = r.peek().is_some_and(|b| b & 0x80 != 0);
    r.integer(7, QPACK_INT)?;
    if sign {
        return Err("a negative Base");
    }
    let mut fields = Vec::new();
    let mut size = 0usize;
    while let Some(b) = r.peek() {
        let (name, value) = if b & 0x80 != 0 {
            // Indexed field line (section 4.5.2): 1 T Index(6+).
            let index = r.integer(6, QPACK_INT)?;
            if b & 0x40 == 0 {
                return Err("a reference to the dynamic table");
            }
            let (name, value) = qpack_static(index)?;
            (name.as_bytes().to_vec(), value.as_bytes().to_vec())
        } else if b & 0xc0 == 0x40 {
            // Literal field line with name reference (section 4.5.4):
            // 0 1 N T Index(4+).
            let index = r.integer(4, QPACK_INT)?;
            if b & 0x10 == 0 {
                return Err("a reference to the dynamic table");
            }
            let name = qpack_static(index)?.0.as_bytes().to_vec();
            (name, r.string(7, QPACK_INT)?)
        } else if b & 0xe0 == 0x20 {
            // Literal field line with literal name (section 4.5.6):
            // 0 0 1 N H NameLen(3+).
            let name = r.string(3, QPACK_INT)?;
            (name, r.string(7, QPACK_INT)?)
        } else {
            // Indexed field line with post-base index (section 4.5.3) and
            // literal field line with post-base name reference (section
            // 4.5.5) both name the dynamic table.
            return Err("a reference to the dynamic table");
        };
        size = size.saturating_add(size_of(&name, &value));
        if size > max_size {
            return Err("a section larger than the limit");
        }
        fields.push((name, value));
    }
    Ok(fields)
}

/// The entry at `index` of QPACK's static table.
fn qpack_static(index: u64) -> Result<(&'static str, &'static str), &'static str> {
    usize::try_from(index)
        .ok()
        .and_then(|i| QPACK_STATIC.get(i).copied())
        .ok_or("an index past the static table")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::hex;

    fn owned(fields: &[(&str, &str)]) -> Vec<Field> {
        fields
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn table(decoder: &Hpack) -> Vec<Field> {
        decoder.table().cloned().collect()
    }

    /// RFC 7541 appendix C.1: the integer examples.
    #[test]
    fn integers_read_as_rfc_7541_c_1_writes_them() {
        for (n, coded, value) in [(5, "0a", 10), (5, "1f9a0a", 1337), (8, "2a", 42)] {
            let bytes = hex(coded);
            let mut r = Reader {
                bytes: &bytes,
                at: 0,
            };
            assert_eq!(r.integer(n, HPACK_INT), Ok(value));
            assert_eq!(r.at, bytes.len(), "the integer is all of {coded}");
        }
        let padded = hex("1f 80 80 80 80 80 00");
        let mut r = Reader {
            bytes: &padded,
            at: 0,
        };
        assert!(
            r.integer(5, HPACK_INT).is_err(),
            "six octets after the prefix"
        );
        let mut r = Reader {
            bytes: &padded,
            at: 0,
        };
        assert_eq!(r.integer(5, QPACK_INT), Ok(31));
    }

    /// RFC 7541 appendix C.3 and C.4: three requests on one connection,
    /// without and with Huffman coding.
    #[test]
    fn the_requests_of_rfc_7541_c_3_and_c_4_are_read() {
        let lists = [
            owned(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ]),
            owned(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ]),
            owned(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ]),
        ];
        let tables = [
            owned(&[(":authority", "www.example.com")]),
            owned(&[
                ("cache-control", "no-cache"),
                (":authority", "www.example.com"),
            ]),
            owned(&[
                ("custom-key", "custom-value"),
                ("cache-control", "no-cache"),
                (":authority", "www.example.com"),
            ]),
        ];
        let sizes = [57, 110, 164];
        let plain = [
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ];
        let huffman = [
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ];
        for blocks in [plain, huffman] {
            let mut decoder = Hpack::new(4096, usize::MAX);
            for (i, block) in blocks.iter().enumerate() {
                assert_eq!(decoder.block(&hex(block)), Block::Fields(lists[i].clone()));
                assert_eq!(table(&decoder), tables[i]);
                assert_eq!(decoder.size(), sizes[i]);
            }
        }
    }

    /// RFC 7541 appendix C.5: three responses on a connection whose table
    /// may hold 256 octets, so that entries are evicted.
    #[test]
    fn the_responses_of_rfc_7541_c_5_evict_as_it_shows() {
        let date1 = "Mon, 21 Oct 2013 20:13:21 GMT";
        let date2 = "Mon, 21 Oct 2013 20:13:22 GMT";
        let location = "https://www.example.com";
        let cookie = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1";
        let blocks = [
            "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 \
             3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 \
             7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "4803 3330 37c1 c0bf",
            "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 \
             3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a \
             584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 \
             3630 303b 2076 6572 7369 6f6e 3d31",
        ];
        let lists = [
            owned(&[
                (":status", "302"),
                ("cache-control", "private"),
                ("date", date1),
                ("location", location),
            ]),
            owned(&[
                (":status", "307"),
                ("cache-control", "private"),
                ("date", date1),
                ("location", location),
            ]),
            owned(&[
                (":status", "200"),
                ("cache-control", "private"),
                ("date", date2),
                ("location", location),
                ("content-encoding", "gzip"),
                ("set-cookie", cookie),
            ]),
        ];
        let tables = [
            owned(&[
                ("location", location),
                ("date", date1),
                ("cache-control", "private"),
                (":status", "302"),
            ]),
            owned(&[
                (":status", "307"),
                ("location", location),
                ("date", date1),
                ("cache-control", "private"),
            ]),
            owned(&[
                ("set-cookie", cookie),
                ("content-encoding", "gzip"),
                ("date", date2),
            ]),
        ];
        let sizes = [222, 222, 215];
        let mut decoder = Hpack::new(256, usize::MAX);
        for (i, block) in blocks.iter().enumerate() {
            assert_eq!(decoder.block(&hex(block)), Block::Fields(lists[i].clone()));
            assert_eq!(table(&decoder), tables[i]);
            assert_eq!(decoder.size(), sizes[i]);
        }
    }

    #[test]
    fn size_updates_follow_rfc_7541_and_rfc_9113() {
        // Index 0, and an index one past the tables.
        assert!(matches!(
            Hpack::new(4096, 1024).block(&hex("80")),
            Block::Broken(_)
        ));
        assert!(matches!(
            Hpack::new(4096, 1024).block(&hex("be")),
            Block::Broken(_)
        ));
        // An update after a field, and one past the limit.
        assert!(matches!(
            Hpack::new(4096, 1024).block(&hex("82 20")),
            Block::Broken(_)
        ));
        assert!(matches!(
            Hpack::new(4096, 1024).block(&hex("3f e2 1f")),
            Block::Broken(_)
        ));
        let mut decoder = Hpack::new(4096, 1024);
        assert_eq!(
            decoder.block(&hex("3f e1 1f 82")),
            Block::Fields(owned(&[(":method", "GET")]))
        );
        // A lowered limit needs an update first in the next block, and only
        // in the next block.
        decoder.set_limit(100);
        assert!(matches!(
            decoder.clone().block(&hex("82")),
            Block::Broken(_)
        ));
        assert!(matches!(decoder.clone().block(&[]), Block::Broken(_)));
        assert!(matches!(
            decoder.clone().block(&hex("3f 46")),
            Block::Broken(_)
        ));
        assert_eq!(
            decoder.block(&hex("3f 45 82")),
            Block::Fields(owned(&[(":method", "GET")]))
        );
        assert_eq!(decoder.max_size(), 100);
        assert_eq!(
            decoder.block(&hex("82")),
            Block::Fields(owned(&[(":method", "GET")]))
        );
        // Lowered and raised again: the first update is to the lowest.
        decoder.set_limit(10);
        decoder.set_limit(4096);
        assert!(matches!(
            decoder.clone().block(&hex("3f 45")),
            Block::Broken(_)
        ));
        assert_eq!(
            decoder.block(&hex("2a 3f e1 1f")),
            Block::Fields(Vec::new())
        );
        assert_eq!(decoder.max_size(), 4096);
    }

    #[test]
    fn a_list_past_its_limit_keeps_the_fields_before_it() {
        // `:method: GET` counts 42, `:path: /` 38 and `a: b` 34.
        let mut decoder = Hpack::new(4096, 80);
        assert_eq!(
            decoder.block(&hex("82 84 82")),
            Block::TooLarge(owned(&[(":method", "GET"), (":path", "/")]))
        );
        assert_eq!(
            decoder.block(&hex("40 01 61 01 62 82 82")),
            Block::TooLarge(owned(&[("a", "b"), (":method", "GET")])),
        );
        assert_eq!(
            table(&decoder),
            owned(&[("a", "b")]),
            "the table still grows"
        );
    }

    /// RFC 9204 appendix B.1, a section with only the static table, and
    /// what a decoder with no dynamic table refuses.
    #[test]
    fn qpack_sections_are_read_as_rfc_9204_writes_them() {
        assert_eq!(
            qpack_section(&hex("0000 510b 2f69 6e64 6578 2e68 746d 6c"), usize::MAX),
            Ok(owned(&[(":path", "/index.html")]))
        );
        assert_eq!(
            qpack_section(&hex("0000 d1 d4 2361 6263 0378 797a"), usize::MAX),
            Ok(owned(&[
                (":method", "GET"),
                (":method", "POST"),
                ("abc", "xyz")
            ]))
        );
        assert_eq!(qpack_section(&hex("00 05"), 0), Ok(Vec::new()));
        for refused in [
            "",
            "00",
            "01 00",
            "00 80",
            "00 00 81",
            "00 00 ff 24",
            "00 00 10",
            "00 00 00 00",
            "00 00 41 00",
            "00 00 2a 61",
            "00 00 d1 51",
        ] {
            assert!(
                qpack_section(&hex(refused), usize::MAX).is_err(),
                "{refused}"
            );
        }
        assert!(qpack_section(&hex("0000 d1"), 41).is_err());
        assert!(qpack_section(&hex("0000 d1"), 42).is_ok());
    }
}
