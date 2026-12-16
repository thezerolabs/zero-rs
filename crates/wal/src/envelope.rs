//! Canonical causal and versioned WAL record envelope framing.
//!
//! [`CausalEnvelope`] carries cross-node causal metadata — schema version,
//! namespace, non-overflowing Hybrid Logical Clock timestamp, origin node,
//! per-origin sequence, 32-byte idempotency key, and optional causal base
//! cursor — in a deterministic, length-prefixed, CRC-32C-protected binary
//! representation.
//!
//! # Wire layout
//!
//! Header integers and `origin_seq` / `base_cursor` / CRC are little-endian;
//! [`NamespaceId`], [`HlcTimestamp`], and [`NodeId`] use their canonical
//! big-endian sortable encodings:
//!
//! | bytes | content |
//! |---|---|
//! | `0..4` | magic `ZREN` ([`ENVELOPE_MAGIC`]) |
//! | `4..6` | `schema_ver` (`u16` LE, currently `1`) |
//! | `6..8` | `flags` (`u16` LE; bit 0 = `base_cursor` present, other bits `0`) |
//! | `8..12` | `total_len` (`u32` LE, full framed envelope bytes including CRC) |
//! | `12..28` | `namespace_id` (16-byte big-endian) |
//! | `28..48` | `hlc_ts` (20-byte big-endian) |
//! | `48..64` | `origin_node` (16-byte big-endian) |
//! | `64..72` | `origin_seq` (`u64` LE) |
//! | `72..104` | `idempotency_key` (32 raw bytes) |
//! | `104..112` | `base_cursor` (`u64` LE, present only when flag bit 0 is set) |
//! | `last 4` | CRC-32C (`u32` LE) over all preceding bytes of the envelope |
//!
//! Because byte `0` of [`ENVELOPE_MAGIC`] is `0x5A` (`'Z'`) whereas legacy
//! `zero-rs` record headers begin with version byte `1` or `2`, enveloped WAL
//! payloads never collide with pre-existing `0.2.0`/`0.3.0` log records.

use std::fmt;

use zr_base::{HlcTimestamp, NamespaceId, NodeId, crc32c};

/// Four-byte versioned magic starting every encoded [`CausalEnvelope`].
pub const ENVELOPE_MAGIC: [u8; 4] = *b"ZREN";

/// Current canonical schema version of [`CausalEnvelope`].
pub const ENVELOPE_SCHEMA_VER: u16 = 1;

/// Highest [`CausalEnvelope`] schema version decoded by this build.
pub const MAX_ENVELOPE_SCHEMA_VER: u16 = 1;

/// Fixed prefix header length in bytes: magic (4) + schema version (2) +
/// flags (2) + total length (4).
pub const ENVELOPE_HEADER_LEN: usize = 12;

/// Encoded byte length of a [`CausalEnvelope`] without `base_cursor`.
pub const ENVELOPE_MIN_LEN: usize = 108;

/// Encoded byte length of a [`CausalEnvelope`] with `base_cursor`.
pub const ENVELOPE_MAX_LEN: usize = 116;

/// Flag bit 0: `base_cursor` (`u64` LE) is present at bytes `104..112`.
const FLAG_HAS_BASE_CURSOR: u16 = 1 << 0;

/// Causal metadata envelope attached to commands and WAL records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CausalEnvelope {
    /// Envelope schema version (defaults to [`ENVELOPE_SCHEMA_VER`]).
    pub schema_ver: u16,
    /// Namespace owning the command or WAL record.
    pub namespace_id: NamespaceId,
    /// Monotonic Hybrid Logical Clock timestamp for causal ordering.
    pub hlc_ts: HlcTimestamp,
    /// Globally unique 128-bit origin node identifier.
    pub origin_node: NodeId,
    /// Monotonic per-origin sequence number.
    pub origin_seq: u64,
    /// 256-bit caller idempotency key.
    pub idempotency_key: [u8; 32],
    /// Optional causal base cursor (log sequence number) this entry depends on.
    pub base_cursor: Option<u64>,
}

impl Default for CausalEnvelope {
    fn default() -> CausalEnvelope {
        CausalEnvelope {
            schema_ver: ENVELOPE_SCHEMA_VER,
            namespace_id: NamespaceId::DEFAULT,
            hlc_ts: HlcTimestamp::ZERO,
            origin_node: NodeId::ZERO,
            origin_seq: 0,
            idempotency_key: [0u8; 32],
            base_cursor: None,
        }
    }
}

/// Failure when decoding a [`CausalEnvelope`] from binary framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeDecodeError {
    /// The input ended before the full header or length-prefixed envelope body
    /// arrived (for example, a torn tail write or truncated frame).
    Truncated {
        /// Minimum number of bytes required to finish decoding.
        expected: usize,
        /// Number of bytes actually present in the input slice.
        actual: usize,
    },
    /// The first four bytes did not match [`ENVELOPE_MAGIC`].
    BadMagic,
    /// The encoded `schema_ver` is zero or newer than
    /// [`MAX_ENVELOPE_SCHEMA_VER`].
    UnsupportedVersion(u16),
    /// The trailing CRC-32C did not match the preceding envelope bytes.
    BadChecksum {
        /// Checksum recorded in the envelope trailer.
        expected: u32,
        /// Checksum computed over the envelope bytes.
        actual: u32,
    },
    /// Structural header fields were inconsistent (for example, unknown flag
    /// bits or a length that disagrees with the flags).
    Malformed(&'static str),
    /// [`CausalEnvelope::decode`] found extra bytes after a complete envelope.
    TrailingBytes {
        /// Byte length of the decoded envelope.
        expected: usize,
        /// Total length of the input slice.
        actual: usize,
    },
}

impl fmt::Display for EnvelopeDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvelopeDecodeError::Truncated { expected, actual } => write!(
                f,
                "truncated causal envelope: needed {expected} bytes, found {actual}"
            ),
            EnvelopeDecodeError::BadMagic => f.write_str("invalid causal envelope magic"),
            EnvelopeDecodeError::UnsupportedVersion(ver) => {
                write!(f, "unsupported causal envelope schema version {ver}")
            }
            EnvelopeDecodeError::BadChecksum { expected, actual } => write!(
                f,
                "causal envelope checksum mismatch: expected {expected:#010x}, computed {actual:#010x}"
            ),
            EnvelopeDecodeError::Malformed(why) => {
                write!(f, "malformed causal envelope: {why}")
            }
            EnvelopeDecodeError::TrailingBytes { expected, actual } => write!(
                f,
                "trailing bytes after causal envelope: expected {expected} bytes, got {actual}"
            ),
        }
    }
}

impl std::error::Error for EnvelopeDecodeError {}

impl CausalEnvelope {
    /// Constructs a [`CausalEnvelope`] at [`ENVELOPE_SCHEMA_VER`].
    pub const fn new(
        namespace_id: NamespaceId,
        hlc_ts: HlcTimestamp,
        origin_node: NodeId,
        origin_seq: u64,
        idempotency_key: [u8; 32],
        base_cursor: Option<u64>,
    ) -> CausalEnvelope {
        CausalEnvelope {
            schema_ver: ENVELOPE_SCHEMA_VER,
            namespace_id,
            hlc_ts,
            origin_node,
            origin_seq,
            idempotency_key,
            base_cursor,
        }
    }

    /// Exact encoded byte length of this envelope (including header and CRC).
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        if self.base_cursor.is_some() {
            ENVELOPE_MAX_LEN
        } else {
            ENVELOPE_MIN_LEN
        }
    }

    /// Appends the canonical binary encoding of this envelope to `out`.
    ///
    /// Performs zero heap allocations when `out` already has at least
    /// [`Self::encoded_len`] bytes of spare capacity.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let total_len = self.encoded_len();
        out.reserve(total_len);
        let start = out.len();
        let flags: u16 = if self.base_cursor.is_some() {
            FLAG_HAS_BASE_CURSOR
        } else {
            0
        };
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.extend_from_slice(&self.schema_ver.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(total_len as u32).to_le_bytes());
        out.extend_from_slice(&self.namespace_id.to_be_bytes());
        out.extend_from_slice(&self.hlc_ts.to_be_bytes());
        out.extend_from_slice(&self.origin_node.to_be_bytes());
        out.extend_from_slice(&self.origin_seq.to_le_bytes());
        out.extend_from_slice(&self.idempotency_key);
        if let Some(cursor) = self.base_cursor {
            out.extend_from_slice(&cursor.to_le_bytes());
        }
        let crc = crc32c(&out[start..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }

    /// Allocates and returns the canonical encoded bytes of this envelope.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf);
        buf
    }

    /// Decodes a [`CausalEnvelope`] from the front of `bytes`, returning the
    /// envelope and the exact number of bytes consumed.
    ///
    /// Never panics on torn headers, truncated tails, unknown versions, or
    /// corrupted checksums.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(CausalEnvelope, usize), EnvelopeDecodeError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            if bytes.len() >= 4 && bytes[..4] != ENVELOPE_MAGIC {
                return Err(EnvelopeDecodeError::BadMagic);
            }
            return Err(EnvelopeDecodeError::Truncated {
                expected: ENVELOPE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != ENVELOPE_MAGIC {
            return Err(EnvelopeDecodeError::BadMagic);
        }
        let schema_ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        if schema_ver == 0 || schema_ver > MAX_ENVELOPE_SCHEMA_VER {
            return Err(EnvelopeDecodeError::UnsupportedVersion(schema_ver));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags & !FLAG_HAS_BASE_CURSOR != 0 {
            return Err(EnvelopeDecodeError::Malformed(
                "unknown causal envelope flag bits set",
            ));
        }
        let has_cursor = flags & FLAG_HAS_BASE_CURSOR != 0;
        let expected_len = if has_cursor {
            ENVELOPE_MAX_LEN
        } else {
            ENVELOPE_MIN_LEN
        };
        let total_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if total_len != expected_len {
            return Err(EnvelopeDecodeError::Malformed(
                "causal envelope length disagrees with flags",
            ));
        }
        if bytes.len() < total_len {
            return Err(EnvelopeDecodeError::Truncated {
                expected: total_len,
                actual: bytes.len(),
            });
        }
        let crc_offset = total_len - 4;
        let expected_crc = u32::from_le_bytes([
            bytes[crc_offset],
            bytes[crc_offset + 1],
            bytes[crc_offset + 2],
            bytes[crc_offset + 3],
        ]);
        let actual_crc = crc32c(&bytes[..crc_offset]);
        if expected_crc != actual_crc {
            return Err(EnvelopeDecodeError::BadChecksum {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let namespace_id = NamespaceId::from_slice(&bytes[12..28])
            .ok_or(EnvelopeDecodeError::Malformed("invalid namespace slice"))?;
        let hlc_ts = HlcTimestamp::from_slice(&bytes[28..48])
            .ok_or(EnvelopeDecodeError::Malformed("invalid hlc slice"))?;
        let origin_node = NodeId::from_slice(&bytes[48..64])
            .ok_or(EnvelopeDecodeError::Malformed("invalid origin node slice"))?;
        let origin_seq = u64::from_le_bytes([
            bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70], bytes[71],
        ]);
        let mut idempotency_key = [0u8; 32];
        idempotency_key.copy_from_slice(&bytes[72..104]);
        let base_cursor = if has_cursor {
            Some(u64::from_le_bytes([
                bytes[104], bytes[105], bytes[106], bytes[107], bytes[108], bytes[109], bytes[110],
                bytes[111],
            ]))
        } else {
            None
        };
        Ok((
            CausalEnvelope {
                schema_ver,
                namespace_id,
                hlc_ts,
                origin_node,
                origin_seq,
                idempotency_key,
                base_cursor,
            },
            total_len,
        ))
    }

    /// Decodes a single [`CausalEnvelope`] occupying all of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<CausalEnvelope, EnvelopeDecodeError> {
        let (envelope, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(EnvelopeDecodeError::TrailingBytes {
                expected: consumed,
                actual: bytes.len(),
            });
        }
        Ok(envelope)
    }
}

/// Returns `true` when `bytes` starts with [`ENVELOPE_MAGIC`].
#[inline]
pub fn has_envelope_magic(bytes: &[u8]) -> bool {
    bytes.len() >= ENVELOPE_MAGIC.len() && bytes[..4] == ENVELOPE_MAGIC
}

/// Appends `envelope` followed immediately by `payload` into `out` without
/// intermediate allocations when `out` has sufficient capacity.
pub fn encode_enveloped_record(envelope: &CausalEnvelope, payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(envelope.encoded_len().saturating_add(payload.len()));
    envelope.encode(out);
    out.extend_from_slice(payload);
}

/// Decodes a [`CausalEnvelope`] prefix and returns `(envelope, remaining_payload)`.
pub fn decode_enveloped_record(
    bytes: &[u8],
) -> Result<(CausalEnvelope, &[u8]), EnvelopeDecodeError> {
    let (envelope, consumed) = CausalEnvelope::decode_prefix(bytes)?;
    Ok((envelope, &bytes[consumed..]))
}

/// Strips an optional [`CausalEnvelope`] prefix when `bytes` begins with
/// [`ENVELOPE_MAGIC`], returning `(Some(envelope), inner_record)` or
/// `(None, bytes)` for un-enveloped records.
pub fn unwrap_enveloped_record(
    bytes: &[u8],
) -> Result<(Option<CausalEnvelope>, &[u8]), EnvelopeDecodeError> {
    if has_envelope_magic(bytes) {
        let (envelope, rest) = decode_enveloped_record(bytes)?;
        Ok((Some(envelope), rest))
    } else {
        Ok((None, bytes))
    }
}

/// Unwraps any leading [`CausalEnvelope`] prefix and parses the inner
/// [`zr_core::record::RecordView`].
pub fn parse_enveloped_record_view(
    bytes: &[u8],
) -> Result<(Option<CausalEnvelope>, zr_core::record::RecordView<'_>), zr_core::CodecError> {
    let (envelope, inner) =
        unwrap_enveloped_record(bytes).map_err(|e| zr_core::CodecError::new(e.to_string()))?;
    let view = zr_core::record::RecordView::parse(inner)?;
    Ok((envelope, view))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::HlcClock;
    use zr_core::{Log, Lsn, Records};
    use zr_io::{Faults, SimClock, SimDisk};

    use crate::{Wal, WalConfig};

    fn sample_envelope(base_cursor: Option<u64>) -> CausalEnvelope {
        CausalEnvelope {
            schema_ver: ENVELOPE_SCHEMA_VER,
            namespace_id: NamespaceId::new(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210),
            hlc_ts: HlcTimestamp::new(1_700_000_123_456, 42, 9),
            origin_node: NodeId::new(0xdead_beef_cafe_babe_0011_2233_4455_6677),
            origin_seq: 987_654_321,
            idempotency_key: [0xA5; 32],
            base_cursor,
        }
    }

    #[test]
    fn round_trip_with_and_without_base_cursor_is_canonical() {
        for cursor in [None, Some(0), Some(1), Some(u64::MAX)] {
            let env = sample_envelope(cursor);
            let mut buf = Vec::with_capacity(ENVELOPE_MAX_LEN);
            let ptr_before = buf.as_ptr();
            let cap_before = buf.capacity();
            env.encode(&mut buf);
            assert_eq!(buf.len(), env.encoded_len());
            assert_eq!(buf.as_ptr(), ptr_before, "encode must not reallocate");
            assert_eq!(buf.capacity(), cap_before);
            assert_eq!(CausalEnvelope::decode(&buf), Ok(env));

            // Trailing payload via decode_prefix and decode_enveloped_record.
            let mut combined = Vec::with_capacity(buf.len() + 11);
            encode_enveloped_record(&env, b"hello-world", &mut combined);
            assert!(has_envelope_magic(&combined));
            let (decoded, rest) = decode_enveloped_record(&combined).unwrap();
            assert_eq!(decoded, env);
            assert_eq!(rest, b"hello-world");
            assert!(matches!(
                CausalEnvelope::decode(&combined),
                Err(EnvelopeDecodeError::TrailingBytes { .. })
            ));
        }
    }

    #[test]
    fn truncated_headers_and_tails_never_panic() {
        for cursor in [None, Some(77)] {
            let env = sample_envelope(cursor);
            let encoded = env.to_bytes();
            for cut in 0..encoded.len() {
                let err = CausalEnvelope::decode_prefix(&encoded[..cut]).unwrap_err();
                assert!(
                    matches!(err, EnvelopeDecodeError::Truncated { .. }),
                    "cut={cut}: expected Truncated, got {err:?}"
                );
            }
        }
    }

    #[test]
    fn every_single_bit_flip_is_rejected() {
        let env = sample_envelope(Some(55));
        let encoded = env.to_bytes();
        for bit in 0..encoded.len() * 8 {
            let mut corrupted = encoded.clone();
            corrupted[bit / 8] ^= 1 << (bit % 8);
            let res = CausalEnvelope::decode(&corrupted);
            assert!(res.is_err(), "bit {bit} flip was accepted");
        }
    }

    #[test]
    fn unsupported_version_returns_typed_error() {
        let mut encoded = sample_envelope(None).to_bytes();
        encoded[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            CausalEnvelope::decode(&encoded),
            Err(EnvelopeDecodeError::UnsupportedVersion(2))
        );
        encoded[4..6].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            CausalEnvelope::decode(&encoded),
            Err(EnvelopeDecodeError::UnsupportedVersion(0))
        );
    }

    #[test]
    fn simdisk_torn_envelope_header_recovers_to_last_intact_record() {
        let sim_clock = SimClock::new(1_700_000_000_000_000_000);
        let disk = SimDisk::new(42, sim_clock.clone());
        let cfg = WalConfig {
            segment_size: 64 * 1024,
            ..WalConfig::default()
        };
        let mut wal = Wal::open(disk.dir("wal"), cfg.clone()).unwrap();
        let mut clock = HlcClock::new(1);
        let mut expected = Vec::new();
        let mut scratch = Vec::with_capacity(256);

        // Append 5 durable enveloped records.
        for seq in 1..=5u64 {
            let env = CausalEnvelope::new(
                NamespaceId::new(10),
                clock.tick(1_700_000_000_000 + seq),
                NodeId::new(1),
                seq,
                [seq as u8; 32],
                (seq > 1).then_some(seq - 1),
            );
            let payload = format!("record-{seq}");
            scratch.clear();
            encode_enveloped_record(&env, payload.as_bytes(), &mut scratch);
            let mut batch = Records::new();
            batch.push(&scratch);
            wal.begin_append(&batch).unwrap();
            let last = loop {
                if let Some(res) = wal.poll_append() {
                    break res.unwrap();
                }
                sim_clock.advance(25_000);
            };
            assert_eq!(last, Lsn(seq));
            expected.push((Lsn(seq), env, payload.into_bytes()));
        }

        // Start a 6th append with crash_tear enabled and crash before polling
        // completion so its header/envelope is torn on disk.
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            latency: (100_000, 200_000),
            ..Faults::default()
        });
        let torn_env = CausalEnvelope::new(
            NamespaceId::new(10),
            clock.tick(1_700_000_000_006),
            NodeId::new(1),
            6,
            [6u8; 32],
            Some(5),
        );
        scratch.clear();
        // Span multiple 4 KiB write units so a SimDisk crash tear cannot land
        // purely in trailing alignment padding past the record CRC.
        let large_payload = vec![0xEE; 16 * 1024];
        encode_enveloped_record(&torn_env, &large_payload, &mut scratch);
        let mut torn_batch = Records::new();
        torn_batch.push(&scratch);
        wal.begin_append(&torn_batch).unwrap();
        drop(wal);
        disk.crash();
        disk.set_faults(Faults::default());

        // Reopen WAL: must recover cleanly to Lsn(5) with all 5 envelopes intact.
        let mut reopened = Wal::open(disk.dir("wal"), cfg).unwrap();
        assert_eq!(reopened.last(), Lsn(5));
        let mut replayed = Vec::new();
        reopened
            .replay(Lsn(1), &mut |lsn, raw| {
                let (env, payload) = decode_enveloped_record(raw).expect("intact envelope");
                replayed.push((lsn, env, payload.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(replayed, expected);
    }
}
