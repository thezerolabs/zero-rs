//! Canonical causal envelope wire framing and version capability checks.
//!
//! [`CausalEnvelope`] uses the exact same canonical length-prefixed,
//! CRC-32C-protected binary representation as `zero-rs-wal::CausalEnvelope`,
//! enabling zero-translation handoff between wire frames and WAL records.
//!
//! On the native binary protocol (version 2 and later), envelopes may also be
//! wrapped inside a skippable [`CAUSAL_ENVELOPE_FRAME`] (`0x81`) frame so peers
//! that predate causal envelopes skip them without closing the connection.

use std::fmt;

use zr_base::{HlcTimestamp, NamespaceId, NodeId, crc32c};
use zr_core::{Refusal, RefusalCode};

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

/// Skippable wire frame type (`0x80..=0xFF`) carrying a [`CausalEnvelope`]
/// prefix followed by an inner payload on version 2+ connections.
pub const CAUSAL_ENVELOPE_FRAME: u8 = 0x81;

/// Flag bit 0: `base_cursor` (`u64` LE) is present at bytes `104..112`.
const FLAG_HAS_BASE_CURSOR: u16 = 1 << 0;

/// Causal metadata envelope attached to wire commands and WAL records.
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

/// Failure when decoding a [`CausalEnvelope`] from binary wire framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeDecodeError {
    /// The input ended before the full header or length-prefixed envelope body
    /// arrived.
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
    /// Structural header fields were inconsistent.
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

/// Writes a length-prefixed native wire frame of type [`CAUSAL_ENVELOPE_FRAME`]
/// carrying `envelope` followed by `payload` directly into `out`.
///
/// The frame layout follows `zero-rs-wire`: `u32` LE length (type byte + body),
/// `u8` frame type (`CAUSAL_ENVELOPE_FRAME`), canonical encoded `envelope`, and
/// `payload`.
pub fn put_causal_envelope_frame(
    out: &mut Vec<u8>,
    envelope: &CausalEnvelope,
    payload: &[u8],
) -> Result<(), EnvelopeDecodeError> {
    let body_len = envelope
        .encoded_len()
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(1))
        .ok_or(EnvelopeDecodeError::Malformed("wire frame length overflow"))?;
    let frame_len = u32::try_from(body_len)
        .map_err(|_| EnvelopeDecodeError::Malformed("wire frame exceeds u32 length"))?;
    out.reserve(4 + body_len);
    out.extend_from_slice(&frame_len.to_le_bytes());
    out.push(CAUSAL_ENVELOPE_FRAME);
    envelope.encode(out);
    out.extend_from_slice(payload);
    Ok(())
}

/// Decodes the body of a [`CAUSAL_ENVELOPE_FRAME`] frame (bytes after the
/// 5-byte wire frame header) into `(envelope, payload)`.
pub fn decode_causal_envelope_frame(
    body: &[u8],
) -> Result<(CausalEnvelope, &[u8]), EnvelopeDecodeError> {
    let (envelope, consumed) = CausalEnvelope::decode_prefix(body)?;
    Ok((envelope, &body[consumed..]))
}

/// Wire protocol version policy enforced on incoming peer/client handshakes
/// during two-phase rolling upgrades.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct WireVersionPolicy {
    /// Minimum wire version accepted; any peer advertising a maximum version
    /// below this value is refused.
    pub min_supported_ver: u16,
    /// Active wire version emitted on new outbound frames.
    pub active_wire_ver: u16,
    /// Maximum wire version this endpoint can decode.
    pub max_supported_ver: u16,
}

impl Default for WireVersionPolicy {
    fn default() -> WireVersionPolicy {
        WireVersionPolicy {
            min_supported_ver: 1,
            active_wire_ver: u16::from(crate::VERSION),
            max_supported_ver: u16::from(crate::VERSION),
        }
    }
}

/// Typed refusal produced when checking a peer's wire version range against a
/// [`WireVersionPolicy`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum WireVersionCheckError {
    /// Peer advertised an invalid wire version range (`peer_min > peer_max`).
    InvalidPeerRange {
        /// Peer's advertised minimum wire version.
        peer_min: u16,
        /// Peer's advertised maximum wire version.
        peer_max: u16,
    },
    /// Peer's maximum supported wire version is below `min_supported`.
    PeerTooOld {
        /// Peer's advertised maximum wire version.
        peer_max: u16,
        /// Local minimum required wire version.
        min_supported: u16,
    },
    /// Local policy cannot decode any version the peer accepts.
    LocalTooOld {
        /// Peer's required minimum wire version.
        peer_min: u16,
        /// Local maximum decodable wire version.
        local_max: u16,
    },
}

impl WireVersionCheckError {
    /// Returns the wire [`RefusalCode`] suitable for a `GOAWAY` or handshake
    /// rejection frame.
    pub const fn refusal_code(self) -> RefusalCode {
        match self {
            WireVersionCheckError::InvalidPeerRange { .. } => RefusalCode::BadMessage,
            WireVersionCheckError::PeerTooOld { .. }
            | WireVersionCheckError::LocalTooOld { .. } => RefusalCode::Unsupported,
        }
    }

    /// Converts this refusal into a structured [`Refusal`].
    pub fn to_refusal(self) -> Refusal {
        Refusal::new(self.refusal_code(), self.to_string())
    }
}

impl fmt::Display for WireVersionCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireVersionCheckError::InvalidPeerRange { peer_min, peer_max } => write!(
                f,
                "invalid peer wire version range: min {peer_min} exceeds max {peer_max}"
            ),
            WireVersionCheckError::PeerTooOld {
                peer_max,
                min_supported,
            } => write!(
                f,
                "peer max wire version {peer_max} is below minimum supported version {min_supported}"
            ),
            WireVersionCheckError::LocalTooOld {
                peer_min,
                local_max,
            } => write!(
                f,
                "peer minimum wire version {peer_min} exceeds local max supported version {local_max}"
            ),
        }
    }
}

impl std::error::Error for WireVersionCheckError {}

/// Checks a peer advertising `[peer_min, peer_max]` against `policy`,
/// returning the negotiated wire version or a typed [`WireVersionCheckError`].
pub fn check_peer_wire_version(
    policy: WireVersionPolicy,
    peer_min: u16,
    peer_max: u16,
) -> Result<u16, WireVersionCheckError> {
    if peer_min > peer_max {
        return Err(WireVersionCheckError::InvalidPeerRange { peer_min, peer_max });
    }
    if peer_max < policy.min_supported_ver {
        return Err(WireVersionCheckError::PeerTooOld {
            peer_max,
            min_supported: policy.min_supported_ver,
        });
    }
    if peer_min > policy.max_supported_ver {
        return Err(WireVersionCheckError::LocalTooOld {
            peer_min,
            local_max: policy.max_supported_ver,
        });
    }
    Ok(policy.active_wire_ver.min(peer_max).max(peer_min))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_envelope_frame_round_trip_and_zero_alloc_encode() {
        let env = CausalEnvelope::new(
            NamespaceId::new(7),
            HlcTimestamp::new(1_700_000_000_000, 3, 2),
            NodeId::new(99),
            1234,
            [0x55; 32],
            Some(88),
        );
        let mut frame = Vec::with_capacity(256);
        let ptr = frame.as_ptr();
        put_causal_envelope_frame(&mut frame, &env, b"cmd-body").unwrap();
        assert_eq!(frame.as_ptr(), ptr);
        let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(len, frame.len() - 4);
        assert_eq!(frame[4], CAUSAL_ENVELOPE_FRAME);
        assert!(crate::frame::is_skippable(frame[4]));

        let (decoded, payload) = decode_causal_envelope_frame(&frame[5..]).unwrap();
        assert_eq!(decoded, env);
        assert_eq!(payload, b"cmd-body");
    }

    #[test]
    fn wire_version_policy_refuses_too_old_peer() {
        let policy = WireVersionPolicy {
            min_supported_ver: 2,
            active_wire_ver: 2,
            max_supported_ver: 3,
        };
        assert_eq!(
            check_peer_wire_version(policy, 1, 1),
            Err(WireVersionCheckError::PeerTooOld {
                peer_max: 1,
                min_supported: 2,
            })
        );
        let refusal = check_peer_wire_version(policy, 1, 1)
            .unwrap_err()
            .to_refusal();
        assert_eq!(refusal.code, RefusalCode::Unsupported);
        assert_eq!(check_peer_wire_version(policy, 2, 3), Ok(2));
    }

    #[test]
    fn wire_version_policy_rejects_inverted_peer_range() {
        let policy = WireVersionPolicy {
            min_supported_ver: 2,
            active_wire_ver: 2,
            max_supported_ver: 3,
        };
        let err = check_peer_wire_version(policy, 3, 2).unwrap_err();
        assert_eq!(
            err,
            WireVersionCheckError::InvalidPeerRange {
                peer_min: 3,
                peer_max: 2,
            }
        );
        assert_eq!(err.to_refusal().code, RefusalCode::BadMessage);
        assert_eq!(
            check_peer_wire_version(policy, 5, 1),
            Err(WireVersionCheckError::InvalidPeerRange {
                peer_min: 5,
                peer_max: 1,
            })
        );
        assert_eq!(
            check_peer_wire_version(policy, 4, 5),
            Err(WireVersionCheckError::LocalTooOld {
                peer_min: 4,
                local_max: 3,
            })
        );
    }
}
