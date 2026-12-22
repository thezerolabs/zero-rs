//! Two-level multi-scope sealed frame header and canonical associated data.
//!
//! Every multi-scope encrypted artifact (whole `zr-state` blocks, per-record
//! encrypted values, and sealed WAL records) begins with a fixed-size canonical
//! header binding two orthogonal grouping levels — a 128-bit [`NamespaceId`]
//! and a 128-bit [`KeyScopeId`] — together with a monotonic 32-bit key
//! generation counter and a 16-bit symmetric algorithm identifier.
//!
//! # Canonical Wire Layout
//!
//! All integers are encoded in big-endian byte order:
//!
//! ```text
//! Unframed header (ENCODED_LEN = 38 bytes):
//!   0..16   namespace_id (16 B big-endian)
//!   16..32  key_scope    (16 B big-endian)
//!   32..36  key_gen      (u32 big-endian)
//!   36..38  alg_id       (u16 big-endian)
//!
//! Framed header (FRAMED_LEN = 43 bytes):
//!   0..4    magic   ("ZRS2")
//!   4       version (1)
//!   5..43   unframed header (38 B)
//! ```
//!
//! # Canonical Associated Data (AAD)
//!
//! Associated data constructed by [`SealedFrameHeader::encode_aad`] binds the
//! magic tag, format version, all four header fields, and length-prefixed
//! domain and context byte strings:
//!
//! ```text
//!   magic (4 B) || version (1 B) || header (38 B)
//!     || domain_len (u32 BE) || domain
//!     || context_len (u32 BE) || context
//! ```
//!
//! Tampering with any header field, swapping frames across domains, or
//! transplanting ciphertext between storage locations fails AEAD
//! authentication.

use std::fmt;

use zr_base::{KeyScopeId, NamespaceId};

/// Four-byte magic prefix identifying a two-level multi-scope sealed frame.
pub const SEALED_FRAME_MAGIC: [u8; 4] = *b"ZRS2";

/// Current wire version of the multi-scope sealed frame header.
pub const SEALED_FRAME_VERSION: u8 = 1;

/// Byte length of the framing prefix (`magic` + `version`).
pub const SEALED_FRAME_PREFIX_LEN: usize = 5;

/// Symmetric AEAD algorithm identifier for AES-256-GCM (96-bit nonce, 128-bit tag).
pub const ALG_AES_256_GCM: u16 = 1;

/// Symmetric AEAD algorithm identifier for ChaCha20-Poly1305 (96-bit nonce, 128-bit tag).
pub const ALG_CHACHA20_POLY1305: u16 = 2;

/// First reserved extensible algorithm identifier (`3..=u16::MAX`).
pub const ALG_RESERVED_START: u16 = 3;

/// Two-level multi-scope grouping header carried by every sealed frame.
///
/// The unframed wire encoding is exactly [`Self::ENCODED_LEN`] (38) bytes:
/// `namespace_id (16 B) || key_scope (16 B) || key_gen (4 B) || alg_id (2 B)`.
/// The self-identifying framed wire encoding prepends [`SEALED_FRAME_MAGIC`]
/// and [`SEALED_FRAME_VERSION`] for [`Self::FRAMED_LEN`] (43) bytes total.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SealedFrameHeader {
    /// 128-bit sortable namespace identifier (outer grouping level).
    pub namespace_id: NamespaceId,
    /// 128-bit sortable key-scope identifier (inner encryption and withholding level).
    pub key_scope: KeyScopeId,
    /// Monotonic key generation counter within `(namespace_id, key_scope)`.
    pub key_gen: u32,
    /// Symmetric AEAD algorithm identifier (for example [`ALG_AES_256_GCM`]).
    pub alg_id: u16,
}

impl SealedFrameHeader {
    /// Exact byte length of the canonical unframed header (`16 + 16 + 4 + 2`).
    pub const ENCODED_LEN: usize = 38;

    /// Exact byte length of the framed header (`magic + version + ENCODED_LEN`).
    pub const FRAMED_LEN: usize = SEALED_FRAME_PREFIX_LEN + Self::ENCODED_LEN;

    /// Creates a header with explicit grouping identifiers, key generation, and algorithm id.
    #[inline]
    pub const fn new(
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        alg_id: u16,
    ) -> SealedFrameHeader {
        SealedFrameHeader {
            namespace_id,
            key_scope,
            key_gen,
            alg_id,
        }
    }

    /// Creates a header targeting [`ALG_AES_256_GCM`].
    #[inline]
    pub const fn aes_256_gcm(
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> SealedFrameHeader {
        SealedFrameHeader {
            namespace_id,
            key_scope,
            key_gen,
            alg_id: ALG_AES_256_GCM,
        }
    }

    /// Returns `true` when `alg_id` names a symmetric AEAD algorithm supported by this version.
    #[inline]
    pub const fn is_supported_alg(alg_id: u16) -> bool {
        matches!(alg_id, ALG_AES_256_GCM | ALG_CHACHA20_POLY1305)
    }

    /// Validates that every field of this header satisfies strict wire rules.
    #[inline]
    pub fn validate(&self) -> Result<(), SealedFrameError> {
        if !Self::is_supported_alg(self.alg_id) {
            return Err(SealedFrameError::UnsupportedAlgorithm(self.alg_id));
        }
        Ok(())
    }

    /// Encodes the four header fields into their fixed 38-byte big-endian wire form.
    #[inline]
    pub const fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let ns = self.namespace_id.to_be_bytes();
        let sc = self.key_scope.to_be_bytes();
        let kg = self.key_gen.to_be_bytes();
        let alg = self.alg_id.to_be_bytes();
        [
            ns[0], ns[1], ns[2], ns[3], ns[4], ns[5], ns[6], ns[7], ns[8], ns[9], ns[10], ns[11],
            ns[12], ns[13], ns[14], ns[15], sc[0], sc[1], sc[2], sc[3], sc[4], sc[5], sc[6], sc[7],
            sc[8], sc[9], sc[10], sc[11], sc[12], sc[13], sc[14], sc[15], kg[0], kg[1], kg[2],
            kg[3], alg[0], alg[1],
        ]
    }

    /// Strictly decodes a 38-byte unframed header, rejecting short inputs, trailing bytes,
    /// and unknown algorithm identifiers.
    pub fn decode(bytes: &[u8]) -> Result<SealedFrameHeader, SealedFrameError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(SealedFrameError::TooShort {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        if bytes.len() > Self::ENCODED_LEN {
            return Err(SealedFrameError::TrailingBytes {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        Self::decode_array(&bytes[..Self::ENCODED_LEN])
    }

    /// Strictly decodes a 38-byte unframed header from the front of `bytes`, returning
    /// the header and the remaining slice.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(SealedFrameHeader, &[u8]), SealedFrameError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(SealedFrameError::TooShort {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let header = Self::decode_array(&bytes[..Self::ENCODED_LEN])?;
        Ok((header, &bytes[Self::ENCODED_LEN..]))
    }

    fn decode_array(raw: &[u8]) -> Result<SealedFrameHeader, SealedFrameError> {
        let mut ns = [0u8; 16];
        ns.copy_from_slice(&raw[0..16]);
        let mut sc = [0u8; 16];
        sc.copy_from_slice(&raw[16..32]);
        let key_gen = u32::from_be_bytes([raw[32], raw[33], raw[34], raw[35]]);
        let alg_id = u16::from_be_bytes([raw[36], raw[37]]);
        let header = SealedFrameHeader {
            namespace_id: NamespaceId::from_be_bytes(ns),
            key_scope: KeyScopeId::from_be_bytes(sc),
            key_gen,
            alg_id,
        };
        header.validate()?;
        Ok(header)
    }

    /// Encodes the self-identifying 43-byte framed header (`ZRS2 || version || header`).
    #[inline]
    pub const fn encode_framed(&self) -> [u8; Self::FRAMED_LEN] {
        let body = self.encode();
        let mut out = [0u8; Self::FRAMED_LEN];
        out[0] = SEALED_FRAME_MAGIC[0];
        out[1] = SEALED_FRAME_MAGIC[1];
        out[2] = SEALED_FRAME_MAGIC[2];
        out[3] = SEALED_FRAME_MAGIC[3];
        out[4] = SEALED_FRAME_VERSION;
        let mut i = 0;
        while i < Self::ENCODED_LEN {
            out[SEALED_FRAME_PREFIX_LEN + i] = body[i];
            i += 1;
        }
        out
    }

    /// Appends the 43-byte framed header to `out`.
    #[inline]
    pub fn write_framed(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode_framed());
    }

    /// Strictly decodes a 43-byte framed header from the front of `bytes`, verifying magic,
    /// version, and algorithm identifier, and returns `(header, remainder)`.
    pub fn decode_framed(bytes: &[u8]) -> Result<(SealedFrameHeader, &[u8]), SealedFrameError> {
        if bytes.len() < Self::FRAMED_LEN {
            return Err(SealedFrameError::TooShort {
                expected: Self::FRAMED_LEN,
                actual: bytes.len(),
            });
        }
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != SEALED_FRAME_MAGIC {
            return Err(SealedFrameError::BadMagic(magic));
        }
        let version = bytes[4];
        if version != SEALED_FRAME_VERSION {
            return Err(SealedFrameError::UnsupportedVersion(version));
        }
        let header = Self::decode_array(&bytes[SEALED_FRAME_PREFIX_LEN..Self::FRAMED_LEN])?;
        Ok((header, &bytes[Self::FRAMED_LEN..]))
    }

    /// Strictly decodes a 43-byte framed header, rejecting any trailing bytes.
    pub fn decode_framed_exact(bytes: &[u8]) -> Result<SealedFrameHeader, SealedFrameError> {
        let (header, rest) = Self::decode_framed(bytes)?;
        if !rest.is_empty() {
            return Err(SealedFrameError::TrailingBytes {
                expected: Self::FRAMED_LEN,
                actual: bytes.len(),
            });
        }
        Ok(header)
    }

    /// Returns the minimal fixed-size canonical AAD covering magic, version, and all four
    /// header fields when no additional domain or storage context is bound.
    #[inline]
    pub const fn canonical_aad(&self) -> [u8; Self::FRAMED_LEN] {
        self.encode_framed()
    }

    /// Appends canonical, length-delimited AAD binding the magic tag, format version,
    /// all four header fields, `domain`, and `context` to `out`.
    ///
    /// Every distinct `(header, domain, context)` triple produces a distinct byte sequence.
    pub fn encode_aad(
        &self,
        domain: &[u8],
        context: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), SealedFrameError> {
        self.validate()?;
        let domain_len =
            u32::try_from(domain.len()).map_err(|_| SealedFrameError::ContextTooLong)?;
        let context_len =
            u32::try_from(context.len()).map_err(|_| SealedFrameError::ContextTooLong)?;
        out.reserve(Self::FRAMED_LEN + 4 + domain.len() + 4 + context.len());
        out.extend_from_slice(&self.encode_framed());
        out.extend_from_slice(&domain_len.to_be_bytes());
        out.extend_from_slice(domain);
        out.extend_from_slice(&context_len.to_be_bytes());
        out.extend_from_slice(context);
        Ok(())
    }

    /// Writes canonical, length-delimited AAD binding the magic tag, format version,
    /// all four header fields, `domain`, and `context` into `out` without allocating.
    ///
    /// Returns the number of bytes written (`FRAMED_LEN + 8 + domain.len() + context.len()`).
    #[doc(hidden)]
    pub fn encode_aad_into(
        &self,
        domain: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SealedFrameError> {
        self.validate()?;
        let domain_len =
            u32::try_from(domain.len()).map_err(|_| SealedFrameError::ContextTooLong)?;
        let context_len =
            u32::try_from(context.len()).map_err(|_| SealedFrameError::ContextTooLong)?;
        let total = Self::FRAMED_LEN
            .checked_add(4)
            .and_then(|n| n.checked_add(domain.len()))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(context.len()))
            .ok_or(SealedFrameError::ContextTooLong)?;
        if out.len() < total {
            return Err(SealedFrameError::TooShort {
                expected: total,
                actual: out.len(),
            });
        }
        let mut pos = 0usize;
        let framed = self.encode_framed();
        out[pos..pos + Self::FRAMED_LEN].copy_from_slice(&framed);
        pos += Self::FRAMED_LEN;
        out[pos..pos + 4].copy_from_slice(&domain_len.to_be_bytes());
        pos += 4;
        out[pos..pos + domain.len()].copy_from_slice(domain);
        pos += domain.len();
        out[pos..pos + 4].copy_from_slice(&context_len.to_be_bytes());
        pos += 4;
        out[pos..pos + context.len()].copy_from_slice(context);
        pos += context.len();
        Ok(pos)
    }

    /// Allocates and returns canonical AAD binding all four header fields together with
    /// `domain` and `context`.
    pub fn aad(&self, domain: &[u8], context: &[u8]) -> Result<Vec<u8>, SealedFrameError> {
        let mut out = Vec::with_capacity(Self::FRAMED_LEN + 8 + domain.len() + context.len());
        self.encode_aad(domain, context, &mut out)?;
        Ok(out)
    }
}

/// Failure decoding or validating a [`SealedFrameHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealedFrameError {
    /// Input slice was shorter than the required header length.
    TooShort {
        /// Minimum required byte count.
        expected: usize,
        /// Observed byte count.
        actual: usize,
    },
    /// Input slice carried trailing bytes past the fixed header boundary.
    TrailingBytes {
        /// Exact required byte count.
        expected: usize,
        /// Observed byte count.
        actual: usize,
    },
    /// Framing magic bytes did not match [`SEALED_FRAME_MAGIC`].
    BadMagic([u8; 4]),
    /// Framing version byte did not match [`SEALED_FRAME_VERSION`].
    UnsupportedVersion(u8),
    /// Algorithm identifier is zero or not supported by this implementation.
    UnsupportedAlgorithm(u16),
    /// Domain or context byte slice exceeded `u32::MAX` bytes.
    ContextTooLong,
}

impl fmt::Display for SealedFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealedFrameError::TooShort { expected, actual } => write!(
                f,
                "sealed frame header truncated: expected at least {expected} bytes, got {actual}"
            ),
            SealedFrameError::TrailingBytes { expected, actual } => write!(
                f,
                "sealed frame header has trailing bytes: expected {expected} bytes, got {actual}"
            ),
            SealedFrameError::BadMagic(magic) => {
                write!(f, "invalid sealed frame magic {magic:?}")
            }
            SealedFrameError::UnsupportedVersion(version) => {
                write!(f, "unsupported sealed frame version {version}")
            }
            SealedFrameError::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported sealed frame algorithm id {alg}")
            }
            SealedFrameError::ContextTooLong => {
                f.write_str("sealed frame AAD domain or context exceeds u32::MAX bytes")
            }
        }
    }
}

impl std::error::Error for SealedFrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_unframed_and_framed_headers() {
        assert_eq!(SealedFrameHeader::ENCODED_LEN, 38);
        assert_eq!(SealedFrameHeader::FRAMED_LEN, 43);

        let hdr = SealedFrameHeader::aes_256_gcm(
            NamespaceId::new(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
            KeyScopeId::new(0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20),
            42,
        );
        let raw = hdr.encode();
        assert_eq!(raw.len(), 38);
        assert_eq!(&raw[0..16], &hdr.namespace_id.to_be_bytes());
        assert_eq!(&raw[16..32], &hdr.key_scope.to_be_bytes());
        assert_eq!(&raw[32..36], &42u32.to_be_bytes());
        assert_eq!(&raw[36..38], &ALG_AES_256_GCM.to_be_bytes());
        assert_eq!(SealedFrameHeader::decode(&raw).unwrap(), hdr);

        let framed = hdr.encode_framed();
        assert_eq!(&framed[0..4], &SEALED_FRAME_MAGIC);
        assert_eq!(framed[4], SEALED_FRAME_VERSION);
        assert_eq!(&framed[5..], &raw);
        assert_eq!(
            SealedFrameHeader::decode_framed_exact(&framed).unwrap(),
            hdr
        );

        let mut with_payload = framed.to_vec();
        with_payload.extend_from_slice(b"ciphertext");
        let (decoded, rest) = SealedFrameHeader::decode_framed(&with_payload).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(rest, b"ciphertext");
    }

    #[test]
    fn strict_decoding_rejects_malformed_inputs() {
        let hdr = SealedFrameHeader::new(
            NamespaceId::new(1),
            KeyScopeId::new(2),
            7,
            ALG_CHACHA20_POLY1305,
        );
        let raw = hdr.encode();
        let framed = hdr.encode_framed();

        assert_eq!(
            SealedFrameHeader::decode(&raw[..37]),
            Err(SealedFrameError::TooShort {
                expected: 38,
                actual: 37,
            })
        );
        let mut long = raw.to_vec();
        long.push(0);
        assert_eq!(
            SealedFrameHeader::decode(&long),
            Err(SealedFrameError::TrailingBytes {
                expected: 38,
                actual: 39,
            })
        );

        let mut bad_magic = framed;
        bad_magic[0] = b'X';
        assert_eq!(
            SealedFrameHeader::decode_framed(&bad_magic),
            Err(SealedFrameError::BadMagic(*b"XRS2"))
        );

        let mut bad_ver = framed;
        bad_ver[4] = 9;
        assert_eq!(
            SealedFrameHeader::decode_framed(&bad_ver),
            Err(SealedFrameError::UnsupportedVersion(9))
        );

        let mut zero_alg = raw;
        zero_alg[36..38].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            SealedFrameHeader::decode(&zero_alg),
            Err(SealedFrameError::UnsupportedAlgorithm(0))
        );

        let mut reserved_alg = raw;
        reserved_alg[36..38].copy_from_slice(&ALG_RESERVED_START.to_be_bytes());
        assert_eq!(
            SealedFrameHeader::decode(&reserved_alg),
            Err(SealedFrameError::UnsupportedAlgorithm(ALG_RESERVED_START))
        );

        let mut trailing_framed = framed.to_vec();
        trailing_framed.push(1);
        assert_eq!(
            SealedFrameHeader::decode_framed_exact(&trailing_framed),
            Err(SealedFrameError::TrailingBytes {
                expected: 43,
                actual: 44,
            })
        );
    }

    #[test]
    fn canonical_aad_binds_every_field_and_prevents_concatenation_collisions() {
        let base = SealedFrameHeader::aes_256_gcm(NamespaceId::new(10), KeyScopeId::new(20), 3);
        let base_aad = base.aad(b"dom", b"ctx").unwrap();

        // Changing any single header field changes AAD.
        let diff_ns = SealedFrameHeader::aes_256_gcm(NamespaceId::new(11), KeyScopeId::new(20), 3);
        let diff_sc = SealedFrameHeader::aes_256_gcm(NamespaceId::new(10), KeyScopeId::new(21), 3);
        let diff_gen = SealedFrameHeader::aes_256_gcm(NamespaceId::new(10), KeyScopeId::new(20), 4);
        let diff_alg = SealedFrameHeader::new(
            NamespaceId::new(10),
            KeyScopeId::new(20),
            3,
            ALG_CHACHA20_POLY1305,
        );
        assert_ne!(base_aad, diff_ns.aad(b"dom", b"ctx").unwrap());
        assert_ne!(base_aad, diff_sc.aad(b"dom", b"ctx").unwrap());
        assert_ne!(base_aad, diff_gen.aad(b"dom", b"ctx").unwrap());
        assert_ne!(base_aad, diff_alg.aad(b"dom", b"ctx").unwrap());

        // Length prefixing prevents domain/context boundary ambiguity ("ab" + "c" != "a" + "bc").
        assert_ne!(
            base.aad(b"ab", b"c").unwrap(),
            base.aad(b"a", b"bc").unwrap()
        );
    }
}
