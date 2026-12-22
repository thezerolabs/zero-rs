//! Vendor-neutral digital signature helpers backed by `aws-lc-rs` with
//! injectable [`Entropy`].
//!
//! This module provides post-quantum **NIST FIPS 204 `ML-DSA-65`** alongside
//! classical **`Ed25519`**, **`ES256` (ECDSA P-256 SHA-256)**, and
//! **`RS256` (RSASSA-PKCS1-v1_5 SHA-256)** signing and verification helpers.
//!
//! # Determinism under [`zr_base::SimRng`]
//!
//! Production callers pass [`zr_base::OsEntropy`]; deterministic simulations
//! pass [`zr_base::SimRng`]:
//!
//! * **Deterministic from [`Entropy`]** (no operating-system randomness):
//!   [`MlDsa65KeyPair::generate`], [`Ed25519KeyPair::generate`], and
//!   [`Es256KeyPair::generate`] derive keys purely from the supplied
//!   [`Entropy`] source, so repeated runs with the same `SimRng` seed produce
//!   bit-for-bit identical key pairs.
//! * **Inherently deterministic (no [`Entropy`] parameter):**
//!   [`Ed25519KeyPair::sign`] / [`sign_ed25519`] (RFC 8032) and
//!   [`Rs256KeyPair::sign`] / [`sign_rs256`] (RFC 8017 PKCS#1 v1.5) yield
//!   bit-for-bit identical signatures for a given key pair and message.
//! * **Uses AWS-LC internal RNG / hedged randomness (no [`Entropy`]
//!   parameter):** [`MlDsa65KeyPair::sign`] (FIPS 204 hedged signing),
//!   [`Es256KeyPair::sign`] / [`sign_es256`] / [`Es256KeyPair::sign_asn1`]
//!   (randomized ECDSA nonce via `aws_lc_rs::rand::SystemRandom`), and
//!   [`Rs256KeyPair::generate`] / [`Rs256KeyPair::generate_2048`] (RSA key
//!   generation inside AWS-LC) do not accept [`Entropy`]; signatures still
//!   verify against the generated public key.

use std::fmt;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize as AwsRsaKeySize;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair as AwsEcdsaKeyPair, Ed25519KeyPair as AwsEd25519KeyPair, KeyPair as _,
    PqdsaKeyPair as AwsPqdsaKeyPair, RsaKeyPair as AwsRsaKeyPair, UnparsedPublicKey,
};
use zr_base::wipe::Wiped;
use zr_base::{Entropy, EntropyError};

/// Length in bytes of a FIPS 204 `ML-DSA-65` private seed.
pub const ML_DSA_65_SEED_LEN: usize = 32;

/// Length in bytes of a raw FIPS 204 `ML-DSA-65` public key.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Length in bytes of a FIPS 204 `ML-DSA-65` signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Length in bytes of an Ed25519 private seed.
pub const ED25519_SEED_LEN: usize = 32;

/// Length in bytes of a raw Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Length in bytes of a NIST P-256 (`ES256`) private scalar.
pub const ES256_SCALAR_LEN: usize = 32;

/// Length in bytes of an uncompressed SEC1 NIST P-256 public key (`0x04 || x || y`).
pub const ES256_PUBLIC_KEY_LEN: usize = 65;

/// Length in bytes of a fixed-width `ES256` (`r || s`) signature.
pub const ES256_SIGNATURE_LEN: usize = 64;

/// Minimum RSA modulus length in bytes accepted for `RS256` (2048 bits).
pub const RS256_MIN_MODULUS_LEN: usize = 256;

/// NIST P-256 curve group order `n`, big-endian.
const P256_ORDER: [u8; ES256_SCALAR_LEN] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Maximum rejection-sampling attempts when drawing a P-256 scalar from [`Entropy`].
const MAX_SCALAR_ATTEMPTS: usize = 64;

/// Error returned by signature key generation, parsing, signing, or verification.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The injected [`Entropy`] source failed to produce random bytes.
    Entropy(EntropyError),
    /// A key, seed, or encoded private key was malformed or mismatched the algorithm.
    InvalidKey,
    /// Creating a signature failed.
    SigningFailed,
    /// Verifying a signature failed.
    VerificationFailed,
    /// Exporting a public or private key encoding failed.
    EncodingFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::Entropy(err) => write!(f, "entropy failure: {err}"),
            CryptoError::InvalidKey => f.write_str("invalid or malformed cryptographic key"),
            CryptoError::SigningFailed => f.write_str("signature creation failed"),
            CryptoError::VerificationFailed => f.write_str("signature verification failed"),
            CryptoError::EncodingFailed => f.write_str("cryptographic key encoding failed"),
        }
    }
}

impl std::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CryptoError::Entropy(err) => Some(err),
            _ => None,
        }
    }
}

impl From<EntropyError> for CryptoError {
    fn from(err: EntropyError) -> Self {
        CryptoError::Entropy(err)
    }
}

/// Digital signature algorithms supported by this crate.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlg {
    /// NIST FIPS 204 post-quantum `ML-DSA-65` (pure mode, empty context).
    MlDsa65,
    /// RFC 8032 `Ed25519`.
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 and fixed 64-byte `r || s` encoding (`ES256`).
    Es256,
    /// ECDSA over NIST P-256 with SHA-256 and ASN.1 DER encoding.
    Es256Asn1,
    /// RSASSA-PKCS1-v1_5 with SHA-256 and 2048–8192-bit keys (`RS256`).
    Rs256,
}

impl SignatureAlg {
    /// Returns the canonical name of this signature algorithm.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            SignatureAlg::MlDsa65 => "ML-DSA-65",
            SignatureAlg::Ed25519 => "Ed25519",
            SignatureAlg::Es256 => "ES256",
            SignatureAlg::Es256Asn1 => "ES256-ASN1",
            SignatureAlg::Rs256 => "RS256",
        }
    }

    /// Returns `true` if this algorithm is post-quantum.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, SignatureAlg::MlDsa65)
    }
}

/// Supported RSA key sizes for [`Rs256KeyPair::generate`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RsaKeySize {
    /// 2048-bit RSA modulus (256 bytes).
    Rsa2048,
    /// 3072-bit RSA modulus (384 bytes).
    Rsa3072,
    /// 4096-bit RSA modulus (512 bytes).
    Rsa4096,
}

impl RsaKeySize {
    const fn as_aws(self) -> AwsRsaKeySize {
        match self {
            RsaKeySize::Rsa2048 => AwsRsaKeySize::Rsa2048,
            RsaKeySize::Rsa3072 => AwsRsaKeySize::Rsa3072,
            RsaKeySize::Rsa4096 => AwsRsaKeySize::Rsa4096,
        }
    }
}

/// A NIST FIPS 204 `ML-DSA-65` signing key pair.
#[derive(Clone)]
pub struct MlDsa65KeyPair {
    inner: AwsPqdsaKeyPair,
}

impl MlDsa65KeyPair {
    /// Generates a new `ML-DSA-65` key pair deterministically from a 32-byte
    /// seed drawn from `entropy`.
    ///
    /// Production callers pass [`zr_base::OsEntropy`]; simulations pass
    /// [`zr_base::SimRng`].
    pub fn generate(entropy: &dyn Entropy) -> Result<Self, CryptoError> {
        let mut seed = Wiped::new([0u8; ML_DSA_65_SEED_LEN]);
        entropy.fill_bytes(&mut *seed)?;
        Self::from_seed(&seed)
    }

    /// Derives a FIPS 204 `ML-DSA-65` key pair deterministically from `seed`.
    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Result<Self, CryptoError> {
        let inner = AwsPqdsaKeyPair::from_seed(&signature::ML_DSA_65_SIGNING, seed)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Parses an `ML-DSA-65` key pair from unencrypted PKCS#8 v1 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, CryptoError> {
        let inner = AwsPqdsaKeyPair::from_pkcs8(&signature::ML_DSA_65_SIGNING, pkcs8_der)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Serializes the private key to PKCS#8 v1 DER (seed form when available).
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, CryptoError> {
        let doc = self
            .inner
            .to_pkcs8v1()
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(doc.as_ref().to_vec())
    }

    /// Returns the raw 1,952-byte FIPS 204 `ML-DSA-65` public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.inner.public_key().as_ref()
    }

    /// Serializes the public key as X.509 `SubjectPublicKeyInfo` DER.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        let der = AsDer::<PublicKeyX509Der<'static>>::as_der(self.inner.public_key())
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(der.as_ref().to_vec())
    }

    /// Signs `message` in pure FIPS 204 `ML-DSA-65` mode (empty context) and
    /// returns the 3,309-byte signature.
    ///
    /// Uses AWS-LC's internal FIPS 204 hedged signing randomness and therefore
    /// takes no [`Entropy`] parameter.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        let len = self
            .inner
            .sign(message, &mut sig)
            .map_err(|_| CryptoError::SigningFailed)?;
        sig.truncate(len);
        Ok(sig)
    }

    /// Verifies `signature` over `message` against this key pair's public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_ml_dsa_65(self.public_key_bytes(), message, signature)
    }
}

impl fmt::Debug for MlDsa65KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65KeyPair")
            .field("public_key_len", &self.public_key_bytes().len())
            .finish_non_exhaustive()
    }
}

/// Verifies a FIPS 204 `ML-DSA-65` `signature` over `message`.
///
/// `public_key` may be either raw 1,952-byte FIPS 204 public key octets or an
/// X.509 `SubjectPublicKeyInfo` DER document.
pub fn verify_ml_dsa_65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&signature::ML_DSA_65, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// An RFC 8032 `Ed25519` signing key pair.
#[derive(Clone)]
pub struct Ed25519KeyPair {
    inner: AwsEd25519KeyPair,
}

impl Ed25519KeyPair {
    /// Generates an `Ed25519` key pair deterministically from a 32-byte seed
    /// drawn from `entropy`.
    pub fn generate(entropy: &dyn Entropy) -> Result<Self, CryptoError> {
        let mut seed = Wiped::new([0u8; ED25519_SEED_LEN]);
        entropy.fill_bytes(&mut *seed)?;
        Self::from_seed(&seed)
    }

    /// Derives an `Ed25519` key pair deterministically from a 32-byte `seed`.
    pub fn from_seed(seed: &[u8; ED25519_SEED_LEN]) -> Result<Self, CryptoError> {
        let inner =
            AwsEd25519KeyPair::from_seed_unchecked(seed).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Parses an `Ed25519` key pair from unencrypted PKCS#8 v1 or v2 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, CryptoError> {
        let inner =
            AwsEd25519KeyPair::from_pkcs8(pkcs8_der).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Serializes the private key to PKCS#8 v1 DER.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, CryptoError> {
        let doc = self
            .inner
            .to_pkcs8v1()
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(doc.as_ref().to_vec())
    }

    /// Returns the raw 32-byte `Ed25519` public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.inner.public_key().as_ref()
    }

    /// Serializes the public key as X.509 `SubjectPublicKeyInfo` DER.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        let der = AsDer::<PublicKeyX509Der<'static>>::as_der(self.inner.public_key())
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(der.as_ref().to_vec())
    }

    /// Signs `message` with `Ed25519` (deterministic per RFC 8032) and returns
    /// the 64-byte signature.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig = self
            .inner
            .try_sign(message)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig.as_ref().to_vec())
    }

    /// Verifies `signature` over `message` against this key pair's public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_ed25519(self.public_key_bytes(), message, signature)
    }
}

impl fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key_len", &self.public_key_bytes().len())
            .finish_non_exhaustive()
    }
}

/// Signs `message` using `key` (`Ed25519`).
pub fn sign_ed25519(key: &Ed25519KeyPair, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    key.sign(message)
}

/// Verifies an `Ed25519` `signature` over `message`.
///
/// `public_key` may be either raw 32-byte octets or an X.509
/// `SubjectPublicKeyInfo` DER document.
pub fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&signature::ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Encodes a 32-byte P-256 scalar as a minimal RFC 5915 `ECPrivateKey` DER
/// sequence (`version = 1`, `privateKey = OCTET STRING (32)`), letting AWS-LC
/// derive the public point `Q = d * G` deterministically.
fn encode_p256_rfc5915_der(scalar: &[u8; ES256_SCALAR_LEN]) -> Wiped<[u8; 39]> {
    let mut der = Wiped::new([0u8; 39]);
    // SEQUENCE (len 37 = 0x25)
    der[0] = 0x30;
    der[1] = 0x25;
    // INTEGER 1
    der[2] = 0x02;
    der[3] = 0x01;
    der[4] = 0x01;
    // OCTET STRING (len 32 = 0x20)
    der[5] = 0x04;
    der[6] = 0x20;
    der[7..39].copy_from_slice(scalar);
    der
}

/// Returns `true` if `scalar` is strictly in `1..P256_ORDER` (big-endian).
fn valid_p256_scalar(scalar: &[u8; ES256_SCALAR_LEN]) -> bool {
    scalar.iter().any(|&b| b != 0) && *scalar < P256_ORDER
}

/// A NIST P-256 ECDSA (`ES256`, SHA-256) signing key pair.
///
/// Produces fixed 64-byte `r || s` signatures via [`Es256KeyPair::sign`] (as
/// used by JWS/JWT/COSE `ES256`) and ASN.1 DER signatures via
/// [`Es256KeyPair::sign_asn1`].
#[derive(Clone)]
pub struct Es256KeyPair {
    fixed: AwsEcdsaKeyPair,
    asn1: AwsEcdsaKeyPair,
}

impl Es256KeyPair {
    /// Generates a NIST P-256 key pair deterministically by drawing a valid
    /// scalar from `entropy`.
    pub fn generate(entropy: &dyn Entropy) -> Result<Self, CryptoError> {
        let mut scalar = Wiped::new([0u8; ES256_SCALAR_LEN]);
        for _ in 0..MAX_SCALAR_ATTEMPTS {
            entropy.fill_bytes(&mut *scalar)?;
            if valid_p256_scalar(&scalar) {
                return Self::from_scalar(&scalar);
            }
        }
        Err(CryptoError::InvalidKey)
    }

    /// Derives a NIST P-256 key pair deterministically from a big-endian
    /// 32-byte private `scalar` in `1..n`.
    pub fn from_scalar(scalar: &[u8; ES256_SCALAR_LEN]) -> Result<Self, CryptoError> {
        if !valid_p256_scalar(scalar) {
            return Err(CryptoError::InvalidKey);
        }
        let der = encode_p256_rfc5915_der(scalar);
        Self::from_private_key_der(&*der)
    }

    /// Parses a NIST P-256 key pair from PKCS#8 v1 or RFC 5915 SEC1 DER bytes.
    pub fn from_private_key_der(der: &[u8]) -> Result<Self, CryptoError> {
        let fixed =
            AwsEcdsaKeyPair::from_private_key_der(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, der)
                .map_err(|_| CryptoError::InvalidKey)?;
        let asn1 =
            AwsEcdsaKeyPair::from_private_key_der(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der)
                .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { fixed, asn1 })
    }

    /// Serializes the private key to PKCS#8 v1 DER.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, CryptoError> {
        let doc = self
            .fixed
            .to_pkcs8v1()
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(doc.as_ref().to_vec())
    }

    /// Returns the 65-byte uncompressed SEC1 public key (`0x04 || x || y`).
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.fixed.public_key().as_ref()
    }

    /// Serializes the public key as X.509 `SubjectPublicKeyInfo` DER.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        let der = AsDer::<PublicKeyX509Der<'static>>::as_der(self.fixed.public_key())
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(der.as_ref().to_vec())
    }

    /// Signs `message` with `ES256` (fixed 64-byte `r || s`).
    ///
    /// Draws the per-signature ECDSA nonce from AWS-LC's internal RNG
    /// (`SystemRandom`) and therefore takes no [`Entropy`] parameter.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig = self
            .fixed
            .sign(&SystemRandom::new(), message)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig.as_ref().to_vec())
    }

    /// Signs `message` with ECDSA P-256 SHA-256 using ASN.1 DER signature
    /// encoding.
    ///
    /// Draws the per-signature ECDSA nonce from AWS-LC's internal RNG
    /// (`SystemRandom`) and therefore takes no [`Entropy`] parameter.
    pub fn sign_asn1(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig = self
            .asn1
            .sign(&SystemRandom::new(), message)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig.as_ref().to_vec())
    }

    /// Verifies a fixed 64-byte `ES256` `signature` over `message` against this
    /// key pair's public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_es256(self.public_key_bytes(), message, signature)
    }

    /// Verifies an ASN.1 DER ECDSA P-256 SHA-256 `signature` over `message`
    /// against this key pair's public key.
    pub fn verify_asn1(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_es256_asn1(self.public_key_bytes(), message, signature)
    }
}

impl fmt::Debug for Es256KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Es256KeyPair")
            .field("public_key_len", &self.public_key_bytes().len())
            .finish_non_exhaustive()
    }
}

/// Signs `message` with `ES256` (fixed 64-byte `r || s`).
///
/// Draws the per-signature ECDSA nonce from AWS-LC's internal RNG
/// (`SystemRandom`) and therefore takes no [`Entropy`] parameter.
pub fn sign_es256(key: &Es256KeyPair, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    key.sign(message)
}

/// Verifies a fixed 64-byte `ES256` (`r || s`) signature over `message`.
///
/// `public_key` may be either an uncompressed SEC1 point or an X.509
/// `SubjectPublicKeyInfo` DER document.
pub fn verify_es256(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Verifies an ASN.1 DER ECDSA P-256 SHA-256 signature over `message`.
///
/// `public_key` may be either an uncompressed SEC1 point or an X.509
/// `SubjectPublicKeyInfo` DER document.
pub fn verify_es256_asn1(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// An `RS256` (RSASSA-PKCS1-v1_5 with SHA-256, 2048–8192-bit) signing key pair.
#[derive(Clone)]
pub struct Rs256KeyPair {
    inner: AwsRsaKeyPair,
}

impl Rs256KeyPair {
    /// Generates a new RSA key pair of `size` bits via AWS-LC's internal RNG
    /// (takes no [`Entropy`] parameter).
    pub fn generate(size: RsaKeySize) -> Result<Self, CryptoError> {
        let inner = AwsRsaKeyPair::generate(size.as_aws()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Generates a new 2048-bit RSA key pair for `RS256`.
    pub fn generate_2048() -> Result<Self, CryptoError> {
        Self::generate(RsaKeySize::Rsa2048)
    }

    /// Parses an RSA key pair from unencrypted PKCS#8 v1 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, CryptoError> {
        let inner = AwsRsaKeyPair::from_pkcs8(pkcs8_der).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Parses an RSA key pair from RFC 8017 PKCS#1 `RSAPrivateKey` DER bytes.
    pub fn from_der(pkcs1_der: &[u8]) -> Result<Self, CryptoError> {
        let inner = AwsRsaKeyPair::from_der(pkcs1_der).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { inner })
    }

    /// Serializes the private key to PKCS#8 v1 DER.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, CryptoError> {
        let der = AsDer::<Pkcs8V1Der<'static>>::as_der(&self.inner)
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(der.as_ref().to_vec())
    }

    /// Returns the public key in RFC 8017 PKCS#1 `RSAPublicKey` DER format.
    #[must_use]
    pub fn public_key_der(&self) -> &[u8] {
        self.inner.public_key().as_ref()
    }

    /// Serializes the public key as X.509 `SubjectPublicKeyInfo` DER.
    pub fn public_key_spki_der(&self) -> Result<Vec<u8>, CryptoError> {
        let der = AsDer::<PublicKeyX509Der<'static>>::as_der(self.inner.public_key())
            .map_err(|_| CryptoError::EncodingFailed)?;
        Ok(der.as_ref().to_vec())
    }

    /// Returns the modulus length in bytes (equal to the `RS256` signature length).
    #[must_use]
    pub fn modulus_len(&self) -> usize {
        self.inner.public_modulus_len()
    }

    /// Signs `message` with `RS256` (RSASSA-PKCS1-v1_5 SHA-256, deterministic).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![0u8; self.inner.public_modulus_len()];
        self.inner
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut sig,
            )
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig)
    }

    /// Verifies an `RS256` `signature` over `message` against this key pair's
    /// public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        verify_rs256(self.public_key_der(), message, signature)
    }
}

impl fmt::Debug for Rs256KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rs256KeyPair")
            .field("modulus_len", &self.modulus_len())
            .finish_non_exhaustive()
    }
}

/// Signs `message` using `key` (`RS256`, deterministic RSASSA-PKCS1-v1_5 SHA-256).
pub fn sign_rs256(key: &Rs256KeyPair, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
    key.sign(message)
}

/// Verifies an `RS256` (RSASSA-PKCS1-v1_5 SHA-256, 2048–8192-bit) signature
/// over `message`.
///
/// `public_key` may be either RFC 8017 PKCS#1 `RSAPublicKey` DER or X.509
/// `SubjectPublicKeyInfo` DER.
pub fn verify_rs256(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key)
        .verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Verifies `signature` over `message` with `public_key` under `alg`.
///
/// All algorithms accept either raw/algorithm-native public keys or X.509
/// `SubjectPublicKeyInfo` DER.
pub fn verify_signature(
    alg: SignatureAlg,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match alg {
        SignatureAlg::MlDsa65 => verify_ml_dsa_65(public_key, message, signature),
        SignatureAlg::Ed25519 => verify_ed25519(public_key, message, signature),
        SignatureAlg::Es256 => verify_es256(public_key, message, signature),
        SignatureAlg::Es256Asn1 => verify_es256_asn1(public_key, message, signature),
        SignatureAlg::Rs256 => verify_rs256(public_key, message, signature),
    }
}

#[cfg(test)]
mod tests {
    use zr_base::{OsEntropy, SimRng};

    use super::*;

    const MSG: &[u8] = b"zero-rs post-quantum and classical signature payload";
    const OTHER: &[u8] = b"tampered payload";

    #[test]
    fn ml_dsa_65_roundtrip_and_deterministic_keygen() {
        let rng_a = SimRng::new(0x0310_0001);
        let rng_b = SimRng::new(0x0310_0001);
        let rng_c = SimRng::new(0x0310_0002);

        let kp_a = MlDsa65KeyPair::generate(&rng_a).unwrap();
        let kp_b = MlDsa65KeyPair::generate(&rng_b).unwrap();
        let kp_c = MlDsa65KeyPair::generate(&rng_c).unwrap();

        assert_eq!(kp_a.public_key_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());
        assert_ne!(kp_a.public_key_bytes(), kp_c.public_key_bytes());

        let sig = kp_a.sign(MSG).unwrap();
        assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_LEN);
        assert!(kp_a.verify(MSG, &sig).is_ok());
        assert!(
            verify_signature(SignatureAlg::MlDsa65, kp_a.public_key_bytes(), MSG, &sig).is_ok()
        );

        // SPKI DER public key also verifies.
        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_ml_dsa_65(&spki, MSG, &sig).is_ok());

        // PKCS#8 round-trip preserves signing and verification.
        let pkcs8 = kp_a.to_pkcs8().unwrap();
        let reloaded = MlDsa65KeyPair::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(reloaded.public_key_bytes(), kp_a.public_key_bytes());
        assert!(reloaded.verify(MSG, &sig).is_ok());

        // Tampering and wrong key are rejected.
        assert_eq!(
            verify_ml_dsa_65(kp_a.public_key_bytes(), OTHER, &sig),
            Err(CryptoError::VerificationFailed)
        );
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert_eq!(
            verify_ml_dsa_65(kp_a.public_key_bytes(), MSG, &flipped),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            verify_ml_dsa_65(kp_c.public_key_bytes(), MSG, &sig),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn ed25519_roundtrip_and_bit_for_bit_determinism() {
        let rng_a = SimRng::new(0x0310_0010);
        let rng_b = SimRng::new(0x0310_0010);

        let kp_a = Ed25519KeyPair::generate(&rng_a).unwrap();
        let kp_b = Ed25519KeyPair::generate(&rng_b).unwrap();
        assert_eq!(kp_a.public_key_bytes().len(), ED25519_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());

        let sig_a = sign_ed25519(&kp_a, MSG).unwrap();
        let sig_b = sign_ed25519(&kp_b, MSG).unwrap();
        assert_eq!(sig_a.len(), ED25519_SIGNATURE_LEN);
        assert_eq!(sig_a, sig_b);

        assert!(
            verify_signature(SignatureAlg::Ed25519, kp_a.public_key_bytes(), MSG, &sig_a).is_ok()
        );
        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_ed25519(&spki, MSG, &sig_a).is_ok());
        assert_eq!(
            verify_ed25519(kp_a.public_key_bytes(), OTHER, &sig_a),
            Err(CryptoError::VerificationFailed)
        );

        let reloaded = Ed25519KeyPair::from_pkcs8(&kp_a.to_pkcs8().unwrap()).unwrap();
        assert_eq!(reloaded.sign(MSG).unwrap(), sig_a);
    }

    #[test]
    fn es256_roundtrip_and_deterministic_keygen() {
        let rng_a = SimRng::new(0x0310_0020);
        let rng_b = SimRng::new(0x0310_0020);
        let rng_c = SimRng::new(0x0310_0021);

        let kp_a = Es256KeyPair::generate(&rng_a).unwrap();
        let kp_b = Es256KeyPair::generate(&rng_b).unwrap();
        let kp_c = Es256KeyPair::generate(&rng_c).unwrap();

        assert_eq!(kp_a.public_key_bytes().len(), ES256_PUBLIC_KEY_LEN);
        assert_eq!(kp_a.public_key_bytes(), kp_b.public_key_bytes());
        assert_eq!(kp_a.to_pkcs8().unwrap(), kp_b.to_pkcs8().unwrap());
        assert_ne!(kp_a.public_key_bytes(), kp_c.public_key_bytes());

        let sig_fixed = sign_es256(&kp_a, MSG).unwrap();
        assert_eq!(sig_fixed.len(), ES256_SIGNATURE_LEN);
        assert!(
            verify_signature(
                SignatureAlg::Es256,
                kp_a.public_key_bytes(),
                MSG,
                &sig_fixed
            )
            .is_ok()
        );
        let spki = kp_a.public_key_spki_der().unwrap();
        assert!(verify_es256(&spki, MSG, &sig_fixed).is_ok());
        assert_eq!(
            verify_es256(kp_a.public_key_bytes(), OTHER, &sig_fixed),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            verify_es256(kp_c.public_key_bytes(), MSG, &sig_fixed),
            Err(CryptoError::VerificationFailed)
        );

        let sig_asn1 = kp_a.sign_asn1(MSG).unwrap();
        assert!(verify_signature(SignatureAlg::Es256Asn1, &spki, MSG, &sig_asn1).is_ok());
        assert_eq!(
            verify_es256_asn1(kp_a.public_key_bytes(), OTHER, &sig_asn1),
            Err(CryptoError::VerificationFailed)
        );

        // Zero and >= P-256 order scalars are rejected.
        assert_eq!(
            Es256KeyPair::from_scalar(&[0u8; ES256_SCALAR_LEN]).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(
            Es256KeyPair::from_scalar(&P256_ORDER).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn rs256_roundtrip_and_deterministic_signing() {
        let kp = Rs256KeyPair::generate_2048().unwrap();
        assert_eq!(kp.modulus_len(), RS256_MIN_MODULUS_LEN);

        let sig_1 = sign_rs256(&kp, MSG).unwrap();
        let sig_2 = sign_rs256(&kp, MSG).unwrap();
        assert_eq!(sig_1.len(), RS256_MIN_MODULUS_LEN);
        // RSASSA-PKCS1-v1_5 is deterministic for a fixed key and message.
        assert_eq!(sig_1, sig_2);

        assert!(verify_signature(SignatureAlg::Rs256, kp.public_key_der(), MSG, &sig_1).is_ok());
        let spki = kp.public_key_spki_der().unwrap();
        assert!(verify_rs256(&spki, MSG, &sig_1).is_ok());
        assert_eq!(
            verify_rs256(kp.public_key_der(), OTHER, &sig_1),
            Err(CryptoError::VerificationFailed)
        );

        let pkcs8 = kp.to_pkcs8().unwrap();
        let reloaded = Rs256KeyPair::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(reloaded.sign(MSG).unwrap(), sig_1);
    }

    #[test]
    fn os_entropy_and_algorithm_metadata() {
        let os = OsEntropy::new();
        let pq = MlDsa65KeyPair::generate(&os).unwrap();
        let sig = pq.sign(MSG).unwrap();
        assert!(pq.verify(MSG, &sig).is_ok());

        assert!(SignatureAlg::MlDsa65.is_post_quantum());
        assert!(!SignatureAlg::Ed25519.is_post_quantum());
        assert!(!SignatureAlg::Es256.is_post_quantum());
        assert!(!SignatureAlg::Rs256.is_post_quantum());
        assert_eq!(SignatureAlg::MlDsa65.name(), "ML-DSA-65");
        assert_eq!(SignatureAlg::Ed25519.name(), "Ed25519");
        assert_eq!(SignatureAlg::Es256.name(), "ES256");
        assert_eq!(SignatureAlg::Rs256.name(), "RS256");
    }
}
