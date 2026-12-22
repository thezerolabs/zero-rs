//! Startup-probed Linux `kTLS` (`>= 6.1`) offload and thread-local / per-edge
//! slab-pooled TLS record buffers (`TlsBufferSlab`) for zero-idle-buffer
//! fallback.
//!
//! At startup, [`probe_ktls_support`] checks:
//!
//! 1. Linux kernel version `>= 6.1` via `uname(2)`;
//! 2. `tls` kernel module visibility via `/sys/module/tls` or `/proc/modules`;
//! 3. A non-destructive `setsockopt(fd, SOL_TCP, TCP_ULP, "tls")` probe on an
//!    ephemeral loopback TCP socket (handling both modular `CONFIG_TLS=m` and
//!    built-in `CONFIG_TLS=y` kernels while catching container/seccomp blocks).
//!
//! When any requirement is missing — on older kernels, restricted containers,
//! or non-Linux targets such as macOS — [`probe_ktls_support`] selects
//! [`TlsDataPath::SlabPooledFallback`]. On that path, edge threads borrow
//! record buffers transiently from [`TlsBufferSlab`] via [`TlsBufGuard`] and
//! drop them immediately when idle so each idle connection holds zero bytes of
//! TLS record buffer memory (`idle_conn_bytes() == 0`).

use std::fmt;
use std::io;
use std::ops::{Deref, DerefMut};
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zr_base::wipe::Wiped;

/// Minimum Linux kernel `(major, minor)` version required before enabling
/// kernel TLS offload (`6.1`).
pub const MIN_KTLS_KERNEL_VERSION: (u32, u32) = (6, 1);

/// Linux `<linux/tls.h>` socket option for installing transmit crypto state.
pub const TLS_TX: i32 = 1;

/// Linux `<linux/tls.h>` socket option for installing receive crypto state.
pub const TLS_RX: i32 = 2;

/// Linux `<linux/tls.h>` control-message type (`cmsg_type`) setting the TLS
/// outer/inner content type on `sendmsg`.
pub const TLS_SET_RECORD_TYPE: i32 = 1;

/// Linux `<linux/tls.h>` control-message type (`cmsg_type`) reporting the TLS
/// content type on `recvmsg`.
pub const TLS_GET_RECORD_TYPE: i32 = 2;

/// TLS record content type for alerts (`close_notify`, etc.).
pub const TLS_RECORD_TYPE_ALERT: u8 = 21;

/// TLS record content type for handshake / post-handshake messages.
pub const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;

/// TLS record content type for application data.
pub const TLS_RECORD_TYPE_APPLICATION_DATA: u8 = 23;

/// Linux `<linux/tls.h>` cipher identifier for AES-128-GCM.
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;

/// Linux `<linux/tls.h>` cipher identifier for AES-256-GCM.
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;

/// Linux `<linux/tls.h>` cipher identifier for ChaCha20-Poly1305.
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// TLS 1.2 wire version constant (`0x0303`) used by `<linux/tls.h>`.
pub const TLS_1_2_VERSION: u16 = 0x0303;

/// TLS 1.3 wire version constant (`0x0304`) used by `<linux/tls.h>`.
pub const TLS_1_3_VERSION: u16 = 0x0304;

/// Default capacity of each pooled TLS record buffer (18 KiB: holds a maximum
/// 16 KiB RFC 8446 plaintext fragment plus TLS header, padding, and AEAD tag).
pub const DEFAULT_TLS_SLAB_BUF_CAP: usize = 18 * 1024;

/// Default maximum number of idle record buffers retained per [`TlsBufferSlab`].
pub const DEFAULT_TLS_SLAB_MAX_POOLED: usize = 64;

/// Default capacity ceiling above which a returned buffer is shrunk back down
/// to [`TlsSlabConfig::buf_capacity`] before pooling.
pub const DEFAULT_TLS_SLAB_MAX_RETAINED_CAP: usize = 64 * 1024;

/// Active TLS record data path chosen by [`probe_ktls_support`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlsDataPath {
    /// Linux kernel TLS (`kTLS`) offload is available (`>= 6.1` with working
    /// `TCP_ULP="tls"` and AES-256-GCM `TLS_TX`/`TLS_RX`). Plaintext writes go
    /// straight to the kernel socket.
    ///
    /// Once `TCP_ULP="tls"` is attached during [`install_ktls`] or
    /// [`install_ktls_aes256_gcm`], it cannot be detached and `TLS_TX` may
    /// already be active if a later step fails. On any installation `Err`,
    /// callers must close and discard the socket rather than falling back to
    /// user-space TLS record encryption on that fd.
    KernelTls,
    /// User-space TLS backed by [`TlsBufferSlab`] scratch buffers; idle
    /// connections hold zero bytes of TLS record buffers.
    SlabPooledFallback,
}

/// Outcome of the startup [`probe_ktls_support`] feature probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtlsProbeResult {
    /// Selected TLS record data path.
    pub data_path: TlsDataPath,
    /// Parsed Linux `(major, minor)` kernel version, or `None` on non-Linux
    /// platforms or unparseable release strings.
    pub kernel_version: Option<(u32, u32)>,
    /// Whether `/sys/module/tls` or `/proc/modules` reported the `tls` module.
    /// May be `false` on kernels where `CONFIG_TLS=y` is built in rather than
    /// modular.
    pub tls_module_present: bool,
    /// Whether the non-destructive `setsockopt(SOL_TCP, TCP_ULP, "tls")` probe
    /// succeeded on an ephemeral loopback TCP socket.
    pub ulp_probe_ok: bool,
    /// Short explanation of the probe decision.
    pub reason: &'static str,
}

impl KtlsProbeResult {
    /// Returns `true` when [`TlsDataPath::KernelTls`] was selected.
    pub const fn is_ktls_available(&self) -> bool {
        matches!(self.data_path, TlsDataPath::KernelTls)
    }
}

/// Parses a Linux `uname().release` string (such as `"6.1.119-0-lts"` or
/// `"6.12.4-generic"`) into `(major, minor)`.
pub fn parse_linux_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    let major_str = parts.next()?;
    let minor_raw = parts.next()?;
    let minor_end = minor_raw
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(minor_raw.len());
    let minor_digits = &minor_raw[..minor_end];
    if minor_digits.is_empty() {
        return None;
    }
    let major = major_str.parse::<u32>().ok()?;
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Returns `true` when a Linux `/proc/modules` listing contains a module whose
/// exact name is `tls`.
pub fn proc_modules_has_tls(contents: &str) -> bool {
    contents
        .lines()
        .any(|line| line.split_whitespace().next() == Some("tls"))
}

/// Pure decision function combining kernel version, module visibility, and ULP
/// socket probe results into a [`KtlsProbeResult`].
pub fn decide_ktls_probe(
    kernel_version: Option<(u32, u32)>,
    tls_module_present: bool,
    ulp_probe_ok: bool,
) -> KtlsProbeResult {
    let Some((major, minor)) = kernel_version else {
        return KtlsProbeResult {
            data_path: TlsDataPath::SlabPooledFallback,
            kernel_version: None,
            tls_module_present,
            ulp_probe_ok: false,
            reason: "non-Linux platform or unreadable kernel release",
        };
    };
    if (major, minor) < MIN_KTLS_KERNEL_VERSION {
        return KtlsProbeResult {
            data_path: TlsDataPath::SlabPooledFallback,
            kernel_version: Some((major, minor)),
            tls_module_present,
            ulp_probe_ok: false,
            reason: "Linux kernel version is below 6.1",
        };
    }
    if !ulp_probe_ok {
        return KtlsProbeResult {
            data_path: TlsDataPath::SlabPooledFallback,
            kernel_version: Some((major, minor)),
            tls_module_present,
            ulp_probe_ok: false,
            reason: if tls_module_present {
                "setsockopt(SOL_TCP, TCP_ULP, \"tls\") rejected by kernel or container policy"
            } else {
                "Linux tls kernel module not loaded and TCP_ULP probe failed"
            },
        };
    }
    KtlsProbeResult {
        data_path: TlsDataPath::KernelTls,
        kernel_version: Some((major, minor)),
        tls_module_present,
        ulp_probe_ok: true,
        reason: if tls_module_present {
            "Linux >= 6.1 with tls module and TCP_ULP probe succeeded"
        } else {
            "Linux >= 6.1 with built-in kTLS and TCP_ULP probe succeeded"
        },
    }
}

/// Probes whether Linux `kTLS` (`>= 6.1`) offload is available on the running
/// host, automatically selecting [`TlsDataPath::SlabPooledFallback`] otherwise.
pub fn probe_ktls_support() -> KtlsProbeResult {
    static PROBE: std::sync::OnceLock<KtlsProbeResult> = std::sync::OnceLock::new();
    PROBE.get_or_init(probe_ktls_os).clone()
}

#[cfg(not(target_os = "linux"))]
fn probe_ktls_os() -> KtlsProbeResult {
    KtlsProbeResult {
        data_path: TlsDataPath::SlabPooledFallback,
        kernel_version: None,
        tls_module_present: false,
        ulp_probe_ok: false,
        reason: "kTLS offload requires Linux >= 6.1; using slab-pooled TLS fallback",
    }
}

#[cfg(target_os = "linux")]
fn probe_ktls_os() -> KtlsProbeResult {
    let kernel_version = read_linux_kernel_version();
    let mut tls_module_present = check_tls_module_loaded();

    let Some(ver) = kernel_version else {
        return decide_ktls_probe(None, tls_module_present, false);
    };
    if ver < MIN_KTLS_KERNEL_VERSION {
        return decide_ktls_probe(Some(ver), tls_module_present, false);
    }

    let ulp_probe_ok = probe_tcp_ulp_tls();
    if ulp_probe_ok && !tls_module_present {
        // Autoloading `tls` via TCP_ULP may have made `/sys/module/tls` appear.
        tls_module_present = check_tls_module_loaded();
    }
    decide_ktls_probe(Some(ver), tls_module_present, ulp_probe_ok)
}

#[cfg(target_os = "linux")]
fn read_linux_kernel_version() -> Option<(u32, u32)> {
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: `uts` is valid writable memory for `libc::uname` across the call.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `uname` succeeded and initialized every NUL-terminated string
    // field inside `uts`.
    let uts = unsafe { uts.assume_init() };
    // SAFETY: `uts.release` is a NUL-terminated C string filled by the kernel.
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    parse_linux_kernel_version(&release.to_string_lossy())
}

#[cfg(target_os = "linux")]
fn check_tls_module_loaded() -> bool {
    if std::path::Path::new("/sys/module/tls").exists() {
        return true;
    }
    std::fs::read_to_string("/proc/modules").is_ok_and(|contents| proc_modules_has_tls(&contents))
}

#[cfg(target_os = "linux")]
fn attach_tcp_ulp_tls(fd: RawFd) -> io::Result<()> {
    let ulp = b"tls\0";
    // SAFETY: `fd` is a valid caller-owned established TCP socket kept open
    // across this call; `ulp` is a valid 4-byte NUL-terminated ASCII ULP name
    // matching `<linux/tcp.h>` `TCP_ULP`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_ULP,
            ulp.as_ptr().cast::<libc::c_void>(),
            ulp.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_tcp_ulp_tls() -> bool {
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::io::AsRawFd as _;

    // Linux's `tls_init` requires the TCP socket to be in `TCP_ESTABLISHED`
    // state before attaching the `"tls"` ULP. Use a short-lived loopback pair
    // that closes immediately before returning, and install dummy AES-256-GCM
    // TX and RX crypto state to verify all three setsockopt calls succeed.
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    let Ok(client) = TcpStream::connect(addr) else {
        return false;
    };
    let Ok((_server, _)) = listener.accept() else {
        return false;
    };
    let dummy_tx = KtlsAes256GcmKeys::tls13([0x11; 32], [0x22; 8], [0x33; 4], [0; 8]);
    let dummy_rx = KtlsAes256GcmKeys::tls13([0x44; 32], [0x55; 8], [0x66; 4], [0; 8]);
    install_ktls_aes256_gcm(client.as_raw_fd(), &dummy_tx, &dummy_rx).is_ok()
}

/// TLS protocol version passed to Linux `kTLS` (`tls_crypto_info.version`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum KtlsVersion {
    /// TLS 1.2 (`0x0303`).
    Tls12 = TLS_1_2_VERSION,
    /// TLS 1.3 (`0x0304`).
    Tls13 = TLS_1_3_VERSION,
}

/// Raw secret bytes for AES-128-GCM kTLS installation, wrapped in [`Wiped`].
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Copy, Clone)]
struct Aes128GcmSecret {
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// Directional AES-128-GCM traffic keys for Linux `kTLS` offload
/// (`tls12_crypto_info_aes_gcm_128`).
///
/// Secret key material is stored inside [`zr_base::wipe::Wiped`] so it is
/// overwritten with zeros when dropped, and [`fmt::Debug`] never prints key
/// bytes.
#[derive(Clone)]
pub struct KtlsAes128GcmKeys {
    version: KtlsVersion,
    secret: Wiped<Aes128GcmSecret>,
}

impl KtlsAes128GcmKeys {
    /// Builds directional AES-128-GCM kTLS keys from explicit `iv` (8 B),
    /// `key` (16 B), `salt` (4 B), and initial record sequence `rec_seq` (8 B,
    /// big-endian).
    pub const fn new(
        version: KtlsVersion,
        key: [u8; 16],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes128GcmKeys {
        KtlsAes128GcmKeys {
            version,
            secret: Wiped::new(Aes128GcmSecret {
                iv,
                key,
                salt,
                rec_seq,
            }),
        }
    }

    /// Convenience constructor for TLS 1.3 AES-128-GCM keys.
    pub const fn tls13(
        key: [u8; 16],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes128GcmKeys {
        KtlsAes128GcmKeys::new(KtlsVersion::Tls13, key, iv, salt, rec_seq)
    }

    /// Convenience constructor for TLS 1.2 AES-128-GCM keys.
    pub const fn tls12(
        key: [u8; 16],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes128GcmKeys {
        KtlsAes128GcmKeys::new(KtlsVersion::Tls12, key, iv, salt, rec_seq)
    }

    /// Returns the TLS protocol version configured for these keys.
    pub const fn version(&self) -> KtlsVersion {
        self.version
    }

    /// Returns the initial 8-byte record sequence number.
    pub fn rec_seq(&self) -> [u8; 8] {
        self.secret.rec_seq
    }

    #[cfg(any(target_os = "linux", test))]
    fn to_uapi(&self) -> Tls12CryptoInfoAesGcm128 {
        Tls12CryptoInfoAesGcm128 {
            info: TlsCryptoInfo {
                version: self.version as u16,
                cipher_type: TLS_CIPHER_AES_GCM_128,
            },
            iv: self.secret.iv,
            key: self.secret.key,
            salt: self.secret.salt,
            rec_seq: self.secret.rec_seq,
        }
    }
}

impl fmt::Debug for KtlsAes128GcmKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KtlsAes128GcmKeys")
            .field("version", &self.version)
            .field("rec_seq", &self.secret.rec_seq)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Raw secret bytes for ChaCha20-Poly1305 kTLS installation, wrapped in [`Wiped`].
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Copy, Clone)]
struct ChaCha20Poly1305Secret {
    iv: [u8; 12],
    key: [u8; 32],
    rec_seq: [u8; 8],
}

/// Directional ChaCha20-Poly1305 traffic keys for Linux `kTLS` offload
/// (`tls12_crypto_info_chacha_poly`).
///
/// Secret key material is stored inside [`zr_base::wipe::Wiped`] so it is
/// overwritten with zeros when dropped, and [`fmt::Debug`] never prints key
/// bytes.
#[derive(Clone)]
pub struct KtlsChaCha20Poly1305Keys {
    version: KtlsVersion,
    secret: Wiped<ChaCha20Poly1305Secret>,
}

impl KtlsChaCha20Poly1305Keys {
    /// Builds directional ChaCha20-Poly1305 kTLS keys from explicit `iv` (12 B),
    /// `key` (32 B), and initial record sequence `rec_seq` (8 B, big-endian).
    pub const fn new(
        version: KtlsVersion,
        key: [u8; 32],
        iv: [u8; 12],
        rec_seq: [u8; 8],
    ) -> KtlsChaCha20Poly1305Keys {
        KtlsChaCha20Poly1305Keys {
            version,
            secret: Wiped::new(ChaCha20Poly1305Secret { iv, key, rec_seq }),
        }
    }

    /// Convenience constructor for TLS 1.3 ChaCha20-Poly1305 keys.
    pub const fn tls13(key: [u8; 32], iv: [u8; 12], rec_seq: [u8; 8]) -> KtlsChaCha20Poly1305Keys {
        KtlsChaCha20Poly1305Keys::new(KtlsVersion::Tls13, key, iv, rec_seq)
    }

    /// Convenience constructor for TLS 1.2 ChaCha20-Poly1305 keys.
    pub const fn tls12(key: [u8; 32], iv: [u8; 12], rec_seq: [u8; 8]) -> KtlsChaCha20Poly1305Keys {
        KtlsChaCha20Poly1305Keys::new(KtlsVersion::Tls12, key, iv, rec_seq)
    }

    /// Returns the TLS protocol version configured for these keys.
    pub const fn version(&self) -> KtlsVersion {
        self.version
    }

    /// Returns the initial 8-byte record sequence number.
    pub fn rec_seq(&self) -> [u8; 8] {
        self.secret.rec_seq
    }

    #[cfg(any(target_os = "linux", test))]
    fn to_uapi(&self) -> Tls12CryptoInfoChaCha20Poly1305 {
        Tls12CryptoInfoChaCha20Poly1305 {
            info: TlsCryptoInfo {
                version: self.version as u16,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
            },
            iv: self.secret.iv,
            key: self.secret.key,
            salt: [],
            rec_seq: self.secret.rec_seq,
        }
    }
}

impl fmt::Debug for KtlsChaCha20Poly1305Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KtlsChaCha20Poly1305Keys")
            .field("version", &self.version)
            .field("rec_seq", &self.secret.rec_seq)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Raw secret bytes for AES-256-GCM kTLS installation, wrapped in [`Wiped`].
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[derive(Copy, Clone)]
struct Aes256GcmSecret {
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// Directional AES-256-GCM traffic keys for Linux `kTLS` offload
/// (`tls12_crypto_info_aes_gcm_256`).
///
/// Secret key material is stored inside [`zr_base::wipe::Wiped`] so it is
/// overwritten with zeros when dropped, and [`fmt::Debug`] never prints key
/// bytes.
#[derive(Clone)]
pub struct KtlsAes256GcmKeys {
    version: KtlsVersion,
    secret: Wiped<Aes256GcmSecret>,
}

impl KtlsAes256GcmKeys {
    /// Builds directional AES-256-GCM kTLS keys from explicit `iv` (8 B),
    /// `key` (32 B), `salt` (4 B), and initial record sequence `rec_seq` (8 B,
    /// big-endian).
    pub const fn new(
        version: KtlsVersion,
        key: [u8; 32],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes256GcmKeys {
        KtlsAes256GcmKeys {
            version,
            secret: Wiped::new(Aes256GcmSecret {
                iv,
                key,
                salt,
                rec_seq,
            }),
        }
    }

    /// Convenience constructor for TLS 1.3 AES-256-GCM keys.
    pub const fn tls13(
        key: [u8; 32],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes256GcmKeys {
        KtlsAes256GcmKeys::new(KtlsVersion::Tls13, key, iv, salt, rec_seq)
    }

    /// Convenience constructor for TLS 1.2 AES-256-GCM keys.
    pub const fn tls12(
        key: [u8; 32],
        iv: [u8; 8],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    ) -> KtlsAes256GcmKeys {
        KtlsAes256GcmKeys::new(KtlsVersion::Tls12, key, iv, salt, rec_seq)
    }

    /// Returns the TLS protocol version configured for these keys.
    pub const fn version(&self) -> KtlsVersion {
        self.version
    }

    /// Returns the initial 8-byte record sequence number.
    pub fn rec_seq(&self) -> [u8; 8] {
        self.secret.rec_seq
    }

    #[cfg(any(target_os = "linux", test))]
    fn to_uapi(&self) -> Tls12CryptoInfoAesGcm256 {
        Tls12CryptoInfoAesGcm256 {
            info: TlsCryptoInfo {
                version: self.version as u16,
                cipher_type: TLS_CIPHER_AES_GCM_256,
            },
            iv: self.secret.iv,
            key: self.secret.key,
            salt: self.secret.salt,
            rec_seq: self.secret.rec_seq,
        }
    }
}

impl fmt::Debug for KtlsAes256GcmKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KtlsAes256GcmKeys")
            .field("version", &self.version)
            .field("rec_seq", &self.secret.rec_seq)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Cipher-suite-agnostic directional traffic keys for Linux `kTLS` offload.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum KtlsTrafficKeys {
    /// AES-128-GCM (`TLS_CIPHER_AES_GCM_128`).
    Aes128Gcm(KtlsAes128GcmKeys),
    /// AES-256-GCM (`TLS_CIPHER_AES_GCM_256`).
    Aes256Gcm(KtlsAes256GcmKeys),
    /// ChaCha20-Poly1305 (`TLS_CIPHER_CHACHA20_POLY1305`).
    ChaCha20Poly1305(KtlsChaCha20Poly1305Keys),
}

impl KtlsTrafficKeys {
    /// Returns the TLS protocol version configured for these keys.
    pub const fn version(&self) -> KtlsVersion {
        match self {
            KtlsTrafficKeys::Aes128Gcm(k) => k.version(),
            KtlsTrafficKeys::Aes256Gcm(k) => k.version(),
            KtlsTrafficKeys::ChaCha20Poly1305(k) => k.version(),
        }
    }

    /// Returns the `<linux/tls.h>` `cipher_type` identifier.
    pub const fn cipher_type(&self) -> u16 {
        match self {
            KtlsTrafficKeys::Aes128Gcm(_) => TLS_CIPHER_AES_GCM_128,
            KtlsTrafficKeys::Aes256Gcm(_) => TLS_CIPHER_AES_GCM_256,
            KtlsTrafficKeys::ChaCha20Poly1305(_) => TLS_CIPHER_CHACHA20_POLY1305,
        }
    }

    /// Returns the initial 8-byte record sequence number.
    pub fn rec_seq(&self) -> [u8; 8] {
        match self {
            KtlsTrafficKeys::Aes128Gcm(k) => k.rec_seq(),
            KtlsTrafficKeys::Aes256Gcm(k) => k.rec_seq(),
            KtlsTrafficKeys::ChaCha20Poly1305(k) => k.rec_seq(),
        }
    }
}

/// Linux UAPI `struct tls_crypto_info` from `<linux/tls.h>`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[repr(C)]
#[derive(Copy, Clone)]
struct TlsCryptoInfo {
    version: u16,
    cipher_type: u16,
}

/// Linux UAPI `struct tls12_crypto_info_aes_gcm_128` from `<linux/tls.h>`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[repr(C)]
#[derive(Copy, Clone)]
struct Tls12CryptoInfoAesGcm128 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// Linux UAPI `struct tls12_crypto_info_aes_gcm_256` from `<linux/tls.h>`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[repr(C)]
#[derive(Copy, Clone)]
struct Tls12CryptoInfoAesGcm256 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// Linux UAPI `struct tls12_crypto_info_chacha_poly` from `<linux/tls.h>`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
#[repr(C)]
#[derive(Copy, Clone)]
struct Tls12CryptoInfoChaCha20Poly1305 {
    info: TlsCryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    salt: [u8; 0],
    rec_seq: [u8; 8],
}

// Compile-time verification against Linux `<linux/tls.h>` ABI layout.
const _: () = assert!(std::mem::size_of::<TlsCryptoInfo>() == 4);
const _: () = assert!(std::mem::size_of::<Tls12CryptoInfoAesGcm128>() == 40);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm128, info) == 0);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm128, iv) == 4);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm128, key) == 12);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm128, salt) == 28);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm128, rec_seq) == 32);
const _: () = assert!(std::mem::size_of::<Tls12CryptoInfoAesGcm256>() == 56);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm256, info) == 0);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm256, iv) == 4);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm256, key) == 12);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm256, salt) == 44);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoAesGcm256, rec_seq) == 48);
const _: () = assert!(std::mem::size_of::<Tls12CryptoInfoChaCha20Poly1305>() == 56);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoChaCha20Poly1305, info) == 0);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoChaCha20Poly1305, iv) == 4);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoChaCha20Poly1305, key) == 16);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoChaCha20Poly1305, salt) == 48);
const _: () = assert!(std::mem::offset_of!(Tls12CryptoInfoChaCha20Poly1305, rec_seq) == 48);

#[cfg(target_os = "linux")]
fn set_ktls_direction(fd: RawFd, direction: i32, keys: &KtlsTrafficKeys) -> io::Result<()> {
    let rc = match keys {
        KtlsTrafficKeys::Aes128Gcm(k) => {
            let info = Wiped::new(k.to_uapi());
            let optlen = std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t;
            // SAFETY: `info` holds a valid, initialized `#[repr(C)]`
            // `tls12_crypto_info_aes_gcm_128` (40 B) alive across `setsockopt`.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_TLS,
                    direction as libc::c_int,
                    (&raw const *info).cast::<libc::c_void>(),
                    optlen,
                )
            }
        }
        KtlsTrafficKeys::Aes256Gcm(k) => {
            let info = Wiped::new(k.to_uapi());
            let optlen = std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t;
            // SAFETY: `info` holds a valid, initialized `#[repr(C)]`
            // `tls12_crypto_info_aes_gcm_256` (56 B) alive across `setsockopt`.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_TLS,
                    direction as libc::c_int,
                    (&raw const *info).cast::<libc::c_void>(),
                    optlen,
                )
            }
        }
        KtlsTrafficKeys::ChaCha20Poly1305(k) => {
            let info = Wiped::new(k.to_uapi());
            let optlen = std::mem::size_of::<Tls12CryptoInfoChaCha20Poly1305>() as libc::socklen_t;
            // SAFETY: `info` holds a valid, initialized `#[repr(C)]`
            // `tls12_crypto_info_chacha_poly` (56 B) alive across `setsockopt`.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_TLS,
                    direction as libc::c_int,
                    (&raw const *info).cast::<libc::c_void>(),
                    optlen,
                )
            }
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn install_ktls_with(
    fd: RawFd,
    tx_keys: &KtlsTrafficKeys,
    rx_keys: &KtlsTrafficKeys,
    mut attach_ulp: impl FnMut(RawFd) -> io::Result<()>,
    mut set_direction: impl FnMut(RawFd, i32, &KtlsTrafficKeys) -> io::Result<()>,
) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid socket file descriptor for kTLS offload",
        ));
    }
    attach_ulp(fd)?;
    set_direction(fd, TLS_TX, tx_keys)?;
    set_direction(fd, TLS_RX, rx_keys)?;
    Ok(())
}

/// Installs Linux kernel TLS (`kTLS`) offload for both transmit (`TLS_TX`) and
/// receive (`TLS_RX`) directions on an established TCP socket `fd` for any
/// supported cipher suite (`AES-128-GCM`, `AES-256-GCM`, or
/// `ChaCha20-Poly1305`).
///
/// Temporary UAPI crypto structs are wrapped in [`Wiped`] so secret bytes on
/// the stack are overwritten with zeros before returning. Returns
/// [`io::ErrorKind::Unsupported`] on non-Linux platforms.
///
/// # Error handling
///
/// `TCP_ULP` cannot be detached once attached, and `TLS_TX` may already be
/// active when a subsequent `TLS_RX` call fails. On any `Err`, callers **must
/// close and discard the socket** and must never fall back to user-space TLS
/// record encryption on that fd.
#[cfg(target_os = "linux")]
pub fn install_ktls(
    fd: RawFd,
    tx_keys: &KtlsTrafficKeys,
    rx_keys: &KtlsTrafficKeys,
) -> io::Result<()> {
    install_ktls_with(fd, tx_keys, rx_keys, attach_tcp_ulp_tls, set_ktls_direction)
}

/// Installs Linux kernel TLS (`kTLS`) offload.
///
/// Always returns [`io::ErrorKind::Unsupported`] on non-Linux platforms so
/// callers activate [`TlsDataPath::SlabPooledFallback`].
#[cfg(not(target_os = "linux"))]
pub fn install_ktls(
    _fd: RawFd,
    _tx_keys: &KtlsTrafficKeys,
    _rx_keys: &KtlsTrafficKeys,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux kTLS offload requires Linux >= 6.1",
    ))
}

/// Sends a non-blocking TLS `close_notify` alert record (`content_type = 21`,
/// `[1, 0]`) over an active Linux `kTLS` socket using `SOL_TLS`
/// `TLS_SET_RECORD_TYPE`.
#[cfg(target_os = "linux")]
pub fn send_ktls_close_notify(fd: RawFd) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid socket file descriptor for kTLS close_notify",
        ));
    }
    let mut alert = [1u8, 0u8];
    let mut iov = libc::iovec {
        iov_base: alert.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: alert.len(),
    };
    let mut cmsg_buf = [0u64; 4];
    // SAFETY: `CMSG_SPACE(1)` is a pure size macro; `4 * 8 = 32` bytes exceeds
    // `CMSG_SPACE(1)` (24 bytes on 64-bit Linux).
    let cmsg_space = unsafe { libc::CMSG_SPACE(1) } as usize;
    debug_assert!(cmsg_space <= std::mem::size_of_val(&cmsg_buf));
    // SAFETY: zero-initialized `msghdr` with valid `iov` and `cmsg_buf` pointers
    // borrowed exclusively across this function.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space as _;
    // SAFETY: `msg` points to `cmsg_buf`, which has at least `CMSG_SPACE(1)`
    // bytes aligned to `u64`.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("failed to construct kTLS control header"));
        }
        (*cmsg).cmsg_level = libc::SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = TLS_RECORD_TYPE_ALERT;
    }
    // SAFETY: `fd` is a valid non-negative descriptor and `msg` references live
    // stack buffers `alert` and `cmsg_buf`.
    let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent == 0 {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(())
}

/// Sends a TLS `close_notify` alert record over a Linux `kTLS` socket
/// (unsupported on non-Linux platforms).
#[cfg(not(target_os = "linux"))]
pub fn send_ktls_close_notify(_fd: RawFd) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux kTLS offload requires Linux >= 6.1",
    ))
}

/// Reads one decrypted record and its TLS content type (`TLS_GET_RECORD_TYPE`)
/// from a Linux `kTLS` socket via `recvmsg(MSG_DONTWAIT)`.
///
/// Used when `read(2)` or `IORING_OP_RECV` reports `-EIO` because a
/// non-application-data record (such as a peer `close_notify` alert or a TLS
/// 1.3 post-handshake message) arrived at the head of the receive queue.
#[cfg(target_os = "linux")]
pub fn recv_ktls_control_record(fd: RawFd, buf: &mut [u8]) -> io::Result<(u8, usize)> {
    if fd < 0 || buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid fd or empty buffer for kTLS control record receive",
        ));
    }
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u64; 8];
    // SAFETY: zero-initialized `msghdr` pointing to live `buf` and `cmsg_buf`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;
    // SAFETY: `fd` is validated non-negative and `msg` buffers outlive `recvmsg`.
    let got = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut record_type = TLS_RECORD_TYPE_APPLICATION_DATA;
    // SAFETY: `recvmsg` updated `msg.msg_controllen` within `cmsg_buf` bounds;
    // standard `CMSG_FIRSTHDR` / `CMSG_NXTHDR` traversal reads at most 1 byte
    // once `cmsg_len >= CMSG_LEN(1)` is verified.
    unsafe {
        let min_len = libc::CMSG_LEN(1) as usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_TLS
                && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
                && ((*cmsg).cmsg_len as usize) >= min_len
            {
                record_type = *libc::CMSG_DATA(cmsg);
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((record_type, got as usize))
}

/// Reads one decrypted record and its TLS content type from a Linux `kTLS`
/// socket (unsupported on non-Linux platforms).
#[cfg(not(target_os = "linux"))]
pub fn recv_ktls_control_record(_fd: RawFd, _buf: &mut [u8]) -> io::Result<(u8, usize)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux kTLS offload requires Linux >= 6.1",
    ))
}

/// Returns `true` when `err` is the `-EIO` completion Linux `kTLS` returns on a
/// plain `read(2)` / `IORING_OP_RECV` to indicate that a non-application-data
/// TLS record (`close_notify` alert or post-handshake control record) sits at
/// the head of the socket receive queue.
pub fn is_ktls_control_record_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(libc::EIO)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = err;
        false
    }
}

/// Installs Linux kernel TLS (`kTLS`) AES-256-GCM offload for both transmit
/// (`TLS_TX`) and receive (`TLS_RX`) directions on an established TCP socket
/// `fd`.
///
/// Performs:
/// 1. `setsockopt(fd, SOL_TCP, TCP_ULP, "tls\0", 4)`
/// 2. `setsockopt(fd, SOL_TLS, TLS_TX, &tx_crypto_info, 56)`
/// 3. `setsockopt(fd, SOL_TLS, TLS_RX, &rx_crypto_info, 56)`
///
/// The temporary UAPI crypto structs are wrapped in [`Wiped`] so secret bytes
/// on the stack are overwritten with zeros before returning.
///
/// # Error handling
///
/// `TCP_ULP` cannot be detached once attached, and `TLS_TX` may already be
/// active if `TLS_RX` fails. On any `Err`, callers **must close and discard the
/// socket** and must never fall back to user-space TLS record encryption on
/// that fd.
///
/// Returns [`io::ErrorKind::Unsupported`] on non-Linux platforms.
pub fn install_ktls_aes256_gcm(
    fd: RawFd,
    tx_keys: &KtlsAes256GcmKeys,
    rx_keys: &KtlsAes256GcmKeys,
) -> io::Result<()> {
    install_ktls(
        fd,
        &KtlsTrafficKeys::Aes256Gcm(tx_keys.clone()),
        &KtlsTrafficKeys::Aes256Gcm(rx_keys.clone()),
    )
}

/// Configuration for [`TlsBufferSlab`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TlsSlabConfig {
    /// Initial byte capacity allocated for each slab buffer.
    pub buf_capacity: usize,
    /// Maximum number of idle buffers retained in the slab's free list.
    pub max_pooled: usize,
    /// Maximum capacity a returned buffer may retain before shrinking back to
    /// `buf_capacity`.
    pub max_retained_capacity: usize,
}

impl TlsSlabConfig {
    /// Creates a new slab configuration with `buf_capacity` bytes per buffer
    /// and at most `max_pooled` idle buffers retained.
    pub const fn new(buf_capacity: usize, max_pooled: usize) -> TlsSlabConfig {
        let cap = if buf_capacity == 0 { 1 } else { buf_capacity };
        let max_ret = if cap > DEFAULT_TLS_SLAB_MAX_RETAINED_CAP {
            cap
        } else {
            DEFAULT_TLS_SLAB_MAX_RETAINED_CAP
        };
        TlsSlabConfig {
            buf_capacity: cap,
            max_pooled,
            max_retained_capacity: max_ret,
        }
    }
}

impl Default for TlsSlabConfig {
    fn default() -> TlsSlabConfig {
        TlsSlabConfig {
            buf_capacity: DEFAULT_TLS_SLAB_BUF_CAP,
            max_pooled: DEFAULT_TLS_SLAB_MAX_POOLED,
            max_retained_capacity: DEFAULT_TLS_SLAB_MAX_RETAINED_CAP,
        }
    }
}

/// Snapshot of [`TlsBufferSlab`] occupancy and buffer reuse counters.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsBufferSlabStats {
    /// Heap buffer bytes retained per idle connection (always `0`).
    pub idle_conn_bytes: usize,
    /// Total slab buffers currently allocated (`checked_out + pooled`).
    pub active_slabs: usize,
    /// Buffers currently checked out via live [`TlsBufGuard`] handles.
    pub checked_out: usize,
    /// Idle buffers currently held in the slab's free list.
    pub pooled: usize,
    /// Checkouts satisfied by reusing a pooled buffer with zero allocation.
    pub reuses: u64,
    /// Checkouts that allocated a new buffer because the free list was empty.
    pub misses: u64,
    /// Returned buffers freed immediately because the free list was full.
    pub drops_overflow: u64,
}

struct TlsSlabInner {
    config: TlsSlabConfig,
    free: Vec<Vec<u8>>,
    checked_out: usize,
    reuses: u64,
    misses: u64,
    drops_overflow: u64,
}

impl TlsSlabInner {
    fn new(config: TlsSlabConfig) -> TlsSlabInner {
        TlsSlabInner {
            free: Vec::with_capacity(config.max_pooled),
            config,
            checked_out: 0,
            reuses: 0,
            misses: 0,
            drops_overflow: 0,
        }
    }
}

/// Safe, cross-platform slab pool of reusable TLS record buffers for
/// [`TlsDataPath::SlabPooledFallback`].
///
/// Connections check out a [`TlsBufGuard`] only while encrypting or decrypting
/// an active TLS record and drop the guard immediately afterward, leaving idle
/// connections with **zero** retained TLS record buffer capacity
/// ([`Self::idle_conn_bytes`] == `0`).
#[derive(Clone)]
pub struct TlsBufferSlab {
    inner: Arc<Mutex<TlsSlabInner>>,
}

impl TlsBufferSlab {
    /// Creates a new TLS record buffer slab with the given [`TlsSlabConfig`].
    pub fn new(config: TlsSlabConfig) -> TlsBufferSlab {
        TlsBufferSlab {
            inner: Arc::new(Mutex::new(TlsSlabInner::new(config))),
        }
    }

    /// Bytes of TLS record buffer capacity retained per idle connection
    /// (always `0`).
    pub const fn idle_conn_bytes(&self) -> usize {
        0
    }

    /// Returns this slab's configuration.
    pub fn config(&self) -> TlsSlabConfig {
        self.lock().config
    }

    /// Checks out a cleared TLS record buffer from the slab, reusing a pooled
    /// buffer when available or allocating one of [`TlsSlabConfig::buf_capacity`]
    /// bytes on a miss.
    ///
    /// Dropping the returned [`TlsBufGuard`] immediately clears and returns the
    /// buffer to the slab.
    pub fn checkout(&self) -> TlsBufGuard {
        let buf = {
            let mut inner = self.lock();
            inner.checked_out += 1;
            if let Some(mut existing) = inner.free.pop() {
                inner.reuses += 1;
                existing.clear();
                existing
            } else {
                inner.misses += 1;
                Vec::with_capacity(inner.config.buf_capacity)
            }
        };
        TlsBufGuard {
            inner: Arc::clone(&self.inner),
            buf: Some(buf),
        }
    }

    /// Releases every currently pooled idle buffer back to the global
    /// allocator so an idle edge thread retains zero slab bytes.
    pub fn drain_idle(&self) {
        let mut inner = self.lock();
        inner.free.clear();
    }

    /// Returns a consistent snapshot of slab buffer counts and reuse metrics.
    pub fn stats(&self) -> TlsBufferSlabStats {
        let inner = self.lock();
        let pooled = inner.free.len();
        TlsBufferSlabStats {
            idle_conn_bytes: 0,
            active_slabs: inner.checked_out + pooled,
            checked_out: inner.checked_out,
            pooled,
            reuses: inner.reuses,
            misses: inner.misses,
            drops_overflow: inner.drops_overflow,
        }
    }

    fn lock(&self) -> MutexGuard<'_, TlsSlabInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for TlsBufferSlab {
    fn default() -> TlsBufferSlab {
        TlsBufferSlab::new(TlsSlabConfig::default())
    }
}

impl fmt::Debug for TlsBufferSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsBufferSlab")
            .field("stats", &self.stats())
            .finish()
    }
}

/// RAII handle holding one TLS record buffer checked out from a
/// [`TlsBufferSlab`].
///
/// Dropping the guard clears the buffer and returns it to the slab (or frees
/// it if the slab's pool is full), leaving idle connections with 0 bytes of
/// buffer memory.
pub struct TlsBufGuard {
    inner: Arc<Mutex<TlsSlabInner>>,
    buf: Option<Vec<u8>>,
}

impl TlsBufGuard {
    /// Returns the populated bytes in the buffer.
    pub fn as_slice(&self) -> &[u8] {
        self.buf.as_deref().expect("TlsBufGuard buffer present")
    }

    /// Returns a mutable view of the populated bytes in the buffer.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().expect("TlsBufGuard buffer present")
    }

    /// Returns a mutable reference to the underlying `Vec<u8>`.
    pub fn buf_mut(&mut self) -> &mut Vec<u8> {
        self.buf.as_mut().expect("TlsBufGuard buffer present")
    }
}

impl Deref for TlsBufGuard {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        self.buf.as_ref().expect("TlsBufGuard buffer present")
    }
}

impl DerefMut for TlsBufGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf.as_mut().expect("TlsBufGuard buffer present")
    }
}

impl Drop for TlsBufGuard {
    fn drop(&mut self) {
        let Some(mut buf) = self.buf.take() else {
            return;
        };
        buf.clear();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.checked_out = inner.checked_out.saturating_sub(1);
        if buf.capacity() > inner.config.max_retained_capacity {
            buf.shrink_to(inner.config.buf_capacity);
        }
        if inner.free.len() < inner.config.max_pooled {
            inner.free.push(buf);
        } else {
            inner.drops_overflow += 1;
        }
    }
}

impl fmt::Debug for TlsBufGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsBufGuard")
            .field("len", &self.as_slice().len())
            .field("capacity", &self.buf.as_ref().map_or(0, Vec::capacity))
            .finish()
    }
}

thread_local! {
    static THREAD_TLS_SLAB: TlsBufferSlab = TlsBufferSlab::default();
}

/// Checks out a TLS record buffer from the calling edge thread's thread-local
/// [`TlsBufferSlab`].
pub fn checkout_thread_tls_buf() -> TlsBufGuard {
    THREAD_TLS_SLAB.with(TlsBufferSlab::checkout)
}

/// Returns usage statistics for the calling edge thread's thread-local
/// [`TlsBufferSlab`].
pub fn thread_tls_slab_stats() -> TlsBufferSlabStats {
    THREAD_TLS_SLAB.with(TlsBufferSlab::stats)
}

/// Drains idle buffers retained in the calling edge thread's thread-local
/// [`TlsBufferSlab`].
pub fn drain_thread_tls_slab() {
    THREAD_TLS_SLAB.with(TlsBufferSlab::drain_idle);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_kernel_version_parses_standard_and_distro_releases() {
        assert_eq!(parse_linux_kernel_version("6.1.0"), Some((6, 1)));
        assert_eq!(parse_linux_kernel_version("6.1.119-0-lts"), Some((6, 1)));
        assert_eq!(parse_linux_kernel_version("6.12.1-arch1-1"), Some((6, 12)));
        assert_eq!(parse_linux_kernel_version("6.0.19"), Some((6, 0)));
        assert_eq!(
            parse_linux_kernel_version("5.15.0-101-generic"),
            Some((5, 15))
        );
        assert_eq!(parse_linux_kernel_version("7.0-rc1"), Some((7, 0)));
        assert_eq!(parse_linux_kernel_version(""), None);
        assert_eq!(parse_linux_kernel_version("6"), None);
        assert_eq!(parse_linux_kernel_version("abc.1.0"), None);
        assert_eq!(parse_linux_kernel_version("6.foo"), None);
    }

    #[test]
    fn proc_modules_has_tls_matches_exact_module_name_only() {
        let loaded =
            "xt_tls 16384 0 - Live 0x0\ntls 122880 0 - Live 0x0\nipv6 500000 1 - Live 0x0\n";
        assert!(proc_modules_has_tls(loaded));

        let absent = "xt_tls 16384 0 - Live 0x0\nktls_extra 16384 0 - Live 0x0\n";
        assert!(!proc_modules_has_tls(absent));
        assert!(!proc_modules_has_tls(""));
    }

    #[test]
    fn decide_ktls_probe_selects_ktls_only_on_linux_6_1_plus_with_ulp_ok() {
        let ok_mod = decide_ktls_probe(Some((6, 1)), true, true);
        assert_eq!(ok_mod.data_path, TlsDataPath::KernelTls);
        assert!(ok_mod.is_ktls_available());

        // Built-in CONFIG_TLS=y has no /proc/modules row but ULP probe passes.
        let ok_builtin = decide_ktls_probe(Some((6, 12)), false, true);
        assert_eq!(ok_builtin.data_path, TlsDataPath::KernelTls);
        assert!(ok_builtin.is_ktls_available());

        // Kernel 6.0 and 5.15 always fall back.
        assert_eq!(
            decide_ktls_probe(Some((6, 0)), true, true).data_path,
            TlsDataPath::SlabPooledFallback
        );
        assert_eq!(
            decide_ktls_probe(Some((5, 15)), true, true).data_path,
            TlsDataPath::SlabPooledFallback
        );

        // Container without tls or blocked TCP_ULP falls back cleanly.
        assert_eq!(
            decide_ktls_probe(Some((6, 8)), false, false).data_path,
            TlsDataPath::SlabPooledFallback
        );
        assert_eq!(
            decide_ktls_probe(Some((6, 8)), true, false).data_path,
            TlsDataPath::SlabPooledFallback
        );
        assert_eq!(
            decide_ktls_probe(None, false, true).data_path,
            TlsDataPath::SlabPooledFallback
        );
    }

    #[test]
    fn probe_ktls_support_runs_cleanly_on_current_platform() {
        let probe = probe_ktls_support();
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(probe.data_path, TlsDataPath::SlabPooledFallback);
            assert!(!probe.is_ktls_available());
            assert_eq!(probe.kernel_version, None);
            assert!(!probe.ulp_probe_ok);
        }
        #[cfg(target_os = "linux")]
        {
            if probe.is_ktls_available() {
                assert!(probe.kernel_version >= Some(MIN_KTLS_KERNEL_VERSION));
                assert!(probe.ulp_probe_ok);
            } else {
                assert_eq!(probe.data_path, TlsDataPath::SlabPooledFallback);
            }
        }
    }

    #[test]
    fn ktls_keys_layout_and_redacted_debug() {
        let keys =
            KtlsAes256GcmKeys::tls13([0xAB; 32], [0x11; 8], [0x22; 4], [0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(keys.version(), KtlsVersion::Tls13);
        assert_eq!(keys.rec_seq(), [0, 0, 0, 0, 0, 0, 0, 7]);
        let uapi = keys.to_uapi();
        assert_eq!(uapi.info.version, TLS_1_3_VERSION);
        assert_eq!(uapi.info.cipher_type, TLS_CIPHER_AES_GCM_256);
        assert_eq!(uapi.key, [0xAB; 32]);
        assert_eq!(uapi.iv, [0x11; 8]);
        assert_eq!(uapi.salt, [0x22; 4]);
        assert_eq!(uapi.rec_seq, [0, 0, 0, 0, 0, 0, 0, 7]);

        let dbg = format!("{keys:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("171")); // 0xAB must never appear in Debug
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_install_ktls_returns_unsupported() {
        let keys = KtlsAes256GcmKeys::tls13([1; 32], [2; 8], [3; 4], [0; 8]);
        let err = install_ktls_aes256_gcm(0, &keys, &keys).expect_err("non-linux unsupported");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn install_ktls_with_injects_rx_failure_after_ulp_and_tx() {
        let tx =
            KtlsTrafficKeys::Aes256Gcm(KtlsAes256GcmKeys::tls13([1; 32], [2; 8], [3; 4], [0; 8]));
        let rx =
            KtlsTrafficKeys::Aes256Gcm(KtlsAes256GcmKeys::tls13([4; 32], [5; 8], [6; 4], [0; 8]));
        let steps = std::cell::RefCell::new(Vec::new());
        let err = install_ktls_with(
            42,
            &tx,
            &rx,
            |fd| {
                assert_eq!(fd, 42);
                steps.borrow_mut().push("ulp");
                Ok(())
            },
            |fd, dir, _| {
                assert_eq!(fd, 42);
                if dir == TLS_TX {
                    steps.borrow_mut().push("tx");
                    Ok(())
                } else {
                    assert_eq!(dir, TLS_RX);
                    steps.borrow_mut().push("rx");
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "injected rx failure",
                    ))
                }
            },
        )
        .expect_err("injected RX failure must return Err");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(*steps.borrow(), vec!["ulp", "tx", "rx"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_simulated_rx_failure_leaves_tcp_ulp_attached() {
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::io::AsRawFd as _;

        if !probe_ktls_support().is_ktls_available() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (_server, _) = listener.accept().expect("accept loopback");
        let fd = client.as_raw_fd();

        let tx = KtlsTrafficKeys::Aes256Gcm(KtlsAes256GcmKeys::tls13(
            [0x11; 32], [0x22; 8], [0x33; 4], [0; 8],
        ));
        let rx = KtlsTrafficKeys::Aes256Gcm(KtlsAes256GcmKeys::tls13(
            [0x44; 32], [0x55; 8], [0x66; 4], [0; 8],
        ));
        let err = install_ktls_with(fd, &tx, &rx, attach_tcp_ulp_tls, |fd, dir, keys| {
            if dir == TLS_TX {
                set_ktls_direction(fd, TLS_TX, keys)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "simulated rx failure",
                ))
            }
        })
        .expect_err("simulated RX failure must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Re-attaching TCP_ULP="tls" fails with EEXIST because the kernel never
        // detaches TCP_ULP once attached.
        let reattach = attach_tcp_ulp_tls(fd).expect_err("TCP_ULP must remain attached");
        assert_eq!(reattach.raw_os_error(), Some(libc::EEXIST));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_install_ktls_aes256_gcm_loopback_roundtrip_when_supported() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::io::AsRawFd as _;

        let probe = probe_ktls_support();
        let c2s = KtlsAes256GcmKeys::tls13([0x11; 32], [0x22; 8], [0x33; 4], [0; 8]);
        let s2c = KtlsAes256GcmKeys::tls13([0x44; 32], [0x55; 8], [0x66; 4], [0; 8]);

        assert_eq!(
            install_ktls_aes256_gcm(-1, &c2s, &s2c).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        if !probe.is_ktls_available() {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut client = TcpStream::connect(addr).expect("connect loopback");
        let (mut server, _) = listener.accept().expect("accept loopback");

        install_ktls_aes256_gcm(client.as_raw_fd(), &c2s, &s2c).expect("install client kTLS");
        install_ktls_aes256_gcm(server.as_raw_fd(), &s2c, &c2s).expect("install server kTLS");

        let msg = b"zero-rs kernel TLS 1.3 AES-256-GCM loopback payload";
        client.write_all(msg).expect("kTLS client write");
        let mut got = vec![0u8; msg.len()];
        server.read_exact(&mut got).expect("kTLS server read");
        assert_eq!(got, msg);

        let reply = b"kTLS bidirectional echo";
        server.write_all(reply).expect("kTLS server write");
        let mut got_reply = vec![0u8; reply.len()];
        client.read_exact(&mut got_reply).expect("kTLS client read");
        assert_eq!(got_reply, reply);

        // Verify close_notify alert send + control record receive across kTLS.
        send_ktls_close_notify(client.as_raw_fd()).expect("send kTLS close_notify");
        server.set_nonblocking(true).unwrap();
        let mut ctrl = [0u8; 16];
        let (rtype, rlen) =
            recv_ktls_control_record(server.as_raw_fd(), &mut ctrl).expect("recv close_notify");
        assert_eq!(rtype, TLS_RECORD_TYPE_ALERT);
        assert_eq!(&ctrl[..rlen], &[1, 0]);

        // Also verify AES-128-GCM and ChaCha20-Poly1305 kTLS installation & roundtrip.
        for (tx, rx) in [
            (
                KtlsTrafficKeys::Aes128Gcm(KtlsAes128GcmKeys::tls13(
                    [0x71; 16], [0x72; 8], [0x73; 4], [0; 8],
                )),
                KtlsTrafficKeys::Aes128Gcm(KtlsAes128GcmKeys::tls13(
                    [0x81; 16], [0x82; 8], [0x83; 4], [0; 8],
                )),
            ),
            (
                KtlsTrafficKeys::ChaCha20Poly1305(KtlsChaCha20Poly1305Keys::tls13(
                    [0x91; 32], [0x92; 12], [0; 8],
                )),
                KtlsTrafficKeys::ChaCha20Poly1305(KtlsChaCha20Poly1305Keys::tls13(
                    [0xA1; 32], [0xA2; 12], [0; 8],
                )),
            ),
        ] {
            let mut c = TcpStream::connect(addr).expect("connect suite");
            let (mut s, _) = listener.accept().expect("accept suite");
            install_ktls(c.as_raw_fd(), &tx, &rx).expect("install client suite");
            install_ktls(s.as_raw_fd(), &rx, &tx).expect("install server suite");
            c.write_all(b"suite-ok").expect("write suite");
            let mut out = [0u8; 8];
            s.read_exact(&mut out).expect("read suite");
            assert_eq!(&out, b"suite-ok");
        }
    }

    #[test]
    fn tls_buffer_slab_reuses_buffers_and_holds_zero_bytes_per_idle_connection() {
        let slab = TlsBufferSlab::new(TlsSlabConfig::new(16 * 1024, 2));
        assert_eq!(slab.idle_conn_bytes(), 0);
        assert_eq!(slab.stats().active_slabs, 0);

        {
            let mut guard = slab.checkout();
            assert_eq!(slab.stats().checked_out, 1);
            assert_eq!(slab.stats().misses, 1);
            assert_eq!(slab.stats().reuses, 0);
            guard.extend_from_slice(&[0xCC; 4096]);
            assert_eq!(guard.len(), 4096);
        }

        // Guard dropped: idle connection holds 0 bytes and 1 buffer is pooled.
        let st = slab.stats();
        assert_eq!(st.idle_conn_bytes, 0);
        assert_eq!(st.checked_out, 0);
        assert_eq!(st.pooled, 1);
        assert_eq!(st.active_slabs, 1);

        // 100 sequential checkouts reuse the single pooled buffer without misses.
        for _ in 0..100 {
            let mut g = slab.checkout();
            assert!(g.is_empty(), "checked-out slab buffer must be cleared");
            g.extend_from_slice(b"tls-record");
        }
        let st = slab.stats();
        assert_eq!(st.misses, 1);
        assert_eq!(st.reuses, 100);
        assert_eq!(st.active_slabs, 1);
        assert_eq!(st.checked_out, 0);
        assert_eq!(st.idle_conn_bytes, 0);

        // Overflow beyond `max_pooled == 2` discards excess buffers cleanly.
        let g1 = slab.checkout();
        let g2 = slab.checkout();
        let g3 = slab.checkout();
        let g4 = slab.checkout();
        assert_eq!(slab.stats().active_slabs, 4);
        assert_eq!(slab.stats().checked_out, 4);
        drop((g1, g2, g3, g4));
        let st = slab.stats();
        assert_eq!(st.checked_out, 0);
        assert_eq!(st.pooled, 2);
        assert_eq!(st.active_slabs, 2);
        assert_eq!(st.drops_overflow, 2);

        // Draining idle buffers drops slab retention to 0.
        slab.drain_idle();
        let st = slab.stats();
        assert_eq!(st.active_slabs, 0);
        assert_eq!(st.pooled, 0);
    }

    #[test]
    fn thread_local_tls_slab_checkout_and_drain() {
        drain_thread_tls_slab();
        {
            let mut buf = checkout_thread_tls_buf();
            buf.extend_from_slice(b"record");
            assert_eq!(buf.as_slice(), b"record");
            assert_eq!(thread_tls_slab_stats().checked_out, 1);
        }
        let st = thread_tls_slab_stats();
        assert_eq!(st.idle_conn_bytes, 0);
        assert_eq!(st.checked_out, 0);
        assert!(st.pooled >= 1);
        drain_thread_tls_slab();
        assert_eq!(thread_tls_slab_stats().pooled, 0);
    }
}
