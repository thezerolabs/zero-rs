//! NVMe pass-through command encoding and Linux `io_uring` `IORING_OP_URING_CMD`
//! backend over generic namespace character devices (`/dev/ngXnY`).
//!
//! # Whole-namespace ownership
//!
//! Pass-through commands read and write raw logical blocks directly on the
//! target namespace without a file system. The namespace must be dedicated
//! exclusively to the block store.
//!
//! # Layout and portability
//!
//! All command structures, Linux UAPI ioctl numbers, Identify response parsers,
//! NVMe status decoders, and command encoders compile on every target in pure
//! safe Rust. The `io_uring` submission path and character-device discovery run
//! on Linux (`kernel >= 5.19` for `IORING_OP_URING_CMD`, `IORING_SETUP_SQE128`,
//! `IORING_SETUP_CQE32`, and `NVME_URING_CMD_IO`). Every `unsafe` block in the
//! pass-through stack is confined to this module so `zero-rs-store` keeps
//! `#![forbid(unsafe_code)]`.

use std::fmt;
use std::io;
use std::mem::{align_of, offset_of, size_of};
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;

/// Size of `struct nvme_uring_cmd` in Linux `<linux/nvme_ioctl.h>`, in bytes.
///
/// Note that `io_uring` big SQEs (`IORING_SETUP_SQE128`) provide an 80-byte
/// inline `sqe.cmd` area ([`URING_CMD_SQE_BYTES`]); `struct nvme_uring_cmd`
/// occupies the first 72 bytes (`0..72`), and bytes `72..80` are zero padding.
pub const NVME_URING_CMD_BYTES: usize = 72;

/// Inline command buffer size in a 128-byte `io_uring` SQE (`UringCmd80`).
pub const URING_CMD_SQE_BYTES: usize = 80;

/// Size in bytes of NVMe Identify data structures (Controller and Namespace).
pub const NVME_IDENTIFY_BYTES: usize = 4096;

/// Minimum valid NVMe LBA data size in bytes (`2^9 = 512`).
pub const NVME_MIN_BLOCK_BYTES: u32 = 512;

/// Maximum NVMe LBA data size supported by the block store (`2^16 = 65,536`).
pub const NVME_MAX_BLOCK_BYTES: u32 = 65_536;

/// Maximum number of logical blocks encoded by a single NVMe Read or Write
/// command (`NLB` in `CDW12[15:0]` is 0-based, so `0..=65535` encodes
/// `1..=65536` blocks).
pub const NVME_MAX_BLOCKS_PER_CMD: u32 = 65_536;

/// Default conservative transfer cap (128 KiB) used if Identify Controller
/// `MDTS` cannot be queried at open time.
pub const DEFAULT_MAX_TRANSFER_BYTES: u32 = 128 * 1024;

/// Default number of SQ entries in a synchronous pass-through `io_uring` ring.
pub const DEFAULT_RING_ENTRIES: u32 = 8;

/// Maximum number of SQ entries accepted in [`NvmeOptions::ring_entries`].
pub const MAX_RING_ENTRIES: u32 = 4096;

/// NVM Command Set opcode: Flush (`0x00`).
pub const NVME_CMD_FLUSH: u8 = 0x00;

/// NVM Command Set opcode: Write (`0x01`).
pub const NVME_CMD_WRITE: u8 = 0x01;

/// NVM Command Set opcode: Read (`0x02`).
pub const NVME_CMD_READ: u8 = 0x02;

/// NVMe Admin Command opcode: Identify (`0x06`).
pub const NVME_ADMIN_IDENTIFY: u8 = 0x06;

/// Identify `CNS` value for Identify Namespace (`0x00`).
pub const NVME_IDENTIFY_CNS_NS: u32 = 0x00;

/// Identify `CNS` value for Identify Controller (`0x01`).
pub const NVME_IDENTIFY_CNS_CTRL: u32 = 0x01;

/// Force Unit Access (`FUA`) bit in `CDW12` (bit 30, `0x4000_0000`).
pub const NVME_RW_FUA: u32 = 1 << 30;

/// Linux ioctl type byte for NVMe devices (`'N' = 0x4e`).
pub const NVME_IOCTL_MAGIC: u8 = b'N';

// Linux `asm-generic/ioctl.h` encoding constants (x86_64, aarch64, riscv64,
// x86, arm, s390x, loongarch64).
const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// Encodes a Linux `asm-generic/ioctl.h` ioctl request number.
pub const fn linux_ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    debug_assert!(dir <= 3);
    debug_assert!(size < (1usize << IOC_SIZEBITS));
    (dir << IOC_DIRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | (nr as u32)
}

/// Encodes a Linux `_IO(ty, nr)` request number (no payload).
pub const fn linux_io(ty: u8, nr: u8) -> u32 {
    linux_ioc(IOC_NONE, ty, nr, 0)
}

/// Encodes a Linux `_IOWR(ty, nr, size)` request number (read/write payload).
pub const fn linux_iowr(ty: u8, nr: u8, size: usize) -> u32 {
    linux_ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

/// `_IO('N', 0x40)` — query the namespace identifier (`NSID`) of an NVMe file.
pub const NVME_IOCTL_ID: u32 = linux_io(NVME_IOCTL_MAGIC, 0x40);

/// `_IOWR('N', 0x41, struct nvme_admin_cmd)` — synchronous admin pass-through ioctl.
pub const NVME_IOCTL_ADMIN_CMD: u32 = linux_iowr(NVME_IOCTL_MAGIC, 0x41, size_of::<NvmeAdminCmd>());

/// `_IOWR('N', 0x80, struct nvme_uring_cmd)` — asynchronous NVMe I/O `uring_cmd`.
///
/// Equals `0xc048_4e80` because `sizeof(struct nvme_uring_cmd) == 72` (`0x48`)
/// on Linux `asm-generic/ioctl.h` architectures.
pub const NVME_URING_CMD_IO: u32 = linux_iowr(NVME_IOCTL_MAGIC, 0x80, size_of::<NvmeUringCmd>());

/// `_IOWR('N', 0x81, struct nvme_uring_cmd)` — vectored NVMe I/O `uring_cmd`.
pub const NVME_URING_CMD_IO_VEC: u32 =
    linux_iowr(NVME_IOCTL_MAGIC, 0x81, size_of::<NvmeUringCmd>());

/// `_IOWR('N', 0x82, struct nvme_uring_cmd)` — asynchronous NVMe admin `uring_cmd`.
pub const NVME_URING_CMD_ADMIN: u32 = linux_iowr(NVME_IOCTL_MAGIC, 0x82, size_of::<NvmeUringCmd>());

/// `_IOWR('N', 0x83, struct nvme_uring_cmd)` — vectored NVMe admin `uring_cmd`.
pub const NVME_URING_CMD_ADMIN_VEC: u32 =
    linux_iowr(NVME_IOCTL_MAGIC, 0x83, size_of::<NvmeUringCmd>());

/// Exact mirror of Linux UAPI `struct nvme_uring_cmd` (`<linux/nvme_ioctl.h>`).
///
/// Occupies 72 bytes (`align == 8`). Call [`NvmeUringCmd::to_sqe_cmd_bytes`] to
/// serialize it into the 80-byte inline command area of a 128-byte `io_uring`
/// SQE (`IORING_OP_URING_CMD`) with 8 trailing zero bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct NvmeUringCmd {
    /// NVMe command opcode (`CDW0[7:0]`).
    pub opcode: u8,
    /// Command flags (`CDW0[15:8]`).
    pub flags: u8,
    /// Reserved (`0`).
    pub rsvd1: u16,
    /// Namespace identifier (`CDW1`).
    pub nsid: u32,
    /// Command dword 2.
    pub cdw2: u32,
    /// Command dword 3.
    pub cdw3: u32,
    /// User-space pointer to metadata buffer, or `0`.
    pub metadata: u64,
    /// User-space pointer to data buffer (or iovec array for `_VEC`), or `0`.
    pub addr: u64,
    /// Metadata buffer byte length.
    pub metadata_len: u32,
    /// Data buffer byte length.
    pub data_len: u32,
    /// Command dword 10 (low 32 bits of starting LBA for Read/Write).
    pub cdw10: u32,
    /// Command dword 11 (high 32 bits of starting LBA for Read/Write).
    pub cdw11: u32,
    /// Command dword 12 (0-based `NLB` in bits `15:0`, `FUA` in bit `30`).
    pub cdw12: u32,
    /// Command dword 13.
    pub cdw13: u32,
    /// Command dword 14.
    pub cdw14: u32,
    /// Command dword 15.
    pub cdw15: u32,
    /// Per-command timeout in milliseconds (`0` uses driver default).
    pub timeout_ms: u32,
    /// Reserved (`0`).
    pub rsvd2: u32,
}

/// Exact mirror of Linux UAPI `struct nvme_passthru_cmd` / `nvme_admin_cmd`
/// (`<linux/nvme_ioctl.h>`), used for synchronous Identify queries at open time.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct NvmeAdminCmd {
    /// NVMe admin opcode.
    pub opcode: u8,
    /// Command flags.
    pub flags: u8,
    /// Reserved (`0`).
    pub rsvd1: u16,
    /// Namespace identifier (or `0` for controller-scoped commands).
    pub nsid: u32,
    /// Command dword 2.
    pub cdw2: u32,
    /// Command dword 3.
    pub cdw3: u32,
    /// Metadata pointer (`0` when unused).
    pub metadata: u64,
    /// Data buffer pointer.
    pub addr: u64,
    /// Metadata byte length.
    pub metadata_len: u32,
    /// Data buffer byte length.
    pub data_len: u32,
    /// Command dword 10.
    pub cdw10: u32,
    /// Command dword 11.
    pub cdw11: u32,
    /// Command dword 12.
    pub cdw12: u32,
    /// Command dword 13.
    pub cdw13: u32,
    /// Command dword 14.
    pub cdw14: u32,
    /// Command dword 15.
    pub cdw15: u32,
    /// Timeout in milliseconds (`0` uses driver default).
    pub timeout_ms: u32,
    /// Command-specific 32-bit result written back by the kernel.
    pub result: u32,
}

// Compile-time layout assertions matching Linux `<linux/nvme_ioctl.h>`.
const _: () = {
    assert!(size_of::<NvmeUringCmd>() == NVME_URING_CMD_BYTES);
    assert!(size_of::<NvmeUringCmd>() <= URING_CMD_SQE_BYTES);
    assert!(align_of::<NvmeUringCmd>() == align_of::<u64>());
    assert!(offset_of!(NvmeUringCmd, opcode) == 0);
    assert!(offset_of!(NvmeUringCmd, flags) == 1);
    assert!(offset_of!(NvmeUringCmd, rsvd1) == 2);
    assert!(offset_of!(NvmeUringCmd, nsid) == 4);
    assert!(offset_of!(NvmeUringCmd, cdw2) == 8);
    assert!(offset_of!(NvmeUringCmd, cdw3) == 12);
    assert!(offset_of!(NvmeUringCmd, metadata) == 16);
    assert!(offset_of!(NvmeUringCmd, addr) == 24);
    assert!(offset_of!(NvmeUringCmd, metadata_len) == 32);
    assert!(offset_of!(NvmeUringCmd, data_len) == 36);
    assert!(offset_of!(NvmeUringCmd, cdw10) == 40);
    assert!(offset_of!(NvmeUringCmd, cdw11) == 44);
    assert!(offset_of!(NvmeUringCmd, cdw12) == 48);
    assert!(offset_of!(NvmeUringCmd, cdw13) == 52);
    assert!(offset_of!(NvmeUringCmd, cdw14) == 56);
    assert!(offset_of!(NvmeUringCmd, cdw15) == 60);
    assert!(offset_of!(NvmeUringCmd, timeout_ms) == 64);
    assert!(offset_of!(NvmeUringCmd, rsvd2) == 68);

    assert!(size_of::<NvmeAdminCmd>() == 72);
    assert!(align_of::<NvmeAdminCmd>() == align_of::<u64>());
    assert!(offset_of!(NvmeAdminCmd, result) == 68);

    assert!(NVME_IOCTL_ID == 0x0000_4e40);
    assert!(NVME_IOCTL_ADMIN_CMD == 0xc048_4e41);
    assert!(NVME_URING_CMD_IO == 0xc048_4e80);
    assert!(NVME_URING_CMD_IO_VEC == 0xc048_4e81);
    assert!(NVME_URING_CMD_ADMIN == 0xc048_4e82);
    assert!(NVME_URING_CMD_ADMIN_VEC == 0xc048_4e83);
};

impl NvmeUringCmd {
    /// Serializes this 72-byte command in host byte order into the 80-byte
    /// inline command buffer of `io_uring`'s `UringCmd80` SQE, zero-padding
    /// trailing bytes `72..80` with no `unsafe` code.
    pub const fn to_sqe_cmd_bytes(&self) -> [u8; URING_CMD_SQE_BYTES] {
        let mut out = [0u8; URING_CMD_SQE_BYTES];
        out[0] = self.opcode;
        out[1] = self.flags;
        let rsvd1 = self.rsvd1.to_ne_bytes();
        out[2] = rsvd1[0];
        out[3] = rsvd1[1];
        put_u32_ne(&mut out, 4, self.nsid);
        put_u32_ne(&mut out, 8, self.cdw2);
        put_u32_ne(&mut out, 12, self.cdw3);
        put_u64_ne(&mut out, 16, self.metadata);
        put_u64_ne(&mut out, 24, self.addr);
        put_u32_ne(&mut out, 32, self.metadata_len);
        put_u32_ne(&mut out, 36, self.data_len);
        put_u32_ne(&mut out, 40, self.cdw10);
        put_u32_ne(&mut out, 44, self.cdw11);
        put_u32_ne(&mut out, 48, self.cdw12);
        put_u32_ne(&mut out, 52, self.cdw13);
        put_u32_ne(&mut out, 56, self.cdw14);
        put_u32_ne(&mut out, 60, self.cdw15);
        put_u32_ne(&mut out, 64, self.timeout_ms);
        put_u32_ne(&mut out, 68, self.rsvd2);
        out
    }

    /// Reconstructs the 64-bit starting LBA (`SLBA`) from `cdw10` and `cdw11`.
    pub const fn slba(&self) -> u64 {
        (self.cdw10 as u64) | ((self.cdw11 as u64) << 32)
    }

    /// Returns the 1-based logical block count encoded in `cdw12[15:0]`
    /// (`(cdw12 & 0xffff) + 1`, in `1..=65_536`).
    pub const fn block_count(&self) -> u32 {
        (self.cdw12 & 0xffff) + 1
    }

    /// Returns `true` when the Force Unit Access (`FUA`) bit (`cdw12` bit 30) is set.
    pub const fn is_fua(&self) -> bool {
        (self.cdw12 & NVME_RW_FUA) != 0
    }
}

const fn put_u32_ne(dst: &mut [u8; URING_CMD_SQE_BYTES], at: usize, val: u32) {
    let b = val.to_ne_bytes();
    dst[at] = b[0];
    dst[at + 1] = b[1];
    dst[at + 2] = b[2];
    dst[at + 3] = b[3];
}

const fn put_u64_ne(dst: &mut [u8; URING_CMD_SQE_BYTES], at: usize, val: u64) {
    let b = val.to_ne_bytes();
    dst[at] = b[0];
    dst[at + 1] = b[1];
    dst[at + 2] = b[2];
    dst[at + 3] = b[3];
    dst[at + 4] = b[4];
    dst[at + 5] = b[5];
    dst[at + 6] = b[6];
    dst[at + 7] = b[7];
}

/// Validates that `nsid` identifies a single NVMe namespace (`1..=0xffff_fffe`).
fn check_nsid(nsid: u32) -> io::Result<()> {
    if nsid == 0 || nsid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid NVMe namespace id {nsid:#x} (must be 1..=0xffff_fffe)"),
        ));
    }
    Ok(())
}

struct RwParams {
    opcode: u8,
    nsid: u32,
    slba: u64,
    blocks: u32,
    block_bytes: u32,
    addr: u64,
    fua: bool,
    timeout_ms: u32,
}

/// Validates and encodes `cdw10`, `cdw11`, `cdw12`, and `data_len` for an NVMe
/// Read or Write command.
fn encode_rw(p: RwParams) -> io::Result<NvmeUringCmd> {
    check_nsid(p.nsid)?;
    if !p.block_bytes.is_power_of_two()
        || !(NVME_MIN_BLOCK_BYTES..=NVME_MAX_BLOCK_BYTES).contains(&p.block_bytes)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid NVMe block size {} (expected power of two in {NVME_MIN_BLOCK_BYTES}..={NVME_MAX_BLOCK_BYTES})",
                p.block_bytes
            ),
        ));
    }
    if p.blocks == 0 || p.blocks > NVME_MAX_BLOCKS_PER_CMD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "NVMe command block count {} out of range 1..={NVME_MAX_BLOCKS_PER_CMD}",
                p.blocks
            ),
        ));
    }
    p.slba.checked_add(u64::from(p.blocks)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "NVMe LBA range overflows u64 (slba={}, blocks={})",
                p.slba, p.blocks
            ),
        )
    })?;
    let total_bytes = u64::from(p.blocks)
        .checked_mul(u64::from(p.block_bytes))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "NVMe transfer byte count overflows u64",
            )
        })?;
    let data_len = u32::try_from(total_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("NVMe transfer byte length {total_bytes} exceeds u32::MAX"),
        )
    })?;
    let nlb = p.blocks - 1;
    let cdw12 = nlb | if p.fua { NVME_RW_FUA } else { 0 };
    Ok(NvmeUringCmd {
        opcode: p.opcode,
        flags: 0,
        rsvd1: 0,
        nsid: p.nsid,
        cdw2: 0,
        cdw3: 0,
        metadata: 0,
        addr: p.addr,
        metadata_len: 0,
        data_len,
        cdw10: p.slba as u32,
        cdw11: (p.slba >> 32) as u32,
        cdw12,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
        timeout_ms: p.timeout_ms,
        rsvd2: 0,
    })
}

/// Encodes an NVMe Write command (`opcode = 0x01`) with Force Unit Access
/// (`FUA`, bit 30 of `cdw12`) enabled.
///
/// Rejects invalid `nsid`, invalid `block_bytes`, `blocks == 0`,
/// `blocks > 65_536`, LBA overflow, or `data_len > u32::MAX`.
pub fn encode_write_fua(
    nsid: u32,
    slba: u64,
    blocks: u32,
    block_bytes: u32,
    addr: u64,
    timeout_ms: u32,
) -> io::Result<NvmeUringCmd> {
    encode_rw(RwParams {
        opcode: NVME_CMD_WRITE,
        nsid,
        slba,
        blocks,
        block_bytes,
        addr,
        fua: true,
        timeout_ms,
    })
}

/// Encodes an NVMe Read command (`opcode = 0x02`) without `FUA`.
pub fn encode_read(
    nsid: u32,
    slba: u64,
    blocks: u32,
    block_bytes: u32,
    addr: u64,
    timeout_ms: u32,
) -> io::Result<NvmeUringCmd> {
    encode_rw(RwParams {
        opcode: NVME_CMD_READ,
        nsid,
        slba,
        blocks,
        block_bytes,
        addr,
        fua: false,
        timeout_ms,
    })
}

/// Encodes an NVMe Read command (`opcode = 0x02`) with configurable `FUA`.
pub fn encode_read_with_fua(
    nsid: u32,
    slba: u64,
    blocks: u32,
    block_bytes: u32,
    addr: u64,
    fua: bool,
    timeout_ms: u32,
) -> io::Result<NvmeUringCmd> {
    encode_rw(RwParams {
        opcode: NVME_CMD_READ,
        nsid,
        slba,
        blocks,
        block_bytes,
        addr,
        fua,
        timeout_ms,
    })
}

/// Encodes an NVMe Flush command (`opcode = 0x00`) targeting `nsid`.
pub fn encode_flush(nsid: u32, timeout_ms: u32) -> io::Result<NvmeUringCmd> {
    check_nsid(nsid)?;
    Ok(NvmeUringCmd {
        opcode: NVME_CMD_FLUSH,
        nsid,
        timeout_ms,
        ..NvmeUringCmd::default()
    })
}

/// Encodes an NVMe Admin Identify Namespace command (`opcode = 0x06`, `CNS = 0x00`)
/// into an [`NvmeUringCmd`] referencing a 4096-byte buffer at `addr`.
pub fn encode_identify_namespace(
    nsid: u32,
    addr: u64,
    timeout_ms: u32,
) -> io::Result<NvmeUringCmd> {
    check_nsid(nsid)?;
    Ok(NvmeUringCmd {
        opcode: NVME_ADMIN_IDENTIFY,
        nsid,
        addr,
        data_len: NVME_IDENTIFY_BYTES as u32,
        cdw10: NVME_IDENTIFY_CNS_NS,
        timeout_ms,
        ..NvmeUringCmd::default()
    })
}

/// Encodes an NVMe Admin Identify Controller command (`opcode = 0x06`, `CNS = 0x01`)
/// into an [`NvmeUringCmd`] referencing a 4096-byte buffer at `addr`.
pub fn encode_identify_controller(addr: u64, timeout_ms: u32) -> NvmeUringCmd {
    NvmeUringCmd {
        opcode: NVME_ADMIN_IDENTIFY,
        nsid: 0,
        addr,
        data_len: NVME_IDENTIFY_BYTES as u32,
        cdw10: NVME_IDENTIFY_CNS_CTRL,
        timeout_ms,
        ..NvmeUringCmd::default()
    }
}

/// Decoded NVMe completion queue status field as returned in positive `cqe.res`
/// (15-bit status field with the CQE phase bit already shifted out by Linux).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeStatus(u32);

impl NvmeStatus {
    /// Wraps a raw non-negative status value returned by Linux NVMe pass-through.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Raw status integer.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns `true` only when the entire status word is zero (`SCT == 0`, `SC == 0`).
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }

    /// Status Code (`SC`, bits `7:0`).
    pub const fn sc(self) -> u8 {
        (self.0 & 0xff) as u8
    }

    /// Status Code Type (`SCT`, bits `10:8`).
    pub const fn sct(self) -> u8 {
        ((self.0 >> 8) & 0x07) as u8
    }

    /// Command Retry Delay index (`CRD`, bits `12:11`).
    pub const fn crd(self) -> u8 {
        ((self.0 >> 11) & 0x03) as u8
    }

    /// `MORE` bit (bit `13`): additional error log information exists.
    pub const fn more(self) -> bool {
        (self.0 & (1 << 13)) != 0
    }

    /// Do Not Retry (`DNR`, bit `14`).
    pub const fn dnr(self) -> bool {
        (self.0 & (1 << 14)) != 0
    }

    /// Human-readable label for the Status Code Type (`SCT`).
    pub const fn sct_name(self) -> &'static str {
        match self.sct() {
            0x0 => "generic",
            0x1 => "command-specific",
            0x2 => "media-and-data-integrity",
            0x3 => "path-related",
            0x7 => "vendor-specific",
            _ => "reserved",
        }
    }

    /// Converts a non-zero NVMe status into an [`io::Error`].
    pub fn to_io_error(self) -> io::Error {
        io::Error::other(self.to_string())
    }
}

impl fmt::Display for NvmeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NVMe status {:#06x} (sct={:#x} {}, sc={:#04x}, crd={}, more={}, dnr={})",
            self.0,
            self.sct(),
            self.sct_name(),
            self.sc(),
            self.crd(),
            self.more(),
            self.dnr(),
        )
    }
}

/// Outcome error returned by [`decode_cqe_result`].
#[derive(Debug)]
pub enum NvmeError {
    /// Kernel returned a negative `-errno` in `cqe.res`.
    Os(io::Error),
    /// NVMe controller returned a non-zero completion status in `cqe.res`.
    Status(NvmeStatus),
}

impl NvmeError {
    /// Converts this error into an [`io::Error`].
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Os(err) => err,
            Self::Status(status) => status.to_io_error(),
        }
    }
}

impl fmt::Display for NvmeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os(err) => write!(f, "NVMe OS error: {err}"),
            Self::Status(status) => status.fmt(f),
        }
    }
}

impl std::error::Error for NvmeError {}

/// Interprets a 32-byte `io_uring` CQE `(res, big_cqe)` produced for an
/// `NVME_URING_CMD_IO` or `NVME_URING_CMD_ADMIN` submission.
///
/// * `res == 0` -> `Ok(big_cqe[0])` (64-bit NVMe CQE DW0/DW1 result).
/// * `res < 0` -> `Err(NvmeError::Os(...))` (safely handles `i32::MIN`).
/// * `res > 0` -> `Err(NvmeError::Status(NvmeStatus::from_raw(res as u32)))`.
pub fn decode_cqe_result(res: i32, big_cqe: [u64; 2]) -> Result<u64, NvmeError> {
    if res == 0 {
        return Ok(big_cqe[0]);
    }
    if res < 0 {
        let Some(errno) = res.checked_neg() else {
            return Err(NvmeError::Os(io::Error::other(
                "NVMe completion returned invalid i32::MIN error code",
            )));
        };
        return Err(NvmeError::Os(io::Error::from_raw_os_error(errno)));
    }
    Err(NvmeError::Status(NvmeStatus::from_raw(res as u32)))
}

/// Geometry parsed from an NVMe Identify Namespace (`CNS = 0x00`) payload.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeNamespaceIdentity {
    /// Total namespace size in logical blocks (`NSZE`, bytes `0..8`).
    pub nsze: u64,
    /// Namespace capacity in logical blocks (`NCAP`, bytes `8..16`).
    pub ncap: u64,
    /// Namespace utilization in logical blocks (`NUSE`, bytes `16..24`).
    pub nuse: u64,
    /// Formatted logical block data size in bytes (`1 << LBADS`).
    pub block_bytes: u32,
    /// Formatted metadata size in bytes per LBA (`MS`).
    pub metadata_bytes: u16,
    /// `true` if metadata is transferred as extended data LBA (`FLBAS` bit 4).
    pub extended_lba: bool,
    /// End-to-end protection information type (`DPS` bits `2:0`, `0` = disabled,
    /// `1..=3` = Type 1/2/3 protection information).
    pub protection_type: u8,
    /// Active LBA format index selected by `FLBAS`.
    pub active_lbaf: u8,
    /// Number of supported LBA formats (`NLBAF + 1`, in `1..=64`).
    pub num_lbafs: u8,
}

impl NvmeNamespaceIdentity {
    /// Checks that the namespace is formatted for plain data blocks with no
    /// per-LBA metadata, extended LBA transfer, or end-to-end protection
    /// information (`DPS` bits `2:0`).
    pub fn check_plain_data(&self) -> io::Result<()> {
        if self.metadata_bytes != 0 || self.extended_lba || self.protection_type != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "unsupported NVMe namespace LBA format (ms={}, extended={}, pi_type={})",
                    self.metadata_bytes, self.extended_lba, self.protection_type
                ),
            ));
        }
        Ok(())
    }
}

/// Parses a 4096-byte NVMe Identify Namespace (`CNS = 0x00`) buffer per NVMe
/// 1.4 and 2.0 (supporting up to 64 LBA formats when `NLBAF > 15`).
pub fn parse_identify_namespace(buf: &[u8]) -> io::Result<NvmeNamespaceIdentity> {
    if buf.len() < NVME_IDENTIFY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Identify Namespace buffer too short: {} bytes (need {NVME_IDENTIFY_BYTES})",
                buf.len()
            ),
        ));
    }
    let nsze = le_u64(buf, 0);
    let ncap = le_u64(buf, 8);
    let nuse = le_u64(buf, 16);
    let nlbaf = buf[25];
    if nlbaf >= 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Identify Namespace NLBAF {nlbaf} exceeds NVMe 2.0 maximum 63"),
        ));
    }
    let flbas = buf[26];
    if (flbas & 0x80) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Identify Namespace FLBAS {flbas:#04x} has reserved bit 7 set"),
        ));
    }
    let active_lbaf = ((flbas & 0x60) >> 1) | (flbas & 0x0f);
    if active_lbaf > nlbaf {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Identify Namespace FLBAS index {active_lbaf} exceeds NLBAF {nlbaf}"),
        ));
    }
    let extended_lba = (flbas & 0x10) != 0;
    let protection_type = buf[29] & 0x07;
    if protection_type > 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Identify Namespace DPS protection type {protection_type} is reserved"),
        ));
    }
    let lbaf_off = 128 + usize::from(active_lbaf) * 4;
    let metadata_bytes = u16::from_le_bytes([buf[lbaf_off], buf[lbaf_off + 1]]);
    let lbads = buf[lbaf_off + 2];
    if !(9..=16).contains(&lbads) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Identify Namespace LBADS {lbads} unsupported (expected 9..=16 for 512..=65536 B)"
            ),
        ));
    }
    let block_bytes = 1u32 << u32::from(lbads);
    Ok(NvmeNamespaceIdentity {
        nsze,
        ncap,
        nuse,
        block_bytes,
        metadata_bytes,
        extended_lba,
        protection_type,
        active_lbaf,
        num_lbafs: nlbaf + 1,
    })
}

/// Parses `MDTS` (byte 77) from a 4096-byte NVMe Identify Controller (`CNS = 0x01`)
/// buffer using `CAP.MPSMIN = 0` (4096 bytes, `2^12`).
///
/// Using the minimum NVMe page size (4096 bytes) gives a lower bound on the
/// controller's hardware `MDTS` limit, not the full host limit: Linux also
/// caps single pass-through commands by the queue's `max_hw_sectors_kb` and
/// `max_segments * page_size`, so [`NvmeNamespace::open`] clamps the effective
/// transfer cap against sysfs queue limits via `clamp_transfer_bytes`.
///
/// Returns `Ok(None)` when `MDTS == 0` (no controller-reported transfer limit),
/// or `Ok(Some(max_bytes))` capped at `1u32 << 30` (1 GiB) when `mdts >= 18`.
pub fn parse_identify_controller_mdts(buf: &[u8]) -> io::Result<Option<u32>> {
    if buf.len() < NVME_IDENTIFY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Identify Controller buffer too short: {} bytes (need {NVME_IDENTIFY_BYTES})",
                buf.len()
            ),
        ));
    }
    let mdts = buf[77];
    if mdts == 0 {
        return Ok(None);
    }
    // 4096 << 18 == 1 GiB; cap shifts above 18 cleanly without overflow.
    let shift = u32::from(mdts).min(18);
    Ok(Some(4096u32 << shift))
}

fn le_u64(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        buf[at],
        buf[at + 1],
        buf[at + 2],
        buf[at + 3],
        buf[at + 4],
        buf[at + 5],
        buf[at + 6],
        buf[at + 7],
    ])
}

/// Verified geometry of an open NVMe namespace.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeGeometry {
    /// NVMe namespace identifier (`1..=0xffff_fffe`).
    pub nsid: u32,
    /// Native logical block size in bytes (power of two in `512..=65_536`).
    pub block_bytes: u32,
    /// Usable namespace size in native logical blocks (`min(NSZE, NCAP)`, `>= 1`).
    pub total_blocks: u64,
    /// Maximum single-command data transfer size in bytes (from controller
    /// `MDTS` or conservative [`DEFAULT_MAX_TRANSFER_BYTES`]).
    pub max_transfer_bytes: u32,
}

impl NvmeGeometry {
    /// Validates geometry bounds using checked arithmetic.
    pub fn validate(&self) -> io::Result<()> {
        check_nsid(self.nsid)?;
        if !self.block_bytes.is_power_of_two()
            || !(NVME_MIN_BLOCK_BYTES..=NVME_MAX_BLOCK_BYTES).contains(&self.block_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported NVMe block_bytes {}", self.block_bytes),
            ));
        }
        if self.total_blocks == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NVMe namespace has zero logical blocks",
            ));
        }
        self.total_blocks
            .checked_mul(u64::from(self.block_bytes))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NVMe namespace byte size overflows u64",
                )
            })?;
        if self.max_transfer_bytes < self.block_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "NVMe max_transfer_bytes ({}) is smaller than block_bytes ({})",
                    self.max_transfer_bytes, self.block_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Maximum logical blocks permitted in a single NVMe Read/Write command,
    /// bounded by both `MDTS` (`max_transfer_bytes`) and `NLB` (`65_536`).
    pub const fn max_blocks_per_cmd(&self) -> u32 {
        if self.block_bytes == 0 {
            return 0;
        }
        let by_mdts = self.max_transfer_bytes / self.block_bytes;
        if by_mdts < NVME_MAX_BLOCKS_PER_CMD {
            by_mdts
        } else {
            NVME_MAX_BLOCKS_PER_CMD
        }
    }
}

/// Configuration for opening an [`NvmeNamespace`] pass-through handle.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NvmeOptions {
    /// Number of submission queue entries (`1..=4096`, power of two).
    pub ring_entries: u32,
    /// Enable `IORING_SETUP_IOPOLL` on the ring (requires kernel `nvme.poll_queues`).
    pub iopoll: bool,
    /// Per-command timeout in milliseconds (`0` uses the kernel driver default).
    pub timeout_ms: u32,
}

impl Default for NvmeOptions {
    fn default() -> Self {
        Self {
            ring_entries: DEFAULT_RING_ENTRIES,
            iopoll: false,
            timeout_ms: 0,
        }
    }
}

impl NvmeOptions {
    /// Checks that ring options are valid before invoking `io_uring_setup`.
    pub fn validate(&self) -> io::Result<()> {
        if !self.ring_entries.is_power_of_two()
            || !(1..=MAX_RING_ENTRIES).contains(&self.ring_entries)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "NVMe ring_entries ({}) must be a power of two in 1..={MAX_RING_ENTRIES}",
                    self.ring_entries
                ),
            ));
        }
        Ok(())
    }
}

/// Parses a Linux NVMe generic namespace character-device basename of the form
/// `ng<controller>n<namespace>` (e.g. `"ng0n1"` -> `Some((0, 1))`).
///
/// Rejects block devices (`nvme0n1`), controller nodes (`ng0`), partitions
/// (`ng0n1p1`), zero namespace ids (`ng0n0`), leading zeros (`ng00n1`, `ng0n01`),
/// signs, and integer overflows.
pub fn parse_nvme_generic_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("ng")?;
    let (ctrl_str, ns_str) = rest.split_once('n')?;
    let ctrl = parse_strict_u32(ctrl_str)?;
    let ns = parse_strict_u32(ns_str)?;
    (ns >= 1).then_some((ctrl, ns))
}

fn parse_strict_u32(digits: &str) -> Option<u32> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

/// Scans `/dev` on Linux for NVMe generic namespace character devices
/// (`/dev/ngXnY`), sorted by `(controller, namespace)`.
///
/// Returns an empty vector when no NVMe generic character devices are present
/// (for example on virtual disks or non-Linux platforms).
pub fn discover_nvme_generic() -> io::Result<Vec<PathBuf>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;

        let mut found: Vec<((u32, u32), PathBuf)> = Vec::new();
        for entry in std::fs::read_dir("/dev")? {
            let Ok(entry) = entry else {
                continue;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(key) = parse_nvme_generic_name(name_str) else {
                continue;
            };
            let path = entry.path();
            if let Ok(meta) = std::fs::metadata(&path)
                && meta.file_type().is_char_device()
            {
                found.push((key, path));
            }
        }
        found.sort_unstable_by_key(|(key, _)| *key);
        Ok(found.into_iter().map(|(_, path)| path).collect())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

/// Clamps an NVMe single-command transfer size against controller `MDTS` (or
/// [`DEFAULT_MAX_TRANSFER_BYTES`] when `mdts_bytes` is `None`) and optional
/// Linux queue limits (`max_hw_sectors_kb * 1024` and
/// `max_segments * page_bytes`), rounded down to a multiple of `block_bytes`
/// and at least `block_bytes`.
#[doc(hidden)]
pub fn clamp_transfer_bytes(
    mdts_bytes: Option<u32>,
    block_bytes: u32,
    max_hw_sectors_kb: Option<u64>,
    max_segments: Option<u64>,
    page_bytes: usize,
) -> u32 {
    let mut limit = u64::from(mdts_bytes.unwrap_or(DEFAULT_MAX_TRANSFER_BYTES));
    if let Some(kb) = max_hw_sectors_kb.filter(|&v| v > 0) {
        limit = limit.min(kb.saturating_mul(1024));
    }
    if let Some(segs) = max_segments.filter(|&v| v > 0)
        && page_bytes > 0
    {
        limit = limit.min(segs.saturating_mul(page_bytes as u64));
    }
    let clamped = limit.min(u64::from(u32::MAX)) as u32;
    if block_bytes == 0 {
        return clamped;
    }
    let aligned = (clamped / block_bytes) * block_bytes;
    aligned.max(block_bytes)
}

#[cfg(any(target_os = "linux", test))]
fn parse_sysfs_u64(path: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let val = text.trim().parse::<u64>().ok()?;
    (val > 0).then_some(val)
}

#[cfg(any(target_os = "linux", test))]
fn read_queue_limits_from_dir(queue_dir: &Path) -> (Option<u64>, Option<u64>) {
    (
        parse_sysfs_u64(&queue_dir.join("max_hw_sectors_kb")),
        parse_sysfs_u64(&queue_dir.join("max_segments")),
    )
}

#[cfg(any(target_os = "linux", test))]
fn merge_queue_limits(
    queue_dir: &Path,
    max_hw_sectors_kb: &mut Option<u64>,
    max_segments: &mut Option<u64>,
) {
    let (kb, segs) = read_queue_limits_from_dir(queue_dir);
    if max_hw_sectors_kb.is_none() {
        *max_hw_sectors_kb = kb;
    }
    if max_segments.is_none() {
        *max_segments = segs;
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_sysfs_queue_limits_under(
    sys_root: &Path,
    is_char_dev: bool,
    major: u32,
    minor: u32,
) -> (Option<u64>, Option<u64>) {
    let mut max_hw_sectors_kb = None;
    let mut max_segments = None;

    if !is_char_dev {
        let block_dir = sys_root.join("dev/block").join(format!("{major}:{minor}"));
        merge_queue_limits(
            &block_dir.join("queue"),
            &mut max_hw_sectors_kb,
            &mut max_segments,
        );
        if max_hw_sectors_kb.is_none() || max_segments.is_none() {
            merge_queue_limits(
                &block_dir.join("../queue"),
                &mut max_hw_sectors_kb,
                &mut max_segments,
            );
        }
        return (max_hw_sectors_kb, max_segments);
    }

    let char_dir = sys_root.join("dev/char").join(format!("{major}:{minor}"));
    merge_queue_limits(
        &char_dir.join("queue"),
        &mut max_hw_sectors_kb,
        &mut max_segments,
    );
    if max_hw_sectors_kb.is_none() || max_segments.is_none() {
        merge_queue_limits(
            &char_dir.join("../queue"),
            &mut max_hw_sectors_kb,
            &mut max_segments,
        );
    }
    let dev_dir = char_dir.join("device");
    if max_hw_sectors_kb.is_none() || max_segments.is_none() {
        merge_queue_limits(
            &dev_dir.join("queue"),
            &mut max_hw_sectors_kb,
            &mut max_segments,
        );
    }
    if (max_hw_sectors_kb.is_none() || max_segments.is_none())
        && let Some(target) = std::fs::read_link(&char_dir).ok()
        && let Some(name) = target.file_name().and_then(|n| n.to_str())
        && let Some((ctrl, ns)) = parse_nvme_generic_name(name)
    {
        merge_queue_limits(
            &dev_dir.join(format!("nvme{ctrl}n{ns}")).join("queue"),
            &mut max_hw_sectors_kb,
            &mut max_segments,
        );
    }
    if (max_hw_sectors_kb.is_none() || max_segments.is_none())
        && let Ok(entries) = std::fs::read_dir(&dev_dir)
    {
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let s = name.to_str()?;
                let rest = s.strip_prefix("nvme")?;
                let (ctrl, ns) = rest.split_once('n')?;
                (parse_strict_u32(ctrl).is_some() && parse_strict_u32(ns).is_some())
                    .then(|| e.path().join("queue"))
            })
            .collect();
        names.sort();
        for qdir in names {
            merge_queue_limits(&qdir, &mut max_hw_sectors_kb, &mut max_segments);
            if max_hw_sectors_kb.is_some() && max_segments.is_some() {
                break;
            }
        }
    }
    (max_hw_sectors_kb, max_segments)
}

#[cfg(target_os = "linux")]
fn read_sysfs_queue_limits(file: &std::fs::File) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let Ok(meta) = file.metadata() else {
        return (None, None);
    };
    let rdev = meta.rdev();
    let major = libc::major(rdev) as u32;
    let minor = libc::minor(rdev) as u32;
    let is_char_dev = meta.file_type().is_char_device();
    read_sysfs_queue_limits_under(Path::new("/sys"), is_char_dev, major, minor)
}

#[cfg(target_os = "linux")]
mod linux {
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )))]
    compile_error!("NVMe ioctl bit layout uses Linux asm-generic/ioctl.h constants");

    use std::alloc::{self, Layout};
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileTypeExt;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::Mutex;

    use io_uring::{IoUring, cqueue, opcode, squeue, types};

    use super::{
        NVME_ADMIN_IDENTIFY, NVME_IDENTIFY_BYTES, NVME_IDENTIFY_CNS_CTRL, NVME_IDENTIFY_CNS_NS,
        NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ID, NVME_URING_CMD_IO, NvmeAdminCmd, NvmeError,
        NvmeGeometry, NvmeOptions, NvmeStatus, NvmeUringCmd, clamp_transfer_bytes,
        decode_cqe_result, encode_flush, encode_read, encode_write_fua,
        parse_identify_controller_mdts, parse_identify_namespace, read_sysfs_queue_limits,
    };

    /// Maximum cached DMA staging buffer size kept between synchronous commands.
    const MAX_RETAINED_DMA_BYTES: usize = 4 << 20;

    /// Upper bound on `EINTR` retries for read-only Identify ioctls at open time.
    const MAX_ADMIN_EINTR: u32 = 16;

    /// Upper bound on transient `EAGAIN`/`EBUSY` yields while waiting for an
    /// already-submitted synchronous CQE.
    const MAX_TRANSIENT_WAITS: u32 = 1024;

    /// Fallibly allocated, page/block-aligned heap buffer for NVMe DMA transfers.
    struct DmaBuf {
        ptr: NonNull<u8>,
        layout: Layout,
    }

    // SAFETY: `DmaBuf` has sole ownership of its heap allocation (no shared
    // references alias it while owned), so moving it across threads is sound.
    unsafe impl Send for DmaBuf {}

    impl DmaBuf {
        fn try_new_zeroed(len: usize, align: usize) -> io::Result<Self> {
            if len == 0 || !align.is_power_of_two() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid DMA buffer layout (len={len}, align={align})"),
                ));
            }
            let size = len.checked_next_multiple_of(align).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "DMA buffer length overflows")
            })?;
            let layout = Layout::from_size_align(size, align).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid DMA allocation layout")
            })?;
            // SAFETY: `size >= align >= 1`, so `layout` has non-zero size.
            let raw = unsafe { alloc::alloc_zeroed(layout) };
            let Some(ptr) = NonNull::new(raw) else {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("cannot allocate {size}-byte aligned NVMe DMA buffer"),
                ));
            };
            Ok(Self { ptr, layout })
        }

        fn capacity(&self) -> usize {
            self.layout.size()
        }

        fn align(&self) -> usize {
            self.layout.align()
        }

        fn addr_u64(&self) -> u64 {
            self.ptr.as_ptr().addr() as u64
        }

        fn as_slice(&self, len: usize) -> &[u8] {
            assert!(
                len <= self.layout.size(),
                "DMA slice length {len} exceeds allocation {}",
                self.layout.size()
            );
            // SAFETY: The allocation contains `self.layout.size()` initialized
            // bytes (zero-allocated and only mutated through `&mut self` or
            // completed kernel DMA before borrowing), and `len <= self.layout.size()`
            // is asserted above. Caller guarantees no in-flight kernel DMA targets
            // this buffer while borrowed.
            unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), len) }
        }

        fn as_mut_slice(&mut self, len: usize) -> &mut [u8] {
            assert!(
                len <= self.layout.size(),
                "DMA slice length {len} exceeds allocation {}",
                self.layout.size()
            );
            // SAFETY: Same as `as_slice`, plus `&mut self` ensures exclusive access.
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), len) }
        }
    }

    impl Drop for DmaBuf {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` was returned by `alloc::alloc_zeroed(self.layout)`
            // and is freed exactly once here when no kernel DMA is in flight.
            unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) };
        }
    }

    /// Live ring, namespace descriptor, and reusable DMA scratch buffer.
    ///
    /// Field order ensures `ring` is dropped before `file` and `scratch` on clean
    /// teardown.
    struct LiveRing {
        ring: IoUring<squeue::Entry128, cqueue::Entry32>,
        file: fs::File,
        scratch: Option<DmaBuf>,
        next_tag: u64,
    }

    /// Panic-unwind and fatal-drain guard that leaks any DMA buffer, descriptor,
    /// and ring while a `UringCmd80` submission remains un-reaped in the kernel.
    struct InFlightGuard {
        live: Option<LiveRing>,
        buf: Option<DmaBuf>,
        in_flight: bool,
    }

    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            if self.in_flight {
                if let Some(buf) = self.buf.take() {
                    std::mem::forget(buf);
                }
                if let Some(live) = self.live.take() {
                    std::mem::forget(live.file);
                    std::mem::forget(live.ring);
                    drop(live.scratch);
                }
            }
        }
    }

    fn take_or_alloc_dma(live: &mut LiveRing, len: usize, align: usize) -> io::Result<DmaBuf> {
        if let Some(existing) = live.scratch.take() {
            if existing.capacity() >= len && existing.align() >= align {
                return Ok(existing);
            }
            drop(existing);
        }
        DmaBuf::try_new_zeroed(len, align)
    }

    fn admin_identify_ioctl(file: &fs::File, nsid: u32, cns: u32) -> io::Result<DmaBuf> {
        let align = crate::page_size().max(NVME_IDENTIFY_BYTES);
        let buf = DmaBuf::try_new_zeroed(NVME_IDENTIFY_BYTES, align)?;
        let mut cmd = NvmeAdminCmd {
            opcode: NVME_ADMIN_IDENTIFY,
            nsid,
            addr: buf.addr_u64(),
            data_len: NVME_IDENTIFY_BYTES as u32,
            cdw10: cns,
            ..NvmeAdminCmd::default()
        };
        for _ in 0..MAX_ADMIN_EINTR {
            // SAFETY: `file` is an open NVMe generic character device fd, `cmd`
            // is a valid `#[repr(C)]` `struct nvme_admin_cmd` matching
            // `<linux/nvme_ioctl.h>`, `cmd.addr` points to `buf` (4096 bytes of
            // page-aligned writable memory kept alive for the entire synchronous
            // ioctl), and `NVME_IOCTL_ADMIN_CMD` is strictly read-only Identify.
            let rc = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    NVME_IOCTL_ADMIN_CMD as libc::Ioctl,
                    &mut cmd as *mut NvmeAdminCmd,
                )
            };
            if rc == -1 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected negative NVMe admin ioctl return {rc}"),
                ));
            }
            if rc > 0 {
                return Err(NvmeStatus::from_raw(rc as u32).to_io_error());
            }
            return Ok(buf);
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "NVMe Identify ioctl interrupted too many times",
        ))
    }

    fn query_nsid(file: &fs::File) -> io::Result<u32> {
        // SAFETY: `NVME_IOCTL_ID` is `_IO('N', 0x40)` taking no extra pointer
        // argument, called on an open character device fd.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), NVME_IOCTL_ID as libc::Ioctl) };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
        let nsid = rc as u32;
        super::check_nsid(nsid)?;
        Ok(nsid)
    }

    /// Synchronous Linux NVMe pass-through namespace handle over
    /// `io_uring` `IORING_OP_URING_CMD` (`/dev/ngXnY`).
    pub struct NvmeNamespace {
        geometry: NvmeGeometry,
        dma_align: usize,
        timeout_ms: u32,
        writable: bool,
        inner: Mutex<Option<LiveRing>>,
    }

    impl NvmeNamespace {
        /// Opens an NVMe generic namespace character device (`/dev/ngXnY`) for
        /// read/write pass-through I/O and probes its `NSID`, LBA size, block
        /// count, and controller `MDTS`.
        ///
        /// Rejects non-character devices (such as regular files or `/dev/nvme*`
        /// block devices) and namespaces formatted with non-zero LBA metadata.
        pub fn open(path: impl AsRef<Path>, options: NvmeOptions) -> io::Result<Self> {
            Self::open_mode(path.as_ref(), options, true)
        }

        /// Opens an NVMe generic namespace character device read-only for
        /// non-destructive inspection and read probing.
        pub fn open_readonly(path: impl AsRef<Path>, options: NvmeOptions) -> io::Result<Self> {
            Self::open_mode(path.as_ref(), options, false)
        }

        fn open_mode(path: &Path, options: NvmeOptions, writable: bool) -> io::Result<Self> {
            options.validate()?;
            let file = OpenOptions::new().read(true).write(writable).open(path)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_char_device() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{} is not an NVMe generic character device (/dev/ngXnY)",
                        path.display()
                    ),
                ));
            }
            let nsid = query_nsid(&file)?;
            let id_ns_buf = admin_identify_ioctl(&file, nsid, NVME_IDENTIFY_CNS_NS)?;
            let id_ns = parse_identify_namespace(id_ns_buf.as_slice(NVME_IDENTIFY_BYTES))?;
            id_ns.check_plain_data().map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("NVMe namespace {}: {err}", path.display()),
                )
            })?;
            let (max_hw_sectors_kb, max_segments) = read_sysfs_queue_limits(&file);
            let mdts_bytes = match admin_identify_ioctl(&file, 0, NVME_IDENTIFY_CNS_CTRL) {
                Ok(ctrl_buf) => {
                    parse_identify_controller_mdts(ctrl_buf.as_slice(NVME_IDENTIFY_BYTES))?
                }
                Err(_) => None,
            };
            let max_transfer_bytes = clamp_transfer_bytes(
                mdts_bytes,
                id_ns.block_bytes,
                max_hw_sectors_kb,
                max_segments,
                crate::page_size(),
            );
            let usable_blocks = id_ns.nsze.min(id_ns.ncap);
            let geometry = NvmeGeometry {
                nsid,
                block_bytes: id_ns.block_bytes,
                total_blocks: usable_blocks,
                max_transfer_bytes,
            };
            geometry.validate()?;

            let mut builder = IoUring::<squeue::Entry128, cqueue::Entry32>::builder();
            builder.dontfork();
            if options.iopoll {
                builder.setup_iopoll();
            }
            let ring = builder.build(options.ring_entries)?;
            let dma_align = crate::page_size().max(id_ns.block_bytes as usize);
            Ok(Self {
                geometry,
                dma_align,
                timeout_ms: options.timeout_ms,
                writable,
                inner: Mutex::new(Some(LiveRing {
                    ring,
                    file,
                    scratch: None,
                    next_tag: 1,
                })),
            })
        }

        /// Returns the verified namespace geometry.
        pub fn geometry(&self) -> NvmeGeometry {
            self.geometry
        }

        /// Returns the configured per-command timeout in milliseconds (`0` = default).
        pub fn timeout_ms(&self) -> u32 {
            self.timeout_ms
        }

        /// Returns `true` if a prior fatal `io_uring` submission/drain error
        /// permanently closed the handle.
        pub fn is_closed(&self) -> bool {
            match self.inner.lock() {
                Ok(guard) => guard.is_none(),
                Err(_) => true,
            }
        }

        /// Reads `buf.len() / geometry().block_bytes` contiguous native logical
        /// blocks starting at `slba` via a single `NVME_URING_CMD_IO` Read.
        pub fn read_blocks(&self, slba: u64, buf: &mut [u8]) -> io::Result<()> {
            let blocks = self.check_single_io(slba, buf.len())?;
            self.exec_io(
                Some(buf.len()),
                |dma_addr| {
                    encode_read(
                        self.geometry.nsid,
                        slba,
                        blocks,
                        self.geometry.block_bytes,
                        dma_addr,
                        self.timeout_ms,
                    )
                },
                |_| {},
                |dma| buf.copy_from_slice(dma.as_slice(buf.len())),
            )
        }

        /// Writes `data.len() / geometry().block_bytes` contiguous native
        /// logical blocks starting at `slba` via a single `NVME_URING_CMD_IO`
        /// Write with `FUA` enabled. Never retries on error; direct callers
        /// must treat any error as leaving the addressed blocks in an unknown
        /// state and stop without retrying or issuing a compensating flush.
        pub fn write_blocks_fua(&mut self, slba: u64, data: &[u8]) -> io::Result<()> {
            if !self.writable {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "NVMe namespace handle was opened read-only",
                ));
            }
            let blocks = self.check_single_io(slba, data.len())?;
            self.exec_io(
                Some(data.len()),
                |dma_addr| {
                    encode_write_fua(
                        self.geometry.nsid,
                        slba,
                        blocks,
                        self.geometry.block_bytes,
                        dma_addr,
                        self.timeout_ms,
                    )
                },
                |dma| dma.as_mut_slice(data.len()).copy_from_slice(data),
                |_| {},
            )
        }

        /// Issues a synchronous `NVME_URING_CMD_IO` Flush command targeting
        /// this namespace. Never retries on error.
        pub fn flush(&mut self) -> io::Result<()> {
            if !self.writable {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "NVMe namespace handle was opened read-only",
                ));
            }
            self.exec_io(
                None,
                |_| encode_flush(self.geometry.nsid, self.timeout_ms),
                |_| {},
                |_| {},
            )
        }

        fn check_single_io(&self, slba: u64, byte_len: usize) -> io::Result<u32> {
            let blk = self.geometry.block_bytes as usize;
            if byte_len == 0 || !byte_len.is_multiple_of(blk) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("NVMe I/O length {byte_len} is not a positive multiple of {blk}"),
                ));
            }
            let max_bytes = self.geometry.max_transfer_bytes as usize;
            if byte_len > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("NVMe I/O length {byte_len} exceeds single-command limit {max_bytes}"),
                ));
            }
            let blocks = u32::try_from(byte_len / blk).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NVMe block count overflows u32",
                )
            })?;
            if blocks > self.geometry.max_blocks_per_cmd() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "NVMe block count {blocks} exceeds max_blocks_per_cmd {}",
                        self.geometry.max_blocks_per_cmd()
                    ),
                ));
            }
            let end = slba.checked_add(u64::from(blocks)).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "NVMe LBA range overflows u64")
            })?;
            if end > self.geometry.total_blocks {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "NVMe LBA range {slba}..{end} exceeds namespace blocks {}",
                        self.geometry.total_blocks
                    ),
                ));
            }
            Ok(blocks)
        }

        fn exec_io(
            &self,
            dma_len: Option<usize>,
            build_cmd: impl FnOnce(u64) -> io::Result<NvmeUringCmd>,
            fill_dma: impl FnOnce(&mut DmaBuf),
            read_dma: impl FnOnce(&DmaBuf),
        ) -> io::Result<()> {
            let mut slot = self
                .inner
                .lock()
                .map_err(|_| io::Error::other("NVMe namespace ring lock poisoned"))?;
            let Some(mut live) = slot.take() else {
                return Err(io::Error::other(
                    "NVMe namespace ring closed after a prior fatal submission error",
                ));
            };
            let mut buf = match dma_len {
                Some(len) => match take_or_alloc_dma(&mut live, len, self.dma_align) {
                    Ok(b) => Some(b),
                    Err(err) => {
                        *slot = Some(live);
                        return Err(err);
                    }
                },
                None => None,
            };
            let dma_addr = buf.as_ref().map_or(0, DmaBuf::addr_u64);
            let cmd = match build_cmd(dma_addr) {
                Ok(c) => c,
                Err(err) => {
                    if let Some(b) = buf
                        && b.capacity() <= MAX_RETAINED_DMA_BYTES
                    {
                        live.scratch = Some(b);
                    }
                    *slot = Some(live);
                    return Err(err);
                }
            };
            if let Some(ref mut b) = buf {
                fill_dma(b);
            }
            let tag = live.next_tag;
            live.next_tag = live.next_tag.wrapping_add(1).max(1);
            let sqe = opcode::UringCmd80::new(types::Fd(live.file.as_raw_fd()), NVME_URING_CMD_IO)
                .cmd(cmd.to_sqe_cmd_bytes())
                .build()
                .user_data(tag);

            let mut guard = InFlightGuard {
                live: Some(live),
                buf,
                in_flight: false,
            };
            let Some(live_ref) = guard.live.as_mut() else {
                return Err(io::Error::other("NVMe ring missing from guard"));
            };
            let push_ok = {
                let mut sq = live_ref.ring.submission();
                // SAFETY: `sqe` carries a valid 72-byte `NvmeUringCmd` inside
                // `UringCmd80`'s 80-byte inline command area targeting the live
                // character-device fd `live_ref.file`. When `dma_len` is `Some(n)`,
                // `cmd.addr` points to `guard.buf`, a distinct heap-owned aligned
                // allocation of at least `n` initialized bytes that is neither
                // read, written, moved, nor dropped while `guard.in_flight` is
                // `true`. On any fatal `submit_and_wait` error, tag mismatch, or
                // panic unwind prior to reaping `tag`, `InFlightGuard::drop`
                // calls `mem::forget` on `guard.buf`, `live.file`, and
                // `live.ring`, and leaves `*slot` as `None`, preventing any UAF
                // or fd reuse by an in-flight kernel DMA operation.
                unsafe { sq.push(&sqe) }.is_ok()
            };
            if !push_ok {
                return Err(io::Error::other("NVMe io_uring submission queue full"));
            }
            guard.in_flight = true;

            let mut transient = 0u32;
            let cqe = loop {
                if let Some(cqe) = live_ref.ring.completion().next() {
                    break cqe;
                }
                match live_ref.ring.submit_and_wait(1) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e)
                        if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EBUSY))
                            && transient < MAX_TRANSIENT_WAITS =>
                    {
                        transient += 1;
                        std::thread::yield_now();
                    }
                    Err(e) => return Err(e),
                }
            };
            if cqe.user_data() != tag {
                return Err(io::Error::other(format!(
                    "unexpected NVMe io_uring completion tag {} (expected {tag})",
                    cqe.user_data()
                )));
            }
            let res = cqe.result();
            let big = *cqe.big_cqe();
            guard.in_flight = false;

            let outcome = decode_cqe_result(res, big).map_err(NvmeError::into_io_error);
            if outcome.is_ok()
                && let Some(ref b) = guard.buf
            {
                read_dma(b);
            }
            if let Some(mut restored) = guard.live.take() {
                if let Some(b) = guard.buf.take()
                    && b.capacity() <= MAX_RETAINED_DMA_BYTES
                {
                    restored.scratch = Some(b);
                }
                *slot = Some(restored);
            }
            outcome.map(|_| ())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod stub {
    use std::io;
    use std::path::Path;

    use super::{NvmeGeometry, NvmeOptions};

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "NVMe io_uring pass-through is only supported on Linux",
        )
    }

    /// Non-Linux stub for [`NvmeNamespace`]; always fails with
    /// [`io::ErrorKind::Unsupported`] when opened.
    pub struct NvmeNamespace {
        geometry: NvmeGeometry,
        timeout_ms: u32,
    }

    impl NvmeNamespace {
        /// Always returns [`io::ErrorKind::Unsupported`] off Linux.
        pub fn open(_path: impl AsRef<Path>, _options: NvmeOptions) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Always returns [`io::ErrorKind::Unsupported`] off Linux.
        pub fn open_readonly(_path: impl AsRef<Path>, _options: NvmeOptions) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Returns the namespace geometry.
        pub fn geometry(&self) -> NvmeGeometry {
            self.geometry
        }

        /// Returns the configured timeout in milliseconds.
        pub fn timeout_ms(&self) -> u32 {
            self.timeout_ms
        }

        /// Always returns `true` on the non-Linux stub.
        pub fn is_closed(&self) -> bool {
            true
        }

        /// Always returns [`io::ErrorKind::Unsupported`] off Linux.
        pub fn read_blocks(&self, _slba: u64, _buf: &mut [u8]) -> io::Result<()> {
            Err(unsupported())
        }

        /// Always returns [`io::ErrorKind::Unsupported`] off Linux.
        pub fn write_blocks_fua(&mut self, _slba: u64, _data: &[u8]) -> io::Result<()> {
            Err(unsupported())
        }

        /// Always returns [`io::ErrorKind::Unsupported`] off Linux.
        pub fn flush(&mut self) -> io::Result<()> {
            Err(unsupported())
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::NvmeNamespace;
#[cfg(not(target_os = "linux"))]
pub use stub::NvmeNamespace;

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NvmeNamespace>();
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{DEFAULT_MAX_TRANSFER_BYTES, clamp_transfer_bytes, read_sysfs_queue_limits_under};

    fn temp_sysfs(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-nvme-sysfs-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clamp_transfer_bytes_respects_mdts_default_and_queue_limits() {
        // MDTS == 0 with no sysfs limits falls back to conservative default, not 256 MiB.
        assert_eq!(
            clamp_transfer_bytes(None, 4096, None, None, 4096),
            DEFAULT_MAX_TRANSFER_BYTES
        );
        // max_hw_sectors_kb clamps below MDTS and rounds down to block_bytes.
        assert_eq!(
            clamp_transfer_bytes(Some(1 << 20), 4096, Some(67), None, 4096),
            64 * 1024
        );
        // max_segments * page_bytes clamps below both MDTS and max_hw_sectors_kb.
        assert_eq!(
            clamp_transfer_bytes(Some(1 << 20), 4096, Some(512), Some(8), 4096),
            32 * 1024
        );
        // Floor at one logical block when limits are smaller than block_bytes.
        assert_eq!(
            clamp_transfer_bytes(Some(1024), 4096, Some(1), Some(1), 512),
            4096
        );
        // Zero sysfs entries are ignored rather than collapsing the cap.
        assert_eq!(
            clamp_transfer_bytes(Some(256 * 1024), 4096, Some(0), Some(0), 4096),
            256 * 1024
        );
    }

    #[test]
    fn read_sysfs_queue_limits_handles_block_parent_and_char_ng_layouts() {
        let root = temp_sysfs("layouts");

        // Block device queue directly under dev/block/<major>:<minor>/queue.
        let blk_q = root.join("dev/block/259:1/queue");
        fs::create_dir_all(&blk_q).unwrap();
        fs::write(blk_q.join("max_hw_sectors_kb"), "256\n").unwrap();
        fs::write(blk_q.join("max_segments"), "64\n").unwrap();
        assert_eq!(
            read_sysfs_queue_limits_under(&root, false, 259, 1),
            (Some(256), Some(64))
        );

        // Partition node falls back to ../queue.
        let part_dir = root.join("dev/block/259:2");
        fs::create_dir_all(&part_dir).unwrap();
        let parent_q = root.join("dev/block/queue");
        fs::create_dir_all(&parent_q).unwrap();
        fs::write(parent_q.join("max_hw_sectors_kb"), "128\n").unwrap();
        fs::write(parent_q.join("max_segments"), "32\n").unwrap();
        assert_eq!(
            read_sysfs_queue_limits_under(&root, false, 259, 2),
            (Some(128), Some(32))
        );

        // Char ng device with queue directly under device/queue.
        let ch_direct_q = root.join("dev/char/240:1/device/queue");
        fs::create_dir_all(&ch_direct_q).unwrap();
        fs::write(ch_direct_q.join("max_hw_sectors_kb"), "96\n").unwrap();
        fs::write(ch_direct_q.join("max_segments"), "24\n").unwrap();
        assert_eq!(
            read_sysfs_queue_limits_under(&root, true, 240, 1),
            (Some(96), Some(24))
        );

        // Char ng device whose controller device directory holds nvme0n1/queue.
        let ch_ns_q = root.join("dev/char/240:2/device/nvme0n1/queue");
        fs::create_dir_all(&ch_ns_q).unwrap();
        fs::write(ch_ns_q.join("max_hw_sectors_kb"), "64\n").unwrap();
        fs::write(ch_ns_q.join("max_segments"), "16\n").unwrap();
        assert_eq!(
            read_sysfs_queue_limits_under(&root, true, 240, 2),
            (Some(64), Some(16))
        );

        fs::remove_dir_all(&root).unwrap();
    }
}
