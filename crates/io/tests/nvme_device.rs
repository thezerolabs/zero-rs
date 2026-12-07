//! Pure-Rust layout, command-encoding, Identify-parsing, status-decoding, and
//! runtime Linux `/dev/ngXnY` pass-through tests for `zero_rs_io::nvme`.
//!
//! Runtime hardware tests follow the repository device-skip convention: when no
//! NVMe generic namespace character device is available, each test prints
//! `"skipped: no NVMe namespace"` and passes; with `ZR_NVME_DEVICE=required`
//! the read-only probe fails instead. Destructive write/flush testing runs only
//! when an explicit dedicated scratch path is supplied via
//! `ZR_NVME_SCRATCH_DEVICE=/dev/ngXnY` (never auto-selecting a host namespace).

#![forbid(unsafe_code)]

use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_io::nvme::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_RING_ENTRIES, MAX_RING_ENTRIES, NVME_ADMIN_IDENTIFY,
    NVME_CMD_FLUSH, NVME_CMD_READ, NVME_CMD_WRITE, NVME_IDENTIFY_BYTES, NVME_IDENTIFY_CNS_CTRL,
    NVME_IDENTIFY_CNS_NS, NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ID, NVME_IOCTL_MAGIC,
    NVME_MAX_BLOCK_BYTES, NVME_MAX_BLOCKS_PER_CMD, NVME_MIN_BLOCK_BYTES, NVME_RW_FUA,
    NVME_URING_CMD_ADMIN, NVME_URING_CMD_ADMIN_VEC, NVME_URING_CMD_BYTES, NVME_URING_CMD_IO,
    NVME_URING_CMD_IO_VEC, NvmeAdminCmd, NvmeError, NvmeGeometry, NvmeNamespace, NvmeOptions,
    NvmeStatus, NvmeUringCmd, URING_CMD_SQE_BYTES, decode_cqe_result, discover_nvme_generic,
    encode_flush, encode_identify_controller, encode_identify_namespace, encode_read,
    encode_read_with_fua, encode_write_fua, linux_io, linux_ioc, linux_iowr,
    parse_identify_controller_mdts, parse_identify_namespace, parse_nvme_generic_name,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn create(label: &str) -> Self {
        let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-nvme-test-{label}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("creates temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nvme_uring_cmd_and_admin_cmd_layouts_and_ioctl_numbers() {
    assert_eq!(NVME_URING_CMD_BYTES, 72);
    assert_eq!(URING_CMD_SQE_BYTES, 80);
    assert_eq!(size_of::<NvmeUringCmd>(), 72);
    assert_eq!(align_of::<NvmeUringCmd>(), align_of::<u64>());
    assert_eq!(offset_of!(NvmeUringCmd, opcode), 0);
    assert_eq!(offset_of!(NvmeUringCmd, flags), 1);
    assert_eq!(offset_of!(NvmeUringCmd, rsvd1), 2);
    assert_eq!(offset_of!(NvmeUringCmd, nsid), 4);
    assert_eq!(offset_of!(NvmeUringCmd, cdw2), 8);
    assert_eq!(offset_of!(NvmeUringCmd, cdw3), 12);
    assert_eq!(offset_of!(NvmeUringCmd, metadata), 16);
    assert_eq!(offset_of!(NvmeUringCmd, addr), 24);
    assert_eq!(offset_of!(NvmeUringCmd, metadata_len), 32);
    assert_eq!(offset_of!(NvmeUringCmd, data_len), 36);
    assert_eq!(offset_of!(NvmeUringCmd, cdw10), 40);
    assert_eq!(offset_of!(NvmeUringCmd, cdw11), 44);
    assert_eq!(offset_of!(NvmeUringCmd, cdw12), 48);
    assert_eq!(offset_of!(NvmeUringCmd, cdw13), 52);
    assert_eq!(offset_of!(NvmeUringCmd, cdw14), 56);
    assert_eq!(offset_of!(NvmeUringCmd, cdw15), 60);
    assert_eq!(offset_of!(NvmeUringCmd, timeout_ms), 64);
    assert_eq!(offset_of!(NvmeUringCmd, rsvd2), 68);

    assert_eq!(size_of::<NvmeAdminCmd>(), 72);
    assert_eq!(align_of::<NvmeAdminCmd>(), align_of::<u64>());
    assert_eq!(offset_of!(NvmeAdminCmd, result), 68);

    // Linux asm-generic/ioctl.h bit layout:
    // dir[31:30] | size[29:16] | type[15:8] | nr[7:0]
    assert_eq!(NVME_IOCTL_MAGIC, b'N');
    assert_eq!(linux_ioc(0, b'N', 0x40, 0), 0x0000_4e40);
    assert_eq!(linux_io(b'N', 0x40), 0x0000_4e40);
    assert_eq!(linux_iowr(b'N', 0x80, 72), 0xc048_4e80);
    assert_eq!(NVME_IOCTL_ID, 0x0000_4e40);
    assert_eq!(NVME_IOCTL_ADMIN_CMD, 0xc048_4e41);
    assert_eq!(NVME_URING_CMD_IO, 0xc048_4e80);
    assert_eq!(NVME_URING_CMD_IO_VEC, 0xc048_4e81);
    assert_eq!(NVME_URING_CMD_ADMIN, 0xc048_4e82);
    assert_eq!(NVME_URING_CMD_ADMIN_VEC, 0xc048_4e83);

    // Verify every field position inside the 80-byte UringCmd80 SQE command buffer
    // and that bytes 72..80 are zero padding.
    let cmd = NvmeUringCmd {
        opcode: 0x01,
        flags: 0x02,
        rsvd1: 0x0304,
        nsid: 0x1122_3344,
        cdw2: 0x2233_4455,
        cdw3: 0x3344_5566,
        metadata: 0x0102_0304_0506_0708,
        addr: 0x1112_1314_1516_1718,
        metadata_len: 0x4455_6677,
        data_len: 0x5566_7788,
        cdw10: 0x6677_8899,
        cdw11: 0x7788_99aa,
        cdw12: 0x8899_aabb,
        cdw13: 0x99aa_bbcc,
        cdw14: 0xaabb_ccdd,
        cdw15: 0xbbcc_ddee,
        timeout_ms: 0xccdd_eeff,
        rsvd2: 0xddee_ff00,
    };
    let bytes = cmd.to_sqe_cmd_bytes();
    assert_eq!(bytes[0], 0x01);
    assert_eq!(bytes[1], 0x02);
    assert_eq!(&bytes[2..4], &0x0304u16.to_ne_bytes());
    assert_eq!(&bytes[4..8], &0x1122_3344u32.to_ne_bytes());
    assert_eq!(&bytes[8..12], &0x2233_4455u32.to_ne_bytes());
    assert_eq!(&bytes[12..16], &0x3344_5566u32.to_ne_bytes());
    assert_eq!(&bytes[16..24], &0x0102_0304_0506_0708u64.to_ne_bytes());
    assert_eq!(&bytes[24..32], &0x1112_1314_1516_1718u64.to_ne_bytes());
    assert_eq!(&bytes[32..36], &0x4455_6677u32.to_ne_bytes());
    assert_eq!(&bytes[36..40], &0x5566_7788u32.to_ne_bytes());
    assert_eq!(&bytes[40..44], &0x6677_8899u32.to_ne_bytes());
    assert_eq!(&bytes[44..48], &0x7788_99aau32.to_ne_bytes());
    assert_eq!(&bytes[48..52], &0x8899_aabbu32.to_ne_bytes());
    assert_eq!(&bytes[52..56], &0x99aa_bbccu32.to_ne_bytes());
    assert_eq!(&bytes[56..60], &0xaabb_ccddu32.to_ne_bytes());
    assert_eq!(&bytes[60..64], &0xbbcc_ddeeu32.to_ne_bytes());
    assert_eq!(&bytes[64..68], &0xccdd_eeffu32.to_ne_bytes());
    assert_eq!(&bytes[68..72], &0xddee_ff00u32.to_ne_bytes());
    assert_eq!(&bytes[72..80], &[0u8; 8]);
}

#[test]
fn encode_write_fua_read_flush_and_reject_invalid_inputs() {
    let slba = 0x0123_4567_89ab_cdefu64;
    let w = encode_write_fua(1, slba, 1, 4096, 0xdead_beef_0000, 3000).unwrap();
    assert_eq!(w.opcode, NVME_CMD_WRITE);
    assert_eq!(w.nsid, 1);
    assert_eq!(w.addr, 0xdead_beef_0000);
    assert_eq!(w.data_len, 4096);
    assert_eq!(w.cdw10, 0x89ab_cdef);
    assert_eq!(w.cdw11, 0x0123_4567);
    assert_eq!(w.slba(), slba);
    assert_eq!(w.cdw12, NVME_RW_FUA); // nlb = 0 for 1 block, FUA bit 30 set
    assert_eq!(NVME_RW_FUA, 1u32 << 30);
    assert_eq!(w.block_count(), 1);
    assert!(w.is_fua());
    assert_eq!(w.timeout_ms, 3000);
    assert_eq!(w.metadata, 0);
    assert_eq!(w.metadata_len, 0);
    assert_eq!(w.flags, 0);
    assert_eq!(w.rsvd1, 0);
    assert_eq!(w.rsvd2, 0);

    // Maximum NLB: 65,536 blocks encodes as 0xffff in cdw12[15:0].
    let w_max = encode_write_fua(2, 0, NVME_MAX_BLOCKS_PER_CMD, 4096, 0, 0).unwrap();
    assert_eq!(w_max.cdw12, NVME_RW_FUA | 0xffff);
    assert_eq!(w_max.block_count(), 65_536);
    assert_eq!(w_max.data_len, 65_536 * 4096);

    // Read clears FUA by default; encode_read_with_fua toggles bit 30.
    let r = encode_read(5, 10, 8, 512, 0x2000, 150).unwrap();
    assert_eq!(r.opcode, NVME_CMD_READ);
    assert!(!r.is_fua());
    assert_eq!(r.cdw12, 7);
    assert_eq!(r.block_count(), 8);
    assert_eq!(r.data_len, 4096);

    let r_fua = encode_read_with_fua(5, 10, 8, 512, 0x2000, true, 150).unwrap();
    assert_eq!(r_fua.opcode, NVME_CMD_READ);
    assert!(r_fua.is_fua());
    assert_eq!(r_fua.cdw12, NVME_RW_FUA | 7);

    // Flush sets opcode 0x00 and zeroes all data/LBA fields.
    let f = encode_flush(9, 4200).unwrap();
    assert_eq!(f.opcode, NVME_CMD_FLUSH);
    assert_eq!(f.nsid, 9);
    assert_eq!(f.timeout_ms, 4200);
    assert_eq!(f.addr, 0);
    assert_eq!(f.data_len, 0);
    assert_eq!(f.cdw10, 0);
    assert_eq!(f.cdw11, 0);
    assert_eq!(f.cdw12, 0);

    // Invalid inputs are rejected cleanly.
    assert_eq!(
        encode_write_fua(1, 0, 0, 4096, 0, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        encode_write_fua(1, 0, NVME_MAX_BLOCKS_PER_CMD + 1, 4096, 0, 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    // 65,536 * 65,536 == 2^32, overflowing u32 data_len.
    assert_eq!(
        encode_write_fua(1, 0, NVME_MAX_BLOCKS_PER_CMD, NVME_MAX_BLOCK_BYTES, 0, 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    // 65,535 * 65,536 fits in u32.
    let big_ok = encode_write_fua(
        1,
        0,
        NVME_MAX_BLOCKS_PER_CMD - 1,
        NVME_MAX_BLOCK_BYTES,
        0,
        0,
    )
    .unwrap();
    assert_eq!(big_ok.data_len, 65_535 * 65_536);
    // Starting LBA overflow.
    assert!(encode_read(1, u64::MAX, 1, 4096, 0, 0).is_err());
    assert!(encode_read(1, u64::MAX - 3, 4, 4096, 0, 0).is_err());
    // Invalid NSID (0 and broadcast 0xffff_ffff).
    assert!(encode_write_fua(0, 0, 1, 4096, 0, 0).is_err());
    assert!(encode_write_fua(u32::MAX, 0, 1, 4096, 0, 0).is_err());
    assert!(encode_flush(0, 0).is_err());
    assert!(encode_flush(u32::MAX, 0).is_err());
    assert!(encode_identify_namespace(0, 0, 0).is_err());
    assert!(encode_identify_namespace(u32::MAX, 0, 0).is_err());
    // Invalid block_bytes.
    assert!(encode_read(1, 0, 1, 256, 0, 0).is_err());
    assert!(encode_read(1, 0, 1, 3000, 0, 0).is_err());
    assert!(encode_read(1, 0, 1, 131_072, 0, 0).is_err());
    assert_eq!(NVME_MIN_BLOCK_BYTES, 512);
    assert_eq!(NVME_MAX_BLOCK_BYTES, 65_536);
}

#[test]
fn encode_and_parse_identify_namespace_and_controller() {
    let id_ns_cmd = encode_identify_namespace(1, 0x4000, 1000).unwrap();
    assert_eq!(id_ns_cmd.opcode, NVME_ADMIN_IDENTIFY);
    assert_eq!(id_ns_cmd.nsid, 1);
    assert_eq!(id_ns_cmd.addr, 0x4000);
    assert_eq!(id_ns_cmd.data_len, NVME_IDENTIFY_BYTES as u32);
    assert_eq!(id_ns_cmd.cdw10, NVME_IDENTIFY_CNS_NS);
    assert_eq!(id_ns_cmd.timeout_ms, 1000);

    let id_ctrl_cmd = encode_identify_controller(0x8000, 2000);
    assert_eq!(id_ctrl_cmd.opcode, NVME_ADMIN_IDENTIFY);
    assert_eq!(id_ctrl_cmd.nsid, 0);
    assert_eq!(id_ctrl_cmd.addr, 0x8000);
    assert_eq!(id_ctrl_cmd.data_len, NVME_IDENTIFY_BYTES as u32);
    assert_eq!(id_ctrl_cmd.cdw10, NVME_IDENTIFY_CNS_CTRL);
    assert_eq!(id_ctrl_cmd.timeout_ms, 2000);

    // NVMe 1.4 4Kn format at index 1 (NLBAF = 1 -> 2 formats: 0 = 512 B, 1 = 4 KiB).
    let mut ns_buf = vec![0u8; NVME_IDENTIFY_BYTES];
    ns_buf[0..8].copy_from_slice(&1_000_000u64.to_le_bytes()); // NSZE
    ns_buf[8..16].copy_from_slice(&900_000u64.to_le_bytes()); // NCAP
    ns_buf[16..24].copy_from_slice(&12_345u64.to_le_bytes()); // NUSE
    ns_buf[25] = 1; // NLBAF
    ns_buf[26] = 1; // FLBAS = index 1, extended_lba = false
    ns_buf[128 + 2] = 9; // LBAF0 = 512 B
    ns_buf[128 + 4 + 2] = 12; // LBAF1 = 4096 B
    let id = parse_identify_namespace(&ns_buf).unwrap();
    assert_eq!(id.nsze, 1_000_000);
    assert_eq!(id.ncap, 900_000);
    assert_eq!(id.nuse, 12_345);
    assert_eq!(id.block_bytes, 4096);
    assert_eq!(id.metadata_bytes, 0);
    assert!(!id.extended_lba);
    assert_eq!(id.protection_type, 0);
    assert_eq!(id.active_lbaf, 1);
    assert_eq!(id.num_lbafs, 2);
    assert!(id.check_plain_data().is_ok());

    // NVMe 2.0 6-bit FLBAS index 35 (0b10_0011 -> bits 6:5 = 0b10 (0x40), bits 3:0 = 3)
    // plus extended LBA bit 4 (0x10), 64-byte metadata, and Type 2 PI (DPS = 2).
    let mut ns2 = vec![0u8; NVME_IDENTIFY_BYTES];
    ns2[0..8].copy_from_slice(&512u64.to_le_bytes());
    ns2[8..16].copy_from_slice(&512u64.to_le_bytes());
    ns2[25] = 63; // 64 formats
    ns2[26] = 0x40 | 0x10 | 0x03; // index 35, extended_lba = true
    ns2[29] = 0x02; // DPS Type 2 protection information
    let off = 128 + 35 * 4;
    ns2[off..off + 2].copy_from_slice(&64u16.to_le_bytes());
    ns2[off + 2] = 16; // 65,536 B
    let id2 = parse_identify_namespace(&ns2).unwrap();
    assert_eq!(id2.active_lbaf, 35);
    assert_eq!(id2.num_lbafs, 64);
    assert_eq!(id2.metadata_bytes, 64);
    assert!(id2.extended_lba);
    assert_eq!(id2.protection_type, 2);
    assert_eq!(id2.block_bytes, 65_536);
    assert_eq!(
        id2.check_plain_data().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );

    // Non-zero DPS alone (without metadata or extended LBA) is rejected by check_plain_data.
    let mut pi_only = ns_buf.clone();
    pi_only[29] = 0x01; // Type 1 PI
    let id_pi = parse_identify_namespace(&pi_only).unwrap();
    assert_eq!(id_pi.protection_type, 1);
    assert_eq!(
        id_pi.check_plain_data().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );

    // Reject short buffer, NLBAF >= 64, FLBAS reserved bit 7, FLBAS > NLBAF,
    // reserved DPS protection types (4..=7), and unsupported LBADS.
    assert!(parse_identify_namespace(&ns_buf[..NVME_IDENTIFY_BYTES - 1]).is_err());
    let mut bad = ns_buf.clone();
    bad[25] = 64;
    assert!(parse_identify_namespace(&bad).is_err());
    let mut bad = ns_buf.clone();
    bad[26] = 0x81; // reserved bit 7 set
    assert_eq!(
        parse_identify_namespace(&bad).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut bad = ns_buf.clone();
    bad[29] = 0x04; // reserved DPS protection type 4
    assert_eq!(
        parse_identify_namespace(&bad).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut bad = ns_buf.clone();
    bad[26] = 2; // > NLBAF (1)
    assert!(parse_identify_namespace(&bad).is_err());
    let mut bad = ns_buf.clone();
    bad[26] = 0x20; // reserved NVMe 1.4 bit yields index 16 > NLBAF (1)
    assert!(parse_identify_namespace(&bad).is_err());
    let mut bad = ns_buf.clone();
    bad[128 + 4 + 2] = 8; // 256 B < 512 B
    assert!(parse_identify_namespace(&bad).is_err());
    let mut bad = ns_buf;
    bad[128 + 4 + 2] = 17; // 128 KiB > 64 KiB
    assert!(parse_identify_namespace(&bad).is_err());

    // Identify Controller MDTS.
    let mut ctrl = vec![0u8; NVME_IDENTIFY_BYTES];
    assert_eq!(parse_identify_controller_mdts(&ctrl).unwrap(), None);
    ctrl[77] = 5; // 4096 << 5 = 128 KiB
    assert_eq!(
        parse_identify_controller_mdts(&ctrl).unwrap(),
        Some(DEFAULT_MAX_TRANSFER_BYTES)
    );
    ctrl[77] = 255; // capped at 1 GiB (4096 << 18) without overflow
    assert_eq!(
        parse_identify_controller_mdts(&ctrl).unwrap(),
        Some(1u32 << 30)
    );
    assert!(parse_identify_controller_mdts(&ctrl[..100]).is_err());
}

#[test]
fn decode_nvme_cqe_result_and_status_fields() {
    assert_eq!(
        decode_cqe_result(0, [0x0123_4567_89ab_cdef, 0]).unwrap(),
        0x0123_4567_89ab_cdef
    );

    // Negative -errno maps to NvmeError::Os.
    match decode_cqe_result(-5, [0, 0]).unwrap_err() {
        NvmeError::Os(err) => assert_eq!(err.raw_os_error(), Some(5)),
        NvmeError::Status(s) => panic!("expected OS error, got {s}"),
    }

    // i32::MIN must not panic on negation.
    match decode_cqe_result(i32::MIN, [0, 0]).unwrap_err() {
        NvmeError::Os(err) => assert_eq!(err.kind(), io::ErrorKind::Other),
        NvmeError::Status(s) => panic!("expected OS error for i32::MIN, got {s}"),
    }

    // Positive status: DNR (bit 14) | MORE (bit 13) | CRD=2 (bits 12:11) |
    // SCT=2 media-and-data-integrity (bits 10:8) | SC=0x81 unrecovered read error.
    let raw = (1u32 << 14) | (1u32 << 13) | (2u32 << 11) | (2u32 << 8) | 0x81;
    let status = match decode_cqe_result(raw as i32, [0, 0]).unwrap_err() {
        NvmeError::Status(s) => s,
        NvmeError::Os(e) => panic!("expected NVMe status, got {e}"),
    };
    assert!(!status.is_success());
    assert_eq!(status.raw(), raw);
    assert_eq!(status.sc(), 0x81);
    assert_eq!(status.sct(), 0x2);
    assert_eq!(status.crd(), 2);
    assert!(status.more());
    assert!(status.dnr());
    assert_eq!(status.sct_name(), "media-and-data-integrity");
    let rendered = status.to_string();
    assert!(rendered.contains("media-and-data-integrity"));
    assert!(rendered.contains("0x81"));
    assert!(rendered.contains("dnr=true"));

    assert!(NvmeStatus::from_raw(0).is_success());
    assert_eq!(NvmeStatus::from_raw(0x0000).sct_name(), "generic");
    assert_eq!(NvmeStatus::from_raw(0x0100).sct_name(), "command-specific");
    assert_eq!(NvmeStatus::from_raw(0x0300).sct_name(), "path-related");
    assert_eq!(NvmeStatus::from_raw(0x0400).sct_name(), "reserved");
    assert_eq!(NvmeStatus::from_raw(0x0700).sct_name(), "vendor-specific");
}

#[test]
fn parse_nvme_generic_name_and_options_validation() {
    assert_eq!(parse_nvme_generic_name("ng0n1"), Some((0, 1)));
    assert_eq!(parse_nvme_generic_name("ng12n34"), Some((12, 34)));
    assert_eq!(
        parse_nvme_generic_name("ng4294967295n1"),
        Some((u32::MAX, 1))
    );

    for invalid in [
        "",
        "nvme0n1",
        "ng0",
        "ng0n",
        "ngn1",
        "ng0n0",
        "ng0n1p1",
        "ng00n1",
        "ng0n01",
        "ng+0n1",
        "ng0n-1",
        "ng4294967296n1",
        "ng0n4294967296",
        "/dev/ng0n1",
    ] {
        assert_eq!(
            parse_nvme_generic_name(invalid),
            None,
            "expected rejection for {invalid:?}"
        );
    }

    let def = NvmeOptions::default();
    assert_eq!(def.ring_entries, DEFAULT_RING_ENTRIES);
    assert!(!def.iopoll);
    assert_eq!(def.timeout_ms, 0);
    assert!(def.validate().is_ok());

    assert!(
        NvmeOptions {
            ring_entries: 1,
            ..def
        }
        .validate()
        .is_ok()
    );
    assert!(
        NvmeOptions {
            ring_entries: MAX_RING_ENTRIES,
            ..def
        }
        .validate()
        .is_ok()
    );
    assert!(
        NvmeOptions {
            ring_entries: 0,
            ..def
        }
        .validate()
        .is_err()
    );
    assert!(
        NvmeOptions {
            ring_entries: 3,
            ..def
        }
        .validate()
        .is_err()
    );
    assert!(
        NvmeOptions {
            ring_entries: MAX_RING_ENTRIES * 2,
            ..def
        }
        .validate()
        .is_err()
    );

    let g = NvmeGeometry {
        nsid: 1,
        block_bytes: 4096,
        total_blocks: 1024,
        max_transfer_bytes: 128 * 1024,
    };
    assert!(g.validate().is_ok());
    assert_eq!(g.max_blocks_per_cmd(), 32);

    // Bounded by NVME_MAX_BLOCKS_PER_CMD (65,536) even when MDTS is huge.
    let g_huge = NvmeGeometry {
        max_transfer_bytes: 1u32 << 30,
        ..g
    };
    assert_eq!(g_huge.max_blocks_per_cmd(), NVME_MAX_BLOCKS_PER_CMD);

    // Invalid geometries fail validation.
    assert!(NvmeGeometry { nsid: 0, ..g }.validate().is_err());
    assert!(
        NvmeGeometry {
            block_bytes: 0,
            ..g
        }
        .validate()
        .is_err()
    );
    assert_eq!(
        NvmeGeometry {
            block_bytes: 0,
            ..g
        }
        .max_blocks_per_cmd(),
        0
    );
    assert!(
        NvmeGeometry {
            total_blocks: 0,
            ..g
        }
        .validate()
        .is_err()
    );
    assert!(
        NvmeGeometry {
            total_blocks: u64::MAX,
            ..g
        }
        .validate()
        .is_err()
    );
    assert!(
        NvmeGeometry {
            max_transfer_bytes: 2048,
            ..g
        }
        .validate()
        .is_err()
    );
}

#[test]
fn open_rejects_regular_file_and_non_nvme_char_device() {
    let dir = TempDir::create("regfile");
    let path = dir.0.join("not-a-chardev");
    std::fs::write(&path, [0u8; 4096]).expect("creates regular file");

    let err = NvmeNamespace::open_readonly(&path, NvmeOptions::default())
        .err()
        .expect("regular file must be rejected");
    #[cfg(target_os = "linux")]
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    // Non-NVMe character device (/dev/null) fails cleanly without panicking.
    #[cfg(target_os = "linux")]
    {
        let err = NvmeNamespace::open_readonly("/dev/null", NvmeOptions::default())
            .err()
            .expect("/dev/null must be rejected by NVME_IOCTL_ID");
        assert!(err.raw_os_error().is_some());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn layout_matches_linux_nvme_ioctl_header() {
    use std::path::Path;
    use std::process::Command;

    let header = Path::new("/usr/include/linux/nvme_ioctl.h");
    let Ok(contents) = std::fs::read_to_string(header) else {
        println!("skipped: /usr/include/linux/nvme_ioctl.h not present");
        return;
    };
    if !contents.contains("NVME_URING_CMD_IO") {
        println!("skipped: host linux/nvme_ioctl.h predates NVME_URING_CMD_IO");
        return;
    }

    let dir = TempDir::create("abi");
    let src = dir.0.join("probe.c");
    let obj = dir.0.join("probe.o");
    let c_probe = r#"
#include <stddef.h>
#include <linux/ioctl.h>
#include <linux/nvme_ioctl.h>

_Static_assert(sizeof(struct nvme_uring_cmd) == 72, "nvme_uring_cmd size");
_Static_assert(_Alignof(struct nvme_uring_cmd) == _Alignof(unsigned long long), "nvme_uring_cmd align");
_Static_assert(offsetof(struct nvme_uring_cmd, opcode) == 0, "opcode");
_Static_assert(offsetof(struct nvme_uring_cmd, flags) == 1, "flags");
_Static_assert(offsetof(struct nvme_uring_cmd, rsvd1) == 2, "rsvd1");
_Static_assert(offsetof(struct nvme_uring_cmd, nsid) == 4, "nsid");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw2) == 8, "cdw2");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw3) == 12, "cdw3");
_Static_assert(offsetof(struct nvme_uring_cmd, metadata) == 16, "metadata");
_Static_assert(offsetof(struct nvme_uring_cmd, addr) == 24, "addr");
_Static_assert(offsetof(struct nvme_uring_cmd, metadata_len) == 32, "metadata_len");
_Static_assert(offsetof(struct nvme_uring_cmd, data_len) == 36, "data_len");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw10) == 40, "cdw10");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw11) == 44, "cdw11");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw12) == 48, "cdw12");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw13) == 52, "cdw13");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw14) == 56, "cdw14");
_Static_assert(offsetof(struct nvme_uring_cmd, cdw15) == 60, "cdw15");
_Static_assert(offsetof(struct nvme_uring_cmd, timeout_ms) == 64, "timeout_ms");
_Static_assert(offsetof(struct nvme_uring_cmd, rsvd2) == 68, "rsvd2");

_Static_assert(sizeof(struct nvme_admin_cmd) == 72, "nvme_admin_cmd size");
_Static_assert(_Alignof(struct nvme_admin_cmd) == _Alignof(unsigned long long), "nvme_admin_cmd align");
_Static_assert(offsetof(struct nvme_admin_cmd, result) == 68, "result");

_Static_assert((unsigned int)NVME_IOCTL_ID == 0x00004e40U, "NVME_IOCTL_ID");
_Static_assert((unsigned int)NVME_IOCTL_ADMIN_CMD == 0xc0484e41U, "NVME_IOCTL_ADMIN_CMD");
_Static_assert((unsigned int)NVME_URING_CMD_IO == 0xc0484e80U, "NVME_URING_CMD_IO");
#ifdef NVME_URING_CMD_IO_VEC
_Static_assert((unsigned int)NVME_URING_CMD_IO_VEC == 0xc0484e81U, "NVME_URING_CMD_IO_VEC");
#endif
#ifdef NVME_URING_CMD_ADMIN
_Static_assert((unsigned int)NVME_URING_CMD_ADMIN == 0xc0484e82U, "NVME_URING_CMD_ADMIN");
#endif
#ifdef NVME_URING_CMD_ADMIN_VEC
_Static_assert((unsigned int)NVME_URING_CMD_ADMIN_VEC == 0xc0484e83U, "NVME_URING_CMD_ADMIN_VEC");
#endif
"#;
    std::fs::write(&src, c_probe).expect("writes C ABI probe");
    let output = match Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            println!("skipped: cc not available for linux/nvme_ioctl.h cross-check");
            return;
        }
        Err(err) => panic!("failed to invoke cc: {err}"),
    };
    assert!(
        output.status.success(),
        "linux/nvme_ioctl.h ABI mismatch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    println!(
        "fact: verified NvmeUringCmd/NvmeAdminCmd layout and ioctl numbers against /usr/include/linux/nvme_ioctl.h"
    );
}

fn open_probe_namespace(test: &str) -> Option<(PathBuf, NvmeNamespace)> {
    let env_val = std::env::var("ZR_NVME_DEVICE").ok();
    let trimmed = env_val.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let required = trimmed == Some("required");

    if let Some(explicit) = trimmed
        && explicit != "required"
    {
        let path = PathBuf::from(explicit);
        let ns = NvmeNamespace::open_readonly(&path, NvmeOptions::default()).unwrap_or_else(|e| {
            panic!(
                "{test}: failed to open ZR_NVME_DEVICE={}: {e}",
                path.display()
            )
        });
        return Some((path, ns));
    }

    let paths = match discover_nvme_generic() {
        Ok(list) => list,
        Err(why) => {
            assert!(
                !required,
                "{test}: no NVMe namespace ({why}), and ZR_NVME_DEVICE=required"
            );
            println!("skipped: no NVMe namespace ({why}): {test}");
            return None;
        }
    };
    let mut last_err = String::from("no /dev/ngXnY character device found");
    for path in paths {
        match NvmeNamespace::open_readonly(&path, NvmeOptions::default()) {
            Ok(ns) => return Some((path, ns)),
            Err(why) => {
                last_err = format!("{}: {why}", path.display());
            }
        }
    }
    assert!(
        !required,
        "{test}: no NVMe namespace ({last_err}), and ZR_NVME_DEVICE=required"
    );
    println!("skipped: no NVMe namespace ({last_err}): {test}");
    None
}

#[test]
fn probe_discovered_nvme_namespace_read_only() {
    let Some((path, mut ns)) = open_probe_namespace("probe_discovered_nvme_namespace_read_only")
    else {
        return;
    };
    let geom = ns.geometry();
    println!(
        "fact: device={} nsid={} block_bytes={} total_blocks={} max_transfer_bytes={}",
        path.display(),
        geom.nsid,
        geom.block_bytes,
        geom.total_blocks,
        geom.max_transfer_bytes,
    );
    let mut buf = vec![0u8; geom.block_bytes as usize];
    ns.read_blocks(0, &mut buf)
        .expect("reads LBA 0 via NVME_URING_CMD_IO");
    assert!(!ns.is_closed());

    // Read-only handle refuses mutating calls in user space.
    assert_eq!(
        ns.write_blocks_fua(0, &buf).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        ns.flush().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn write_fua_read_flush_on_scratch_nvme_namespace() {
    let test = "write_fua_read_flush_on_scratch_nvme_namespace";
    let env_val = std::env::var("ZR_NVME_SCRATCH_DEVICE").ok();
    let Some(raw) = env_val.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        println!(
            "skipped: no NVMe namespace (set ZR_NVME_SCRATCH_DEVICE=<path> for destructive test): {test}"
        );
        return;
    };
    assert_ne!(
        raw, "required",
        "{test}: set ZR_NVME_SCRATCH_DEVICE to an explicit dedicated scratch /dev/ngXnY path"
    );
    let mut ns = NvmeNamespace::open(raw, NvmeOptions::default())
        .unwrap_or_else(|e| panic!("{test}: failed to open scratch namespace {raw}: {e}"));
    let geom = ns.geometry();
    let blk = geom.block_bytes as usize;
    let pattern_a: Vec<u8> = (0..blk).map(|i| ((i * 17 + 0x5a) & 0xff) as u8).collect();
    let pattern_b = vec![0u8; blk];
    let mut read_back = vec![0u8; blk];

    ns.write_blocks_fua(0, &pattern_a)
        .expect("FUA write pattern A");
    ns.flush().expect("namespace flush");
    ns.read_blocks(0, &mut read_back)
        .expect("read back pattern A");
    assert_eq!(read_back, pattern_a);

    ns.write_blocks_fua(0, &pattern_b)
        .expect("FUA write pattern B");
    ns.flush().expect("namespace flush after clear");
    ns.read_blocks(0, &mut read_back)
        .expect("read back pattern B");
    assert_eq!(read_back, pattern_b);
    assert!(!ns.is_closed());
    println!(
        "fact: scratch_device={raw} nsid={} block_bytes={} fua_round_trip=ok",
        geom.nsid, geom.block_bytes
    );
}
