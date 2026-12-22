//! Safe [`BlockDevice`] adapter over Linux NVMe pass-through
//! (`zr_io::nvme::NvmeNamespace`).
//!
//! All `unsafe` `io_uring` and `ioctl` calls stay inside `zero-rs-io`; this
//! module builds validated [`NvmeUringCmd`] values with `addr = 0`, chunks
//! multi-unit transfers at controller `MDTS` and the 16-bit `NLB` limit, scales
//! logical write units to native namespace blocks (for example 4 KiB units over
//! 512-byte LBAs), and latches a permanent stop flag on the first write or
//! flush error without retrying.

use std::io;
use std::path::Path;

use zr_io::nvme::{
    NvmeGeometry, NvmeNamespace, NvmeOptions, NvmeUringCmd, encode_flush, encode_read,
    encode_write_fua,
};
use zr_wal::segments::MIN_UNIT;

use crate::block::device::{BlockDevice, check_block_range, check_unit_size};

/// Safe command-submission seam beneath [`NvmeBlockDevice`].
///
/// [`NvmeNamespace`] implements this trait for real Linux `/dev/ngXnY`
/// character devices over `io_uring` `IORING_OP_URING_CMD`, and tests supply
/// deterministic in-memory runners to verify exact [`NvmeUringCmd`] encoding,
/// chunking, LBA scaling, FUA flags, and stop-on-error semantics without
/// physical NVMe hardware.
///
/// Commands passed to [`submit_read`](Self::submit_read) and
/// [`submit_write`](Self::submit_write) always leave `cmd.addr == 0`; the
/// runner binds its own DMA buffer for `buf`/`data`.
pub trait NvmeCommandRunner: Send {
    /// Returns the verified geometry of the underlying NVMe namespace.
    fn geometry(&self) -> NvmeGeometry;

    /// Returns the per-command timeout in milliseconds (`0` uses driver default).
    fn timeout_ms(&self) -> u32 {
        0
    }

    /// Executes a single encoded NVMe Read command into `buf`.
    fn submit_read(&self, cmd: &NvmeUringCmd, buf: &mut [u8]) -> io::Result<()>;

    /// Executes a single encoded NVMe Write (`FUA`) command from `data`.
    ///
    /// Implementations must never retry a failed write.
    fn submit_write(&mut self, cmd: &NvmeUringCmd, data: &[u8]) -> io::Result<()>;

    /// Executes a single encoded NVMe Flush command.
    ///
    /// Implementations must never retry a failed flush.
    fn submit_flush(&mut self, cmd: &NvmeUringCmd) -> io::Result<()>;
}

fn validate_rw_cmd(
    geom: NvmeGeometry,
    timeout_ms: u32,
    is_write: bool,
    cmd: &NvmeUringCmd,
    byte_len: usize,
) -> io::Result<()> {
    let expected_len = u32::try_from(byte_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "NVMe transfer byte length exceeds u32::MAX",
        )
    })?;
    let blocks = cmd.block_count();
    let expected = if is_write {
        encode_write_fua(
            geom.nsid,
            cmd.slba(),
            blocks,
            geom.block_bytes,
            0,
            timeout_ms,
        )?
    } else {
        encode_read(
            geom.nsid,
            cmd.slba(),
            blocks,
            geom.block_bytes,
            0,
            timeout_ms,
        )?
    };
    if *cmd != expected || cmd.data_len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NVMe command fields do not match namespace geometry or buffer length",
        ));
    }
    Ok(())
}

impl NvmeCommandRunner for NvmeNamespace {
    fn geometry(&self) -> NvmeGeometry {
        NvmeNamespace::geometry(self)
    }

    fn timeout_ms(&self) -> u32 {
        NvmeNamespace::timeout_ms(self)
    }

    fn submit_read(&self, cmd: &NvmeUringCmd, buf: &mut [u8]) -> io::Result<()> {
        validate_rw_cmd(self.geometry(), self.timeout_ms(), false, cmd, buf.len())?;
        self.read_blocks(cmd.slba(), buf)
    }

    fn submit_write(&mut self, cmd: &NvmeUringCmd, data: &[u8]) -> io::Result<()> {
        validate_rw_cmd(self.geometry(), self.timeout_ms(), true, cmd, data.len())?;
        self.write_blocks_fua(cmd.slba(), data)
    }

    fn submit_flush(&mut self, cmd: &NvmeUringCmd) -> io::Result<()> {
        let expected = encode_flush(self.geometry().nsid, self.timeout_ms())?;
        if *cmd != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NVMe flush command fields do not match namespace geometry",
            ));
        }
        NvmeNamespace::flush(self)
    }
}

fn stopped_error() -> io::Error {
    io::Error::other("NVMe block device stopped after an earlier write or flush error")
}

/// [`BlockDevice`] backed by a dedicated whole NVMe namespace accessed through
/// an [`NvmeCommandRunner`] (defaulting to [`NvmeNamespace`]).
///
/// Write units may be equal to the native LBA size (for example 4 KiB on 4Kn
/// drives) or a larger power-of-two multiple (for example 4 KiB units on 512e
/// drives, where each unit spans 8 native blocks and any trailing partial unit
/// at the end of the namespace is ignored).
///
/// Any error returned by [`NvmeCommandRunner::submit_write`] or
/// [`NvmeCommandRunner::submit_flush`] permanently sets [`Self::stopped`]; the
/// adapter never retries failed writes or flushes and rejects all subsequent
/// reads, writes, and flushes without submitting further commands.
pub struct NvmeBlockDevice<R: NvmeCommandRunner = NvmeNamespace> {
    runner: R,
    geometry: NvmeGeometry,
    unit_bytes: u32,
    total_units: u64,
    blocks_per_unit: u32,
    max_units_per_cmd: u32,
    stopped: bool,
}

impl<R: NvmeCommandRunner> NvmeBlockDevice<R> {
    /// Wraps `runner` as a [`BlockDevice`] with logical write unit `unit_bytes`.
    ///
    /// Rejects invalid geometry, unsupported `unit_bytes` (must be a power of
    /// two in `4096..=65_536` and a multiple of `geometry.block_bytes`),
    /// namespaces smaller than one full unit, or controllers whose single-command
    /// transfer limit (`max_transfer_bytes`) cannot fit one full unit.
    pub fn new(runner: R, unit_bytes: u32) -> io::Result<Self> {
        let geometry = runner.geometry();
        geometry.validate()?;
        check_unit_size(unit_bytes)?;
        if unit_bytes < geometry.block_bytes || !unit_bytes.is_multiple_of(geometry.block_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unit size {unit_bytes} must be a multiple of NVMe block size {}",
                    geometry.block_bytes
                ),
            ));
        }
        let blocks_per_unit = unit_bytes / geometry.block_bytes;
        let total_units = geometry.total_blocks / u64::from(blocks_per_unit);
        if total_units == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "NVMe namespace has {} blocks of {} bytes, fewer than one {unit_bytes}-byte unit",
                    geometry.total_blocks, geometry.block_bytes
                ),
            ));
        }
        let max_blocks = geometry.max_blocks_per_cmd();
        let max_units_per_cmd = max_blocks / blocks_per_unit;
        if max_units_per_cmd == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "NVMe single-command transfer limit ({} bytes, {max_blocks} blocks) is smaller than one {unit_bytes}-byte unit",
                    geometry.max_transfer_bytes
                ),
            ));
        }
        Ok(Self {
            runner,
            geometry,
            unit_bytes,
            total_units,
            blocks_per_unit,
            max_units_per_cmd,
            stopped: false,
        })
    }

    /// Returns `true` after a write or flush command has failed.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Returns the underlying verified namespace geometry.
    pub fn geometry(&self) -> NvmeGeometry {
        self.geometry
    }

    /// Returns the number of native NVMe logical blocks per store write unit.
    pub fn blocks_per_unit(&self) -> u32 {
        self.blocks_per_unit
    }

    /// Returns the maximum number of store write units issued per NVMe command.
    pub fn max_units_per_cmd(&self) -> u32 {
        self.max_units_per_cmd
    }

    /// Borrows the underlying command runner.
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Consumes the adapter and returns the underlying command runner.
    pub fn into_runner(self) -> R {
        self.runner
    }

    fn unit_chunk_params(&self, unit_lba: u64, chunk_units: u32) -> io::Result<(u64, u32)> {
        let slba = unit_lba
            .checked_mul(u64::from(self.blocks_per_unit))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NVMe starting LBA overflows u64",
                )
            })?;
        let blocks = chunk_units
            .checked_mul(self.blocks_per_unit)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NVMe chunk block count overflows u32",
                )
            })?;
        Ok((slba, blocks))
    }
}

impl NvmeBlockDevice<NvmeNamespace> {
    /// Opens a Linux NVMe generic character device (`/dev/ngXnY`) read/write,
    /// selecting `max(block_bytes, 4096)` as the store logical write unit.
    pub fn open(path: impl AsRef<Path>, options: NvmeOptions) -> io::Result<Self> {
        let ns = NvmeNamespace::open(path, options)?;
        let unit_bytes = ns.geometry().block_bytes.max(MIN_UNIT);
        Self::new(ns, unit_bytes)
    }

    /// Opens a Linux NVMe generic character device (`/dev/ngXnY`) read/write
    /// with an explicit store logical write unit `unit_bytes`.
    pub fn open_with_unit(
        path: impl AsRef<Path>,
        options: NvmeOptions,
        unit_bytes: u32,
    ) -> io::Result<Self> {
        let ns = NvmeNamespace::open(path, options)?;
        Self::new(ns, unit_bytes)
    }

    /// Opens a Linux NVMe generic character device (`/dev/ngXnY`) read-only,
    /// selecting `max(block_bytes, 4096)` as the store logical write unit.
    pub fn open_readonly(path: impl AsRef<Path>, options: NvmeOptions) -> io::Result<Self> {
        let ns = NvmeNamespace::open_readonly(path, options)?;
        let unit_bytes = ns.geometry().block_bytes.max(MIN_UNIT);
        Self::new(ns, unit_bytes)
    }

    /// Opens a Linux NVMe generic character device (`/dev/ngXnY`) read-only
    /// with an explicit store logical write unit `unit_bytes`.
    pub fn open_readonly_with_unit(
        path: impl AsRef<Path>,
        options: NvmeOptions,
        unit_bytes: u32,
    ) -> io::Result<Self> {
        let ns = NvmeNamespace::open_readonly(path, options)?;
        Self::new(ns, unit_bytes)
    }
}

impl<R: NvmeCommandRunner> BlockDevice for NvmeBlockDevice<R> {
    fn unit_bytes(&self) -> u32 {
        self.unit_bytes
    }

    fn total_units(&self) -> u64 {
        self.total_units
    }

    fn read_units(&self, lba: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.stopped {
            return Err(stopped_error());
        }
        let (_byte_offset, mut remaining_units) =
            check_block_range(self.unit_bytes, self.total_units, lba, buf.len())?;
        let unit_usize = self.unit_bytes as usize;
        let timeout_ms = self.runner.timeout_ms();
        let mut cur_unit = lba;
        let mut byte_pos = 0usize;
        while remaining_units > 0 {
            let chunk_units = remaining_units.min(u64::from(self.max_units_per_cmd)) as u32;
            let chunk_bytes = (chunk_units as usize)
                .checked_mul(unit_usize)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NVMe read chunk byte size overflows usize",
                    )
                })?;
            let (slba, blocks) = self.unit_chunk_params(cur_unit, chunk_units)?;
            let cmd = encode_read(
                self.geometry.nsid,
                slba,
                blocks,
                self.geometry.block_bytes,
                0,
                timeout_ms,
            )?;
            let end_pos = byte_pos + chunk_bytes;
            self.runner.submit_read(&cmd, &mut buf[byte_pos..end_pos])?;
            byte_pos = end_pos;
            cur_unit += u64::from(chunk_units);
            remaining_units -= u64::from(chunk_units);
        }
        Ok(())
    }

    fn write_units_fua(&mut self, lba: u64, data: &[u8]) -> io::Result<()> {
        if self.stopped {
            return Err(stopped_error());
        }
        let (_byte_offset, mut remaining_units) =
            check_block_range(self.unit_bytes, self.total_units, lba, data.len())?;
        let unit_usize = self.unit_bytes as usize;
        let timeout_ms = self.runner.timeout_ms();
        let mut cur_unit = lba;
        let mut byte_pos = 0usize;
        let mut submitted_any = false;
        while remaining_units > 0 {
            let chunk_units = remaining_units.min(u64::from(self.max_units_per_cmd)) as u32;
            let chunk_bytes = match (chunk_units as usize).checked_mul(unit_usize) {
                Some(n) => n,
                None => {
                    if submitted_any {
                        self.stopped = true;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "NVMe write chunk byte size overflows usize",
                    ));
                }
            };
            let (slba, blocks) = match self.unit_chunk_params(cur_unit, chunk_units) {
                Ok(pair) => pair,
                Err(err) => {
                    if submitted_any {
                        self.stopped = true;
                    }
                    return Err(err);
                }
            };
            let cmd = match encode_write_fua(
                self.geometry.nsid,
                slba,
                blocks,
                self.geometry.block_bytes,
                0,
                timeout_ms,
            ) {
                Ok(c) => c,
                Err(err) => {
                    if submitted_any {
                        self.stopped = true;
                    }
                    return Err(err);
                }
            };
            let end_pos = byte_pos + chunk_bytes;
            submitted_any = true;
            if let Err(err) = self.runner.submit_write(&cmd, &data[byte_pos..end_pos]) {
                self.stopped = true;
                return Err(err);
            }
            byte_pos = end_pos;
            cur_unit += u64::from(chunk_units);
            remaining_units -= u64::from(chunk_units);
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.stopped {
            return Err(stopped_error());
        }
        let cmd = encode_flush(self.geometry.nsid, self.runner.timeout_ms())?;
        if let Err(err) = self.runner.submit_flush(&cmd) {
            self.stopped = true;
            return Err(err);
        }
        Ok(())
    }
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<NvmeBlockDevice<NvmeNamespace>>();
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use zr_core::{Lsn, Records};
    use zr_io::nvme::{
        NVME_CMD_FLUSH, NVME_CMD_READ, NVME_CMD_WRITE, NVME_RW_FUA, NvmeGeometry, NvmeUringCmd,
    };
    use zr_wal::{LogSecret, encode_batch};

    use super::{NvmeBlockDevice, NvmeCommandRunner, validate_rw_cmd};
    use crate::block::{BlockConfig, BlockDevice, BlockStore, SlotState, dump_device_summary};

    struct RecordingNvmeRunner {
        geometry: NvmeGeometry,
        timeout_ms: u32,
        blocks: BTreeMap<u64, Vec<u8>>,
        commands: Mutex<Vec<NvmeUringCmd>>,
        read_calls: AtomicU64,
        fail_read_at: Option<u64>,
        write_calls: usize,
        fail_write_at: Option<usize>,
        flush_calls: usize,
        fail_flush: bool,
    }

    impl RecordingNvmeRunner {
        fn new(geometry: NvmeGeometry, timeout_ms: u32) -> Self {
            Self {
                geometry,
                timeout_ms,
                blocks: BTreeMap::new(),
                commands: Mutex::new(Vec::new()),
                read_calls: AtomicU64::new(0),
                fail_read_at: None,
                write_calls: 0,
                fail_write_at: None,
                flush_calls: 0,
                fail_flush: false,
            }
        }

        fn recorded(&self) -> Vec<NvmeUringCmd> {
            self.commands.lock().unwrap().clone()
        }

        fn clear_recorded(&self) {
            self.commands.lock().unwrap().clear();
        }
    }

    impl NvmeCommandRunner for RecordingNvmeRunner {
        fn geometry(&self) -> NvmeGeometry {
            self.geometry
        }

        fn timeout_ms(&self) -> u32 {
            self.timeout_ms
        }

        fn submit_read(&self, cmd: &NvmeUringCmd, buf: &mut [u8]) -> io::Result<()> {
            let n = self.read_calls.fetch_add(1, Ordering::Relaxed);
            self.commands.lock().unwrap().push(*cmd);
            if self.fail_read_at == Some(n) {
                return Err(io::Error::other("injected read failure"));
            }
            assert_eq!(cmd.opcode, NVME_CMD_READ);
            assert_eq!(cmd.nsid, self.geometry.nsid);
            assert_eq!(cmd.addr, 0);
            assert_eq!(cmd.data_len as usize, buf.len());
            assert_eq!(cmd.timeout_ms, self.timeout_ms);
            let blk = self.geometry.block_bytes as usize;
            let count = cmd.block_count() as usize;
            assert_eq!(count * blk, buf.len());
            let slba = cmd.slba();
            for i in 0..count {
                let dst = &mut buf[i * blk..(i + 1) * blk];
                if let Some(src) = self.blocks.get(&(slba + i as u64)) {
                    dst.copy_from_slice(src);
                } else {
                    dst.fill(0);
                }
            }
            Ok(())
        }

        fn submit_write(&mut self, cmd: &NvmeUringCmd, data: &[u8]) -> io::Result<()> {
            let n = self.write_calls;
            self.write_calls += 1;
            self.commands.lock().unwrap().push(*cmd);
            if self.fail_write_at == Some(n) {
                return Err(io::Error::other("injected write failure"));
            }
            assert_eq!(cmd.opcode, NVME_CMD_WRITE);
            assert!(cmd.is_fua(), "every write command must set FUA bit 30");
            assert_eq!(cmd.nsid, self.geometry.nsid);
            assert_eq!(cmd.addr, 0);
            assert_eq!(cmd.data_len as usize, data.len());
            assert_eq!(cmd.timeout_ms, self.timeout_ms);
            let blk = self.geometry.block_bytes as usize;
            let count = cmd.block_count() as usize;
            assert_eq!(count * blk, data.len());
            let slba = cmd.slba();
            for i in 0..count {
                let src = &data[i * blk..(i + 1) * blk];
                self.blocks.insert(slba + i as u64, src.to_vec());
            }
            Ok(())
        }

        fn submit_flush(&mut self, cmd: &NvmeUringCmd) -> io::Result<()> {
            self.flush_calls += 1;
            self.commands.lock().unwrap().push(*cmd);
            if self.fail_flush {
                return Err(io::Error::other("injected flush failure"));
            }
            assert_eq!(cmd.opcode, NVME_CMD_FLUSH);
            assert_eq!(cmd.nsid, self.geometry.nsid);
            assert_eq!(cmd.data_len, 0);
            assert_eq!(cmd.addr, 0);
            assert_eq!(cmd.cdw10, 0);
            assert_eq!(cmd.cdw11, 0);
            assert_eq!(cmd.cdw12, 0);
            assert_eq!(cmd.timeout_ms, self.timeout_ms);
            Ok(())
        }
    }

    fn make_batch(first: u64, view: u64, parent: u64, payloads: &[&[u8]]) -> (Vec<u8>, u64) {
        let mut records = Records::new();
        for payload in payloads {
            records.push(payload);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), view, parent, &records);
        (out, hash)
    }

    #[test]
    fn rejects_invalid_geometry_and_unit_configurations() {
        // unit smaller than native block size
        let geom_8k = NvmeGeometry {
            nsid: 1,
            block_bytes: 8192,
            total_blocks: 16,
            max_transfer_bytes: 65_536,
        };
        assert_eq!(
            NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_8k, 0), 4096)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // namespace smaller than one full unit (7 * 512 < 4096)
        let geom_tiny = NvmeGeometry {
            nsid: 1,
            block_bytes: 512,
            total_blocks: 7,
            max_transfer_bytes: 16_384,
        };
        assert_eq!(
            NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_tiny, 0), 4096)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // max_transfer_bytes smaller than one 4 KiB store unit
        let geom_small_mdts = NvmeGeometry {
            nsid: 1,
            block_bytes: 512,
            total_blocks: 64,
            max_transfer_bytes: 2048,
        };
        assert_eq!(
            NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_small_mdts, 0), 4096)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        // unit_bytes not a valid store unit (2048 < MIN_UNIT, 12288 not power of two)
        let geom_512 = NvmeGeometry {
            nsid: 1,
            block_bytes: 512,
            total_blocks: 64,
            max_transfer_bytes: 65_536,
        };
        assert!(NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_512, 0), 2048).is_err());
        assert!(NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_512, 0), 12_288).is_err());
        assert!(NvmeBlockDevice::new(RecordingNvmeRunner::new(geom_512, 0), 131_072).is_err());
    }

    #[test]
    fn validate_rw_cmd_checks_every_command_field() {
        let geom = NvmeGeometry {
            nsid: 3,
            block_bytes: 4096,
            total_blocks: 64,
            max_transfer_bytes: 65_536,
        };
        let mut w = zr_io::nvme::encode_write_fua(3, 5, 2, 4096, 0, 1000).unwrap();
        assert!(validate_rw_cmd(geom, 1000, true, &w, 8192).is_ok());
        // Mismatched buffer length
        assert!(validate_rw_cmd(geom, 1000, true, &w, 4096).is_err());
        // Read vs write opcode mismatch
        assert!(validate_rw_cmd(geom, 1000, false, &w, 8192).is_err());
        // Mismatched timeout
        assert!(validate_rw_cmd(geom, 500, true, &w, 8192).is_err());
        // Missing FUA on write
        w.cdw12 &= !NVME_RW_FUA;
        assert!(validate_rw_cmd(geom, 1000, true, &w, 8192).is_err());
        w.cdw12 |= NVME_RW_FUA;
        // Non-zero raw buffer address supplied by caller
        w.addr = 0x1000;
        assert!(validate_rw_cmd(geom, 1000, true, &w, 8192).is_err());
        w.addr = 0;
        // Wrong namespace id
        w.nsid = 4;
        assert!(validate_rw_cmd(geom, 1000, true, &w, 8192).is_err());
        w.nsid = 3;
        // Unexpected reserved field
        w.flags = 1;
        assert!(validate_rw_cmd(geom, 1000, true, &w, 8192).is_err());

        // Read with unexpected FUA bit is rejected by the default runner check.
        let r_fua = zr_io::nvme::encode_read_with_fua(3, 5, 1, 4096, 0, true, 1000).unwrap();
        assert!(validate_rw_cmd(geom, 1000, false, &r_fua, 4096).is_err());
        let r = zr_io::nvme::encode_read(3, 5, 1, 4096, 0, 1000).unwrap();
        assert!(validate_rw_cmd(geom, 1000, false, &r, 4096).is_ok());
    }

    #[test]
    fn scales_512e_blocks_splits_high_64bit_lba_and_chunks_at_mdts() {
        // 512-byte native LBAs with 4 KiB store write units (8 blocks per unit),
        // odd trailing 5 blocks ignored, and MDTS = 10 KiB (20 blocks -> 2 units/cmd).
        let unit_capacity = (1u64 << 30) + 10;
        let geom = NvmeGeometry {
            nsid: 7,
            block_bytes: 512,
            total_blocks: unit_capacity * 8 + 5,
            max_transfer_bytes: 10 * 1024,
        };
        let mut dev = NvmeBlockDevice::new(RecordingNvmeRunner::new(geom, 2500), 4096).unwrap();
        assert_eq!(dev.unit_bytes(), 4096);
        assert_eq!(dev.total_units(), unit_capacity);
        assert_eq!(dev.blocks_per_unit(), 8);
        assert_eq!(dev.max_units_per_cmd(), 2);
        assert_eq!(dev.geometry(), geom);

        // Pick a unit LBA whose native block address crosses u32::MAX:
        // unit_lba = 0x2000_0003 -> slba = 0x1_0000_0018 (cdw11 = 1, cdw10 = 0x18).
        let start_unit = 0x2000_0003u64;
        let mut payload = vec![0u8; 5 * 4096];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = ((i * 31 + 7) & 0xff) as u8;
        }
        dev.write_units_fua(start_unit, &payload).unwrap();

        let cmds = dev.runner().recorded();
        assert_eq!(
            cmds.len(),
            3,
            "5 units with max 2/cmd must issue 3 commands"
        );

        // Chunk 0: 2 units = 16 blocks at slba 0x1_0000_0018.
        assert_eq!(cmds[0].opcode, NVME_CMD_WRITE);
        assert_eq!(cmds[0].nsid, 7);
        assert_eq!(cmds[0].cdw10, 0x0000_0018);
        assert_eq!(cmds[0].cdw11, 0x0000_0001);
        assert_eq!(cmds[0].slba(), 0x0000_0001_0000_0018);
        assert_eq!(cmds[0].cdw12, NVME_RW_FUA | 15);
        assert_eq!(cmds[0].block_count(), 16);
        assert_eq!(cmds[0].data_len, 8192);
        assert_eq!(cmds[0].timeout_ms, 2500);

        // Chunk 1: 2 units = 16 blocks at slba 0x1_0000_0028.
        assert_eq!(cmds[1].slba(), 0x0000_0001_0000_0028);
        assert_eq!(cmds[1].cdw12, NVME_RW_FUA | 15);
        assert_eq!(cmds[1].data_len, 8192);

        // Chunk 2: 1 unit = 8 blocks at slba 0x1_0000_0038.
        assert_eq!(cmds[2].slba(), 0x0000_0001_0000_0038);
        assert_eq!(cmds[2].cdw12, NVME_RW_FUA | 7);
        assert_eq!(cmds[2].data_len, 4096);

        // Read back the same 5 units and verify FUA is clear on reads.
        dev.runner().clear_recorded();
        let mut read_back = vec![0u8; 5 * 4096];
        dev.read_units(start_unit, &mut read_back).unwrap();
        assert_eq!(read_back, payload);
        let rcmds = dev.runner().recorded();
        assert_eq!(rcmds.len(), 3);
        for rc in &rcmds {
            assert_eq!(rc.opcode, NVME_CMD_READ);
            assert!(!rc.is_fua());
        }
        assert_eq!(rcmds[0].slba(), 0x0000_0001_0000_0018);
        assert_eq!(rcmds[2].block_count(), 8);

        // Flush emits a single NVME_CMD_FLUSH command.
        dev.runner().clear_recorded();
        dev.flush().unwrap();
        let fcmds = dev.runner().recorded();
        assert_eq!(fcmds.len(), 1);
        assert_eq!(fcmds[0].opcode, NVME_CMD_FLUSH);
        assert_eq!(fcmds[0].nsid, 7);
        assert_eq!(fcmds[0].timeout_ms, 2500);

        // Out-of-bounds, empty, and unaligned arguments fail before submitting
        // and do not latch the stop flag.
        dev.runner().clear_recorded();
        let mut one = [0u8; 4096];
        assert_eq!(
            dev.read_units(unit_capacity, &mut one).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            dev.write_units_fua(unit_capacity, &one).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            dev.write_units_fua(0, &[]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            dev.write_units_fua(0, &[0u8; 512]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(dev.runner().recorded().is_empty());
        assert!(!dev.stopped());
    }

    #[test]
    fn write_and_flush_errors_latch_stop_without_retry() {
        let geom = NvmeGeometry {
            nsid: 1,
            block_bytes: 4096,
            total_blocks: 16,
            max_transfer_bytes: 4096,
        };

        // Fail on the 2nd write chunk (index 1) of a 3-unit write.
        let mut runner = RecordingNvmeRunner::new(geom, 0);
        runner.fail_write_at = Some(1);
        let mut dev = NvmeBlockDevice::new(runner, 4096).unwrap();
        let data = vec![0x5au8; 3 * 4096];
        assert!(dev.write_units_fua(0, &data).is_err());
        assert!(dev.stopped());
        assert_eq!(
            dev.runner().write_calls,
            2,
            "failed chunk must not be retried and chunk 3 must not be sent"
        );
        assert_eq!(dev.runner().flush_calls, 0);

        // Subsequent operations fail immediately with zero commands sent.
        let mut buf = [0u8; 4096];
        assert!(dev.read_units(0, &mut buf).is_err());
        assert!(dev.write_units_fua(0, &buf).is_err());
        assert!(dev.flush().is_err());
        assert_eq!(dev.runner().recorded().len(), 2);

        // Flush failure also latches stop without retry.
        let mut runner2 = RecordingNvmeRunner::new(geom, 0);
        runner2.fail_flush = true;
        let mut dev2 = NvmeBlockDevice::new(runner2, 4096).unwrap();
        assert!(dev2.flush().is_err());
        assert!(dev2.stopped());
        assert_eq!(dev2.runner().flush_calls, 1);
        assert!(dev2.flush().is_err());
        assert_eq!(dev2.runner().flush_calls, 1);

        // Read error returns Err without retry and does not latch write-stop.
        let mut runner3 = RecordingNvmeRunner::new(geom, 0);
        runner3.fail_read_at = Some(0);
        let dev3 = NvmeBlockDevice::new(runner3, 4096).unwrap();
        assert!(dev3.read_units(0, &mut buf).is_err());
        assert!(!dev3.stopped());
        assert_eq!(dev3.runner().read_calls.load(Ordering::Relaxed), 1);
        assert!(dev3.read_units(0, &mut buf).is_ok());
    }

    #[test]
    fn block_store_end_to_end_over_nvme_block_device() {
        let secret = LogSecret::new(0x9e37_79b9_7f4a_7c15);
        let cfg = BlockConfig::new(4096, 10, 3, 42, 3, 0x2026_0e02);
        let req = cfg.required_units().unwrap();
        // Exercise 512e (8 native blocks per 4 KiB unit) with MDTS = 8 KiB
        // so multi-unit zeroing/writes also exercise chunking end-to-end.
        let geom = NvmeGeometry {
            nsid: 1,
            block_bytes: 512,
            total_blocks: (req + 2) * 8 + 3,
            max_transfer_bytes: 8192,
        };
        let dev = NvmeBlockDevice::new(RecordingNvmeRunner::new(geom, 5000), 4096).unwrap();
        let mut store = BlockStore::format(dev, cfg, secret).unwrap();

        let (b1, h1) = make_batch(1, 1, 0, &[b"nvme-alpha", b"nvme-beta"]);
        let i1 = store.append(&b1).unwrap();
        assert_eq!(i1.seq, 1);

        let big = [0x44u8; 5000];
        let (b2, h2) = make_batch(3, 1, h1, &[&big]);
        let i2 = store.append(&b2).unwrap();
        assert_eq!(i2.seq, 1);
        assert_eq!(i2.units, 2);

        // Rotate to segment 2.
        let (b3, h3) = make_batch(4, 2, h2, &[b"nvme-seg2"]);
        let i3 = store.append(&b3).unwrap();
        assert_eq!(i3.seq, 2);
        assert_eq!(store.seal_active().unwrap(), Some(2));

        // Release segment 1, freeing its slot, then recycle it in segment 3.
        let rel = store.release(Lsn(3)).unwrap();
        assert_eq!(rel.slots_freed, 1);
        assert_eq!(
            store.table().slots[i1.slot_index as usize].state,
            SlotState::Free
        );

        let (b4, h4) = make_batch(5, 2, h3, &[b"nvme-seg3-a"]);
        let (b5, _h5) = make_batch(6, 2, h4, &[b"nvme-seg3-b"]);
        store.append(&b4).unwrap();
        store.append(&b5).unwrap();

        // Truncate back to LSN 5.
        assert_eq!(store.truncate_after(Lsn(5)).unwrap(), 1);

        // Reopen cleanly and verify offline read-only inspection is clean.
        let dev = store.into_device();
        let writes: Vec<NvmeUringCmd> = dev
            .runner()
            .recorded()
            .into_iter()
            .filter(|c| c.opcode == NVME_CMD_WRITE)
            .collect();
        assert!(!writes.is_empty());
        assert!(writes.iter().all(NvmeUringCmd::is_fua));

        let reopened = BlockStore::open(dev, secret).unwrap();
        assert_eq!(reopened.read_batch(Lsn(4)).unwrap(), b3);
        assert_eq!(reopened.read_batch(Lsn(5)).unwrap(), b4);
        assert_eq!(reopened.last_chain_hash(), h4);

        let inspection = dump_device_summary(reopened.device(), Some(secret)).unwrap();
        assert!(
            inspection.is_clean(),
            "unexpected findings: {:?}",
            inspection.findings
        );
        let runner = reopened.into_device().into_runner();
        assert!(runner.write_calls > 0);
    }

    #[test]
    fn clamped_max_transfer_bytes_bounds_max_units_per_cmd_and_chunks_writes() {
        let clamped = zr_io::nvme::clamp_transfer_bytes(Some(1 << 20), 4096, Some(16), None, 4096);
        assert_eq!(clamped, 16 * 1024);
        let geom = NvmeGeometry {
            nsid: 1,
            block_bytes: 4096,
            total_blocks: 32,
            max_transfer_bytes: clamped,
        };
        let mut dev = NvmeBlockDevice::new(RecordingNvmeRunner::new(geom, 0), 4096).unwrap();
        assert_eq!(dev.max_units_per_cmd(), 4);

        // Single transfer of exactly max_units_per_cmd issues one command.
        let exact = vec![0x11u8; 4 * 4096];
        dev.write_units_fua(0, &exact).unwrap();
        assert_eq!(dev.runner().recorded().len(), 1);
        assert_eq!(dev.runner().recorded()[0].block_count(), 4);

        // Larger transfer chunks cleanly at max_units_per_cmd (4 + 4 + 2).
        dev.runner().clear_recorded();
        let larger = vec![0x22u8; 10 * 4096];
        dev.write_units_fua(4, &larger).unwrap();
        let cmds = dev.runner().recorded();
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].block_count(), 4);
        assert_eq!(cmds[1].block_count(), 4);
        assert_eq!(cmds[2].block_count(), 2);

        let mut read_back = vec![0u8; larger.len()];
        dev.read_units(4, &mut read_back).unwrap();
        assert_eq!(read_back, larger);
    }
}
