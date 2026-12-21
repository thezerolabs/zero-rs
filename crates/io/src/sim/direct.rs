//! Reads of the simulated disk past the system's cache ([`File::read_direct`](crate::File)), the
//! drive's own cache, and the writes a test aims to be lost or put astray.
//!
//! A read past the cache returns what the medium holds: what a crash of the machine would leave,
//! had every write still on its way been kept. A write the drive reported durable and lost, or put
//! at another place, shows there at once, though reads through the cache go on seeing it where it
//! belongs ([`Faults::lost_write`](super::Faults::lost_write)). Writes not yet synced are seen, as
//! the system writes them out before it reads past its cache.
//!
//! Unless the drive answers from its own cache ([`Faults::drive_cache`](super::Faults)): it then
//! returns what reads through the cache see, a write it lost or put astray included. That cache
//! is the one reads through the system's cache see: the two differ only in the writes the drive
//! lost or put astray since the last crash of the machine, and both lose them at that crash. A
//! read so answered at the place a write went astray to sees the place's old content, where the
//! drive's cache would hold the write as well; the model is kinder there than a drive.

use std::collections::BTreeMap;
use std::io;

use zr_base::Rng;

use super::{Disk, Fate, FileState, Pend, SimDisk, injected, lie, persistent_read_error};

/// The writes a test has aimed, for the files of each directory.
#[derive(Default)]
pub(super) struct Aims {
    by_dir: BTreeMap<String, Aim>,
}

/// Writes of the files of one directory, which a sync reports durable, to be lost or put astray.
struct Aim {
    /// How many such writes to pass over first.
    skip: u64,
    /// How many after them.
    n: u64,
    astray: bool,
}

impl Aims {
    /// The fate of the next write of a file of `dir`, of `len` bytes at `offset`, that a sync
    /// reports durable, where the file's durable content is `durable` bytes long, if a test aimed
    /// it; nothing is drawn otherwise. One put astray goes where
    /// [`Faults::misdirected_write`](super::Faults::misdirected_write) would put it.
    pub(super) fn fate(
        &mut self,
        dir: &str,
        rng: &mut Rng,
        offset: usize,
        len: usize,
        durable: usize,
    ) -> Option<Fate> {
        let aim = self.by_dir.get_mut(dir)?;
        if aim.skip > 0 {
            aim.skip -= 1;
            return None;
        }
        aim.n -= 1;
        let fate = match aim.astray {
            false => Fate::Lost,
            true => {
                let astray = super::Faults {
                    lost_write: (0, 1),
                    misdirected_write: (1, 1),
                    ..super::Faults::default()
                };
                lie(rng, &astray, offset, len, durable)
            }
        };
        if aim.n == 0 {
            self.by_dir.remove(dir);
        }
        Some(fate)
    }

    fn aim(&mut self, dir: &str, skip: u64, n: u64, astray: bool) {
        match n {
            0 => self.by_dir.remove(dir),
            _ => self.by_dir.insert(dir.to_string(), Aim { skip, n, astray }),
        };
    }
}

impl FileState {
    /// Reads into `buf` what the medium holds at `offset` of the file, with what is on its way to
    /// it laid over, up to the file's length as reads see it: what was never written there, or
    /// was lost, reads as zero. Returns how many bytes it read.
    fn read_medium(&self, offset: u64, buf: &mut [u8]) -> usize {
        let len = self.current.len();
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(len);
        let n = buf.len().min(len - start);
        let end = start + n;
        let out = &mut buf[..n];
        out.fill(0);
        let held = self.durable.len().min(end);
        if held > start {
            out[..held - start].copy_from_slice(&self.durable[start..held]);
        }
        for pend in self.handed.iter().map(|(_, p)| p).chain(&self.pending) {
            match pend {
                Pend::Write { offset, data } => {
                    let at = *offset as usize;
                    let (from, to) = (at.max(start), (at + data.len()).min(end));
                    if from < to {
                        out[from - start..to - start].copy_from_slice(&data[from - at..to - at]);
                    }
                }
                Pend::SetLen(cut) => {
                    let cut = (*cut as usize).max(start);
                    if cut < end {
                        out[cut - start..].fill(0);
                    }
                }
            }
        }
        n
    }
}

impl Disk {
    /// A read past the cache of the file `id`: it can stall, fail and find a bit rotted as a read
    /// through the cache can, and is answered from the medium or, by the chance of
    /// [`Faults::drive_cache`](super::Faults), from the drive's cache.
    pub(super) fn read_direct(
        &mut self,
        id: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        self.stall();
        if self.undisturbed == 0 {
            let durable_len = self.files[&id].durable.len() as u64;
            let start = offset.min(durable_len);
            let end = offset.saturating_add(buf.len() as u64).min(durable_len);
            if self.persistent_read_fails(id, start, end, true) {
                return Err(persistent_read_error());
            }
        }
        if self.read_fails(id, false) {
            return Err(injected("read"));
        }
        self.rot(id, offset, buf.len());
        let (n, d) = self.faults.drive_cache;
        let cached = n > 0 && self.undisturbed == 0 && self.rng.chance(n, d);
        let f = &self.files[&id];
        let read = match cached {
            true => {
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(f.current.len());
                let read = buf.len().min(f.current.len() - start);
                buf[..read].copy_from_slice(&f.current[start..start + read]);
                read
            }
            false => f.read_medium(offset, buf),
        };
        self.stats.direct_reads += 1;
        self.stats.drive_cache_reads += u64::from(cached);
        if let Some(d) = self.dir_of(id) {
            d.stats.direct_reads += 1;
            d.stats.drive_cache_reads += u64::from(cached);
        }
        Ok(read)
    }
}

impl SimDisk {
    /// Makes the files of the directory at `path` lose `n` writes on their way to the medium,
    /// after passing over `skip`: of the writes that their syncs report durable from now on,
    /// each counted once, as [`Faults::lost_write`](super::Faults::lost_write) loses one by
    /// chance. Reads through the cache go on seeing each where it belongs until a crash of the
    /// machine; a read past it ([`File::read_direct`](crate::File::read_direct)) sees the medium.
    /// Each is counted in [`SimStats::lost_writes`](super::SimStats::lost_writes). It replaces
    /// what was aimed at the directory before; zero disarms it. Nothing is aimed while the disk
    /// is [undisturbed](SimDisk::undisturbed), and nothing is drawn at random.
    pub fn lose_writes_in(&self, path: &str, skip: u64, n: u64) {
        self.lock().aims.aim(path, skip, n, false);
    }

    /// As [`SimDisk::lose_writes_in`], of writes that reach the medium at another place of
    /// their file, as [`Faults::misdirected_write`](super::Faults::misdirected_write) puts one,
    /// the place drawn at random; one with no other place to go is lost. Each is counted in
    /// [`SimStats::misdirected_writes`](super::SimStats::misdirected_writes), or as lost.
    pub fn misdirect_writes_in(&self, path: &str, skip: u64, n: u64) {
        self.lock().aims.aim(path, skip, n, true);
    }
}

#[cfg(test)]
mod tests {
    use crate::clock::SimClock;
    use crate::fs::File;
    use crate::sim::{Faults, SimDisk};

    fn disk(seed: u64) -> SimDisk {
        SimDisk::new(seed, SimClock::new(0))
    }

    fn direct(f: &dyn File, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0xa5; len];
        let n = f.read_direct(offset, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    fn cached(f: &dyn File, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0xa5; len];
        let n = f.read_at(offset, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    /// The draws of the disk's random source still to come, a few of them.
    fn draws(disk: &SimDisk) -> Vec<u64> {
        let mut rng = disk.lock().rng.clone();
        (0..4).map(|_| rng.next_u64()).collect()
    }

    #[test]
    fn a_direct_read_returns_the_mediums_block_where_the_cache_holds_one_the_drive_lost() {
        let disk = disk(1);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.write_at(0, &[1; 8192]).unwrap();
        f.sync().unwrap();
        disk.lose_writes_in("p", 0, 1);
        f.write_at(4096, &[2; 4096]).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.stats().lost_writes, 1);
        assert_eq!(
            cached(&*f, 4096, 4096),
            [2; 4096],
            "the cache holds the write"
        );
        assert_eq!(direct(&*f, 4096, 4096), [1; 4096], "the medium does not");
        assert_eq!(direct(&*f, 4000, 100), [1; 100]);
        let stats = disk.stats_in("p");
        assert_eq!((stats.direct_reads, stats.drive_cache_reads), (2, 0));
        // A crash of the machine leaves what the medium held, as the direct read saw it.
        disk.crash();
        let f = disk.dir("p").open("a").unwrap();
        assert_eq!(cached(&*f, 4096, 4096), [1; 4096]);
        assert_eq!(direct(&*f, 0, 9000), [1; 8192]);
    }

    #[test]
    fn a_direct_read_sees_a_write_put_astray_where_it_went_and_not_where_it_belongs() {
        let disk = disk(2);
        let dir = disk.dir("p");
        let (mut f, mut g) = (dir.create("a").unwrap(), dir.create("b").unwrap());
        f.write_at(0, &[1; 16 * 512]).unwrap();
        f.sync().unwrap();
        disk.misdirect_writes_in("p", 1, 1);
        g.write_at(0, &[3; 512]).unwrap();
        g.sync().unwrap();
        f.write_at(512, &[2; 512]).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.stats().misdirected_writes, 1);
        assert_eq!(
            direct(&*g, 0, 512),
            [3; 512],
            "the write passed over reached its place"
        );
        let medium = direct(&*f, 0, 16 * 512);
        assert_eq!(medium[512..1024], [1; 512], "the one aimed did not");
        let astray: Vec<usize> = (0..16).filter(|s| medium[s * 512] == 2).collect();
        assert_eq!(astray.len(), 1, "it is in one other sector");
        assert!(medium[astray[0] * 512..][..512].iter().all(|&b| b == 2));
        let rest = (0..16).filter(|s| *s != 1 && *s != astray[0]);
        assert!(
            rest.flat_map(|s| &medium[s * 512..][..512])
                .all(|&b| b == 1)
        );
        assert_eq!(cached(&*f, 0, 16 * 512)[512..1024], [2; 512]);
    }

    #[test]
    fn a_direct_read_sees_writes_not_yet_synced_and_zeros_where_nothing_reached_the_medium() {
        let disk = disk(3);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1; 1000]).unwrap();
        f.sync().unwrap();
        f.set_len(100).unwrap();
        f.write_at(200, &[4; 50]).unwrap();
        let mut want = vec![1; 100];
        want.resize(200, 0);
        want.extend([4; 50]);
        assert_eq!(direct(&*f, 0, 1000), want, "not synced, and seen");
        assert_eq!(direct(&*f, 250, 10), []);
        f.sync().unwrap();
        // A write that would have made the file longer, and was lost.
        disk.lose_writes_in("p", 0, 1);
        f.write_at(250, &[5; 50]).unwrap();
        f.sync().unwrap();
        assert_eq!(f.len().unwrap(), 300);
        let mut want = vec![4; 10];
        want.resize(60, 0);
        assert_eq!(direct(&*f, 240, 100), want, "lost, and read as zeros");
    }

    #[test]
    fn the_drives_cache_answers_a_share_of_direct_reads_until_a_crash_of_the_machine() {
        let disk = disk(4);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.write_at(0, &[1; 4096]).unwrap();
        f.sync().unwrap();
        disk.lose_writes_in("p", 0, 1);
        f.write_at(0, &[2; 4096]).unwrap();
        f.sync().unwrap();
        disk.set_faults(Faults {
            drive_cache: (1, 1),
            ..Faults::default()
        });
        assert_eq!(
            direct(&*f, 0, 4096),
            [2; 4096],
            "answered from the drive's cache"
        );
        disk.set_faults(Faults {
            drive_cache: (1, 2),
            ..Faults::default()
        });
        let mut seen = [0u32; 3];
        for _ in 0..200 {
            seen[direct(&*f, 0, 1)[0] as usize] += 1;
        }
        assert!(seen[1] > 50 && seen[2] > 50, "{seen:?}");
        let stats = disk.stats();
        assert_eq!(stats.direct_reads, 201);
        assert_eq!(stats.drive_cache_reads, 1 + u64::from(seen[2]));
        // The process alone dies: the drive keeps its cache.
        disk.crash_process();
        let f = disk.dir("p").open("a").unwrap();
        disk.set_faults(Faults {
            drive_cache: (1, 1),
            ..Faults::default()
        });
        assert_eq!(direct(&*f, 0, 4096), [2; 4096]);
        // The machine: it loses it, with what it held that the medium did not.
        disk.crash();
        let f = disk.dir("p").open("a").unwrap();
        assert_eq!(direct(&*f, 0, 4096), [1; 4096]);
        assert_eq!(cached(&*f, 0, 4096), [1; 4096]);
    }

    #[test]
    fn aimed_writes_are_those_of_the_directory_after_those_passed_over() {
        let disk = disk(5);
        let (p, q) = (disk.dir("p"), disk.dir("q"));
        let (mut a, mut b) = (p.create("a").unwrap(), q.create("b").unwrap());
        disk.lose_writes_in("p", 2, 2);
        for i in 0..6u8 {
            b.write_at(u64::from(i) * 100, &[i + 1; 100]).unwrap();
            b.sync().unwrap();
            a.write_at(u64::from(i) * 100, &[i + 1; 100]).unwrap();
            a.sync().unwrap();
        }
        let got = direct(&*a, 0, 600);
        let firsts: Vec<u8> = got.chunks(100).map(|c| c[0]).collect();
        assert_eq!(firsts, [1, 2, 0, 0, 5, 6]);
        assert_eq!(direct(&*b, 0, 600), cached(&*b, 0, 600));
        assert_eq!(disk.stats_in("p").lost_writes, 2);
        assert_eq!(disk.stats_in("q").lost_writes, 0);
        // Zero disarms it; a new aim replaces the old.
        disk.lose_writes_in("p", 0, 5);
        disk.lose_writes_in("p", 0, 0);
        a.write_at(0, &[9; 10]).unwrap();
        a.sync().unwrap();
        assert_eq!(direct(&*a, 0, 10), [9; 10]);
        // Not while the disk is undisturbed.
        disk.lose_writes_in("p", 0, 1);
        disk.undisturbed(|| {
            a.write_at(0, &[8; 10]).unwrap();
            a.sync().unwrap();
        });
        assert_eq!(direct(&*a, 0, 10), [8; 10]);
        a.write_at(0, &[7; 10]).unwrap();
        a.sync().unwrap();
        assert_eq!(direct(&*a, 0, 10), [8; 10], "the aim was still there");
    }

    #[test]
    fn a_direct_read_draws_nothing_while_its_faults_are_none() {
        // Two disks of one seed, asked the same, but for the direct reads and an aim at another
        // directory on one of them: their draws stay the same.
        let (one, two) = (disk(6), disk(6));
        let mut files = Vec::new();
        for disk in [&one, &two] {
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[1; 4096]).unwrap();
            f.sync().unwrap();
            files.push(f);
        }
        for at in [0, 7, 4000, 5000] {
            direct(&*files[0], at, 300);
        }
        assert_eq!(files[0].direct_read_align().unwrap(), 1);
        assert_eq!(draws(&one), draws(&two));
        one.misdirect_writes_in("q", 0, 1);
        for f in &mut files {
            f.write_at(0, &[2; 4096]).unwrap();
            f.sync().unwrap();
        }
        assert_eq!(draws(&one), draws(&two));
        assert_eq!(direct(&*files[0], 0, 4096), [2; 4096]);
    }

    #[test]
    fn a_direct_read_fails_as_a_read_does_and_takes_the_disks_alignment() {
        let disk = disk(7);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1; 100]).unwrap();
        disk.fail_next_reads_in("p", 1);
        let mut buf = [0u8; 10];
        assert!(f.read_direct(0, &mut buf).is_err());
        assert_eq!(f.read_direct(0, &mut buf).unwrap(), 10);
        assert_eq!(disk.stats().failed_reads, 1);
        disk.set_direct_align(4096);
        assert_eq!(f.direct_read_align().unwrap(), 4096);
        disk.crash();
        assert!(
            f.read_direct(0, &mut buf).is_err(),
            "a handle from before a crash"
        );
    }
}
