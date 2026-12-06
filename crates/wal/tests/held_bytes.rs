//! Tests for [`LogReader::held_bytes`] on [`WalReader`].

use zero_rs_wal::{Wal, WalConfig};
use zr_core::{Log, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn append_sync(wal: &mut Wal, payload: &[u8]) -> Lsn {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(done) = wal.poll_append() {
            return done.unwrap();
        }
    }
}

#[test]
fn held_bytes_tracks_durable_segments_across_rolls_and_releases() {
    const SEG: u64 = 16_384;
    let d = disk();
    let mut wal = Wal::open(
        d.dir("log"),
        WalConfig {
            segment_size: SEG,
            ..WalConfig::default()
        },
    )
    .unwrap();
    let mut reader = wal.reader().unwrap();

    // Empty log holds 0 bytes for every position.
    assert_eq!(reader.held_bytes(Lsn(0)), Some(0));
    assert_eq!(reader.held_bytes(Lsn(1)), Some(0));
    assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

    // Records in segment 1 hold exactly 1 segment until past durable.
    let first_lsn = append_sync(&mut wal, &[0x11; 256]);
    assert_eq!(first_lsn, Lsn(1));
    assert_eq!(reader.held_bytes(Lsn(1)), Some(SEG));
    assert_eq!(reader.held_bytes(Lsn(2)), Some(0));

    // Append until 3 segments hold durable records, recording where each new segment begins.
    let mut seg_starts = vec![Lsn(1)];
    let mut prev_segs = wal.segments();
    while seg_starts.len() < 3 {
        let lsn = append_sync(&mut wal, &[0x22; 2048]);
        let now_segs = wal.segments();
        if now_segs > prev_segs {
            seg_starts.push(lsn);
            prev_segs = now_segs;
        }
    }
    let last = wal.last();
    let s2 = seg_starts[1];
    let s3 = seg_starts[2];

    assert_eq!(reader.held_bytes(Lsn(1)), Some(3 * SEG));
    assert_eq!(reader.held_bytes(Lsn(s2.0 - 1)), Some(3 * SEG));
    assert_eq!(reader.held_bytes(s2), Some(2 * SEG));
    assert_eq!(reader.held_bytes(Lsn(s3.0 - 1)), Some(2 * SEG));
    assert_eq!(reader.held_bytes(s3), Some(SEG));
    assert_eq!(reader.held_bytes(last), Some(SEG));
    assert_eq!(reader.held_bytes(last.next()), Some(0));
    assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

    // Releasing segment 1 reduces held bytes for positions at or before s2.
    reader.release_before(s2).unwrap();
    assert_eq!(wal.first(), s2);
    assert_eq!(reader.held_bytes(Lsn(1)), Some(2 * SEG));
    assert_eq!(reader.held_bytes(s2), Some(2 * SEG));
    assert_eq!(reader.held_bytes(s3), Some(SEG));
    assert_eq!(reader.held_bytes(last.next()), Some(0));

    // Releasing segment 2 leaves only segment 3.
    reader.release_before(s3).unwrap();
    assert_eq!(wal.first(), s3);
    assert_eq!(reader.held_bytes(Lsn(1)), Some(SEG));
    assert_eq!(reader.held_bytes(s3), Some(SEG));
    assert_eq!(reader.held_bytes(last.next()), Some(0));
}

#[test]
fn held_bytes_excludes_unsynced_in_flight_roll() {
    const SEG: u64 = 16_384;
    let d = disk();
    let mut wal = Wal::open(
        d.dir("log"),
        WalConfig {
            segment_size: SEG,
            ..WalConfig::default()
        },
    )
    .unwrap();
    let reader = wal.reader().unwrap();

    // Fill segment 1 until the very next append rolls to segment 2.
    let mut records = Records::new();
    records.push(&[0x33; 4096]);
    loop {
        let before_segs = wal.segments();
        wal.begin_append(&records).unwrap();
        if wal.segments() > before_segs {
            // Segment 2 has been pushed while the write is still in flight.
            assert_eq!(reader.held_bytes(Lsn(1)), Some(before_segs as u64 * SEG));
            loop {
                if let Some(done) = wal.poll_append() {
                    done.unwrap();
                    break;
                }
            }
            assert_eq!(
                reader.held_bytes(Lsn(1)),
                Some((before_segs as u64 + 1) * SEG)
            );
            break;
        }
        loop {
            if let Some(done) = wal.poll_append() {
                done.unwrap();
                break;
            }
        }
    }
}
