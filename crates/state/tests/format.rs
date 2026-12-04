//! The settings fixed at format and a file's id by its place.

use zero_rs_state::format::{
    BOUNDARY_MAX, FORMAT_VERSION, FileId, FormatError, INDEX_MAX, JOB_MAX, Parity, Settings,
    TableSettings,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn out_of_range(err: FormatError) -> (&'static str, u64) {
    match err {
        FormatError::OutOfRange { what, value, .. } => (what, value),
        other => panic!("expected a value out of range, got {other:?}"),
    }
}

#[test]
fn ids_by_place_at_their_limits() {
    let boundaries = [1, 2, 3, 1 << 20, BOUNDARY_MAX - 1, BOUNDARY_MAX];
    let jobs = [0, 1, 2, JOB_MAX - 1, JOB_MAX];
    let indexes = [0, 1, 2, INDEX_MAX - 1, INDEX_MAX];
    for &b in &boundaries {
        for &j in &jobs {
            for &i in &indexes {
                let id = FileId::new(b, j, i).unwrap();
                assert_eq!(id.get(), (b << 20) | (u64::from(j) << 12) | u64::from(i));
                assert_eq!((id.boundary(), id.job(), id.index()), (b, j, i));
                assert_eq!(FileId::from_u64(id.get()).unwrap(), id);
                assert_eq!(FileId::parse_file_name(&id.file_name()), Some(id));
                assert_eq!(FileId::parse_file_name(&id.temp_name()), None);
            }
        }
    }
    // Every value with a boundary decodes, and packs back to itself.
    let mut rng = Rng(11);
    for _ in 0..100_000 {
        let raw = rng.next() | 1 << 20;
        let id = FileId::from_u64(raw).unwrap();
        assert_eq!(id.get(), raw);
        assert_eq!(
            FileId::new(id.boundary(), id.job(), id.index()).unwrap(),
            id
        );
    }
    // Ids sort as their places: by boundary, then job, then index.
    let a = FileId::new(5, JOB_MAX, INDEX_MAX).unwrap();
    let b = FileId::new(6, 0, 0).unwrap();
    let c = FileId::new(6, 0, 1).unwrap();
    let d = FileId::new(6, 1, 0).unwrap();
    assert!(a < b && b < c && c < d);

    // Past a limit, refused with its reason.
    assert_eq!(
        out_of_range(FileId::new(0, 0, 0).unwrap_err()),
        ("boundary", 0)
    );
    assert_eq!(
        out_of_range(FileId::new(1 << 44, 0, 0).unwrap_err()),
        ("boundary", 1 << 44)
    );
    assert_eq!(
        out_of_range(FileId::new(u64::MAX, 0, 0).unwrap_err()),
        ("boundary", u64::MAX)
    );
    assert_eq!(
        out_of_range(FileId::new(1, 256, 0).unwrap_err()),
        ("job", 256)
    );
    assert_eq!(
        out_of_range(FileId::new(1, u32::MAX, 0).unwrap_err()),
        ("job", u64::from(u32::MAX))
    );
    assert_eq!(
        out_of_range(FileId::new(1, 0, 4096).unwrap_err()),
        ("file index", 4096)
    );
    for raw in [0, 1, (1 << 20) - 1, 0xfffff] {
        assert_eq!(
            out_of_range(FileId::from_u64(raw).unwrap_err()),
            ("boundary", 0)
        );
    }
    let err = FileId::new(1, 256, 0).unwrap_err();
    assert!(err.to_string().contains("job"), "{err}");

    // Only the one spelling of a run's name names a run.
    let id = FileId::new(0x123, 4, 5).unwrap();
    assert_eq!(id.file_name(), "0000000012304005.run");
    assert_eq!(FileId::parse_file_name("0000000012304005.run"), Some(id));
    for name in [
        "0000000012304005.RUN",
        "000000001230400A.run",
        "000000012304005.run",
        "00000000012304005.run",
        "00000000000fffff.run",
        "+000000012304005.run",
        "0000000012304005",
        "0000000012304005.run.tmp",
    ] {
        assert_eq!(FileId::parse_file_name(name), None, "{name}");
    }
}

fn sample() -> Settings {
    Settings {
        block_size: 16 * 1024,
        table_bytes: 64 << 20,
        snapshot_every: 100_000,
        tier_ratio: 6,
        piece_bytes: 256 << 20,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 7,
                bits: 16,
                kind: 2,
                appended: false,
            },
            TableSettings {
                id: 0xff00,
                bits: 0,
                kind: 0,
                appended: true,
            },
        ],
    }
}

#[test]
fn settings_round_trip_as_bytes() {
    for settings in [Settings::default(), sample()] {
        settings.validate().unwrap();
        let mut bytes = Vec::new();
        settings.encode(&mut bytes);
        assert_eq!(bytes.len(), 40 + 5 * settings.tables.len());
        assert_eq!(&bytes[0..4], &FORMAT_VERSION.to_le_bytes());
        let mut longer = bytes.clone();
        longer.extend_from_slice(b"after");
        let (back, used) = Settings::decode(&longer).unwrap();
        assert_eq!(back, settings);
        assert_eq!(used, bytes.len());
        // Every shorter prefix is refused, never read past.
        for n in 0..bytes.len() {
            assert!(
                Settings::decode(&bytes[..n]).is_err(),
                "a prefix of {n} bytes"
            );
        }
    }
    let mut bytes = Vec::new();
    sample().encode(&mut bytes);
    bytes[0] = 9;
    assert!(matches!(
        Settings::decode(&bytes),
        Err(FormatError::Version { found: 9, .. })
    ));
}

/// A change made to settings.
type Change = Box<dyn Fn(&mut Settings)>;

#[test]
fn settings_outside_the_formats_limits_are_refused() {
    let bad: Vec<(&str, Change)> = vec![
        ("block size", Box::new(|s| s.block_size = 12 * 1024)),
        ("block size", Box::new(|s| s.block_size = 2048)),
        ("block size", Box::new(|s| s.block_size = 128 * 1024)),
        ("table bytes", Box::new(|s| s.table_bytes = 0)),
        ("snapshot every", Box::new(|s| s.snapshot_every = 0)),
        ("tier ratio", Box::new(|s| s.tier_ratio = 1)),
        ("piece bytes", Box::new(|s| s.piece_bytes = 1024)),
        ("merge rule version", Box::new(|s| s.rule_version = 0)),
        ("bits a key", Box::new(|s| s.tables[0].bits = 21)),
        ("kind", Box::new(|s| s.tables[1].kind = 5)),
        ("table order", Box::new(|s| s.tables.swap(0, 1))),
        ("table order", Box::new(|s| s.tables[1].id = 1)),
    ];
    for (what, change) in bad {
        let mut s = sample();
        change(&mut s);
        let err = s.validate().unwrap_err();
        assert!(err.to_string().contains(what), "{what}: {err}");
        // The same settings as bytes are refused when read.
        let mut bytes = Vec::new();
        s.encode(&mut bytes);
        assert!(Settings::decode(&bytes).is_err(), "{what}");
    }
    // A flag no version of the format sets is refused.
    let mut bytes = Vec::new();
    sample().encode(&mut bytes);
    let last = bytes.len() - 1;
    bytes[last] |= 2;
    assert!(Settings::decode(&bytes).is_err());
}

fn differs(recorded: &Settings, configured: &Settings) -> (String, String, String) {
    match recorded.compare(configured).unwrap_err() {
        FormatError::SettingsDiffer {
            field,
            recorded,
            configured,
        } => (field, recorded, configured),
        other => panic!("expected settings that differ, got {other:?}"),
    }
}

#[test]
fn settings_that_differ_are_named_field_by_field() {
    let recorded = sample();
    recorded.compare(&recorded.clone()).unwrap();
    let cases: Vec<(Change, (&str, &str, &str))> = vec![
        (
            Box::new(|s| s.block_size = 32 * 1024),
            ("block size", "16384", "32768"),
        ),
        (
            Box::new(|s| s.table_bytes = 32 << 20),
            ("table bytes", "67108864", "33554432"),
        ),
        (
            Box::new(|s| s.snapshot_every = 7),
            ("snapshot every", "100000", "7"),
        ),
        (Box::new(|s| s.tier_ratio = 4), ("tier ratio", "6", "4")),
        (
            Box::new(|s| s.piece_bytes = 128 << 20),
            ("piece bytes", "268435456", "134217728"),
        ),
        (
            Box::new(|s| s.parity = Parity::FourteenPlusTwo),
            ("parity", "15+1", "14+2"),
        ),
        (
            Box::new(|s| s.rule_version = 2),
            ("merge rule version", "1", "2"),
        ),
        (
            Box::new(|s| s.tables[1].bits = 10),
            ("table 7 bits a key", "16", "10"),
        ),
        (
            Box::new(|s| s.tables[1].kind = 3),
            ("table 7 kind", "2", "3"),
        ),
        (
            Box::new(|s| s.tables[2].appended = false),
            ("table 65280 appended", "true", "false"),
        ),
        (
            Box::new(|s| {
                s.tables.remove(1);
            }),
            ("table 7", "present", "absent"),
        ),
        (
            Box::new(|s| s.tables.insert(1, TableSettings::records(3))),
            ("table 3", "absent", "present"),
        ),
    ];
    for (change, (field, was, now)) in cases {
        let mut configured = recorded.clone();
        change(&mut configured);
        let got = differs(&recorded, &configured);
        assert_eq!(got, (field.to_string(), was.to_string(), now.to_string()));
        let message = recorded.compare(&configured).unwrap_err().to_string();
        assert!(message.contains(field), "{message}");
    }
    // The first field that differs is the one named.
    let mut configured = recorded.clone();
    configured.tier_ratio = 3;
    configured.tables[0].bits = 12;
    assert_eq!(differs(&recorded, &configured).0, "tier ratio");
}
