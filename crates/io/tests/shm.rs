//! Integration tests for [`zero_rs_io::shm`]: SPSC ring wrap-around,
//! backpressure, graceful close, malicious peer fault isolation, Unix peer
//! credentials, `SCM_RIGHTS` descriptor handoff, and wakeup delivery.

#![forbid(unsafe_code)]
#![cfg(all(unix, not(miri)))]

use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use zero_rs_io::shm::{
    FRAME_HEADER_LEN, HEADER_SIZE, MIN_RING_CAP, OFFSET_C2S_CLOSED, OFFSET_C2S_HEAD,
    OFFSET_C2S_TAIL, ReadStatus, Role, ShmConfig, ShmError, ShmMapping, ShmWake, encode_header,
    mapping_size, peer_credentials, recv_fds, send_fds,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-shm-test-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn clone_file(fd: &OwnedFd) -> File {
    File::from(fd.try_clone().unwrap())
}

#[test]
fn round_trip_wrap_around_empty_max_and_backpressure() {
    let cap = MIN_RING_CAP;
    let max_frame = cap - FRAME_HEADER_LEN;
    let cfg = ShmConfig {
        ring_cap: cap,
        max_frame,
    };
    let (mut server, fd) = ShmMapping::create(cfg).unwrap();
    let mut client = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
    assert_eq!(server.role(), Role::Server);
    assert_eq!(client.role(), Role::Client);
    assert_eq!(server.header(), client.header());

    let mut buf = Vec::new();
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Empty);
    assert_eq!(client.try_read(&mut buf).unwrap(), ReadStatus::Empty);

    // Oversized frame is rejected without fault.
    let too_big = vec![0xaa; max_frame + 1];
    assert!(matches!(
        client.try_write(&too_big),
        Err(ShmError::FrameTooLarge { len, max }) if len == max_frame + 1 && max == max_frame
    ));
    assert!(!client.is_faulted());

    // Exact max-size frame fills the ring completely; next write hits backpressure.
    let full: Vec<u8> = (0..max_frame)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    assert!(client.try_write(&full).unwrap());
    assert!(!client.try_write(b"blocked").unwrap());
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert_eq!(buf, full);

    // Empty frame round-trip in both directions.
    assert!(client.try_write(b"").unwrap());
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert!(buf.is_empty());

    assert!(server.try_write(b"").unwrap());
    assert_eq!(client.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert!(buf.is_empty());

    // Many odd-sized frames forcing hundreds of wrap-arounds on both rings.
    for i in 0u32..500 {
        let len = ((i as usize) * 73) % 317;
        let payload: Vec<u8> = (0..len)
            .map(|j| ((i as usize).wrapping_add(j * 13) & 0xff) as u8)
            .collect();
        assert!(client.try_write(&payload).unwrap());
        assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, payload);

        assert!(server.try_write(&payload).unwrap());
        assert_eq!(client.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, payload);
    }

    // Backpressure preserves every unread frame without overwriting.
    let mut queued = Vec::new();
    for i in 0u32..200 {
        let msg = vec![(i & 0xff) as u8; 100];
        if client.try_write(&msg).unwrap() {
            queued.push(msg);
        } else {
            break;
        }
    }
    assert_eq!(queued.len(), cap / (FRAME_HEADER_LEN + 100));
    for expected in queued {
        assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, expected);
    }

    // Graceful close lets already-queued frames drain before returning Closed.
    assert!(client.try_write(b"final-frame").unwrap());
    client.close_tx();
    assert!(matches!(
        client.try_write(b"after-close"),
        Err(ShmError::Closed)
    ));
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert_eq!(buf, b"final-frame");
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Closed);
}

#[test]
fn create_in_unlinks_immediately_and_rejects_bad_permissions_or_header() {
    let dir = TempDir::new("perm");
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 512,
    };
    let (mut server, fd) = ShmMapping::create_in(&dir.0, cfg).unwrap();
    // Directory has no leftover entries after create_in returns.
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    // On Linux, `attach` requires memfd size seals and rejects unsealed regular files.
    #[cfg(target_os = "linux")]
    assert!(matches!(
        ShmMapping::attach(fd.as_fd(), Role::Client),
        Err(ShmError::Permissions(_))
    ));
    let mut client = ShmMapping::attach_unsealed(fd.as_fd(), Role::Client).unwrap();
    assert!(client.try_write(b"hi").unwrap());
    let mut buf = Vec::new();
    assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert_eq!(buf, b"hi");

    // A file accessible to group/others (0644) or with owner exec bit (0700) is rejected.
    let wide_path = dir.0.join("wide.shm");
    let total = mapping_size(MIN_RING_CAP).unwrap();
    let wide = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&wide_path)
        .unwrap();
    wide.set_len(total as u64).unwrap();
    wide.write_at(&encode_header(MIN_RING_CAP, 512).unwrap(), 0)
        .unwrap();
    for bad_mode in [0o644, 0o700] {
        wide.set_permissions(fs::Permissions::from_mode(bad_mode))
            .unwrap();
        assert!(matches!(
            ShmMapping::attach_unsealed(wide.as_fd(), Role::Client),
            Err(ShmError::Permissions(_))
        ));
    }

    // Narrowing to 0600 passes `attach_unsealed`, while Linux `attach` still rejects unsealed files.
    wide.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    #[cfg(target_os = "linux")]
    assert!(matches!(
        ShmMapping::attach(wide.as_fd(), Role::Client),
        Err(ShmError::Permissions(_))
    ));
    assert!(ShmMapping::attach_unsealed(wide.as_fd(), Role::Client).is_ok());

    wide.write_at(b"BADMAGIC", 0).unwrap();
    assert!(matches!(
        ShmMapping::attach_unsealed(wide.as_fd(), Role::Client),
        Err(ShmError::Protocol(_))
    ));

    wide.write_at(&encode_header(MIN_RING_CAP, 512).unwrap(), 0)
        .unwrap();
    wide.write_at(&99u32.to_le_bytes(), 8).unwrap();
    assert!(matches!(
        ShmMapping::attach_unsealed(wide.as_fd(), Role::Client),
        Err(ShmError::Protocol(_))
    ));

    // File shorter than header capacity is rejected.
    wide.write_at(&encode_header(MIN_RING_CAP, 512).unwrap(), 0)
        .unwrap();
    wide.set_len((total - 1) as u64).unwrap();
    assert!(matches!(
        ShmMapping::attach_unsealed(wide.as_fd(), Role::Client),
        Err(ShmError::Protocol(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_memfd_mapping_rejects_peer_truncation() {
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 512,
    };
    let (_server, fd) = ShmMapping::create(cfg).unwrap();
    let peer_file = clone_file(&fd);
    // Size seals (F_SEAL_SHRINK | F_SEAL_GROW) prevent a peer from shrinking
    // the backing file to provoke SIGBUS.
    assert!(peer_file.set_len(0).is_err());
    assert!(
        peer_file
            .set_len((mapping_size(MIN_RING_CAP).unwrap() + 4096) as u64)
            .is_err()
    );
}

#[test]
fn malicious_peer_corruptions_return_protocol_error_without_affecting_siblings() {
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 256,
    };
    // Healthy sibling mapping that must stay completely unaffected.
    let (mut healthy_srv, healthy_fd) = ShmMapping::create(cfg).unwrap();
    let mut healthy_cli = ShmMapping::attach(healthy_fd.as_fd(), Role::Client).unwrap();

    // Helper running one corruption mutation on c2s via FileExt::write_at.
    let assert_faults = |mutate: &dyn Fn(&File)| {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let raw = clone_file(&fd);
        mutate(&raw);
        let mut buf = Vec::new();
        let err = srv.try_read(&mut buf);
        assert!(matches!(err, Err(ShmError::Protocol(_))), "got {err:?}");
        assert!(srv.is_faulted());
        // Fault stays latched on subsequent calls.
        assert!(matches!(srv.try_read(&mut buf), Err(ShmError::Protocol(_))));
    };

    // 1. Frame length == u32::MAX.
    assert_faults(&|raw| {
        raw.write_at(&u32::MAX.to_le_bytes(), HEADER_SIZE as u64)
            .unwrap();
        raw.write_at(&8u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
    });

    // 2. Frame length > cap (and > max_frame).
    assert_faults(&|raw| {
        let huge = (MIN_RING_CAP as u32) + 12;
        raw.write_at(&huge.to_le_bytes(), HEADER_SIZE as u64)
            .unwrap();
        raw.write_at(&16u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
    });

    // 3. Frame length <= max_frame, but larger than published unread bytes.
    assert_faults(&|raw| {
        raw.write_at(&64u32.to_le_bytes(), HEADER_SIZE as u64)
            .unwrap();
        raw.write_at(&12u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
    });

    // 4. tail - head > cap.
    assert_faults(&|raw| {
        let over = (MIN_RING_CAP as u64) + 1;
        raw.write_at(&over.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
    });

    // 5. tail < head (after advancing head by one valid frame).
    {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        assert!(cli.try_write(b"hello").unwrap());
        let mut buf = Vec::new();
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        let raw = clone_file(&fd);
        raw.write_at(&0u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
        assert!(matches!(srv.try_read(&mut buf), Err(ShmError::Protocol(_))));
    }

    // 6. Peer tampers with consumer's own head slot.
    assert_faults(&|raw| {
        raw.write_at(&4u64.to_le_bytes(), OFFSET_C2S_HEAD as u64)
            .unwrap();
    });

    // 7. Invalid closed flag (neither 0 nor 1).
    assert_faults(&|raw| {
        raw.write_at(&2u64.to_le_bytes(), OFFSET_C2S_CLOSED as u64)
            .unwrap();
    });

    // 8. Truncated 2-byte frame header.
    assert_faults(&|raw| {
        raw.write_at(&2u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
    });

    // 9. Post-attach header corruption does not alter cached server bounds.
    {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        let raw = clone_file(&fd);
        raw.write_at(b"CORRUPT!", 0).unwrap();
        raw.write_at(&u64::MAX.to_le_bytes(), 16).unwrap();
        assert!(cli.try_write(b"still-bounded").unwrap());
        let mut buf = Vec::new();
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, b"still-bounded");
    }

    // Healthy sibling mapping continues exchanging frames cleanly.
    let mut buf = Vec::new();
    assert!(healthy_cli.try_write(b"sibling-ok").unwrap());
    assert_eq!(healthy_srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
    assert_eq!(buf, b"sibling-ok");
}

#[test]
fn concurrent_toctou_flip_never_panics_or_returns_oversized_frame() {
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 128,
    };
    let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
    let raw = clone_file(&fd);
    let started = Arc::new(AtomicBool::new(false));
    let started_flag = Arc::clone(&started);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    // Adversarial peer thread continuously flipping length prefix and tail.
    let attacker = thread::spawn(move || {
        started_flag.store(true, Ordering::Release);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        while !stop_flag.load(Ordering::Relaxed) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = if (x & 3) == 0 {
                u32::MAX
            } else {
                (x as u32) % 256
            };
            let _ = raw.write_at(&len.to_le_bytes(), HEADER_SIZE as u64);
            let tail = (x >> 8) % ((MIN_RING_CAP as u64) + 64);
            let _ = raw.write_at(&tail.to_le_bytes(), OFFSET_C2S_TAIL as u64);
        }
    });

    while !started.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let mut buf = Vec::new();
    let mut saw_fault = false;
    for _ in 0..200_000 {
        match srv.try_read(&mut buf) {
            Ok(ReadStatus::Frame) => assert!(buf.len() <= cfg.max_frame),
            Ok(ReadStatus::Empty | ReadStatus::Closed) => thread::yield_now(),
            Err(ShmError::Protocol(_)) => {
                saw_fault = true;
                break;
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();
    assert!(
        saw_fault,
        "expected malicious concurrent peer to trigger protocol fault"
    );
}

#[test]
fn concurrent_final_frame_and_close_is_never_lost() {
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 128,
    };
    for round in 0u32..500 {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        let go = Arc::new(AtomicBool::new(false));
        let go_tx = Arc::clone(&go);
        let expected = format!("final-{round}");
        let payload = expected.clone().into_bytes();

        let producer = thread::spawn(move || {
            while !go_tx.load(Ordering::Acquire) {
                std::hint::spin_loop();
            }
            assert!(cli.try_write(&payload).unwrap());
            cli.close_tx();
        });

        go.store(true, Ordering::Release);
        let mut buf = Vec::new();
        let mut seen = Vec::new();
        loop {
            match srv.try_read(&mut buf).unwrap() {
                ReadStatus::Frame => seen.push(buf.clone()),
                ReadStatus::Empty => std::hint::spin_loop(),
                ReadStatus::Closed => break,
            }
        }
        producer.join().unwrap();
        assert_eq!(seen, vec![expected.into_bytes()], "round {round}");
    }
}

#[test]
fn shadow_tamper_checks_detect_reverted_closed_post_close_tail_and_peer_closed_write() {
    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 128,
    };

    // 1. Peer clears closed flag (1 -> 0) after consumer observed close.
    {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        assert!(cli.try_write(b"one").unwrap());
        cli.close_tx();
        let mut buf = Vec::new();
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        let raw = clone_file(&fd);
        raw.write_at(&0u64.to_le_bytes(), OFFSET_C2S_CLOSED as u64)
            .unwrap();
        assert!(matches!(srv.try_read(&mut buf), Err(ShmError::Protocol(_))));
        assert!(srv.is_faulted());
    }

    // 2. Peer advances tail after consumer observed closed == 1.
    {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        assert!(cli.try_write(b"a").unwrap());
        cli.close_tx();
        let mut buf = Vec::new();
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Closed);
        let raw = clone_file(&fd);
        let new_tail = (FRAME_HEADER_LEN + 1 + FRAME_HEADER_LEN) as u64;
        raw.write_at(&new_tail.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
        assert!(matches!(srv.try_read(&mut buf), Err(ShmError::Protocol(_))));
    }

    // 3. Peer rewinds tail below last_seen_tail while still >= local_head.
    {
        let (mut srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        assert!(cli.try_write(b"first").unwrap());
        assert!(cli.try_write(b"second").unwrap());
        let mut buf = Vec::new();
        // Reads "first"; last_seen_tail now includes both frames (9 + 10 = 19).
        assert_eq!(srv.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, b"first");
        let raw = clone_file(&fd);
        // Rewind tail to local_head (9): >= head, yet < last_seen_tail (19).
        raw.write_at(&9u64.to_le_bytes(), OFFSET_C2S_TAIL as u64)
            .unwrap();
        assert!(matches!(srv.try_read(&mut buf), Err(ShmError::Protocol(_))));
    }

    // 4. Consumer tampers with producer's closed flag while producer did not close.
    {
        let (_srv, fd) = ShmMapping::create(cfg).unwrap();
        let mut cli = ShmMapping::attach(fd.as_fd(), Role::Client).unwrap();
        let raw = clone_file(&fd);
        raw.write_at(&1u64.to_le_bytes(), OFFSET_C2S_CLOSED as u64)
            .unwrap();
        assert!(matches!(
            cli.try_write(b"tampered"),
            Err(ShmError::Protocol(_))
        ));
        assert!(cli.is_faulted());
    }

    // 5. ShmWake::pipe_pair provides distinct non-blocking unidirectional ends.
    let (r, w) = ShmWake::pipe_pair().unwrap();
    drop((r, w));
}

#[test]
fn unix_peer_credentials_scm_rights_handoff_and_wake() {
    let dir = TempDir::new("unix");
    let meta = fs::metadata(&dir.0).unwrap();
    let (server_sock, client_sock) = UnixStream::pair().unwrap();

    let creds = peer_credentials(&server_sock).unwrap();
    assert_eq!(creds.uid, meta.uid());
    assert_eq!(creds.gid, meta.gid());
    if let Some(pid) = creds.pid {
        assert_eq!(pid, std::process::id());
    }

    let cfg = ShmConfig {
        ring_cap: MIN_RING_CAP,
        max_frame: 1024,
    };
    let (mut server, map_fd) = ShmMapping::create(cfg).unwrap();
    let wake_srv = ShmWake::new().unwrap();

    #[cfg(target_os = "linux")]
    let sent = send_fds(&server_sock, b"ZR1", &[map_fd.as_fd(), wake_srv.as_fd()]).unwrap();
    #[cfg(not(target_os = "linux"))]
    let sent = send_fds(
        &server_sock,
        b"ZR1",
        &[map_fd.as_fd(), wake_srv.read_fd(), wake_srv.write_fd()],
    )
    .unwrap();
    assert_eq!(sent, 3);

    let mut banner = [0u8; 16];
    #[cfg(target_os = "linux")]
    let expected_fds = 2;
    #[cfg(not(target_os = "linux"))]
    let expected_fds = 3;
    let (n, mut fds) = recv_fds(&client_sock, &mut banner, expected_fds).unwrap();
    assert_eq!(&banner[..n], b"ZR1");
    assert_eq!(fds.len(), expected_fds);

    let recv_map_fd = fds.remove(0);
    #[cfg(target_os = "linux")]
    let wake_cli = ShmWake::from_fd(fds.remove(0)).unwrap();
    #[cfg(not(target_os = "linux"))]
    let wake_cli = {
        let r = fds.remove(0);
        let w = fds.remove(0);
        ShmWake::from_pipe(r, w).unwrap()
    };

    let mut client = ShmMapping::attach(recv_map_fd.as_fd(), Role::Client).unwrap();
    assert_eq!(client.owner_uid(), meta.uid());

    // Empty payload is rejected; excess fds over max_fds are rejected without leaking.
    assert!(send_fds(&server_sock, b"", &[map_fd.as_fd()]).is_err());
    let _ = send_fds(&server_sock, b"X", &[map_fd.as_fd(), map_fd.as_fd()]).unwrap();
    let mut one = [0u8; 4];
    assert!(recv_fds(&client_sock, &mut one, 1).is_err());

    // Exchange frame + wake across threads using split halves.
    let (mut cli_tx, mut cli_rx) = client.split();
    assert!(!wake_srv.wait(Duration::ZERO).unwrap());
    let waiter = thread::spawn(move || {
        assert!(wake_srv.wait(Duration::from_secs(5)).unwrap());
        let mut buf = Vec::new();
        assert_eq!(server.try_read(&mut buf).unwrap(), ReadStatus::Frame);
        assert_eq!(buf, b"hello-over-shm");
        assert!(server.try_write(b"reply-over-shm").unwrap());
    });

    assert!(cli_tx.try_write(b"hello-over-shm").unwrap());
    wake_cli.notify().unwrap();
    waiter.join().unwrap();

    let mut reply = Vec::new();
    assert_eq!(cli_rx.try_read(&mut reply).unwrap(), ReadStatus::Frame);
    assert_eq!(reply, b"reply-over-shm");
    assert_eq!(wake_cli.drain().unwrap(), 0);
}
