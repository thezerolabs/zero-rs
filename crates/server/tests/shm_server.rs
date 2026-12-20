//! End-to-end integration tests for the server's local Unix-socket
//! shared-memory native (`zr1`) listener and `zero_rs_client::Client::connect_shm`.

#![forbid(unsafe_code)]
#![cfg(all(unix, not(miri)))]

use std::fs::{self, File};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::{PeerUidRule, Protocol, Server, ShmWakeMode};
use zr_client::{BatchCmd, Client, ClientConfig, IdemKey, Reply};
use zr_core::RefusalCode;
use zr_io::shm::{
    HANDSHAKE_MAGIC, HANDSHAKE_REQ_LEN, HANDSHAKE_RESP_LEN, HANDSHAKE_VERSION, HEADER_SIZE,
    OFFSET_C2S_CLOSED, OFFSET_C2S_TAIL, OFFSET_S2C_CLOSED, ShmConfig, ShmMapping, recv_fds,
    send_fds,
};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-shmsrv-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
        .start()
        .unwrap()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

fn total_open_connections(server: &Server) -> u64 {
    server.edge_stats().iter().map(|s| s.connections).sum()
}

#[test]
fn shm_end_to_end_commands_queries_batches_subscriptions_large_frames_and_shutdown() {
    let dir = TempDir::new("e2e");
    let sock = dir.socket("node.sock");
    let rt = runtime(2);
    let server = Server::builder(&rt)
        .listen_shm(&sock)
        .configure(|c| {
            // Small ring & frame size to force multi-frame chunking and ring wrap-around.
            c.shm_ring_bytes = 16 * 1024;
            c.shm_max_frame = 4096;
        })
        .start()
        .unwrap();

    assert_eq!(server.shm_path(), Some(sock.as_path()));
    let mode = fs::symlink_metadata(&sock).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600, "shared-memory socket must default to 0600");

    let mut client = Client::connect_shm(&sock).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(
        client.peer_addr().unwrap_err().kind(),
        ErrorKind::AddrNotAvailable
    );

    // 1. Commands, idempotent commands, and queries.
    match client.command("deposit", "alice", "10").unwrap() {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"10"),
        other => panic!("unexpected deposit reply: {other:?}"),
    }
    match client
        .command_idem("deposit", "alice", "5", IdemKey(42))
        .unwrap()
    {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"15"),
        other => panic!("unexpected idem reply: {other:?}"),
    }
    match client
        .command_idem("deposit", "alice", "5", IdemKey(42))
        .unwrap()
    {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"15"),
        other => panic!("unexpected duplicate idem reply: {other:?}"),
    }
    match client.query("balance", "alice", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"15"),
        other => panic!("unexpected query reply: {other:?}"),
    }

    // 2. Command batches & pipelining.
    let batch_cmds: Vec<BatchCmd<'_>> = (0..16)
        .map(|_| BatchCmd::new("deposit", "bob", "2"))
        .collect();
    let batch_replies = client.command_batch(&batch_cmds).unwrap();
    assert_eq!(batch_replies.len(), 16);
    assert!(
        batch_replies
            .iter()
            .all(|r| matches!(r, Reply::Accepted { .. }))
    );
    match client.query("balance", "bob", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"32"),
        other => panic!("unexpected bob balance: {other:?}"),
    }

    {
        let mut pipe = client.pipeline(32);
        for _ in 0..64 {
            pipe.send(zr_client::Message::command(0, "deposit", "pipe", "1"))
                .unwrap();
        }
        let mut received = 0usize;
        while pipe.in_flight() + pipe.waiting() > 0 {
            let out = pipe.recv().unwrap();
            assert!(matches!(out.reply, Reply::Accepted { .. }));
            received += 1;
        }
        assert_eq!(received, 64);
    }

    // 3. Subscriptions and pushes across two SHM clients.
    let mut subscriber = Client::connect_shm(&sock).unwrap();
    subscriber
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (sub_id, subscribed) = subscriber.subscribe("carol").unwrap();
    assert!(matches!(subscribed, Reply::Subscribed { .. }));

    match client.command("deposit", "carol", "7").unwrap() {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"7"),
        other => panic!("unexpected carol deposit: {other:?}"),
    }
    let push = subscriber.recv().unwrap();
    assert_eq!(push.request, sub_id);
    match push.reply {
        Reply::Push { body, .. } => assert_eq!(&body[..], b"deposited 7"),
        other => panic!("unexpected push: {other:?}"),
    }
    let unsub = subscriber.unsubscribe(sub_id, "carol").unwrap();
    assert!(matches!(unsub, Reply::Unsubscribed));

    // 4. Large frames exceeding both `shm_max_frame` (4 KiB) and `shm_ring_bytes` (16 KiB),
    // forcing repeated ring wrap-around in both directions.
    let large_payload = vec![0x5Au8; 128 * 1024];
    for round in 0..3 {
        match client
            .command("memo", "large", large_payload.clone())
            .unwrap()
        {
            Reply::Accepted { body, .. } => {
                let expected = (round + 1).to_string();
                assert_eq!(&body[..], expected.as_bytes());
            }
            other => panic!("large memo round {round} failed: {other:?}"),
        }
    }

    // Latency histogram recorded SHM requests.
    assert!(server.latency().count() > 0);

    // 5. Clean finish and disconnect releases connection slots and memory budget.
    subscriber.finish().unwrap();
    drop(subscriber);
    client.finish().unwrap();
    drop(client);
    wait_for("all SHM clients closed", || {
        total_open_connections(&server) == 0 && server.memory_held() == 0
    });

    // 6. Graceful shutdown sends GOAWAY to active SHM client and unlinks socket.
    let mut active = Client::connect_shm(&sock).unwrap();
    active
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert!(matches!(
        active.command("deposit", "drain", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    server.shutdown();
    assert!(
        fs::symlink_metadata(&sock).is_err(),
        "server shutdown must unlink its shared-memory socket"
    );
    let err = active.command("deposit", "drain", "1").unwrap_err();
    assert!(
        matches!(
            err.kind(),
            ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof
        ),
        "expected clean close/GOAWAY after shutdown, got {err:?}"
    );
    rt.shutdown();
}

#[test]
fn hostile_shm_peer_corruption_is_isolated_from_honest_shm_and_tcp_clients() {
    let dir = TempDir::new("hostile");
    let sock = dir.socket("mixed.sock");
    let rt = runtime(1);
    let server = Server::builder(&rt)
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .listen_shm(&sock)
        .configure(|c| {
            c.shm_ring_bytes = 8192;
            c.shm_max_frame = 1024;
        })
        .start()
        .unwrap();
    let tcp_addr = server.addr(Protocol::Native).unwrap();

    let mut tcp_honest = Client::connect(tcp_addr).unwrap();
    tcp_honest
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut shm_honest = Client::connect_shm(&sock).unwrap();
    shm_honest
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    assert!(matches!(
        tcp_honest.command("deposit", "honest-tcp", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    assert!(matches!(
        shm_honest.command("deposit", "honest-shm", "1").unwrap(),
        Reply::Accepted { .. }
    ));

    // Helper: complete a raw ZRSHMHS1 handshake and return the raw mapping file + wake fds.
    let raw_handshake = || -> (File, File, File) {
        let stream = UnixStream::connect(&sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut req = [0u8; HANDSHAKE_REQ_LEN];
        req[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
        req[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
        req[12] = 1; // ShmWakeMode::Enabled (split pipes)
        assert_eq!(send_fds(&stream, &req, &[]).unwrap(), HANDSHAKE_REQ_LEN);

        let mut resp = [0u8; HANDSHAKE_RESP_LEN];
        let mut read = 0usize;
        let mut fds = Vec::new();
        while read < HANDSHAKE_RESP_LEN {
            let max = if fds.is_empty() { 3 } else { 0 };
            let (n, got) = recv_fds(&stream, &mut resp[read..], max).unwrap();
            assert!(n > 0);
            read += n;
            fds.extend(got);
        }
        assert_eq!(fds.len(), 3);
        let mut iter = fds.into_iter();
        let map_file = File::from(iter.next().unwrap());
        let c2s_write = File::from(iter.next().unwrap());
        let s2c_read = File::from(iter.next().unwrap());
        (map_file, c2s_write, s2c_read)
    };

    // Attack 1: write corrupt oversize frame length (`u32::MAX`) into `c2s` ring.
    {
        let (mut map_file, mut c2s_write, _s2c_read) = raw_handshake();
        map_file.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
        map_file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        map_file
            .seek(SeekFrom::Start(OFFSET_C2S_TAIL as u64))
            .unwrap();
        map_file.write_all(&16u64.to_le_bytes()).unwrap();
        let _ = c2s_write.write_all(&[1]);

        wait_for("server disconnects oversize-frame hostile peer", || {
            let mut flag = [0u8; 8];
            let mut f = map_file.try_clone().unwrap();
            f.seek(SeekFrom::Start(OFFSET_S2C_CLOSED as u64)).unwrap();
            std::io::Read::read_exact(&mut f, &mut flag).unwrap();
            u64::from_le_bytes(flag) == 1 && total_open_connections(&server) == 2
        });
    }

    // Attack 2: advance `c2s_tail` past ring capacity (`tail - head > cap`).
    {
        let (mut map_file, mut c2s_write, _s2c_read) = raw_handshake();
        map_file
            .seek(SeekFrom::Start(OFFSET_C2S_TAIL as u64))
            .unwrap();
        map_file.write_all(&100_000u64.to_le_bytes()).unwrap();
        let _ = c2s_write.write_all(&[1]);

        wait_for("server disconnects out-of-range tail hostile peer", || {
            total_open_connections(&server) == 2
        });
    }

    // Attack 3: write invalid `c2s_closed = 99` flag.
    {
        let (mut map_file, mut c2s_write, _s2c_read) = raw_handshake();
        map_file
            .seek(SeekFrom::Start(OFFSET_C2S_CLOSED as u64))
            .unwrap();
        map_file.write_all(&99u64.to_le_bytes()).unwrap();
        let _ = c2s_write.write_all(&[1]);

        wait_for(
            "server disconnects invalid-closed-flag hostile peer",
            || total_open_connections(&server) == 2,
        );
    }

    // Attack 4: abrupt wake-pipe close without publishing `c2s_closed = 1` (simulating SIGKILL).
    {
        let (_map_file, c2s_write, _s2c_read) = raw_handshake();
        drop(c2s_write);
        wait_for("server reclaims abruptly killed SHM peer", || {
            total_open_connections(&server) == 2
        });
    }

    // Server edge must still be healthy, and both honest TCP & SHM clients keep working.
    assert!(
        server.health().dead.is_empty(),
        "no edge may die from hostile SHM input"
    );
    for _ in 0..50 {
        assert!(matches!(
            tcp_honest.command("deposit", "honest-tcp", "1").unwrap(),
            Reply::Accepted { .. }
        ));
        assert!(matches!(
            shm_honest.command("deposit", "honest-shm", "1").unwrap(),
            Reply::Accepted { .. }
        ));
    }
    match tcp_honest.query("balance", "honest-tcp", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"51"),
        other => panic!("unexpected tcp balance: {other:?}"),
    }
    match shm_honest.query("balance", "honest-shm", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"51"),
        other => panic!("unexpected shm balance: {other:?}"),
    }

    drop(tcp_honest);
    drop(shm_honest);
    wait_for("all connections and budget released", || {
        total_open_connections(&server) == 0 && server.memory_held() == 0
    });
    server.shutdown();
    rt.shutdown();
}

#[test]
fn shm_enforces_max_connections_and_memory_budget_share() {
    let dir = TempDir::new("budget");
    let sock = dir.socket("budget.sock");
    let rt = runtime(1);
    let server = Server::builder(&rt)
        .listen_shm(&sock)
        .configure(|c| {
            c.edges = 1;
            c.max_connections = 2;
            c.memory_budget = 64 * 1024;
            c.connection_share = Some(16 * 1024);
            c.shm_ring_bytes = 8192;
            c.shm_max_frame = 2048;
        })
        .start()
        .unwrap();

    let mut c1 = Client::connect_shm(&sock).unwrap();
    let mut c2 = Client::connect_shm(&sock).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        c1.command("deposit", "k1", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    assert!(matches!(
        c2.command("deposit", "k2", "2").unwrap(),
        Reply::Accepted { .. }
    ));

    // Third SHM client exceeds `max_connections = 2` and must be rejected cleanly.
    assert!(
        Client::connect_shm_timeout(&sock, Duration::from_secs(2)).is_err(),
        "third SHM client must be closed at max_connections limit"
    );
    wait_for("closed_at_limit recorded", || {
        server.edge_stats()[0].closed_at_limit >= 1
    });

    // Oversized memo exceeding the 16 KiB per-connection budget share is refused without
    // poisoning the connection or leaking budget.
    let huge = vec![b'x'; 48 * 1024];
    match c1.command("memo", "k1", huge) {
        Ok(Reply::Refused(refusal)) => {
            assert!(
                matches!(
                    refusal.code,
                    RefusalCode::TooLarge | RefusalCode::Overloaded
                ),
                "unexpected refusal code: {refusal:?}"
            );
        }
        Err(_) => {
            // Wire frame rejection or connection close on budget exceeded is also acceptable.
        }
        Ok(other) => panic!("oversized payload past connection_share must not succeed: {other:?}"),
    }
    let refused = server.memory_refused();
    assert!(
        refused.share > 0 || refused.full > 0,
        "expected budget share refusal, got {refused:?}"
    );

    // Sibling client c2 remains healthy.
    assert!(matches!(
        c2.command("deposit", "k2", "3").unwrap(),
        Reply::Accepted { .. }
    ));

    // Dropping c1 frees its slot so a new SHM client can connect immediately.
    drop(c1);
    wait_for("one slot freed", || total_open_connections(&server) <= 1);
    let mut c3 = Client::connect_shm(&sock).unwrap();
    c3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        c3.command("deposit", "k3", "4").unwrap(),
        Reply::Accepted { .. }
    ));

    drop(c2);
    drop(c3);
    wait_for("all SHM budget released", || {
        total_open_connections(&server) == 0 && server.memory_held() == 0
    });
    server.shutdown();
    rt.shutdown();
}

#[test]
fn shm_busy_poll_no_wake_mode_and_linux_eventfd_opt_in() {
    let dir = TempDir::new("wake-modes");
    let rt = runtime(1);

    // 1. Busy-poll no-wake mode (`ShmWakeMode::None`, as used by Profile::Latency).
    let spin_sock = dir.socket("spin.sock");
    let server = Server::builder(&rt)
        .listen_shm(&spin_sock)
        .configure(|c| {
            c.shm_wake = Some(ShmWakeMode::None);
        })
        .start()
        .unwrap();

    // Both default client (negotiates None) and explicit None client work cleanly.
    let mut cli_default = Client::connect_shm(&spin_sock).unwrap();
    let mut cli_none = Client::connect_shm_configured(
        &spin_sock,
        ClientConfig::default(),
        ShmWakeMode::None,
        PeerUidRule::SameAsOwner,
        Duration::from_secs(5),
    )
    .unwrap();
    for _ in 0..20 {
        assert!(matches!(
            cli_default.command("deposit", "spin", "1").unwrap(),
            Reply::Accepted { .. }
        ));
        assert!(matches!(
            cli_none.command("deposit", "spin", "1").unwrap(),
            Reply::Accepted { .. }
        ));
    }
    match cli_none.query("balance", "spin", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"40"),
        other => panic!("unexpected spin balance: {other:?}"),
    }
    drop(cli_default);
    drop(cli_none);
    wait_for("spin clients closed", || {
        total_open_connections(&server) == 0
    });
    server.shutdown();

    // 2. Linux opt-in `ShmWakeMode::EventFd`: default client stays on split pipes;
    // opt-in `EventFd` client uses `eventfd` cleanly.
    #[cfg(target_os = "linux")]
    {
        let efd_sock = dir.socket("eventfd.sock");
        let server = Server::builder(&rt)
            .listen_shm(&efd_sock)
            .configure(|c| {
                c.shm_wake = Some(ShmWakeMode::EventFd);
            })
            .start()
            .unwrap();

        let mut cli_pipe = Client::connect_shm(&efd_sock).unwrap();
        assert!(matches!(
            cli_pipe.command("deposit", "efd", "3").unwrap(),
            Reply::Accepted { .. }
        ));

        let mut cli_efd = Client::connect_shm_configured(
            &efd_sock,
            ClientConfig::default(),
            ShmWakeMode::EventFd,
            PeerUidRule::SameAsOwner,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(
            cli_efd.command("deposit", "efd", "4").unwrap(),
            Reply::Accepted { .. }
        ));
        match cli_efd.query("balance", "efd", "").unwrap() {
            Reply::Answer { body, .. } => assert_eq!(&body[..], b"7"),
            other => panic!("unexpected eventfd balance: {other:?}"),
        }
        drop(cli_pipe);
        drop(cli_efd);
        server.shutdown();
    }

    rt.shutdown();
}

#[test]
fn shm_enforces_uid_policy_symlink_safety_invalid_handshake_and_slowloris_timeout() {
    let dir = TempDir::new("security");
    let rt = runtime(1);

    // 1. Server refuses symlink and regular file at `shm_path`.
    let reg = dir.socket("regular");
    fs::write(&reg, b"untouched").unwrap();
    assert!(Server::builder(&rt).listen_shm(&reg).start().is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"untouched");

    let link = dir.socket("symlink.sock");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    assert!(Server::builder(&rt).listen_shm(&link).start().is_err());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&reg).unwrap(), b"untouched");

    // 2. Peer UID mismatch rejected without leaking slots. Off Linux the
    //    shared memory cannot be sealed against truncation, so a rule that
    //    admits another user is refused when the server starts.
    let uid_sock = dir.socket("uid.sock");
    let own_uid = fs::metadata(&dir.path).unwrap().uid();
    let wrong_uid = own_uid.wrapping_add(1);
    let uid_server = Server::builder(&rt)
        .listen_shm(&uid_sock)
        .configure(|c| {
            c.shm_peer_uid = PeerUidRule::Exact(wrong_uid);
        })
        .start();
    if cfg!(target_os = "linux") {
        let uid_server = uid_server.unwrap();
        assert!(Client::connect_shm_timeout(&uid_sock, Duration::from_secs(2)).is_err());
        wait_for("UID-rejected connection leaves 0 open slots", || {
            let accept_errors: u64 = uid_server
                .edge_stats()
                .iter()
                .map(|s| s.accept_errors)
                .sum();
            total_open_connections(&uid_server) == 0 && accept_errors >= 1
        });
        uid_server.shutdown();
    } else {
        let refused = uid_server
            .err()
            .expect("a rule admitting another user must not start");
        assert!(refused.to_string().contains("shm_peer_uid"), "{refused}");
    }

    // 2b. Default Frugal server refuses client-requested busy-poll (`ShmWakeMode::None`)
    //     so clients cannot force 100% CPU spinning on frugal edges.
    let frugal_sock = dir.socket("frugal-no-spin.sock");
    let frugal_server = Server::builder(&rt)
        .listen_shm(&frugal_sock)
        .start()
        .unwrap();
    assert!(
        Client::connect_shm_configured(
            &frugal_sock,
            ClientConfig::default(),
            ShmWakeMode::None,
            PeerUidRule::SameAsOwner,
            Duration::from_secs(2),
        )
        .is_err()
    );
    wait_for("rejected no-wake client leaves 0 open slots", || {
        total_open_connections(&frugal_server) == 0
    });
    frugal_server.shutdown();

    // 3. Invalid handshake magic, unexpected SCM_RIGHTS fd, and slowloris timeout.
    let hs_sock = dir.socket("hs.sock");
    let hs_server = Server::builder(&rt)
        .listen_shm(&hs_sock)
        .configure(|c| {
            c.handshake_timeout = Duration::from_millis(120);
        })
        .start()
        .unwrap();

    // 3a. Bad handshake magic.
    {
        let mut s = UnixStream::connect(&hs_sock).unwrap();
        s.write_all(b"NOT_ZRSHM_MAGIC!").unwrap();
        let mut drain = [0u8; 16];
        let _ = std::io::Read::read(&mut s, &mut drain);
    }

    // 3b. Unexpected SCM_RIGHTS fd sent by client.
    {
        let s = UnixStream::connect(&hs_sock).unwrap();
        let (_m, extra_fd) = ShmMapping::create(ShmConfig::default()).unwrap();
        let mut req = [0u8; HANDSHAKE_REQ_LEN];
        req[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
        req[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
        let _ = send_fds(&s, &req, &[extra_fd.as_fd()]);
    }

    // 3c. Slowloris partial handshake (4 bytes, then stall past `handshake_timeout`).
    let mut stalled = UnixStream::connect(&hs_sock).unwrap();
    stalled.write_all(&HANDSHAKE_MAGIC[..4]).unwrap();

    // Honest client still connects and runs immediately while slowloris is stalling!
    let mut honest = Client::connect_shm(&hs_sock).unwrap();
    assert!(matches!(
        honest.command("deposit", "ok", "9").unwrap(),
        Reply::Accepted { .. }
    ));
    drop(honest);

    // Slowloris slot is evicted automatically after `handshake_timeout`.
    wait_for("slowloris handshake evicted", || {
        total_open_connections(&hs_server) == 0
    });
    drop(stalled);

    // 4. Reconnect over shared memory recovers transparently after server restart.
    let recon_sock = dir.socket("reconnect.sock");
    let srv1 = Server::builder(&rt)
        .listen_shm(&recon_sock)
        .start()
        .unwrap();
    let mut cli = Client::connect_shm(&recon_sock).unwrap();
    cli.set_reconnect(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        cli.command("deposit", "recon", "11").unwrap(),
        Reply::Accepted { .. }
    ));
    srv1.shutdown();

    let srv2 = Server::builder(&rt)
        .listen_shm(&recon_sock)
        .start()
        .unwrap();
    match cli.query("balance", "recon", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"11"),
        other => panic!("reconnect query failed: {other:?}"),
    }
    drop(cli);
    srv2.shutdown();
    hs_server.shutdown();
    rt.shutdown();
}

#[test]
fn shm_charges_mapping_bytes_to_server_memory_budget() {
    let dir = TempDir::new("mapping-budget");
    let sock = dir.socket("mapping-budget.sock");
    let ring_bytes = 8192usize;
    let mapping_bytes = HEADER_SIZE + 2 * ring_bytes;
    let memory_budget = 2 * mapping_bytes + 4096;

    let rt = runtime(1);
    let server = Server::builder(&rt)
        .listen_shm(&sock)
        .configure(|c| {
            c.edges = 1;
            c.max_connections = 64;
            c.memory_budget = memory_budget;
            c.shm_ring_bytes = ring_bytes;
            c.shm_max_frame = 2048;
        })
        .start()
        .unwrap();

    let mut c1 = Client::connect_shm(&sock).unwrap();
    let mut c2 = Client::connect_shm(&sock).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        c1.command("deposit", "m1", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    assert!(matches!(
        c2.command("deposit", "m2", "2").unwrap(),
        Reply::Accepted { .. }
    ));
    wait_for("two SHM mappings charged", || {
        total_open_connections(&server) == 2 && server.memory_held() == 2 * mapping_bytes
    });
    assert!(server.memory_held() <= memory_budget);

    // Third connection cannot fit its mapping in the remaining 4 KiB budget.
    assert!(
        Client::connect_shm_timeout(&sock, Duration::from_secs(2)).is_err(),
        "third SHM client must be refused when mapping_bytes exceeds memory_budget"
    );
    wait_for("closed_at_limit recorded for mapping budget", || {
        server.edge_stats()[0].closed_at_limit >= 1
    });
    assert!(server.memory_held() <= memory_budget);

    // Dropping one SHM client frees its mapping charge so another can connect.
    drop(c1);
    wait_for("one SHM mapping released", || {
        total_open_connections(&server) == 1 && server.memory_held() == mapping_bytes
    });
    let mut c3 = Client::connect_shm(&sock).unwrap();
    c3.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        c3.command("deposit", "m3", "3").unwrap(),
        Reply::Accepted { .. }
    ));
    wait_for("replacement SHM mapping charged", || {
        total_open_connections(&server) == 2 && server.memory_held() == 2 * mapping_bytes
    });

    drop(c2);
    drop(c3);
    wait_for("all SHM mappings released", || {
        total_open_connections(&server) == 0 && server.memory_held() == 0
    });
    server.shutdown();
    rt.shutdown();
}
