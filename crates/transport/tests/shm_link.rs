//! Integration tests for [`ShmLink`], Unix-socket descriptor handshakes,
//! shared budget accounting, hostile-peer isolation, and unchanged
//! `WireCarrier` execution over shared memory.

#![forbid(unsafe_code)]
#![cfg(all(unix, not(miri)))]

mod common;

use std::fs::{self, File};
use std::io::{Read as IoRead, Seek, SeekFrom, Write as IoWrite};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{READABLE, Receiver, Sender, WRITABLE, events, pattern, read_available};
use zero_rs_transport::LinkLimits;
use zero_rs_transport::shm::{
    HANDSHAKE_MAGIC, HANDSHAKE_REQ_LEN, HANDSHAKE_RESP_LEN, HANDSHAKE_VERSION, PeerUidRule, Role,
    ShmClientConfig, ShmConfig, ShmError, ShmLink, ShmLinkWake, ShmMapping, ShmServerConfig,
    ShmWakeMode, accept_shm, connect_shm,
};
use zr_core::{Fact, Lsn, Mark, Nanos, Place, Position, RefusalCode};
use zr_gateway::testing::Recorder;
use zr_gateway::{
    Budget, Carrier, Charge, CloseReason, ConnEvent, ConnInfo, Connection, Message, Outbound, Read,
    Reply, StreamError, StreamId, StreamKind, Transport,
};
use zr_io::shm::{
    HEADER_SIZE, OFFSET_C2S_CLOSED, OFFSET_C2S_HEAD, OFFSET_C2S_TAIL, OFFSET_S2C_CLOSED,
    OFFSET_S2C_HEAD, OFFSET_S2C_TAIL, send_fds,
};
use zr_wire::{ClientCodec, ClientConfig, ClientEvent, WireCarrier, WireConfig};

const S: StreamId = StreamId::SINGLE;
const SECOND: Nanos = 1_000_000_000;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-shm-link-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn attach_client(fd: std::os::fd::BorrowedFd<'_>) -> ShmMapping {
    #[cfg(target_os = "linux")]
    {
        ShmMapping::attach(fd, Role::Client).expect("attach sealed mapping")
    }
    #[cfg(not(target_os = "linux"))]
    {
        ShmMapping::attach_unsealed(fd, Role::Client).expect("attach mapping")
    }
}

fn link_pair(shm: ShmConfig, limits: LinkLimits) -> (ShmLink, ShmLink) {
    let (server_map, fd) = ShmMapping::create(shm).expect("create mapping");
    let client_map = attach_client(fd.as_fd());
    drop(fd);
    (
        ShmLink::with_limits(ConnInfo::memory(1), client_map, limits),
        ShmLink::with_limits(ConnInfo::memory(2), server_map, limits),
    )
}

fn handshake_pair(
    server_cfg: ShmServerConfig,
    client_cfg: ShmClientConfig,
    server_budget: Budget,
    client_budget: Budget,
) -> (
    Result<zero_rs_transport::ShmHandshake, ShmError>,
    Result<zero_rs_transport::ShmHandshake, ShmError>,
) {
    let (client_sock, server_sock) = UnixStream::pair().expect("unix socket pair");
    let timeout = Some(Duration::from_secs(5));
    client_sock.set_read_timeout(timeout).unwrap();
    client_sock.set_write_timeout(timeout).unwrap();
    server_sock.set_read_timeout(timeout).unwrap();
    server_sock.set_write_timeout(timeout).unwrap();

    thread::scope(|scope| {
        let srv = scope.spawn(move || {
            accept_shm(
                &server_sock,
                ConnInfo::memory(10),
                &server_cfg,
                server_budget,
            )
        });
        let cli = connect_shm(
            &client_sock,
            ConnInfo::memory(11),
            &client_cfg,
            client_budget,
        );
        drop(client_sock);
        (cli, srv.join().expect("server handshake thread panicked"))
    })
}

fn write_u64_at(file: &mut File, offset: usize, value: u64) {
    file.seek(SeekFrom::Start(offset as u64)).unwrap();
    file.write_all(&value.to_le_bytes()).unwrap();
}

fn write_u32_at(file: &mut File, offset: usize, value: u32) {
    file.seek(SeekFrom::Start(offset as u64)).unwrap();
    file.write_all(&value.to_le_bytes()).unwrap();
}

fn pump_shm(a: &mut ShmLink, b: &mut ShmLink) {
    for _ in 0..64 {
        let moved = a.flush_tx() | b.poll_rx() | b.flush_tx() | a.poll_rx();
        if !moved {
            break;
        }
    }
}

#[test]
fn bidirectional_streaming_tiny_partial_exact_max_frame_wrap_and_many_messages() {
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 256,
    };
    let limits = LinkLimits {
        recv: 8192,
        send: 8192,
    };
    let (mut client, mut server) = link_pair(shm, limits);
    assert_eq!(client.info().transport, Transport::Memory);
    assert_eq!(server.max_frame(), 256);
    assert_eq!(server.ring_capacity(), 4096);
    assert!(!client.info().is_secure());

    // 1. Tiny 1-byte message and exact max_frame message.
    assert_eq!(client.write(S, b"x"), Ok(1));
    assert!(client.flush_tx());
    assert!(server.read_ring());
    assert_eq!(events(&mut server), vec![READABLE]);
    let mut one = [0u8; 1];
    assert_eq!(server.read(S, &mut one), Ok(Read::Data(1)));
    assert_eq!(&one, b"x");
    assert_eq!(server.read(S, &mut one), Ok(Read::Blocked));

    let exact = pattern(256, 101);
    assert_eq!(client.write(S, &exact), Ok(256));
    assert!(client.flush_tx());
    assert!(server.read_ring());
    assert_eq!(events(&mut server), vec![READABLE]);
    // Partial reads using a prime-sized 7-byte buffer.
    let mut got_exact = Vec::new();
    let mut small = [0u8; 7];
    loop {
        match server.read(S, &mut small) {
            Ok(Read::Data(n)) => got_exact.extend_from_slice(&small[..n]),
            Ok(Read::Blocked) => break,
            other => panic!("unexpected read: {other:?}"),
        }
    }
    assert_eq!(got_exact, exact);

    // 2. Multi-frame payload spanning > max_frame and crossing ring wrap boundary,
    // plus forcing a wrap-around inside `send` (`tx_stage` path).
    assert_eq!(server.write(S, &pattern(600, 202)), Ok(600));
    assert!(server.flush_tx());
    assert!(client.poll_rx());
    let (first_batch, end) = read_available(&mut client, S);
    assert_eq!(end, Ok(Read::Blocked));
    assert_eq!(first_batch, pattern(600, 202));
    let _ = events(&mut client);

    // 3. 600 bidirectional messages of varying lengths (1..=640 bytes, wrapping
    // the 4 KiB ring dozens of times in both directions).
    for i in 0..600u64 {
        let len = match i % 5 {
            0 => 1,
            1 => 13,
            2 => 255,
            3 => 256,
            _ => 640,
        };
        let req = pattern(len, 10_000 + i);
        let resp = pattern(len, 20_000 + i);

        assert_eq!(client.write(S, &req), Ok(req.len()));
        assert_eq!(server.write(S, &resp), Ok(resp.len()));

        let mut got_req = Vec::with_capacity(req.len());
        let mut got_resp = Vec::with_capacity(resp.len());
        let mut rounds = 0;
        while got_req.len() < req.len() || got_resp.len() < resp.len() {
            rounds += 1;
            assert!(rounds < 100, "stalled at msg {i}");
            let _ = client.step();
            let _ = server.step();
            let (chunk_s, _) = read_available(&mut server, S);
            got_req.extend_from_slice(&chunk_s);
            let (chunk_c, _) = read_available(&mut client, S);
            got_resp.extend_from_slice(&chunk_c);
        }
        assert_eq!(got_req, req, "c2s mismatch on message {i}");
        assert_eq!(got_resp, resp, "s2c mismatch on message {i}");
    }
    assert_eq!(client.buffered(), 0);
    assert_eq!(server.buffered(), 0);
    client.reclaim_idle();
    server.reclaim_idle();
}

#[test]
fn backpressure_signals_writable_once_peer_drains() {
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 512,
    };
    let limits = LinkLimits {
        recv: 4096,
        send: 2048,
    };
    let (mut client, mut server) = link_pair(shm, limits);
    let data = pattern(512 * 1024, 77);

    // Fill the outbound queue to its exact send limit before flushing.
    let first = client.write(S, &data).unwrap();
    assert_eq!(first, limits.send);
    assert_eq!(client.write(S, &data[first..]), Ok(0));
    assert!(events(&mut client).is_empty());

    // Now fill the shared-memory ring while the server does NOT read.
    let mut sender = Sender::new(S, data[first..].to_vec(), true);
    let mut stalled_rounds = 0;
    loop {
        sender.pump(&mut client);
        let _ = client.flush_tx();
        let evs = events(&mut client);
        if evs.is_empty() {
            break;
        }
        for ev in evs {
            assert_eq!(ev, WRITABLE);
            sender.on_event(&mut client, &ev);
        }
        stalled_rounds += 1;
        assert!(
            stalled_rounds < 64,
            "ring should have filled under backpressure"
        );
    }
    assert!(client.has_output());
    assert!(!sender.done());
    assert_eq!(client.write(S, b"blocked"), Ok(0));
    // Re-flushing while server has not drained must make no progress or raise Writable.
    assert!(!client.flush_tx());
    assert!(events(&mut client).is_empty());

    // Now drain on the server and verify every single byte plus clean EOF arrives.
    let mut receiver = Receiver::new(S);
    let mut rounds = 0;
    while !receiver.ended {
        rounds += 1;
        assert!(
            rounds < 50_000,
            "transfer stalled at {} / {} bytes",
            receiver.data.len(),
            data.len()
        );
        let _ = server.poll_rx();
        for ev in events(&mut server) {
            receiver.on_event(&mut server, &ev);
        }
        let _ = client.flush_tx();
        for ev in events(&mut client) {
            assert_eq!(ev, WRITABLE);
            sender.on_event(&mut client, &ev);
        }
    }
    assert!(sender.done());
    assert!(sender.stalls >= 10, "expected repeated backpressure stalls");
    assert_eq!(receiver.data, data);
    assert!(client.wants_write_shutdown());
    assert!(client.tx_ring_closed());
    assert!(!client.wants_shutdown());
}

#[test]
fn graceful_half_close_local_close_and_drop_deliver_all_bytes_before_end() {
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 512,
    };
    let limits = LinkLimits::default();

    // 1. Half-close lets the responder send its reply before full shutdown.
    let (mut client, mut server) = link_pair(shm, limits);
    let req = pattern(1500, 1);
    assert_eq!(client.write(S, &req), Ok(req.len()));
    assert_eq!(client.finish(S), Ok(()));
    assert_eq!(client.write(S, b"late"), Err(StreamError::Finished));
    assert_eq!(client.finish(S), Err(StreamError::Finished));
    assert!(!client.wants_write_shutdown());
    assert!(!client.tx_ring_closed());

    pump_shm(&mut client, &mut server);
    assert!(client.wants_write_shutdown());
    assert!(client.tx_ring_closed());
    assert!(!client.wants_shutdown());

    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(read_available(&mut server, S), (req, Ok(Read::End)));
    assert!(!server.wants_shutdown());

    let resp = pattern(1800, 2);
    assert_eq!(server.write(S, &resp), Ok(resp.len()));
    assert_eq!(server.finish(S), Ok(()));
    pump_shm(&mut client, &mut server);

    assert_eq!(events(&mut client), vec![READABLE]);
    assert_eq!(read_available(&mut client, S), (resp, Ok(Read::End)));
    assert!(client.wants_shutdown());
    assert!(server.wants_shutdown());
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());

    // 2. Local `close()` still flushes queued bytes before setting ring EOF.
    let (mut client, mut server) = link_pair(shm, limits);
    assert_eq!(client.write(S, b"final goodbye"), Ok(13));
    client.close(0, b"done");
    assert_eq!(
        events(&mut client),
        vec![ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert!(!client.wants_shutdown());
    assert_eq!(client.write(S, b"after"), Err(StreamError::Closed));

    pump_shm(&mut client, &mut server);
    assert!(client.wants_shutdown());
    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"final goodbye".to_vec(), Ok(Read::End))
    );

    // 3. Dropping an open link publishes `tx.close()` so the peer sees EOF.
    let (mut client, mut server) = link_pair(shm, limits);
    assert_eq!(client.write(S, b"before drop"), Ok(11));
    assert!(client.flush_tx());
    drop(client);
    assert!(server.poll_rx());
    assert_eq!(
        read_available(&mut server, S),
        (b"before drop".to_vec(), Ok(Read::End))
    );
}

#[test]
fn single_stream_contract_edge_events_and_empty_frame_dos_guard() {
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 256,
    };
    let (server_map, fd) = ShmMapping::create(shm).unwrap();
    let mut raw_client = attach_client(fd.as_fd());
    drop(fd);

    let mut server = ShmLink::with_limits(
        ConnInfo::memory(9),
        server_map,
        LinkLimits { recv: 0, send: 0 },
    );
    assert_eq!(server.limits(), LinkLimits { recv: 1, send: 1 });
    assert!(!server.is_multi_stream());
    assert!(!server.in_early_data());
    assert!(server.can_write_stream());
    assert_eq!(server.open(StreamKind::Bi), Err(StreamError::Unsupported));
    assert_eq!(server.open(StreamKind::Uni), Err(StreamError::Unsupported));
    assert_eq!(server.write(StreamId(4), b"x"), Err(StreamError::Unknown));
    assert_eq!(
        server.read(StreamId(1), &mut [0u8; 4]),
        Err(StreamError::Unknown)
    );
    assert_eq!(server.finish(StreamId(2)), Err(StreamError::Unknown));
    // Zero-byte write is a no-op and does not arm Writable.
    assert_eq!(server.write(S, b""), Ok(0));
    assert!(!server.has_output());
    assert!(!server.flush_tx());
    assert!(events(&mut server).is_empty());

    // Zero-byte frame followed by real data skips the empty frame cleanly.
    assert!(raw_client.try_write(b"").unwrap());
    assert!(raw_client.try_write(b"ok").unwrap());
    assert!(server.poll_rx());
    assert_eq!(events(&mut server), vec![READABLE]);
    // Zero-byte read buffer does not produce Read::Data(0).
    assert_eq!(server.read(S, &mut []), Ok(Read::Blocked));
    assert_eq!(
        read_available(&mut server, S),
        (b"ok".to_vec(), Ok(Read::Blocked))
    );

    // Burst of 200 consecutive empty frames stops promptly and returns false.
    for _ in 0..200 {
        assert!(raw_client.try_write(b"").unwrap());
    }
    assert!(!server.poll_rx());
    assert!(events(&mut server).is_empty());

    // `reset` and `stop` close the single-stream link cleanly.
    server.reset(S, 42);
    assert_eq!(
        events(&mut server),
        vec![ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert!(!server.can_write_stream());
    assert_eq!(server.open(StreamKind::Bi), Err(StreamError::Closed));
    assert_eq!(server.read(S, &mut [0u8; 8]), Err(StreamError::Closed));
}

#[test]
fn unix_socket_handshake_wake_busy_poll_and_policy_checks() {
    let shm = ShmConfig {
        ring_cap: 8192,
        max_frame: 1024,
    };

    // 1. Enabled wake mode: credentials verified, multi-threaded wait_wake wakes.
    let (cli_res, srv_res) = handshake_pair(
        ShmServerConfig {
            shm,
            wake: ShmWakeMode::Enabled,
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            wake: ShmWakeMode::Enabled,
            ..ShmClientConfig::default()
        },
        Budget::unlimited(),
        Budget::unlimited(),
    );
    let cli_hs = cli_res.expect("client handshake");
    let srv_hs = srv_res.expect("server handshake");
    assert_eq!(cli_hs.wake_mode(), ShmWakeMode::Enabled);
    assert_eq!(srv_hs.wake_mode(), ShmWakeMode::Enabled);
    assert_eq!(cli_hs.owner_uid(), cli_hs.peer_cred().uid);
    assert_eq!(srv_hs.owner_uid(), srv_hs.peer_cred().uid);
    assert!(cli_hs.link().rx_wake_fd().is_some());
    assert!(cli_hs.link().tx_wake_fd().is_some());
    assert_eq!(cli_hs.link().peer_cred(), Some(cli_hs.peer_cred()));
    assert_eq!(srv_hs.link().owner_uid(), srv_hs.owner_uid());

    let mut client = cli_hs.into_link();
    let mut server = srv_hs.into_link();
    thread::scope(|scope| {
        let srv_thread = scope.spawn(move || {
            let mut received = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while received.len() < 11 {
                assert!(Instant::now() < deadline, "server wake timed out");
                let _ = server.drain_wake().expect("drain server wake");
                if server.poll_rx() {
                    let (chunk, _) = read_available(&mut server, S);
                    received.extend_from_slice(&chunk);
                    continue;
                }
                let _ = server
                    .wait_wake(Duration::from_millis(200))
                    .expect("wait wake");
            }
            assert_eq!(received, b"hello world");
            assert_eq!(server.write(S, b"ack!"), Ok(4));
            assert!(server.flush_tx());
        });

        thread::sleep(Duration::from_millis(15));
        assert_eq!(client.write(S, b"hello world"), Ok(11));
        assert!(client.flush_tx());

        let mut reply = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while reply.len() < 4 {
            assert!(Instant::now() < deadline, "client wake timed out");
            let _ = client.drain_wake().expect("drain client wake");
            if client.poll_rx() {
                let (chunk, _) = read_available(&mut client, S);
                reply.extend_from_slice(&chunk);
                continue;
            }
            let _ = client
                .wait_wake(Duration::from_millis(200))
                .expect("wait wake");
        }
        assert_eq!(reply, b"ack!");
        srv_thread.join().unwrap();
    });

    // 2. Busy-poll (wake = None) mode: zero wake fds, non-blocking wait_wake.
    let (cli_res, srv_res) = handshake_pair(
        ShmServerConfig {
            shm,
            wake: ShmWakeMode::None,
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            wake: ShmWakeMode::None,
            ..ShmClientConfig::default()
        },
        Budget::unlimited(),
        Budget::unlimited(),
    );
    let mut client = cli_res.unwrap().into_link();
    let mut server = srv_res.unwrap().into_link();
    assert!(client.wake().is_none());
    assert!(server.wake().is_none());
    assert!(client.rx_wake_fd().is_none());
    assert_eq!(client.drain_wake().unwrap(), 0);
    assert!(!client.wait_wake(Duration::from_secs(60)).unwrap());
    client.notify_peer().unwrap();
    assert_eq!(client.write(S, b"spin"), Ok(4));
    pump_shm(&mut client, &mut server);
    assert_eq!(
        read_available(&mut server, S),
        (b"spin".to_vec(), Ok(Read::Blocked))
    );

    // 3. Negotiation: client asks Enabled, server offers None -> negotiates None.
    let (cli_res, srv_res) = handshake_pair(
        ShmServerConfig {
            shm,
            wake: ShmWakeMode::None,
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            wake: ShmWakeMode::Enabled,
            ..ShmClientConfig::default()
        },
        Budget::unlimited(),
        Budget::unlimited(),
    );
    assert_eq!(cli_res.unwrap().wake_mode(), ShmWakeMode::None);
    assert_eq!(srv_res.unwrap().wake_mode(), ShmWakeMode::None);

    // 4. Unauthorized UID rejected on server and client.
    let own_uid = server.owner_uid();
    let bogus_uid = own_uid.wrapping_add(1);
    let (cli_res, srv_res) = handshake_pair(
        ShmServerConfig {
            shm,
            peer_uid: PeerUidRule::Exact(bogus_uid),
            ..ShmServerConfig::default()
        },
        ShmClientConfig::default(),
        Budget::unlimited(),
        Budget::unlimited(),
    );
    assert!(matches!(srv_res, Err(ShmError::Permissions(_))));
    assert!(cli_res.is_err());

    let (cli_res, srv_res) = handshake_pair(
        ShmServerConfig {
            shm,
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            peer_uid: PeerUidRule::Exact(bogus_uid),
            ..ShmClientConfig::default()
        },
        Budget::unlimited(),
        Budget::unlimited(),
    );
    assert!(matches!(cli_res, Err(ShmError::Permissions(_))));
    assert!(srv_res.is_err());

    // 5. Client max_ring_cap rejects oversized server ring before mmap.
    let (cli_res, _srv_res) = handshake_pair(
        ShmServerConfig {
            shm: ShmConfig {
                ring_cap: 16 * 1024,
                max_frame: 1024,
            },
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            max_ring_cap: 4096,
            ..ShmClientConfig::default()
        },
        Budget::unlimited(),
        Budget::unlimited(),
    );
    assert!(matches!(cli_res, Err(ShmError::Protocol(_))));

    // 6. On Linux, unsealed directory-backed file is rejected unless allow_unsealed is set.
    #[cfg(target_os = "linux")]
    {
        let dir = TempDir::new("unsealed-hs");
        let (cli_res, _srv_res) = handshake_pair(
            ShmServerConfig {
                shm,
                dir: Some(dir.path.clone()),
                ..ShmServerConfig::default()
            },
            ShmClientConfig {
                allow_unsealed: false,
                ..ShmClientConfig::default()
            },
            Budget::unlimited(),
            Budget::unlimited(),
        );
        assert!(matches!(cli_res, Err(ShmError::Permissions(_))));

        let (cli_res, srv_res) = handshake_pair(
            ShmServerConfig {
                shm,
                dir: Some(dir.path.clone()),
                ..ShmServerConfig::default()
            },
            ShmClientConfig {
                allow_unsealed: true,
                ..ShmClientConfig::default()
            },
            Budget::unlimited(),
            Budget::unlimited(),
        );
        assert!(cli_res.is_ok());
        assert!(srv_res.is_ok());
    }

    // 7. Hostile client sending unexpected SCM_RIGHTS fd with request is rejected.
    {
        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let (_m, extra_fd) = ShmMapping::create(shm).unwrap();
        let mut req = [0u8; HANDSHAKE_REQ_LEN];
        req[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
        req[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
        send_fds(&client_sock, &req, &[extra_fd.as_fd()]).unwrap();
        drop(extra_fd);
        let res = accept_shm(
            &server_sock,
            ConnInfo::memory(99),
            &ShmServerConfig {
                shm,
                ..ShmServerConfig::default()
            },
            Budget::unlimited(),
        );
        assert!(res.is_err());
    }

    // 8. Hostile server returning wake fds when client requested WakeMode::None is rejected.
    {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let (_m, map_fd) = ShmMapping::create(shm).unwrap();
        let (_w1, w2) = ShmLinkWake::pair().unwrap();
        let wake_wire: u8 = if cfg!(target_os = "linux") { 1 } else { 2 };
        let res = thread::scope(|scope| {
            let cli = scope.spawn(|| {
                connect_shm(
                    &client_sock,
                    ConnInfo::memory(100),
                    &ShmClientConfig {
                        wake: ShmWakeMode::None,
                        ..ShmClientConfig::default()
                    },
                    Budget::unlimited(),
                )
            });
            let mut req = [0u8; HANDSHAKE_REQ_LEN];
            server_sock.read_exact(&mut req).unwrap();
            let mut resp = [0u8; HANDSHAKE_RESP_LEN];
            resp[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
            resp[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
            resp[12] = 0;
            resp[13] = wake_wire;
            resp[16..20].copy_from_slice(&(shm.ring_cap as u32).to_le_bytes());
            resp[20..24].copy_from_slice(&(shm.max_frame as u32).to_le_bytes());
            send_fds(
                &server_sock,
                &resp,
                &[map_fd.as_fd(), w2.tx_fd(), w2.rx_fd()],
            )
            .unwrap();
            drop(server_sock);
            cli.join().unwrap()
        });
        assert!(matches!(res, Err(ShmError::Protocol(_))));
    }

    // 9. Hostile server claiming `ring_cap = 4096` while passing a larger
    // `8192`-byte-ring mapping is rejected before `mmap`.
    {
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let big_shm = ShmConfig {
            ring_cap: 8192,
            max_frame: 1024,
        };
        let (_m, big_fd) = ShmMapping::create(big_shm).unwrap();
        let res = thread::scope(|scope| {
            let cli = scope.spawn(|| {
                connect_shm(
                    &client_sock,
                    ConnInfo::memory(101),
                    &ShmClientConfig {
                        wake: ShmWakeMode::None,
                        max_ring_cap: 4096,
                        ..ShmClientConfig::default()
                    },
                    Budget::unlimited(),
                )
            });
            let mut req = [0u8; HANDSHAKE_REQ_LEN];
            server_sock.read_exact(&mut req).unwrap();
            let mut resp = [0u8; HANDSHAKE_RESP_LEN];
            resp[0..8].copy_from_slice(&HANDSHAKE_MAGIC);
            resp[8..12].copy_from_slice(&HANDSHAKE_VERSION.to_le_bytes());
            resp[12] = 0;
            resp[13] = 0;
            resp[16..20].copy_from_slice(&4096u32.to_le_bytes());
            resp[20..24].copy_from_slice(&1024u32.to_le_bytes());
            send_fds(&server_sock, &resp, &[big_fd.as_fd()]).unwrap();
            drop(server_sock);
            cli.join().unwrap()
        });
        assert!(matches!(
            res,
            Err(ShmError::Protocol(
                "mapping file size disagrees with handshake response"
            ))
        ));
    }

    // 10. Portable in-process `ShmLinkWake::pair()` helper sanity check.
    let (w_srv, w_cli) = ShmLinkWake::pair().unwrap();
    w_cli.notify().unwrap();
    assert!(w_srv.wait(Duration::from_millis(200)).unwrap());
    w_srv.notify().unwrap();
    assert!(w_cli.wait(Duration::from_millis(200)).unwrap());
}

#[test]
fn malicious_peer_corruption_isolates_faulted_link_and_releases_budget() {
    let dir = TempDir::new("hostile");
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 256,
    };
    let server_budget = Budget::new(64 * 1024);

    // Healthy sibling link sharing the same server budget.
    let sibling_share = server_budget.share(16 * 1024);
    let (mut sib_client, mut sib_server) = {
        let (sm, fd) = ShmMapping::create(shm).unwrap();
        let cm = attach_client(fd.as_fd());
        drop(fd);
        (
            ShmLink::new(ConnInfo::memory(1), cm),
            ShmLink::with_budget(
                ConnInfo::memory(2),
                sm,
                LinkLimits::default(),
                sibling_share.clone(),
            ),
        )
    };

    #[derive(Clone, Copy)]
    enum Attack {
        OversizeFrameLen,
        TruncatedFrameHeader,
        TailBeyondCapacity,
        InvalidClosedFlag,
        CorruptServerHead,
        CorruptServerTxTail,
        PeerClosedServerTx,
        CorruptServerTxHeadBackwards,
    }

    let attacks = [
        Attack::OversizeFrameLen,
        Attack::TruncatedFrameHeader,
        Attack::TailBeyondCapacity,
        Attack::InvalidClosedFlag,
        Attack::CorruptServerHead,
        Attack::CorruptServerTxTail,
        Attack::PeerClosedServerTx,
        Attack::CorruptServerTxHeadBackwards,
    ];

    for (idx, attack) in attacks.into_iter().enumerate() {
        let bad_share = server_budget.share(16 * 1024);
        let (bad_map, bad_fd) = ShmMapping::create_in(&dir.path, shm).unwrap();
        let mut raw_file = File::from(bad_fd);
        let mut bad_server = ShmLink::with_budget(
            ConnInfo::memory(100 + idx as u64),
            bad_map,
            LinkLimits::default(),
            bad_share.clone(),
        );

        // Pre-load both inbound (via one valid frame) and outbound queued bytes
        // so the budget charge is strictly > 0 when the attack triggers.
        let valid_payload = b"seed-bytes";
        write_u32_at(&mut raw_file, HEADER_SIZE, valid_payload.len() as u32);
        raw_file
            .seek(SeekFrom::Start((HEADER_SIZE + 4) as u64))
            .unwrap();
        raw_file.write_all(valid_payload).unwrap();
        write_u64_at(
            &mut raw_file,
            OFFSET_C2S_TAIL,
            (4 + valid_payload.len()) as u64,
        );
        assert!(bad_server.read_ring());
        assert_eq!(bad_server.write(S, b"queued-reply"), Ok(12));
        let pre_charge = bad_share.used();
        assert_eq!(pre_charge, valid_payload.len() + 12);

        let c2s_pos = 4 + valid_payload.len();
        match attack {
            Attack::OversizeFrameLen => {
                // Claim frame length 512 (> max_frame 256).
                write_u32_at(&mut raw_file, HEADER_SIZE + c2s_pos, 512);
                write_u64_at(&mut raw_file, OFFSET_C2S_TAIL, (c2s_pos + 4 + 512) as u64);
                assert!(bad_server.poll_rx());
            }
            Attack::TruncatedFrameHeader => {
                // Only 2 unread bytes (< 4-byte length prefix).
                write_u64_at(&mut raw_file, OFFSET_C2S_TAIL, (c2s_pos + 2) as u64);
                assert!(bad_server.poll_rx());
            }
            Attack::TailBeyondCapacity => {
                write_u64_at(&mut raw_file, OFFSET_C2S_TAIL, 99_999);
                assert!(bad_server.poll_rx());
            }
            Attack::InvalidClosedFlag => {
                write_u64_at(&mut raw_file, OFFSET_C2S_CLOSED, 2);
                assert!(bad_server.poll_rx());
            }
            Attack::CorruptServerHead => {
                write_u64_at(&mut raw_file, OFFSET_C2S_HEAD, 123);
                assert!(bad_server.poll_rx());
            }
            Attack::CorruptServerTxTail => {
                write_u64_at(&mut raw_file, OFFSET_S2C_TAIL, 777);
                assert!(bad_server.flush_tx());
            }
            Attack::PeerClosedServerTx => {
                write_u64_at(&mut raw_file, OFFSET_S2C_CLOSED, 1);
                assert!(bad_server.flush_tx());
            }
            Attack::CorruptServerTxHeadBackwards => {
                // Flush once, advance s2c head to 16, write again so sender records
                // last_seen_head = 16, then rewind head back to 0.
                assert!(bad_server.flush_tx());
                write_u64_at(&mut raw_file, OFFSET_S2C_HEAD, 16);
                assert_eq!(bad_server.write(S, b"second"), Ok(6));
                assert!(bad_server.flush_tx());
                write_u64_at(&mut raw_file, OFFSET_S2C_HEAD, 0);
                assert_eq!(bad_server.write(S, b"third"), Ok(5));
                assert!(bad_server.flush_tx());
            }
        }

        assert!(bad_server.is_faulted(), "attack {idx} did not fault link");
        assert!(bad_server.is_closed());
        assert!(bad_server.wants_shutdown());
        assert_eq!(bad_server.buffered(), 0);
        assert_eq!(bad_server.charged(), 0);
        assert_eq!(
            bad_share.used(),
            0,
            "attack {idx} leaked budget charge before drop"
        );
        let evs = events(&mut bad_server);
        assert!(
            matches!(
                evs.as_slice(),
                [ConnEvent::Closed {
                    reason: CloseReason::Failed(_)
                }]
            ),
            "attack {idx} emitted unexpected events: {evs:?}"
        );
        assert_eq!(bad_server.read(S, &mut [0u8; 16]), Err(StreamError::Closed));
        assert_eq!(bad_server.write(S, b"nope"), Err(StreamError::Closed));
        assert!(!bad_server.poll_rx());
        assert!(!bad_server.flush_tx());

        // Sibling link continues operating completely undisturbed.
        let msg = format!("sibling-ok-{idx}");
        assert_eq!(sib_client.write(S, msg.as_bytes()), Ok(msg.len()));
        pump_shm(&mut sib_client, &mut sib_server);
        assert_eq!(
            read_available(&mut sib_server, S),
            (msg.as_bytes().to_vec(), Ok(Read::Blocked))
        );
        assert_eq!(sib_server.write(S, b"pong"), Ok(4));
        pump_shm(&mut sib_client, &mut sib_server);
        assert_eq!(
            read_available(&mut sib_client, S),
            (b"pong".to_vec(), Ok(Read::Blocked))
        );
        assert!(!sib_server.is_faulted());
        assert_eq!(sibling_share.used(), 0);
    }

    assert_eq!(server_budget.used(), 0);
}

#[test]
fn budget_share_enforcement_wakes_and_zero_leak_on_drop() {
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 512,
    };
    let limits = LinkLimits {
        recv: 4096,
        send: 4096,
    };
    let server_budget = Budget::new(150);
    let share_a = server_budget.share(100);
    let share_b = server_budget.share(100);

    let (mut client_a, mut link_a) = {
        let (sm, fd) = ShmMapping::create(shm).unwrap();
        let cm = attach_client(fd.as_fd());
        drop(fd);
        (
            ShmLink::with_limits(ConnInfo::memory(1), cm, limits),
            ShmLink::with_budget(ConnInfo::memory(2), sm, limits, share_a.clone()),
        )
    };

    // 1. Outbound write capped at share ceiling (100), recording refusal.
    let big = vec![0x42u8; 140];
    assert_eq!(link_a.write(S, &big), Ok(100));
    assert_eq!(link_a.charged(), 100);
    assert_eq!(share_a.used(), 100);
    assert_eq!(server_budget.used(), 100);
    assert!(link_a.budget_write_blocked());
    assert_eq!(share_a.refused().full, 1);
    assert_eq!(server_budget.refused().share, 1);
    assert_eq!(link_a.write(S, &big[100..]), Ok(0));

    // Flushing outbound bytes releases budget and wakes waiting writer.
    assert!(link_a.flush_tx());
    assert_eq!(share_a.used(), 0);
    assert_eq!(server_budget.used(), 0);
    assert!(!link_a.budget_write_blocked());
    assert_eq!(events(&mut link_a), vec![WRITABLE]);

    // 2. Writer blocked by inbound bytes occupying the entire share wakes on read().
    assert_eq!(client_a.write(S, &[0x11u8; 100]), Ok(100));
    assert!(client_a.flush_tx());
    assert!(link_a.poll_rx());
    assert_eq!(share_a.used(), 100);
    assert!(link_a.read_paused());
    assert_eq!(events(&mut link_a), vec![READABLE]);
    assert_eq!(link_a.write(S, b"reply"), Ok(0));
    assert!(link_a.budget_write_blocked());

    let mut drain = [0u8; 40];
    assert_eq!(link_a.read(S, &mut drain), Ok(Read::Data(40)));
    assert_eq!(share_a.used(), 60);
    assert_eq!(events(&mut link_a), vec![WRITABLE]);
    assert_eq!(link_a.write(S, b"reply"), Ok(5));
    assert_eq!(share_a.used(), 65);
    assert_eq!(
        read_available(&mut link_a, S),
        (vec![0x11u8; 60], Ok(Read::Blocked))
    );
    assert!(link_a.flush_tx());
    assert_eq!(share_a.used(), 0);

    // 3. Writer blocked by sibling holding the shared server budget wakes via
    // `notify_budget_writable()` once sibling releases its charge.
    let mut sibling_charge = Charge::new();
    assert!(sibling_charge.hold(&share_b, 100));
    assert_eq!(link_a.write(S, &[0x33u8; 80]), Ok(50));
    assert_eq!(server_budget.used(), 150);
    assert!(link_a.budget_write_blocked());
    sibling_charge.shrink(0);
    link_a.notify_budget_writable();
    assert_eq!(events(&mut link_a), vec![WRITABLE]);
    assert!(link_a.flush_tx());
    assert_eq!(server_budget.used(), 0);

    // 4. Inbound frame larger than remaining share room does not drop bytes or
    // exceed the share ceiling, does not spuriously wake writers while
    // uncharged debt exceeds available room, and drains cleanly to 0.
    assert!(sibling_charge.hold(&share_b, 90));
    let huge_frame = pattern(180, 55);
    assert_eq!(client_a.write(S, &huge_frame), Ok(180));
    assert!(client_a.flush_tx());
    assert!(link_a.read_ring());
    assert_eq!(share_a.used(), 60);
    assert_eq!(server_budget.used(), 150);
    assert!(link_a.read_paused());
    assert_eq!(events(&mut link_a), vec![READABLE]);
    // While uncharged debt (120) exists, outbound write refuses new bytes.
    assert_eq!(link_a.write(S, b"x"), Ok(0));
    assert!(link_a.budget_write_blocked());
    // Releasing only 30 bytes (room = 30 <= uncharged debt = 120) must not
    // emit a spurious `Writable` event.
    sibling_charge.shrink(60);
    link_a.notify_budget_writable();
    assert!(events(&mut link_a).is_empty());
    assert!(link_a.budget_write_blocked());
    sibling_charge.shrink(0);
    let (got, end) = read_available(&mut link_a, S);
    assert_eq!(end, Ok(Read::Blocked));
    assert_eq!(got, huge_frame);
    assert_eq!(share_a.used(), 0);
    assert!(!link_a.budget_write_blocked());
    assert_eq!(events(&mut link_a), vec![WRITABLE]);

    // 5. `set_budget` migrates charge with zero leak on the old budget.
    let other_budget = Budget::new(200);
    assert_eq!(link_a.write(S, &[0x99u8; 40]), Ok(40));
    assert_eq!(share_a.used(), 40);
    link_a.set_budget(other_budget.clone());
    assert_eq!(share_a.used(), 0);
    assert_eq!(server_budget.used(), 0);
    assert_eq!(other_budget.used(), 40);

    // 6. `uncharge_buffers` / `charge_buffers` bracket temporarily releases charge.
    link_a.uncharge_buffers();
    assert_eq!(other_budget.used(), 0);
    link_a.charge_buffers();
    assert_eq!(other_budget.used(), 40);

    // 7. Dropping a link with queued bytes releases every charged byte.
    assert_eq!(client_a.write(S, &[0x77u8; 30]), Ok(30));
    assert!(client_a.flush_tx());
    assert!(link_a.poll_rx());
    assert_eq!(other_budget.used(), 70);
    drop(link_a);
    assert_eq!(other_budget.used(), 0);
    assert_eq!(server_budget.used(), 0);
}

#[test]
fn unchanged_wire_carrier_runs_over_shm_link_with_hostile_isolation() {
    // Small ring and frame limit force multi-frame splitting and frequent ring
    // wrap-around beneath an unchanged `WireCarrier` and `ClientCodec`.
    let shm = ShmConfig {
        ring_cap: 4096,
        max_frame: 512,
    };
    let limits = LinkLimits {
        recv: 4096,
        send: 4096,
    };
    let server_budget = Budget::new(512 * 1024);
    let healthy_share = server_budget.share(256 * 1024);

    let (cli_hs, srv_hs) = handshake_pair(
        ShmServerConfig {
            shm,
            limits,
            wake: ShmWakeMode::None,
            ..ShmServerConfig::default()
        },
        ShmClientConfig {
            limits,
            wake: ShmWakeMode::None,
            ..ShmClientConfig::default()
        },
        healthy_share.clone(),
        Budget::unlimited(),
    );
    let mut client_link = cli_hs.unwrap().into_link();
    let mut server_link = srv_hs.unwrap().into_link();

    let mut carrier = WireCarrier::new(WireConfig::default());
    let mut recorder = Recorder::new();
    recorder.budget = healthy_share.clone();
    let mut codec = ClientCodec::new(ClientConfig::default());
    let mut now: Nanos = 1_000 * SECOND;

    let mut received_events: Vec<ClientEvent> = Vec::new();
    let step_wire = |codec: &mut ClientCodec,
                     client_link: &mut ShmLink,
                     server_link: &mut ShmLink,
                     carrier: &mut WireCarrier,
                     recorder: &mut Recorder,
                     out_events: &mut Vec<ClientEvent>,
                     now: Nanos| {
        for _ in 0..256 {
            let mut progressed = false;

            // Move client codec bytes into client ShmLink.
            if !codec.output().is_empty() {
                let n = client_link.write(S, codec.output()).unwrap();
                if n > 0 {
                    codec.advance(n);
                    progressed = true;
                }
            }
            progressed |= client_link.flush_tx();
            progressed |= server_link.poll_rx();

            // Drive unchanged WireCarrier with shared-budget uncharge/charge bracket.
            server_link.uncharge_buffers();
            carrier.drive(server_link, recorder, now);
            server_link.charge_buffers();

            progressed |= server_link.flush_tx();
            progressed |= client_link.poll_rx();

            // Drain client events and feed bytes into ClientCodec.
            let _ = events(client_link);
            let (bytes, end) = read_available(client_link, S);
            if !bytes.is_empty() {
                progressed = true;
                let mut slice = &bytes[..];
                while let Some(ev) = codec.receive(&mut slice).expect("valid server zr1 frame") {
                    out_events.push(ev);
                }
                assert!(slice.is_empty());
            }
            if matches!(end, Ok(Read::End)) {
                break;
            }
            if !progressed && codec.output().is_empty() {
                break;
            }
        }
    };

    // 1. Hello + Ping/Pong over shared memory.
    codec.hello().unwrap();
    codec.ping(b"shm-ping").unwrap();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    assert!(codec.server_hello().is_some());
    assert_eq!(
        received_events,
        vec![ClientEvent::Pong(Bytes::from_static(b"shm-ping"))]
    );
    received_events.clear();

    // 2. Large 32 KiB command (spans > 60 ring frames and > 8 full ring wraps)
    // answered with a large 32 KiB payload.
    let large_req_body = Bytes::from(pattern(32 * 1024, 303));
    let large_resp_body = Bytes::from(pattern(32 * 1024, 404));
    let req_id = codec
        .request(Message::command(
            0,
            "put",
            "big-key",
            large_req_body.clone(),
        ))
        .unwrap();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    let msgs = recorder.take();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].payload, large_req_body);
    let pos = Position {
        partition: 0,
        lsn: Lsn(7),
    };
    server_link.uncharge_buffers();
    carrier.deliver(
        &mut server_link,
        &mut recorder,
        Outbound::new(
            msgs[0].request,
            Reply::Accepted {
                position: pos,
                body: large_resp_body.clone(),
            },
        ),
        now,
    );
    server_link.charge_buffers();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    assert_eq!(received_events.len(), 1);
    match received_events.pop().unwrap() {
        ClientEvent::Outbound(out) => {
            assert_eq!(out.request, req_id);
            assert_eq!(
                out.reply,
                Reply::Accepted {
                    position: pos,
                    body: large_resp_body
                }
            );
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 3. Batch of 16 commands + a subscription with a push.
    let mut batch: Vec<Message> = (0..16u64)
        .map(|i| Message::command(0, "inc", format!("k-{i}"), format!("v-{i}")))
        .collect();
    codec.request_batch(&mut batch).unwrap();
    let sub_id = codec.request(Message::subscribe(0, "topic-a")).unwrap();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    let arrived = recorder.take();
    assert_eq!(arrived.len(), 17);
    server_link.uncharge_buffers();
    for (idx, msg) in arrived[..16].iter().enumerate() {
        carrier.deliver(
            &mut server_link,
            &mut recorder,
            Outbound::new(
                msg.request,
                Reply::Accepted {
                    position: Position {
                        partition: 0,
                        lsn: Lsn(10 + idx as u64),
                    },
                    body: Bytes::from(format!("ok-{idx}")),
                },
            ),
            now,
        );
    }
    let sub_req = arrived[16].request;
    let sub_pos = Position {
        partition: 0,
        lsn: Lsn(50),
    };
    carrier.deliver(
        &mut server_link,
        &mut recorder,
        Outbound::new(
            sub_req,
            Reply::Subscribed {
                mark: Mark::whole(sub_pos),
            },
        ),
        now,
    );
    carrier.deliver(
        &mut server_link,
        &mut recorder,
        Outbound::new(
            sub_req,
            Reply::Push {
                topic: Bytes::from_static(b"topic-a"),
                place: Place::new(sub_pos, Fact::WHOLE),
                body: Bytes::from_static(b"event-1"),
            },
        ),
        now,
    );
    server_link.charge_buffers();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    assert_eq!(received_events.len(), 18);
    assert!(matches!(
        &received_events[17],
        ClientEvent::Outbound(out) if out.request == sub_id
            && matches!(&out.reply, Reply::Push { body, .. } if body == &Bytes::from_static(b"event-1"))
    ));
    received_events.clear();
    assert_eq!(healthy_share.used(), 0);

    // 4. Spin up a second hostile WireCarrier over ShmLink sharing the same
    // server budget, corrupt its ring mid-flight, and verify clean isolation.
    let dir = TempDir::new("wire-hostile");
    let hostile_share = server_budget.share(64 * 1024);
    let (bad_map, bad_fd) = ShmMapping::create_in(&dir.path, shm).unwrap();
    let mut bad_file = File::from(bad_fd);
    let mut bad_link = ShmLink::with_budget(
        ConnInfo::memory(777),
        bad_map,
        limits,
        hostile_share.clone(),
    );
    let mut bad_carrier = WireCarrier::new(WireConfig::default());
    let mut bad_recorder = Recorder::new();
    bad_recorder.budget = hostile_share.clone();

    // Feed a valid `ZRW1` preface + partial 4-byte length prefix so
    // `bad_carrier` is open and active before the peer corrupts shared memory.
    let mut open_bytes = Vec::from(zr_wire::PREFACE);
    open_bytes.extend_from_slice(&128u32.to_le_bytes());
    write_u32_at(&mut bad_file, HEADER_SIZE, open_bytes.len() as u32);
    bad_file
        .seek(SeekFrom::Start((HEADER_SIZE + 4) as u64))
        .unwrap();
    bad_file.write_all(&open_bytes).unwrap();
    write_u64_at(
        &mut bad_file,
        OFFSET_C2S_TAIL,
        (4 + open_bytes.len()) as u64,
    );
    assert!(bad_link.poll_rx());
    bad_link.uncharge_buffers();
    bad_carrier.drive(&mut bad_link, &mut bad_recorder, now);
    bad_link.charge_buffers();
    assert!(!bad_carrier.is_done());

    // Corrupt c2s tail beyond capacity so bad_link faults on poll_rx.
    write_u64_at(&mut bad_file, OFFSET_C2S_TAIL, 123_456);
    assert!(bad_link.poll_rx());
    assert!(bad_link.is_faulted());
    bad_link.uncharge_buffers();
    bad_carrier.drive(&mut bad_link, &mut bad_recorder, now);
    bad_link.charge_buffers();
    assert!(bad_carrier.is_done());
    assert_eq!(hostile_share.used(), 0);

    // 5. Healthy WireCarrier continues serving requests and shuts down cleanly.
    now += SECOND;
    codec.ping(b"still-alive").unwrap();
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    assert_eq!(
        received_events,
        vec![ClientEvent::Pong(Bytes::from_static(b"still-alive"))]
    );
    received_events.clear();

    assert!(carrier.shutdown(&mut server_link, &mut recorder, now));
    step_wire(
        &mut codec,
        &mut client_link,
        &mut server_link,
        &mut carrier,
        &mut recorder,
        &mut received_events,
        now,
    );
    assert!(matches!(
        received_events.as_slice(),
        [ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }]
    ));
    assert!(carrier.is_done());
    assert_eq!(server_budget.used(), 0);
}
