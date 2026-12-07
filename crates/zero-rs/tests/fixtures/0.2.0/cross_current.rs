//! Cross-version native-protocol harness built against the current workspace.
//!
//! `make.sh`, beside this file, copies the current workspace into a scratch
//! directory, adds this file there as the example `cross_version` of the
//! `zero-rs` crate, and builds it with the features `server`, `client`, and
//! `testkit`. Cargo does not take it for a target of this workspace, as it
//! lies below `tests/` and is not named `main.rs`.
//!
//! ```text
//! cross_version serve <addr-file> <stop-file>
//! cross_version client <addr> <peer: 0.2.0 | current>
//! ```
#![forbid(unsafe_code)]

use std::fmt::Display;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use zero_rs::blob::MemBlobStore;
use zero_rs::client::{Client, Message, Outbound, Reply};
use zero_rs::server::{Protocol, Server};
use zero_rs::testkit::Ledger;
use zero_rs::{BlobRef, IdemKey, RefusalCode, Runtime};

/// Number of partitions for the in-memory ledger server.
const PARTITIONS: u32 = 2;
/// Read and write timeout for every client socket call.
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Size of the multi-chunk blob payload tested over the wire.
const LARGE_BLOB_LEN: usize = 70_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Peer {
    V0_2,
    Current,
}

fn text(err: impl Display) -> String {
    err.to_string()
}

fn check_bytes(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got != want {
        return Err(format!(
            "{what}: got {:?}, expected {:?}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(want)
        ));
    }
    Ok(())
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn connect_client(addr: &str, peer: Peer) -> Result<Client, String> {
    let mut client = Client::connect(addr).map_err(text)?;
    match peer {
        Peer::V0_2 if client.version() != 1 => {
            return Err(format!(
                "expected protocol version 1 against 0.2.0 server, got {}",
                client.version()
            ));
        }
        Peer::Current if client.version() < 2 => {
            return Err(format!(
                "expected protocol version >= 2 against current server, got {}",
                client.version()
            ));
        }
        _ => {}
    }
    client.set_read_timeout(Some(IO_TIMEOUT)).map_err(text)?;
    client.set_write_timeout(Some(IO_TIMEOUT)).map_err(text)?;
    Ok(client)
}

fn serve(addr_file: &Path, stop_file: &Path) -> Result<(), String> {
    let runtime = Runtime::builder(Ledger)
        .partitions(PARTITIONS)
        .memory()
        .blobs(MemBlobStore::new())
        .start()
        .map_err(text)?;
    let bind = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, bind)
        .start()
        .map_err(text)?;
    let addr = server
        .addr(Protocol::Native)
        .ok_or_else(|| "native listener has no bound address".to_string())?;

    let tmp = PathBuf::from(format!("{}.tmp", addr_file.display()));
    fs::write(&tmp, format!("{addr}\n")).map_err(text)?;
    fs::rename(&tmp, addr_file).map_err(text)?;

    while !stop_file.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }

    server.shutdown();
    runtime.shutdown();
    Ok(())
}

fn run_client(addr: &str, peer: Peer) -> Result<(), String> {
    let expected_addr: SocketAddr = addr.parse().map_err(text)?;
    let mut client = connect_client(addr, peer)?;
    let got_peer = client.peer_addr().map_err(text)?;
    if got_peer != expected_addr {
        return Err(format!("peer_addr mismatch: {got_peer} != {expected_addr}"));
    }

    // 1. Ping round-trip.
    let _rtt = client.ping().map_err(text)?;

    // 2. Command (accepted).
    let p1 = match client.command("deposit", "alice", "100").map_err(text)? {
        Reply::Accepted { position, body } => {
            check_bytes("deposit 100 reply", &body, b"100")?;
            position
        }
        other => return Err(format!("deposit 100: unexpected reply {other:?}")),
    };

    // 3. Idempotent command + duplicate repeat.
    let idem = IdemKey(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
    let p2 = match client
        .command_idem("deposit", "alice", "50", idem)
        .map_err(text)?
    {
        Reply::Accepted { position, body } => {
            check_bytes("command_idem first reply", &body, b"150")?;
            if position.partition != p1.partition || position.lsn <= p1.lsn {
                return Err(format!(
                    "command_idem position did not advance: {position:?} after {p1:?}"
                ));
            }
            position
        }
        other => return Err(format!("command_idem first: unexpected reply {other:?}")),
    };
    match client
        .command_idem("deposit", "alice", "50", idem)
        .map_err(text)?
    {
        Reply::Accepted { position, body } => {
            check_bytes("command_idem repeat reply", &body, b"150")?;
            if position != p2 {
                return Err(format!(
                    "command_idem repeat position mismatch: {position:?} != {p2:?}"
                ));
            }
        }
        other => return Err(format!("command_idem repeat: unexpected reply {other:?}")),
    }

    // 4. Queries (balance and partition total).
    match client.query("balance", "alice", "").map_err(text)? {
        Reply::Answer { position, body } => {
            check_bytes("balance query", &body, b"150")?;
            if position.partition != p2.partition || position.lsn < p2.lsn {
                return Err(format!(
                    "balance query position behind: {position:?} < {p2:?}"
                ));
            }
        }
        other => return Err(format!("balance query: unexpected reply {other:?}")),
    }
    match client.query("total", "alice", "").map_err(text)? {
        Reply::Answer { position, body } => {
            check_bytes("total query", &body, b"150")?;
            if position.partition != p2.partition || position.lsn < p2.lsn {
                return Err(format!(
                    "total query position behind: {position:?} < {p2:?}"
                ));
            }
        }
        other => return Err(format!("total query: unexpected reply {other:?}")),
    }

    // 5. Withdraw accepted, then withdraw rejected.
    let p3 = match client.command("withdraw", "alice", "25").map_err(text)? {
        Reply::Accepted { position, body } => {
            check_bytes("withdraw 25 reply", &body, b"125")?;
            if position.partition != p2.partition || position.lsn <= p2.lsn {
                return Err(format!(
                    "withdraw position did not advance: {position:?} after {p2:?}"
                ));
            }
            position
        }
        other => return Err(format!("withdraw 25: unexpected reply {other:?}")),
    };
    match client.command("withdraw", "alice", "9999").map_err(text)? {
        Reply::Rejected { body } => {
            if body.is_empty() {
                return Err("withdraw 9999 rejection had empty body".to_string());
            }
        }
        other => return Err(format!("withdraw 9999: unexpected reply {other:?}")),
    }

    // 6. Subscribe, receive pushes from a command and a signal, then unsubscribe.
    let (sub_id, sub_reply) = client.subscribe("alice").map_err(text)?;
    match sub_reply {
        Reply::Subscribed { mark } => {
            let position = mark.position();
            if position.partition != p3.partition || position.lsn < p3.lsn {
                return Err(format!("subscribed position behind: {position:?} < {p3:?}"));
            }
        }
        other => return Err(format!("subscribe alice: unexpected reply {other:?}")),
    }

    let mut writer = connect_client(addr, peer)?;
    let p4 = match writer.command("deposit", "alice", "15").map_err(text)? {
        Reply::Accepted { position, body } => {
            check_bytes("writer deposit 15 reply", &body, b"140")?;
            position
        }
        other => return Err(format!("writer deposit 15: unexpected reply {other:?}")),
    };
    let push_cmd: Outbound = client.recv().map_err(text)?;
    if push_cmd.request != sub_id {
        return Err(format!(
            "command push request mismatch: {} != {sub_id}",
            push_cmd.request
        ));
    }
    match push_cmd.reply {
        Reply::Push { topic, place, body } => {
            let position = place.position();
            check_bytes("command push topic", &topic, b"alice")?;
            check_bytes("command push body", &body, b"deposited 15")?;
            if position != p4 {
                return Err(format!("command push position {position:?} != {p4:?}"));
            }
        }
        other => return Err(format!("command push: unexpected reply {other:?}")),
    }

    match writer
        .signal("note", "alice", "cross-signal")
        .map_err(text)?
    {
        Reply::Signalled => {}
        other => return Err(format!("signal: unexpected reply {other:?}")),
    }
    let push_sig: Outbound = client.recv().map_err(text)?;
    if push_sig.request != sub_id {
        return Err(format!(
            "signal push request mismatch: {} != {sub_id}",
            push_sig.request
        ));
    }
    match push_sig.reply {
        Reply::Push { topic, place, body } => {
            let position = place.position();
            check_bytes("signal push topic", &topic, b"alice")?;
            check_bytes("signal push body", &body, b"cross-signal")?;
            if position.partition != p4.partition || position.lsn < p4.lsn {
                return Err(format!(
                    "signal push position behind: {position:?} < {p4:?}"
                ));
            }
        }
        other => return Err(format!("signal push: unexpected reply {other:?}")),
    }

    match client.unsubscribe(sub_id, "alice").map_err(text)? {
        Reply::Unsubscribed => {}
        other => return Err(format!("unsubscribe: unexpected reply {other:?}")),
    }
    match writer.command("deposit", "alice", "10").map_err(text)? {
        Reply::Accepted { body, .. } => check_bytes("post-unsub deposit reply", &body, b"150")?,
        other => return Err(format!("post-unsub deposit: unexpected reply {other:?}")),
    }
    writer.finish().map_err(text)?;

    // 7. Pipelined send / flush / recv across two keys (replies may arrive in either order).
    client.set_autoflush(false);
    let req_alice = client
        .send(Message::query(0, "balance", "alice", ""))
        .map_err(text)?;
    let req_bob = client
        .send(Message::command(0, "deposit", "bob", "42"))
        .map_err(text)?;
    client.flush().map_err(text)?;
    client.set_autoflush(true);

    let mut got_alice = false;
    let mut got_bob = false;
    for _ in 0..2 {
        let out = client.recv().map_err(text)?;
        if out.request == req_alice {
            match out.reply {
                Reply::Answer { body, .. } => {
                    check_bytes("pipelined alice balance", &body, b"150")?
                }
                other => return Err(format!("pipelined alice: unexpected reply {other:?}")),
            }
            got_alice = true;
        } else if out.request == req_bob {
            match out.reply {
                Reply::Accepted { body, .. } => check_bytes("pipelined bob deposit", &body, b"42")?,
                other => return Err(format!("pipelined bob: unexpected reply {other:?}")),
            }
            got_bob = true;
        } else {
            return Err(format!(
                "pipelined recv returned unexpected request id {}: {:?}",
                out.request, out.reply
            ));
        }
    }
    if !got_alice || !got_bob {
        return Err("pipelined recv did not receive both replies".to_string());
    }

    // 8. Blobs: small, large (70 KiB), and missing NotFound refusal.
    let small = b"cross-version-small-blob";
    let small_ref = match client.store_blob(small).map_err(text)? {
        Reply::BlobStored { blob } => {
            if blob.len != small.len() as u64 {
                return Err(format!("small blob len {} != {}", blob.len, small.len()));
            }
            blob
        }
        other => return Err(format!("store small blob: unexpected reply {other:?}")),
    };
    match client.load_blob(&small_ref).map_err(text)? {
        Reply::Blob { blob, body } => {
            if blob != small_ref {
                return Err(format!("small blob ref mismatch: {blob} != {small_ref}"));
            }
            check_bytes("small blob body", &body, small)?;
        }
        other => return Err(format!("load small blob: unexpected reply {other:?}")),
    }

    let large = pattern(LARGE_BLOB_LEN, 7);
    let large_ref = match client.store_blob(&large).map_err(text)? {
        Reply::BlobStored { blob } => {
            if blob.len != large.len() as u64 {
                return Err(format!("large blob len {} != {}", blob.len, large.len()));
            }
            blob
        }
        other => return Err(format!("store large blob: unexpected reply {other:?}")),
    };
    match client.load_blob(&large_ref).map_err(text)? {
        Reply::Blob { blob, body } => {
            if blob != large_ref {
                return Err(format!("large blob ref mismatch: {blob} != {large_ref}"));
            }
            if body[..] != large[..] {
                return Err(format!(
                    "large blob content mismatch ({} vs {} bytes)",
                    body.len(),
                    large.len()
                ));
            }
        }
        other => return Err(format!("load large blob: unexpected reply {other:?}")),
    }

    let missing = BlobRef {
        hash: [0x5au8; 32],
        len: 13,
    };
    match client.load_blob(&missing).map_err(text)? {
        Reply::Refused(refusal) if refusal.code == RefusalCode::NotFound => {}
        other => return Err(format!("missing blob: expected NotFound, got {other:?}")),
    }

    // 9. Clean refusals on unknown command and unknown query.
    match client
        .command("no_such_command", "alice", "")
        .map_err(text)?
    {
        Reply::Refused(refusal) if refusal.code == RefusalCode::BadMessage => {}
        other => {
            return Err(format!(
                "unknown command: expected BadMessage, got {other:?}"
            ));
        }
    }
    let want_query_code = match peer {
        Peer::V0_2 => RefusalCode::BadMessage,
        Peer::Current => RefusalCode::Unsupported,
    };
    match client.query("no_such_query", "alice", "").map_err(text)? {
        Reply::Refused(refusal) if refusal.code == want_query_code => {}
        other => {
            return Err(format!(
                "unknown query: expected {want_query_code:?}, got {other:?}"
            ));
        }
    }

    // 10. Final ping and graceful close.
    let _rtt = client.ping().map_err(text)?;
    client.finish().map_err(text)?;
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") if args.len() == 4 => serve(Path::new(&args[2]), Path::new(&args[3])),
        Some("client") if args.len() == 4 => {
            let peer = match args[3].as_str() {
                "0.2.0" => Peer::V0_2,
                "current" => Peer::Current,
                other => return Err(format!("unknown peer kind: {other}")),
            };
            run_client(&args[2], peer)
        }
        _ => Err(
            "usage: cross_version serve <addr-file> <stop-file> | client <addr> <0.2.0|current>"
                .to_string(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("cross_current: {err}");
            ExitCode::FAILURE
        }
    }
}
