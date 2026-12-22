//! End-to-end `zr-ctl` online membership command tests against real multi-node
//! `Server` + `Runtime` clusters over plain TCP (loopback bearer token) and
//! mutual TLS (cluster-suffix node certificates + operator client certificate):
//! `new-group`, `members`, `add`, `address`, `drop-change`, `remove` (including
//! 3 -> 2 requiring `--yes` with no extra flag), `replace`, `forget`,
//! `forget --all-safe`, wrong-node-number refusal before join, and idempotent
//! retry of every command.

#![forbid(unsafe_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_runtime::{
    Call, DirStorage, GroupConfig, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_server::{AdminToken, Protocol, Server};
use zr_testkit::ledger::{Answer, Balance, Command as LedgerCommand, Ledger, Query};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
const TOKEN: &str = "ctl-members-integration-token-0123456789";
const SEED: RoutingSeed = RoutingSeed::from_bytes([29; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-ctl-members-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write(&self, name: &str, contents: &str) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, contents).unwrap();
        p.to_str().unwrap().to_string()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn bind_ephemeral() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn run_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL).args(args).output().unwrap()
}

fn ok_ctl(args: &[&str]) -> String {
    let out = run_ctl(args);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "zr-ctl {args:?} failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    stdout
}

fn err_ctl(args: &[&str]) -> (i32, String, String) {
    let out = run_ctl(args);
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_ne!(
        code, 0,
        "expected zr-ctl {args:?} to fail, got exit 0:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    (code, stdout, stderr)
}

struct LiveNode {
    runtime: Runtime<Ledger>,
    server: Server,
    peer_addr: SocketAddr,
    admin_addr: SocketAddr,
}

impl LiveNode {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn start_tcp_node(cluster_id: u64, me: u16, dir: &Path) -> LiveNode {
    let links = Arc::new(TcpLinks::listen(me, bind_ephemeral(), LinkConfig::default()).unwrap());
    let peer_addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, links as Arc<dyn PeerLinks>)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let admin_addr = server.addrs()[0].1;
    LiveNode {
        runtime,
        server,
        peer_addr,
        admin_addr,
    }
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<LiveNode>], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "deposit timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().command_once(
                key,
                IdemKey(idem),
                LedgerCommand::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn balance(nodes: &[Option<LiveNode>], key: &str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "balance timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().query(key, Query::Balance)) {
                Outcome::Answer {
                    answer: Answer(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected balance outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn wait_durable_epoch(nodes: &[Option<LiveNode>], indices: &[usize], epoch: u32) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let ready = indices.iter().all(|&i| {
            nodes[i].as_ref().is_some_and(|n| {
                n.runtime
                    .members(0)
                    .ok()
                    .and_then(|m| m.durable_epoch())
                    .is_some_and(|d| d >= epoch)
            })
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for durable_epoch >= {epoch} on {indices:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_retired(node: &LiveNode, epoch: u32) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Ok(pm) = node.runtime.members(0)
            && matches!(
                pm.state,
                zr_runtime::PartitionSlotState::Retired { durable_epoch, .. }
                    if durable_epoch >= epoch
            )
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for node retirement at epoch >= {epoch}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn zr_ctl_membership_all_commands_idempotent_over_tcp() {
    let cluster_id = 301;
    let folder = Folder::new("tcp-ctl");
    let token_path = folder.write("token", TOKEN);
    let dirs: Vec<PathBuf> = (0..5).map(|i| folder.sub(&format!("n{i}"))).collect();

    let mut nodes: Vec<Option<LiveNode>> = (0..5)
        .map(|i| Some(start_tcp_node(cluster_id, i as u16, &dirs[i])))
        .collect();

    let admin: Vec<String> = nodes
        .iter()
        .map(|n| n.as_ref().unwrap().admin_addr.to_string())
        .collect();
    let spec: Vec<String> = (0..3)
        .map(|i| {
            let n = nodes[i].as_ref().unwrap();
            format!("{i},{},{}", n.peer_addr, n.admin_addr)
        })
        .collect();

    // 1. new-group (run twice to verify idempotency).
    let ng_args = [
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "new-group",
        "0",
        "--member",
        spec[0].as_str(),
        "--member",
        spec[1].as_str(),
        "--member",
        spec[2].as_str(),
    ];
    let out1 = ok_ctl(&ng_args);
    assert!(out1.contains("node 0: formed"), "{out1}");
    let out2 = ok_ctl(&ng_args);
    assert!(out2.contains("already formed"), "{out2}");

    wait_durable_epoch(&nodes, &[0, 1, 2], 0);
    assert_eq!(deposit(&nodes, "alice", 1, 20), 20);

    // 2. members (text and JSON).
    let text_members = ok_ctl(&["--addr", &admin[0], "--token-file", &token_path, "members"]);
    assert!(
        text_members.contains("epoch: 0 (durable: 0)"),
        "{text_members}"
    );
    assert!(text_members.contains("survives: 1"), "{text_members}");
    let json_members = ok_ctl(&[
        "--addr",
        &admin[0],
        "--token-file",
        &token_path,
        "--json",
        "members",
        "0",
    ]);
    assert!(
        json_members.contains("\"durable_epoch\":0"),
        "{json_members}"
    );

    // 3. Pre-join node-number verification refuses mismatch before touching the target node!
    let (_, _, mismatch_err) = err_ctl(&[
        "--addr",
        &admin[0],
        "--token-file",
        &token_path,
        "add",
        "0",
        "4",
        "--at",
        &admin[3],
    ]);
    assert!(
        mismatch_err.contains("expected node 4") && mismatch_err.contains("reported node 3"),
        "{mismatch_err}"
    );
    assert_eq!(
        nodes[3].as_ref().unwrap().runtime.members(0).unwrap().state,
        zr_runtime::PartitionSlotState::Empty
    );

    // 4. add 4th node (3 -> 4), run twice to verify idempotency.
    let add3_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "add",
        "0",
        "3",
        "--at",
        admin[3].as_str(),
    ];
    let out = ok_ctl(&add3_args);
    assert!(out.contains("add: partition 0"), "{out}");
    let out_again = ok_ctl(&add3_args);
    assert!(out_again.contains("already member"), "{out_again}");
    wait_durable_epoch(&nodes, &[0, 1, 2, 3], 1);
    assert_eq!(deposit(&nodes, "alice", 2, 10), 30);

    // 5. address update on node 3, run twice to verify idempotency.
    let addr_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "address",
        "0",
        "3",
        "--client",
        "127.0.0.1:19503",
    ];
    let out = ok_ctl(&addr_args);
    assert!(out.contains("address: partition 0"), "{out}");
    let out_again = ok_ctl(&addr_args);
    assert!(out_again.contains("already set"), "{out_again}");
    wait_durable_epoch(&nodes, &[0, 1, 2, 3], 2);

    // 6. drop-change with no pending change, run twice to verify idempotency.
    let dc_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "drop-change",
        "0",
    ];
    let _ = ok_ctl(&dc_args);
    let _ = ok_ctl(&dc_args);

    // 7. remove node 2 (4 -> 3, no --yes needed because survives stays 1 -> 1), run twice.
    let rm2_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "remove",
        "0",
        "2",
    ];
    let _ = ok_ctl(&rm2_args);
    let out_again = ok_ctl(&rm2_args);
    assert!(out_again.contains("already absent"), "{out_again}");
    wait_durable_epoch(&nodes, &[0, 1, 3], 3);
    wait_retired(nodes[2].as_ref().unwrap(), 3);

    // 8. forget on retired node 2 (verifies durable_epoch quorum), run twice.
    let fg2_args = [
        "--addr",
        admin[2].as_str(),
        "--token-file",
        token_path.as_str(),
        "forget",
        "0",
    ];
    let out = ok_ctl(&fg2_args);
    assert!(
        out.contains("deleted_data=true") && out.contains("kept_tombstone=true"),
        "{out}"
    );
    let out_again = ok_ctl(&fg2_args);
    assert!(out_again.contains("deleted_data=false"), "{out_again}");

    // 9. remove node 1 (3 -> 2): refused without --yes (with 2-member warning and no extra flag);
    // succeeds with --yes and is idempotent when run twice.
    let (_, _, rm1_err) = err_ctl(&[
        "--addr",
        &admin[0],
        "--token-file",
        &token_path,
        "remove",
        "0",
        "1",
    ]);
    assert!(
        rm1_err.contains("2 member")
            && rm1_err.contains("--yes")
            && !rm1_err.contains("--accept-two"),
        "{rm1_err}"
    );
    let rm1_yes_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "remove",
        "0",
        "1",
        "--yes",
    ];
    let _ = ok_ctl(&rm1_yes_args);
    let _ = ok_ctl(&rm1_yes_args);
    wait_durable_epoch(&nodes, &[0, 3], 4);
    wait_retired(nodes[1].as_ref().unwrap(), 4);
    assert_eq!(deposit(&nodes, "alice", 3, 5), 35);

    // 10. forget --all-safe on retired node 1, run twice.
    let fga_args = [
        "--addr",
        admin[1].as_str(),
        "--token-file",
        token_path.as_str(),
        "forget",
        "--all-safe",
    ];
    let out = ok_ctl(&fga_args);
    assert!(out.contains("forgot partition 0"), "{out}");
    let _ = ok_ctl(&fga_args);

    // 11. Add node 2 back (2 -> 3) and replace node 3 with node 4, run twice.
    let _ = ok_ctl(&[
        "--addr",
        &admin[0],
        "--token-file",
        &token_path,
        "--timeout",
        "25s",
        "add",
        "0",
        "2",
        "--at",
        &admin[2],
    ]);
    wait_durable_epoch(&nodes, &[0, 3, 2], 5);

    let rep_args = [
        "--addr",
        admin[0].as_str(),
        "--token-file",
        token_path.as_str(),
        "--timeout",
        "25s",
        "replace",
        "0",
        "3",
        "4",
        "--at",
        admin[4].as_str(),
    ];
    let out = ok_ctl(&rep_args);
    assert!(out.contains("replace: partition 0"), "{out}");
    let out_again = ok_ctl(&rep_args);
    assert!(out_again.contains("already complete"), "{out_again}");
    wait_durable_epoch(&nodes, &[0, 4, 2], 6);
    assert_eq!(deposit(&nodes, "alice", 4, 15), 50);
    assert_eq!(balance(&nodes, "alice"), 50);

    for slot in nodes.drain(..).flatten() {
        slot.shutdown();
    }
}

#[cfg(feature = "tls")]
mod tls_tests {
    use super::*;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zr_server::{PeerTls, TlsLinks, TlsSettings};

    struct Issued {
        cert_pem: String,
        key_pem: String,
        cert_der: CertificateDer<'static>,
        key_der: Vec<u8>,
    }

    impl Issued {
        fn der(&self) -> CertificateDer<'static> {
            self.cert_der.clone()
        }

        fn key_der(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
        }
    }

    struct Ca {
        cert: rcgen::Certificate,
        key: rcgen::KeyPair,
    }

    impl Ca {
        fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let cert = params.self_signed(&key).unwrap();
            Self { cert, key }
        }

        fn pem(&self) -> String {
            self.cert.pem()
        }

        fn der(&self) -> CertificateDer<'static> {
            self.cert.der().clone()
        }

        fn issue(&self, names: &[&str]) -> Issued {
            let key = rcgen::KeyPair::generate().unwrap();
            let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
            let mut params = rcgen::CertificateParams::new(list).unwrap();
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
            Issued {
                cert_pem: cert.pem(),
                key_pem: key.serialize_pem(),
                cert_der: cert.der().clone(),
                key_der: key.serialize_der(),
            }
        }
    }

    fn start_tls_node(
        cluster_id: u64,
        me: u16,
        dir: &Path,
        ca: &Ca,
        cert: &Issued,
        suffix: &str,
        operator: &str,
    ) -> LiveNode {
        let peer_tls = PeerTls::with_suffix(
            me,
            suffix,
            vec![ca.der()],
            TlsSettings::new(vec![cert.der()], cert.key_der()),
        )
        .unwrap();
        let links = Arc::new(
            TlsLinks::listen(bind_ephemeral(), peer_tls.clone(), LinkConfig::default()).unwrap(),
        );
        let peer_addr = links.local_addr();
        let mut cfg =
            GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::open(dir).unwrap())
            .group(cfg, links as Arc<dyn PeerLinks>)
            .start()
            .unwrap();
        let admin_tls =
            TlsSettings::new(vec![cert.der()], cert.key_der()).with_admin_roots(vec![ca.der()]);
        let server = Server::builder(&runtime)
            .peer_tls(peer_tls)
            .listen_with_admin(Protocol::Https, local_v4())
            .tls(admin_tls)
            .admin_cluster_suffix(suffix)
            .admin_operator(operator)
            .start()
            .unwrap();
        let admin_addr = server.addrs()[0].1;
        LiveNode {
            runtime,
            server,
            peer_addr,
            admin_addr,
        }
    }

    #[test]
    fn zr_ctl_membership_over_mutual_tls() {
        let cluster_id = 302;
        let suffix = "cluster.test";
        let operator = "ops.cluster.test";
        let folder = Folder::new("mtls-ctl");
        let dirs: Vec<PathBuf> = (0..5).map(|i| folder.sub(&format!("n{i}"))).collect();

        let ca = Ca::new();
        let node_certs: Vec<Issued> = (0..5)
            .map(|i| ca.issue(&[&format!("n{i}.{suffix}"), "127.0.0.1"]))
            .collect();
        let ops = ca.issue(&[operator]);
        let rogue = ca.issue(&["rogue.cluster.test"]);

        let ca_path = folder.write("ca.pem", &ca.pem());
        let ops_cert = folder.write("ops.crt", &ops.cert_pem);
        let ops_key = folder.write("ops.key", &ops.key_pem);
        let rogue_cert = folder.write("rogue.crt", &rogue.cert_pem);
        let rogue_key = folder.write("rogue.key", &rogue.key_pem);

        let mut nodes: Vec<Option<LiveNode>> = (0..5)
            .map(|i| {
                Some(start_tls_node(
                    cluster_id,
                    i as u16,
                    &dirs[i],
                    &ca,
                    &node_certs[i],
                    suffix,
                    operator,
                ))
            })
            .collect();

        let admin: Vec<String> = nodes
            .iter()
            .map(|n| n.as_ref().unwrap().admin_addr.to_string())
            .collect();
        let spec: Vec<String> = (0..3)
            .map(|i| {
                let n = nodes[i].as_ref().unwrap();
                format!("{i},{},{}", n.peer_addr, n.admin_addr)
            })
            .collect();

        // Unauthorized cert is rejected at TLS handshake.
        let _ = err_ctl(&[
            "--addr",
            &admin[0],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &rogue_cert,
            "--key",
            &rogue_key,
            "members",
        ]);

        // Form 3-node mTLS group with zr-ctl new-group.
        let _ = ok_ctl(&[
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "--timeout",
            "25s",
            "new-group",
            "0",
            "--member",
            &spec[0],
            "--member",
            &spec[1],
            "--member",
            &spec[2],
        ]);
        wait_durable_epoch(&nodes, &[0, 1, 2], 0);
        assert_eq!(deposit(&nodes, "tls", 1, 40), 40);

        // Add node 3 (3 -> 4), replace node 2 with node 4 (4 -> 4), remove node 1 and node 3 -> 2.
        let _ = ok_ctl(&[
            "--addr",
            &admin[0],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "--timeout",
            "25s",
            "add",
            "0",
            "3",
            "--at",
            &admin[3],
        ]);
        wait_durable_epoch(&nodes, &[0, 1, 2, 3], 1);

        let _ = ok_ctl(&[
            "--addr",
            &admin[0],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "--timeout",
            "25s",
            "replace",
            "0",
            "2",
            "4",
            "--at",
            &admin[4],
        ]);
        wait_durable_epoch(&nodes, &[0, 1, 4, 3], 2);
        wait_retired(nodes[2].as_ref().unwrap(), 2);

        // Forget retired node 2 over mTLS.
        let fg = ok_ctl(&[
            "--addr",
            &admin[2],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "forget",
            "--all-safe",
        ]);
        assert!(fg.contains("forgot partition 0"), "{fg}");

        // Remove node 1 (4 -> 3) then node 3 (3 -> 2 with --yes) over mTLS.
        let _ = ok_ctl(&[
            "--addr",
            &admin[0],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "--timeout",
            "25s",
            "remove",
            "0",
            "1",
        ]);
        wait_durable_epoch(&nodes, &[0, 4, 3], 3);
        let _ = ok_ctl(&[
            "--addr",
            &admin[0],
            "--tls",
            "--ca",
            &ca_path,
            "--cert",
            &ops_cert,
            "--key",
            &ops_key,
            "--timeout",
            "25s",
            "remove",
            "0",
            "3",
            "--yes",
        ]);
        wait_durable_epoch(&nodes, &[0, 4], 4);
        assert_eq!(deposit(&nodes, "tls", 2, 10), 50);
        assert_eq!(balance(&nodes, "tls"), 50);

        for slot in nodes.drain(..).flatten() {
            slot.shutdown();
        }
    }
}

#[test]
fn drop_change_rejects_wrong_at_before_mutating_primary_and_skips_null_post() {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn spawn_http_mock(
        handler: impl Fn(&str) -> (&'static str, String) + Send + Sync + 'static,
    ) -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listener = bind_ephemeral();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let handler = Arc::new(handler);
        let handle = std::thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut content_len = 0usize;
                        loop {
                            let mut hdr = String::new();
                            if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                                break;
                            }
                            if let Some((k, v)) = hdr.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        if content_len > 0 {
                            let mut body_buf = vec![0u8; content_len.min(64 * 1024)];
                            let _ = std::io::Read::read_exact(&mut reader, &mut body_buf);
                        }
                        let (status, body) = handler(&req_line);
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, stop, handle)
    }

    // 1. Wrong --at with a pending add change on primary exits 1 with zero POSTs.
    let primary_posts = Arc::new(AtomicUsize::new(0));
    let primary_posts_srv = Arc::clone(&primary_posts);
    let (primary_addr, p_stop, p_handle) = spawn_http_mock(move |req| {
        if req.starts_with("POST /admin/members/drop-change ") {
            primary_posts_srv.fetch_add(1, Ordering::SeqCst);
            ("202 Accepted", r#"{"command":1}"#.to_string())
        } else if req.starts_with("GET /admin/node ") {
            (
                "200 OK",
                r#"{"node":0,"cluster":77,"partitions":[]}"#.to_string(),
            )
        } else if req.starts_with("GET /admin/members/0 ") {
            (
                "200 OK",
                r#"{"partition":0,"cluster":77,"node":0,"state":"active","role":"member","consensus_role":"primary","stint":1,"epoch":1,"durable_epoch":1,"leader":0,"pending":{"change":{"kind":"add","member":{"node":3,"stint":9}}},"record":{"epoch":1,"q":1,"hash":1,"first_view":0,"members":[{"node":0,"stint":1,"addresses":[]}]}}"#.to_string(),
            )
        } else {
            ("404 Not Found", r#"{"detail":"not found"}"#.to_string())
        }
    });
    let (wrong_learner_addr, l_stop, l_handle) = spawn_http_mock(|req| {
        if req.starts_with("GET /admin/node ") {
            (
                "200 OK",
                r#"{"node":5,"cluster":77,"partitions":[]}"#.to_string(),
            )
        } else {
            ("404 Not Found", r#"{"detail":"not found"}"#.to_string())
        }
    });

    let (code, _, stderr) = err_ctl(&[
        "--addr",
        &primary_addr,
        "drop-change",
        "0",
        "--at",
        &wrong_learner_addr,
    ]);
    assert_eq!(code, 1, "expected EXIT_REFUSED for wrong --at: {stderr}");
    assert!(
        stderr.contains("expected node 3") && stderr.contains("reported node 5"),
        "{stderr}"
    );
    assert_eq!(
        primary_posts.load(Ordering::SeqCst),
        0,
        "wrong --at must never mutate primary's registered change"
    );
    p_stop.store(true, Ordering::Relaxed);
    l_stop.store(true, Ordering::Relaxed);
    let _ = p_handle.join();
    let _ = l_handle.join();

    // 2. Unfiltered drop-change when no pending change is visible sends zero POSTs.
    let idle_posts = Arc::new(AtomicUsize::new(0));
    let idle_posts_srv = Arc::clone(&idle_posts);
    let (idle_addr, i_stop, i_handle) = spawn_http_mock(move |req| {
        if req.starts_with("POST ") {
            idle_posts_srv.fetch_add(1, Ordering::SeqCst);
            (
                "500 Internal Server Error",
                r#"{"detail":"unexpected post"}"#.to_string(),
            )
        } else if req.starts_with("GET /admin/node ") {
            (
                "200 OK",
                r#"{"node":0,"cluster":77,"partitions":[]}"#.to_string(),
            )
        } else if req.starts_with("GET /admin/members/0 ") {
            (
                "200 OK",
                r#"{"partition":0,"cluster":77,"node":0,"state":"active","role":"member","consensus_role":"primary","stint":1,"epoch":1,"durable_epoch":1,"leader":0,"pending":null,"record":{"epoch":1,"q":1,"hash":1,"first_view":0,"members":[{"node":0,"stint":1,"addresses":[]}]}}"#.to_string(),
            )
        } else {
            ("404 Not Found", r#"{"detail":"not found"}"#.to_string())
        }
    });
    let out = ok_ctl(&["--addr", &idle_addr, "drop-change", "0"]);
    assert!(out.contains("no pending change"), "{out}");
    assert!(out.contains("dropped=false"), "{out}");
    assert_eq!(idle_posts.load(Ordering::SeqCst), 0);
    i_stop.store(true, Ordering::Relaxed);
    let _ = i_handle.join();
}
