//! A tenant's part of a server's share of a partition's queue, with the
//! tenant named by the server's checks: one tenant cannot keep another out,
//! and the part follows the share as more ports are made.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, Message, Reply};
use zr_core::{Log, PartitionId, RefusalCode, SnapshotStore, StoreError};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_runtime::{Call, Handle, Outcome, Runtime, RuntimeError, Storage};
use zr_testkit::ledger::Command;
use zr_testkit::{Ledger, MemLog};

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

/// The storage of one partition, whose log the test can hold up.
struct HeldLog(MemLog);

impl Storage for HeldLog {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.0.reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zr_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zr_runtime::RunBook) -> zr_runtime::RunEntry,
    ) -> Result<Option<zr_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

/// A check that takes the credential for the tenant.
struct TenantFromCredential;

impl Check for TenantFromCredential {
    fn name(&self) -> &'static str {
        "tenant from credential"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        message.tenant = message.credential.clone();
        Verdict::Pass
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn connect_as(addr: SocketAddr, tenant: &str) -> Client {
    let mut client = Client::connect(addr).unwrap();
    client.set_read_timeout(Some(LONG)).unwrap();
    client.set_credential(tenant.to_string());
    client
}

/// With the log held up, sends through the embedding program the four
/// commands the engine takes, each seen taken before the next is sent, so
/// that the partition then takes nothing more and what follows stays in
/// its queue.
fn fill_engine(handle: &Handle<Ledger>) -> Vec<Call<Outcome<Ledger>>> {
    (1..=4)
        .map(|waiting| {
            let call = handle.command("alice", Command::Deposit(1));
            wait_for("the engine to take the command", || {
                handle.stats_snapshot(0).unwrap().engine.waiting == waiting
            });
            call
        })
        .collect()
}

/// Sends `sent` deposits from `client` and reads the refusals, which come
/// at once while the others wait for the log: `sent - entered` of them,
/// each for the tenant's part.
fn send_past_part(client: &mut Client, sent: usize, entered: usize) {
    for _ in 0..sent {
        client
            .send(Message::command(0, "deposit", "savings", "5"))
            .unwrap();
    }
    for _ in entered..sent {
        match client.recv().unwrap().reply {
            Reply::Refused(refusal) => {
                assert_eq!(refusal.code, RefusalCode::Overloaded);
                assert_eq!(
                    refusal.detail,
                    "the tenant has its whole part of this edge's share of the partition's queue in use"
                );
            }
            other => panic!("expected a refusal for the tenant's part, got {other:?}"),
        }
    }
}

/// Reads `count` replies, each of them an accepted command.
fn accepted(client: &mut Client, count: usize) {
    for _ in 0..count {
        match client.recv().unwrap().reply {
            Reply::Accepted { .. } => {}
            other => panic!("expected the command to be accepted, got {other:?}"),
        }
    }
}

#[test]
fn a_tenant_the_servers_checks_name_leaves_another_half_of_the_rest_of_the_share_on_every_port() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .checks(|_| Checks::new().with(Slot::Tenant, Box::new(TenantFromCredential)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();
    let mut a = connect_as(addr, "tenant-a");
    let mut b = connect_as(addr, "tenant-b");

    // The server's port alone: a share of 28. Tenant a, alone, holds half
    // of it; tenant b then finds half of what a leaves.
    assert_eq!(handle.share(), Some(28));
    log.hold(true);
    let calls = fill_engine(&handle);
    send_past_part(&mut a, 20, 14);
    send_past_part(&mut b, 20, 7);
    assert_eq!(handle.queued(0), 14 + 7);
    log.hold(false);
    accepted(&mut a, 14);
    accepted(&mut b, 7);
    for call in calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    wait_for("the queue to drain", || handle.queued(0) == 0);

    // A second port shrinks the server's share to 18, and each tenant's
    // part with it.
    let port = runtime.edge(|| {}).unwrap();
    assert_eq!((port.share(), handle.share()), (18, Some(18)));
    log.hold(true);
    let calls = fill_engine(&handle);
    send_past_part(&mut a, 20, 9);
    send_past_part(&mut b, 20, 4);
    assert_eq!(handle.queued(0), 9 + 4);
    log.hold(false);
    accepted(&mut a, 9);
    accepted(&mut b, 4);
    for call in calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    drop(port);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn unsubscribe_with_empty_tenant_is_counted_under_its_subscriptions_tenant() {
    struct TenantExceptUnsubscribe;

    impl Check for TenantExceptUnsubscribe {
        fn name(&self) -> &'static str {
            "tenant except unsubscribe"
        }

        fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
            if message.kind != zr_gateway::Kind::Unsubscribe {
                message.tenant = message.credential.clone();
            }
            Verdict::Pass
        }
    }

    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 64;
            cfg.engine.max_waiting = 4;
        })
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
        .checks(|_| Checks::new().with(Slot::Tenant, Box::new(TenantExceptUnsubscribe)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let handle = runtime.handle();
    let mut a = connect_as(addr, "a");
    let mut b = connect_as(addr, "b");
    let mut anon = Client::connect(addr).unwrap();
    anon.set_read_timeout(Some(LONG)).unwrap();

    // Subscribe as tenant "a" so the port records tenant "a" for this subscription.
    let sub_id = a.send(Message::subscribe(0, "savings")).unwrap();
    match a.recv().unwrap().reply {
        Reply::Subscribed { .. } => {}
        other => panic!("expected Subscribed, got {other:?}"),
    }

    // Default single-port share is 28; tenant "a"'s part is 14.
    assert_eq!(handle.share(), Some(28));
    log.hold(true);
    let calls = fill_engine(&handle);

    // Fill 13 of tenant "a"'s 14 queue slots, then send an unsubscribe whose
    // check leaves `tenant` empty. It must take tenant "a"'s 14th slot.
    for _ in 0..13 {
        a.send(Message::command(0, "deposit", "savings", "5"))
            .unwrap();
    }
    wait_for("13 queued commands for tenant a", || handle.queued(0) == 13);
    a.send(Message::unsubscribe(sub_id, "savings")).unwrap();
    wait_for("unsubscribe to enter partition queue", || {
        handle.queued(0) == 14
    });

    // Tenant "a"'s next command must be refused at its part of the share.
    a.send(Message::command(0, "deposit", "savings", "5"))
        .unwrap();
    match a.recv().unwrap().reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Overloaded);
            assert_eq!(
                refusal.detail,
                "the tenant has its whole part of this edge's share of the partition's queue in use"
            );
        }
        other => panic!("expected tenant a refusal, got {other:?}"),
    }

    // Tenant "b" and unauthenticated NO_TENANT remain unaffected.
    b.send(Message::command(0, "deposit", "savings", "5"))
        .unwrap();
    anon.send(Message::command(0, "deposit", "savings", "5"))
        .unwrap();
    wait_for("tenant b and NO_TENANT commands queued", || {
        handle.queued(0) == 16
    });

    log.hold(false);
    // Drain 13 Accepted + 1 Unsubscribed on client `a` (ignoring Push items before unsubscribe).
    let (mut acc_a, mut unsub_a) = (0, 0);
    while acc_a < 13 || unsub_a < 1 {
        match a.recv().unwrap().reply {
            Reply::Accepted { .. } => acc_a += 1,
            Reply::Unsubscribed => unsub_a += 1,
            Reply::Push { .. } => {}
            other => panic!("unexpected reply on tenant a: {other:?}"),
        }
    }
    assert_eq!((acc_a, unsub_a), (13, 1));
    accepted(&mut b, 1);
    accepted(&mut anon, 1);
    for call in calls {
        assert!(matches!(call.wait(), Outcome::Accepted { .. }));
    }
    wait_for("the queue to drain", || handle.queued(0) == 0);

    server.shutdown();
    runtime.shutdown();
}
