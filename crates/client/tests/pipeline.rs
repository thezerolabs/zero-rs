//! Requests in flight when the connection fails or the server is busy,
//! against a live server through a proxy: what a pipeline counts as in
//! flight once the connection has failed under it, when it refuses to send
//! below its limit, what a batch of commands returns when one of them may
//! not be sent again, and a client that keeps the connection alive while
//! the server works on as many of its requests as it takes at once.

mod common;

use std::io;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use common::{
    BIG, KEEPALIVE, Live, PATIENCE, PONG_WAIT, Pass, Proxy, client, logs, number, until,
    until_ended, wire, within,
};
use zero_rs_client::{
    BatchCmd, Client, ClientError, IdemKey, Message, Outbound, Pipeline, Reply, RequestId,
};

/// A client through the proxy that sends no pings and does not connect
/// again.
fn plain(proxy: &Proxy) -> Client {
    let mut client = Client::connect(proxy.addr()).expect("connecting through the proxy");
    client.set_keepalive(None).unwrap();
    client
}

/// Sends `n` small queries through the pipeline and returns their ids.
fn queries(pipeline: &mut Pipeline<'_>, n: usize) -> Vec<RequestId> {
    (0..n)
        .map(|_| {
            pipeline
                .send(Message::query(0, "balance", "lee", ""))
                .unwrap()
        })
        .collect()
}

/// Receives `n` replies through the pipeline, and returns them with what
/// the pipeline counted in flight before the first and after each.
fn received(pipeline: &mut Pipeline<'_>, n: usize) -> (Vec<io::Result<Outbound>>, Vec<usize>) {
    let mut counts = vec![pipeline.in_flight()];
    let mut got = Vec::new();
    for _ in 0..n {
        got.push(pipeline.recv());
        counts.push(pipeline.in_flight());
    }
    (got, counts)
}

/// The ids of the replies, which have all to have come.
fn requests(got: &[io::Result<Outbound>]) -> Vec<RequestId> {
    got.iter()
        .map(|got| match got {
            Ok(outbound) => outbound.request,
            Err(error) => panic!("expected a reply, got {error}"),
        })
        .collect()
}

#[test]
fn a_pipeline_counts_each_reply_kept_when_a_send_finds_the_connection_gone() {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    let mut client = plain(&proxy);
    // The answers are held, then passed on with the end of the connection.
    proxy.set(Pass::Forward, Pass::Hold);
    let (go, gate) = mpsc::channel::<()>();
    let big = "x".repeat(BIG);
    let call = thread::spawn(move || {
        let mut pipeline = client.pipeline(128);
        let answered = queries(&mut pipeline, 3);
        gate.recv().unwrap();
        // Sending goes on until the client is held up and finds the end of
        // the connection, with the three answers ahead of it.
        let mut unanswered = 0;
        let failed = loop {
            assert!(
                unanswered < 100,
                "the end of the connection was never found"
            );
            match pipeline.send(Message::query(0, "balance", "lee", big.clone())) {
                Ok(_) => unanswered += 1,
                Err(error) => break error,
            }
        };
        let (got, counts) = received(&mut pipeline, 4);
        drop(pipeline);
        (client, answered, failed, unanswered, got, counts)
    });
    until("the server has answered the three queries", || {
        proxy.replies() >= 3
    });
    proxy.end();
    until_ended(&proxy, 1);
    go.send(()).unwrap();

    let (_client, answered, failed, unanswered, mut got, counts) =
        within(move || call.join().unwrap());
    assert_eq!(failed.kind(), io::ErrorKind::BrokenPipe, "{failed}");
    let last = got.pop().unwrap();
    assert_eq!(requests(&got), answered);
    assert!(last.is_err(), "{last:?}");
    // Each answer is counted as it is received, and what stays in flight is
    // what was never answered.
    let n = unanswered;
    assert_eq!(counts, vec![n + 3, n + 2, n + 1, n, n]);
    live.stop();
}

#[test]
fn a_pipeline_counts_each_reply_kept_when_recv_finds_the_connection_gone() {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    let mut client = plain(&proxy);
    client
        .set_write_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    // The answers are held, then passed on with the end of the connection.
    proxy.set(Pass::Forward, Pass::Hold);
    let (stalled, held_up) = mpsc::channel::<()>();
    let (go, gate) = mpsc::channel::<()>();
    let big = "x".repeat(BIG);
    let call = thread::spawn(move || {
        let mut pipeline = client.pipeline(128);
        let answered = queries(&mut pipeline, 3);
        gate.recv().unwrap();
        // Sending goes on until the output has no room and the write
        // timeout passes: the rest is still queued, for the wait of `recv`
        // to send.
        let mut unanswered = 0;
        loop {
            assert!(unanswered < 100, "sending was never held up");
            match pipeline.send(Message::query(0, "balance", "lee", big.clone())) {
                Ok(_) => unanswered += 1,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
                Err(error) => panic!("{error}"),
            }
        }
        stalled.send(()).unwrap();
        gate.recv().unwrap();
        let (got, counts) = received(&mut pipeline, 4);
        drop(pipeline);
        (client, answered, unanswered, got, counts)
    });
    until("the server has answered the three queries", || {
        proxy.replies() >= 3
    });
    // The proxy reads no more of what the client sends.
    proxy.set(Pass::Stall, Pass::Hold);
    go.send(()).unwrap();
    held_up.recv_timeout(PATIENCE).unwrap();
    // The answers come with the end of the connection, which `recv` finds
    // while it is held up sending the rest.
    proxy.end();
    until_ended(&proxy, 1);
    go.send(()).unwrap();

    let (_client, answered, unanswered, mut got, counts) = within(move || call.join().unwrap());
    let last = got.pop().unwrap();
    assert_eq!(requests(&got), answered);
    assert!(last.is_err(), "{last:?}");
    let n = unanswered;
    assert_eq!(counts, vec![n + 3, n + 2, n + 1, n, n]);
    live.stop();
}

#[test]
fn a_reply_that_waited_before_the_pipeline_was_made_answers_none_of_its_requests() {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    let mut client = plain(&proxy);
    // A subscription whose first reply is left waiting: it comes while the
    // client waits for the answers to queries.
    let sub = client.send(Message::subscribe(0, "lee")).unwrap();
    until("the first reply to the subscribe waits", || {
        client.query("balance", "lee", "").unwrap();
        client.waiting() == 1
    });

    let mut pipeline = client.pipeline(8);
    // The unsubscribe shares the subscription's id. The reply that waited
    // came before it was sent, so it does not answer it.
    pipeline
        .send(Message::unsubscribe(sub, "lee"))
        .expect("the unsubscribe is sent");
    assert_eq!(pipeline.in_flight(), 1);
    let first = pipeline.recv().unwrap();
    assert_eq!(first.request, sub);
    assert!(matches!(first.reply, Reply::Subscribed { .. }), "{first:?}");
    assert_eq!(pipeline.in_flight(), 1);
    let second = pipeline.recv().unwrap();
    assert_eq!(second.request, sub);
    assert_eq!(second.reply, Reply::Unsubscribed);
    assert_eq!(pipeline.in_flight(), 0);
    drop(pipeline);
    drop(client);
    live.stop();
}

#[test]
fn after_a_loss_a_pipeline_below_its_limit_is_told_to_receive_first_and_sends_once_it_has() {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    let mut client = plain(&proxy);
    client.set_reconnect(Some(PATIENCE)).unwrap();
    client.set_max_queued(4);
    // Deposits the ledger refuses, should one ever reach it.
    let big = "9".repeat(BIG);
    let found = within(move || {
        let mut pipeline = client.pipeline(1000);
        let mut refused = None;
        'rounds: for round in 0..8 {
            // The connection ends, and nothing more sent on it is read. The
            // client finds out once it is held up sending, and the commands
            // in flight on it may not be sent again.
            proxy.end();
            until_ended(&proxy, round + 1);
            let mut sent = 0;
            while proxy.accepted() <= round + 1 {
                assert!(sent < 64, "the end of the connection was never found");
                let command = Message::command(0, "deposit", "nia", big.clone());
                if let Err(error) = pipeline.send(command) {
                    refused = Some(error);
                    break 'rounds;
                }
                sent += 1;
            }
        }
        let refused = refused.expect("sending was refused once enough waited to be received");
        let before = (
            pipeline.in_flight(),
            pipeline.waiting(),
            proxy.commands("nia"),
        );
        // A batch is refused the same way, and nothing of it is sent.
        let mut batch = [
            Message::command(0, "deposit", "nia", "9"),
            Message::command(0, "deposit", "nia", "9"),
        ];
        let batch = pipeline.send_batch(&mut batch).unwrap_err();
        let after = (
            pipeline.in_flight(),
            pipeline.waiting(),
            proxy.commands("nia"),
        );
        let (lost, _) = received(&mut pipeline, before.1);
        let left = pipeline.in_flight();
        // Once what waited has been received, the pipeline sends again.
        let query = pipeline.send(Message::query(0, "balance", "nia", ""));
        let answer = pipeline.recv();
        let end = pipeline.in_flight();
        let max = pipeline.max_in_flight();
        drop(pipeline);
        (
            client, proxy, refused, before, batch, after, lost, left, query, answer, end, max,
        )
    });
    let (_client, _proxy, refused, before, batch, after, lost, left, query, answer, end, max) =
        found;
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    let (in_flight, waiting, _) = before;
    assert!(in_flight < max, "{in_flight} of {max} in flight");
    assert!(waiting >= 4, "{waiting}");
    assert_eq!(batch.kind(), io::ErrorKind::WouldBlock, "{batch}");
    assert_eq!(after, before);
    for got in &lost {
        let lost = got.as_ref().unwrap_err();
        assert!(
            matches!(
                wire(lost),
                Some(ClientError::OutcomeUnknown {
                    request: Some(_),
                    ..
                })
            ),
            "{lost}"
        );
    }
    assert_eq!(left, in_flight - waiting);
    let query = query.expect("the pipeline sends once what waited has been received");
    let answer = answer.unwrap();
    assert_eq!(answer.request, query);
    assert!(matches!(&answer.reply, Reply::Answer { body, .. } if number(body) == 0));
    assert_eq!(end, left);
    live.stop();
}

#[test]
fn a_batch_of_commands_returns_at_the_first_outcome_unknown_and_the_other_replies_come_through_recv()
 {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    // Its keepalive tells it that the connection cut below is gone.
    let mut client = client(&proxy);
    client.set_reconnect(Some(PATIENCE)).unwrap();
    // The answers are held, and a new connection waits until the server is
    // back.
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let commands = [
            BatchCmd::new("deposit", "uma", "1"),
            BatchCmd::new("deposit", "uma", "2"),
            BatchCmd::new("deposit", "uma", "4").with_idem(IdemKey(21)),
        ];
        let replies = client.command_batch(&commands);
        (client, replies)
    });
    until("the server has carried out the commands", || {
        live.balance("uma") == 7
    });
    proxy.cut();
    live.stop();
    let live = Live::start(&logs);
    proxy.point_at(live.addr());
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.hold_new(false);

    let (mut client, replies) = within(move || call.join().unwrap());
    // The first request of the connection is the first of the batch.
    let error = replies.unwrap_err();
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown {
                request: Some(1),
                ..
            })
        ),
        "{error}"
    );
    let second = client.recv().unwrap_err();
    assert!(
        matches!(
            wire(&second),
            Some(ClientError::OutcomeUnknown {
                request: Some(2),
                ..
            })
        ),
        "{second}"
    );
    let third = client.recv().unwrap();
    assert_eq!(third.request, 3);
    assert!(matches!(&third.reply, Reply::Accepted { body, .. } if number(body) == 7));
    assert_eq!(client.waiting(), 0);
    // The batch went on the first connection, the command that may be sent
    // again on the second as well.
    assert_eq!(proxy.commands("uma"), 4);
    assert_eq!(live.balance("uma"), 7);
    drop(client);
    live.stop();
}

#[test]
fn a_client_that_keeps_alive_while_the_server_holds_all_it_takes_at_once_is_answered() {
    let logs = logs();
    let live = Live::start_with(&logs, |config| config.wire.max_in_flight = 2);
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);
    // The commands stay in flight on the server until they are let go, and
    // the server then holds as many as it takes at once.
    logs[0].hold(true);
    let call = thread::spawn(move || {
        let mut pipeline = client.pipeline(2);
        let sent = [
            pipeline
                .send(Message::command(0, "deposit", "kai", "1"))
                .unwrap(),
            pipeline
                .send(Message::command(0, "deposit", "kai", "2"))
                .unwrap(),
        ];
        let got = [pipeline.recv(), pipeline.recv()];
        drop(pipeline);
        (client, sent, got)
    });
    // Far longer than the client waits for the server once a ping has
    // fallen due.
    thread::sleep(KEEPALIVE + 3 * PONG_WAIT);
    logs[0].hold(false);

    let (mut client, sent, got) = within(move || call.join().unwrap());
    for (request, got) in sent.into_iter().zip(got) {
        let got = got.unwrap_or_else(|error| panic!("the connection was taken for gone: {error}"));
        assert_eq!(got.request, request);
        assert!(matches!(got.reply, Reply::Accepted { .. }), "{got:?}");
    }
    // The pings went on, and were answered, while the server held both.
    assert!(proxy.pings() >= 2, "{} pings", proxy.pings());
    let reply = client.query("balance", "kai", "").unwrap();
    assert!(matches!(&reply, Reply::Answer { body, .. } if number(body) == 3));
    drop(client);
    live.stop();
}
