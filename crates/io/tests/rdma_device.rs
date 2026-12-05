//! Tests over an RDMA device, found at run time by asking the verbs library,
//! never by a name written here. Where there is none, each test prints
//! "skipped: no RDMA device" and passes, so that a run can count them; with
//! `ZR_RDMA_DEVICE=required` each fails instead. A line that starts with
//! "fact:" records what the device said, for the record of the facts the
//! binding rests on.

#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::net::{IpAddr, Ipv6Addr};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_io::rdma::buffers::{
    self, BOUND, FRAGMENT, NO_BUFFER, Outcome, Owner, Peer, Posting, RECV_MARKER, RETRY_COUNT,
    RNR_RETRY, SEND_MARKER, Shape, State, Stats, TIMEOUT, WorkId,
};
use zero_rs_io::rdma::net::{self, Sysfs};
use zero_rs_io::rdma::verbs::{Context, GidKind, LibVerbs, LinkLayer, Refused, Route, Verbs};

/// A device with an active port, and the way to that port.
struct Device {
    verbs: LibVerbs,
    name: String,
    port: u8,
    mtu: u32,
    route: Route,
}

/// The first device with an active port. Without one the test is skipped,
/// or, with `ZR_RDMA_DEVICE=required`, fails.
fn device(test: &str) -> Option<Device> {
    match find() {
        Ok(device) => Some(device),
        Err(why) => {
            let required = std::env::var("ZR_RDMA_DEVICE").is_ok_and(|value| value == "required");
            assert!(
                !required,
                "{test}: no RDMA device ({why}), and ZR_RDMA_DEVICE=required"
            );
            println!("skipped: no RDMA device ({why}): {test}");
            None
        }
    }
}

fn find() -> Result<Device, String> {
    let verbs = LibVerbs::load().map_err(|why| why.to_string())?;
    let names = verbs.device_names().map_err(|why| why.to_string())?;
    for name in names {
        let Ok(context) = verbs.open(&name) else {
            continue;
        };
        let found = active_port(&verbs, &context);
        verbs.close(context).expect("closes the device");
        if let Some((port, mtu, route)) = found {
            return Ok(Device {
                verbs,
                name,
                port,
                mtu,
                route,
            });
        }
    }
    Err("no device with an active port".to_owned())
}

/// The device's first active port, its MTU, and the route to it: its LID
/// on InfiniBand; on RoCE, the GID that `net::choose_gid` picks for the
/// port's own IPv4 address.
fn active_port(verbs: &LibVerbs, context: &Context) -> Option<(u8, u32, Route)> {
    let ports = verbs.query_device(context).ok()?.ports;
    (1..=ports).find_map(|port| {
        let facts = verbs
            .query_port(context, port)
            .ok()
            .filter(|facts| facts.active())?;
        let route = match facts.link_layer {
            LinkLayer::InfiniBand | LinkLayer::Unspecified => Route::Lid(facts.lid),
            LinkLayer::Ethernet => {
                let gids = verbs.gids(context, port).ok()?;
                let address = gids
                    .iter()
                    .filter(|gid| gid.kind == GidKind::RoceV2)
                    .find_map(|gid| Ipv6Addr::from(gid.raw).to_ipv4_mapped())
                    .map(IpAddr::V4)?;
                let interface = net::interface_of(address).ok()??;
                let sysfs = Sysfs::system();
                let gid = net::choose_gid(&gids, facts.link_layer, &interface, address, &sysfs)?;
                Route::Gid {
                    gid: gid.raw,
                    sgid_index: u8::try_from(gid.index).ok()?,
                }
            }
        };
        Some((port, facts.active_mtu, route))
    })
}

/// The first packet numbers of the two sides.
const PSN: [u32; 2] = [0x00_0101, 0x00_0202];

/// Two new slots of `shape`, with a pair each, connected to each other.
fn connected_pairs(owner: &mut Owner<LibVerbs>, device: &Device, shape: Shape) -> [Posting; 2] {
    let slots = [
        owner.add_slot(shape).expect("a slot"),
        owner.add_slot(shape).expect("a slot"),
    ];
    let pairs = slots.map(|slot| owner.create_pair(slot).expect("a pair"));
    for side in 0..2 {
        let peer = Peer {
            qp_num: pairs[1 - side].qp_num,
            psn: PSN[1 - side],
            mtu: device.mtu,
            route: device.route,
        };
        owner
            .connect(slots[side], device.port, PSN[side], peer)
            .expect("connects");
    }
    pairs
}

/// The bytes of message `index`, `len` long. Two messages whose indexes
/// differ by less than 256 differ in every byte.
fn message(index: u32, len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| {
            (at as u32)
                .wrapping_mul(31)
                .wrapping_add(index.wrapping_mul(7)) as u8
                ^ 0x5A
        })
        .collect()
}

/// Every destroy and deregistration succeeded and nothing was held out, so
/// nothing of the owner is left on the device.
fn assert_nothing_left(stats: Stats) {
    assert_eq!(
        (stats.held_out, stats.destroy_failed, stats.dereg_failed),
        (0, 0, 0),
        "{stats:?}"
    );
}

#[test]
fn smoke_two_queue_pairs_in_one_process() {
    let Some(device) = device("smoke_two_queue_pairs_in_one_process") else {
        return;
    };
    let verbs = device.verbs;
    let mut owner = Owner::open(verbs, &device.name, 2).expect("opens the device");
    let facts = verbs
        .query_device(owner.context())
        .expect("the device's facts");
    let signs = net::software_signs(&Sysfs::system(), &device.name, facts.vendor_id);
    println!(
        "fact: device {}: vendor_id {:#x}, part {}, {} ports, max_qp_wr {}, max_cqe {}",
        device.name,
        facts.vendor_id,
        facts.vendor_part_id,
        facts.ports,
        facts.max_qp_wr,
        facts.max_cqe
    );
    println!(
        "fact: software signs {signs:?}; port {}, active MTU {}, route {:?}",
        device.port, device.mtu, device.route
    );
    let shape = Shape::LANES[0];
    let [from, to] = connected_pairs(&mut owner, &device, shape).map(|pair| pair.slot);
    assert_eq!(owner.post_receives(to), Ok(usize::from(shape.recv)));
    let qp = verbs
        .query_qp(owner.open_qp(from).expect("an open pair"))
        .expect("the pair's facts");
    println!(
        "fact: timeout set {TIMEOUT}, read back {}; retry_count set {RETRY_COUNT}, read back {}; \
         rnr_retry set {RNR_RETRY}, read back {}; granted {:?} for {:?}",
        qp.timeout,
        qp.retry_count,
        qp.rnr_retry,
        qp.granted,
        shape.depths()
    );
    // Eight SENDs, the first inline, up to a whole buffer; with this many
    // buffers free, the eighth is the one that asks a completion.
    const LENS: [usize; 8] = [48, 1, 1_000, 4_096, 8_192, 16_384, FRAGMENT as usize, 100];
    assert_eq!(
        owner.post_small(from, &message(0, LENS[0]), Some(0)),
        Ok(())
    );
    for (index, &len) in LENS.iter().enumerate().skip(1) {
        let mut writing = owner.writer(from).expect("a free send buffer");
        writing.bytes_mut()[..len].copy_from_slice(&message(index as u32, len));
        assert_eq!(writing.post(len as u32, Some(index as u32)), Ok(()));
    }
    let mut received = 0;
    let mut sent = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while received < LENS.len() || sent.is_none() {
        assert!(Instant::now() < deadline, "{received} received in time");
        match owner.poll().expect("polls") {
            Some((completion, Outcome::Filled(filled))) => {
                let len = LENS[received];
                assert_eq!(completion.byte_len() as usize, len);
                assert_eq!(
                    filled.bytes(),
                    message(received as u32, len),
                    "byte for byte"
                );
                assert_eq!(filled.immediate(), Some(received as u32));
                assert_eq!(filled.repost(), Ok(true));
                received += 1;
            }
            Some((completion, Outcome::Freed(freed))) => {
                assert!(completion.is_success(), "{completion:?}");
                assert_eq!(
                    freed,
                    LENS.len() - 1,
                    "one completion covers every data SEND"
                );
                sent = Some(completion.byte_len());
            }
            Some((completion, outcome)) => panic!("{completion:?}: {outcome:?}"),
            None => thread::sleep(Duration::from_micros(50)),
        }
    }
    println!("fact: byte_len of a SEND's own completion: {sent:?}");

    // Event mode, in the standard order: arm, poll (so that nothing that
    // came before the arm is missed), wait for the event, take it, poll.
    owner.verbs().arm(owner.cq()).expect("arms the queue");
    assert!(
        owner.poll().expect("polls").is_none(),
        "nothing outstanding"
    );
    assert_eq!(owner.post_small(from, &message(99, 32), Some(99)), Ok(()));
    let posted = Instant::now();
    while !owner
        .verbs()
        .take_cq_event(owner.cq())
        .expect("takes the event")
    {
        assert!(
            posted.elapsed() < Duration::from_secs(5),
            "an event in time"
        );
        thread::sleep(Duration::from_micros(50));
    }
    let waited = posted.elapsed();
    owner.verbs().arm(owner.cq()).expect("arms the queue again");
    match owner.poll().expect("polls") {
        Some((_, Outcome::Filled(filled))) => {
            assert_eq!(filled.bytes(), message(99, 32));
            assert_eq!(filled.immediate(), Some(99));
            assert_eq!(filled.repost(), Ok(true));
        }
        Some((completion, outcome)) => panic!("{completion:?}: {outcome:?}"),
        None => panic!("the event came before its completion could be polled"),
    }
    assert!(owner.poll().expect("polls").is_none(), "one completion");
    println!("fact: event mode: the event came {waited:?} after the post, then the completion");
    let stats = owner.stop();
    assert_eq!(stats.stale_completions, 0);
    assert_nothing_left(stats);
}

#[test]
fn self_test_passes_on_the_device() {
    let Some(device) = device("self_test_passes_on_the_device") else {
        return;
    };
    let within = Duration::from_secs(5);
    assert_eq!(
        buffers::self_test(
            device.verbs,
            &device.name,
            device.port,
            device.route,
            within
        ),
        Ok(())
    );
}

#[test]
fn drain_and_teardown_on_the_device() {
    let Some(device) = device("drain_and_teardown_on_the_device") else {
        return;
    };
    let shape = Shape::LANES[0];
    let recv = usize::from(shape.recv);
    let send = usize::from(shape.send);
    let mut owner = Owner::open(device.verbs, &device.name, 4).expect("opens the device");

    // The drain, with both queues full: every receive posted, and every
    // place for data and other SENDs taken. The peer posts no receive, so
    // the SENDs wait, retried while it is not ready, until the error state.
    let [a, _b] = connected_pairs(&mut owner, &device, shape);
    assert_eq!(owner.post_receives(a.slot), Ok(recv));
    for index in 0..send {
        let mut writing = owner.writer(a.slot).expect("a free send buffer");
        writing.bytes_mut()[..64].copy_from_slice(&message(index as u32, 64));
        assert_eq!(writing.post(64, None), Ok(()));
    }
    for index in 0..8 {
        assert_eq!(owner.post_small(a.slot, &message(index, 16), None), Ok(()));
    }
    assert_eq!(owner.close(a.slot), Some(a));
    let handed = Instant::now();
    assert_eq!(
        owner.hand_over(a.slot, a.generation, handed),
        Ok(()),
        "the SEND marker is taken in the error state"
    );
    let stats = owner.stats();
    assert_eq!((stats.drain_failed, stats.marker_post_failed), (0, 0));
    // Every request comes back as a flush, each queue in the order it was
    // posted, its marker last. The time taken is recorded, not held to the
    // bound: a loaded machine may slow a software device.
    let mut receives = Vec::new();
    let mut sends = Vec::new();
    let deadline = handed + Duration::from_secs(5);
    while receives.last() != Some(&RECV_MARKER) || sends.last() != Some(&SEND_MARKER) {
        assert!(
            Instant::now() < deadline,
            "both markers in time: {receives:?} {sends:?}"
        );
        let Some((completion, outcome)) = owner.poll().expect("polls") else {
            thread::sleep(Duration::from_micros(50));
            continue;
        };
        assert_eq!(
            completion.qp_num(),
            a.qp_num,
            "only the closed pair completes"
        );
        assert!(completion.is_flush(), "{completion:?}");
        assert!(
            matches!(outcome, Outcome::Freed(_) | Outcome::Marker),
            "{outcome:?}"
        );
        let buffer = WorkId::unpack(completion.wr_id()).buffer;
        if buffer < shape.recv || buffer == RECV_MARKER {
            receives.push(buffer);
        } else {
            sends.push(buffer);
        }
    }
    let took = handed.elapsed();
    let mut posted: Vec<u16> = (0..shape.recv).collect();
    posted.push(RECV_MARKER);
    assert_eq!(receives, posted, "the receives, in order, the marker last");
    assert_eq!(sends.len(), send + 8 + 1, "{sends:?}");
    assert!(
        sends[..send]
            .iter()
            .all(|&buffer| (shape.recv..NO_BUFFER).contains(&buffer)),
        "the data SENDs first: {sends:?}"
    );
    assert!(
        sends[send..send + 8]
            .iter()
            .all(|&buffer| buffer == NO_BUFFER),
        "then the other SENDs: {sends:?}"
    );
    println!(
        "fact: {recv} receives and {} SENDs, some asking no completion, all flushed, \
         each queue's marker last, in {took:?} (the bound is {BOUND:?})",
        send + 8
    );
    let drained = owner.drain(Instant::now());
    assert_eq!((drained.destroyed, drained.waiting), (1, 0));
    let stats = owner.stats();
    assert_eq!(
        (stats.past_bound_recv, stats.past_bound_send),
        (0, 0),
        "every buffer came back before the destroy"
    );
    // After the destroy, no completion names the pair.
    let quiet = Instant::now() + Duration::from_millis(200);
    while Instant::now() < quiet {
        match owner.poll().expect("polls") {
            Some((completion, _)) => {
                assert_ne!(completion.qp_num(), a.qp_num, "{completion:?}");
            }
            None => thread::sleep(Duration::from_millis(1)),
        }
    }

    // The destroy ends the device's writes: a pair's receive buffers, each
    // filled with a pattern by a SEND and posted again, are destroyed with
    // them posted, then SENDs are aimed at the destroyed pair; the buffers
    // still hold the pattern.
    let [c, d] = connected_pairs(&mut owner, &device, shape);
    assert_eq!(owner.post_receives(c.slot), Ok(recv));
    let pattern = |index: u32| message(1_000 + index, FRAGMENT as usize);
    let (mut sent, mut filled) = (0, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    while filled < recv {
        assert!(
            Instant::now() < deadline,
            "{filled} of {recv} filled in time"
        );
        if sent < recv
            && let Some(mut writing) = owner.writer(d.slot)
        {
            writing.bytes_mut().copy_from_slice(&pattern(sent as u32));
            assert_eq!(writing.post(FRAGMENT, None), Ok(()));
            sent += 1;
            continue;
        }
        match owner.poll().expect("polls") {
            Some((_, Outcome::Filled(loan))) => {
                assert_eq!(loan.bytes(), pattern(filled as u32));
                assert_eq!(loan.repost(), Ok(true));
                filled += 1;
            }
            Some((completion, Outcome::Freed(_))) => assert!(completion.is_success()),
            Some((completion, outcome)) => panic!("{completion:?}: {outcome:?}"),
            None => thread::sleep(Duration::from_micros(50)),
        }
    }
    for buffer in 0..shape.recv {
        assert_eq!(
            owner.state(c.slot, buffer),
            State::Posted(c),
            "posted again"
        );
    }
    assert_eq!(owner.close(c.slot), Some(c));
    let now = Instant::now();
    assert_eq!(owner.hand_over(c.slot, c.generation, now), Ok(()));
    // Past the bound at once: destroyed without its completions polled.
    let drained = owner.drain(now + BOUND);
    assert_eq!(drained.destroyed, 1);
    let past = owner.stats().past_bound_recv;
    assert_eq!(
        past, recv as u64,
        "every receive buffer was posted at the destroy"
    );
    // SENDs to the destroyed pair, each as soon as a send buffer is free,
    // fail once their retries are spent; whatever the destroyed pair's
    // queue still held is stale.
    let (mut aimed, mut failed, mut stale) = (0, None, 0);
    let deadline = Instant::now() + Duration::from_secs(3);
    while failed.is_none() && Instant::now() < deadline {
        if aimed < 8
            && let Some(mut writing) = owner.writer(d.slot)
        {
            let bytes = message(2_000 + aimed, FRAGMENT as usize);
            writing.bytes_mut().copy_from_slice(&bytes);
            assert_eq!(writing.post(FRAGMENT, None), Ok(()));
            aimed += 1;
            continue;
        }
        match owner.poll().expect("polls") {
            Some((completion, outcome)) => {
                if completion.qp_num() == c.qp_num {
                    assert!(matches!(outcome, Outcome::Stale), "{outcome:?}");
                    stale += 1;
                } else if !completion.is_success() {
                    failed = Some(completion.status());
                }
            }
            None => thread::sleep(Duration::from_millis(1)),
        }
    }
    println!(
        "fact: {aimed} SENDs to the destroyed pair ended with status {failed:?}; \
         {stale} of its completions came after its destroy, each stale"
    );
    assert!(failed.is_some(), "a SEND to a destroyed pair fails in time");
    for buffer in 0..shape.recv {
        let bytes = owner
            .free_receive(c.slot, buffer)
            .expect("free once its pair is destroyed");
        let first = bytes[0];
        assert!(
            (0..recv as u32).any(|index| pattern(index) == bytes),
            "buffer {buffer} holds a pattern it was filled with, not a later SEND's \
             (first byte {first:#x})"
        );
    }
    let started = Instant::now();
    let stats = owner.stop();
    println!("fact: stop took {:?}: {stats:?}", started.elapsed());
    assert_eq!(stats.past_bound_recv, recv as u64, "{stats:?}");
    assert_nothing_left(stats);
}

#[test]
fn a_destroyed_pairs_queued_completions_hold_off_a_new_pair_on_the_device() {
    let Some(device) =
        device("a_destroyed_pairs_queued_completions_hold_off_a_new_pair_on_the_device")
    else {
        return;
    };
    let shape = Shape::LANES[0];
    let mut owner = Owner::open(device.verbs, &device.name, 1).expect("opens the device");
    let [a, _b] = connected_pairs(&mut owner, &device, shape);
    assert_eq!(owner.post_receives(a.slot), Ok(usize::from(shape.recv)));
    assert_eq!(owner.close(a.slot), Some(a));
    let now = Instant::now();
    assert_eq!(owner.hand_over(a.slot, a.generation, now), Ok(()));
    // Destroyed at the bound, its flushes not polled: up to every receive
    // and both markers may still be queued.
    assert_eq!(owner.drain(now + BOUND).destroyed, 1);
    let e = owner
        .create_pair(a.slot)
        .expect("a generation beside what is queued");
    assert_eq!(owner.close(a.slot), Some(e));
    let requests = shape.requests();
    assert_eq!(
        owner.create_pair(a.slot),
        Err(Refused::NoRoom {
            needed: requests,
            left: requests - u32::from(shape.recv) - 2,
        }),
        "not a third beside them"
    );
    // Once the queue has been seen empty, nothing of the destroyed pair is
    // left in it.
    let mut stale = 0;
    while let Some((completion, outcome)) = owner.poll().expect("polls") {
        if completion.qp_num() == a.qp_num {
            assert!(matches!(outcome, Outcome::Stale), "{outcome:?}");
            stale += 1;
        }
    }
    // That room is freed because no completion of a pair is written once
    // its destroy has returned: polled again after a pause, the queue has
    // none of the destroyed pair's.
    thread::sleep(Duration::from_millis(200));
    let mut late = 0;
    while let Some((completion, _)) = owner.poll().expect("polls") {
        if completion.qp_num() == a.qp_num {
            late += 1;
        }
    }
    let f = owner
        .create_pair(a.slot)
        .expect("room once the queue was seen empty");
    assert_eq!(f.generation, 3);
    println!(
        "fact: {stale} completions of a pair destroyed at the bound were still queued after \
         its destroy, and {late} came in a poll 200 ms after the queue was seen empty"
    );
    assert_eq!(
        late, 0,
        "a completion of the destroyed pair after its destroy"
    );
    let stats = owner.stop();
    assert_nothing_left(stats);
}
