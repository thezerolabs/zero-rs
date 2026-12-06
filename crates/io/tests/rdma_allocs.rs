//! The heap allocations of the data path over an RDMA device: none, once a
//! pair is made. Posting the receives, writing and posting SENDs from
//! buffers and inline, polling, and posting each filled buffer again are
//! counted for a thousand rounds over one connected pair of slots.
//!
//! The allocator counts this test's own thread alone: the test harness's
//! thread may allocate while the test runs, once it has started it. The
//! counter is still one for the whole process, so this file holds this one
//! test only. The device is found at run time, never by a name written here;
//! where there is none, the test prints "skipped: no RDMA device" and passes,
//! and with `ZR_RDMA_DEVICE=required` it fails instead.

#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use zero_rs_io::rdma::buffers::{Outcome, Owner, Peer, Shape};
use zero_rs_io::rdma::net::{self, Sysfs};
use zero_rs_io::rdma::verbs::{
    Completion, Context, Failed, GidKind, LibVerbs, LinkLayer, PostFailed, Route, Verbs,
};
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The rounds counted: in each, a SEND from a buffer and one inline.
const ROUNDS: u32 = 1_000;
/// The bytes of a SEND from a buffer, and of one inline.
const LEN: usize = 512;
const SMALL: usize = 32;

/// A device with an active port, and the way to that port.
struct Device {
    verbs: LibVerbs,
    name: String,
    port: u8,
    mtu: u32,
    route: Route,
}

fn device() -> Option<Device> {
    match find() {
        Ok(device) => Some(device),
        Err(why) => {
            let required = std::env::var("ZR_RDMA_DEVICE").is_ok_and(|value| value == "required");
            assert!(
                !required,
                "no RDMA device ({why}), and ZR_RDMA_DEVICE=required"
            );
            println!("skipped: no RDMA device ({why})");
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

/// The device's first active port, its MTU, and the route to it.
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

/// What one poll came to, kept without allocating.
enum Polled {
    Filled(usize, Result<bool, PostFailed>),
    Freed(Completion),
    Other(Completion),
    Empty,
    Failed(Failed),
}

#[test]
fn the_data_path_allocates_nothing_once_a_pair_is_made() {
    let Some(device) = device() else {
        return;
    };
    let shape = Shape::LANES[0];
    let mut owner = Owner::open(device.verbs, &device.name, 1).expect("opens the device");
    let slots = [
        owner.add_slot(shape).expect("a slot"),
        owner.add_slot(shape).expect("a slot"),
    ];
    let pairs = slots.map(|slot| owner.create_pair(slot).expect("a pair"));
    for side in 0..2 {
        let peer = Peer {
            qp_num: pairs[1 - side].qp_num,
            psn: 0x0101 * (2 - side as u32),
            mtu: device.mtu,
            route: device.route,
        };
        owner
            .connect(slots[side], device.port, 0x0101 * (side as u32 + 1), peer)
            .expect("connects");
    }
    let [from, to] = slots;
    let bytes = [0x5Au8; LEN];
    let mut made = 0;

    ALLOCATOR.start_here();
    let posted = owner.post_receives(to);
    made += ALLOCATOR.stop();
    assert_eq!(posted, Ok(usize::from(shape.recv)));

    let deadline = Instant::now() + Duration::from_secs(60);
    let (mut filled, mut freed) = (0, 0);
    for round in 0..ROUNDS {
        ALLOCATOR.start_here();
        let sent = match owner.writer(from) {
            Some(mut writing) => {
                writing.bytes_mut()[..LEN].copy_from_slice(&bytes);
                Some(writing.post(LEN as u32, Some(round)))
            }
            None => None,
        };
        let small = owner.post_small(from, &bytes[..SMALL], None);
        made += ALLOCATOR.stop();
        assert_eq!((sent, small), (Some(Ok(())), Ok(())), "round {round}");

        let mut arrived = 0;
        while arrived < 2 {
            assert!(Instant::now() < deadline, "round {round} in time");
            ALLOCATOR.start_here();
            let polled = match owner.poll() {
                Ok(Some((_, Outcome::Filled(loan)))) => {
                    let len = loan.bytes().len();
                    Polled::Filled(len, loan.repost())
                }
                Ok(Some((completion, Outcome::Freed(_)))) => Polled::Freed(completion),
                Ok(Some((completion, _))) => Polled::Other(completion),
                Ok(None) => Polled::Empty,
                Err(failed) => Polled::Failed(failed),
            };
            made += ALLOCATOR.stop();
            match polled {
                Polled::Filled(len, reposted) => {
                    assert!(len == LEN || len == SMALL, "{len} bytes");
                    assert_eq!(reposted, Ok(true));
                    arrived += 1;
                    filled += 1;
                }
                Polled::Freed(completion) => {
                    assert!(completion.is_success(), "{completion:?}");
                    freed += 1;
                }
                Polled::Other(completion) => panic!("{completion:?}"),
                Polled::Empty => std::hint::spin_loop(),
                Polled::Failed(failed) => panic!("{failed}"),
            }
        }
    }
    println!(
        "fact: {ROUNDS} rounds, {filled} SENDs received and posted again, {freed} SEND \
         completions: {made} heap allocations after the pairs were made"
    );
    assert_eq!(made, 0, "the data path allocates nothing");
    let stats = owner.stop();
    assert_eq!(
        (stats.held_out, stats.destroy_failed, stats.dereg_failed),
        (0, 0, 0),
        "{stats:?}"
    );
}
