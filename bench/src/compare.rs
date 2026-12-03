//! The zero-rs driver of the load shape that `bench/compare/README.md`
//! writes out for any system: one writer sends messages of a fixed size at
//! a fixed rate, takes one acknowledgement for each, and times each from
//! when it was due (DX10010). What each of the shape's three levels is in
//! zero-rs is for the program to set up (DX10011): this module is the
//! writer, and the line a run ends with.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_runtime::{Call, Handle, Outcome};
use zr_testkit::Ledger;
use zr_testkit::ledger::Command;

use crate::cluster::LocalGroup;
use crate::load::FILL;
use crate::tally;

/// The key of every message: the shape has one stream, and where a system
/// wants a key, one key.
pub const KEY: &str = "writer";

/// The smallest message: its number takes eight bytes.
const SMALLEST: usize = 8;

/// The most messages a second a schedule in nanoseconds can hold.
const FASTEST: u64 = 1_000_000_000;

/// The most messages the writer hands over before it looks for
/// acknowledgements, as the shape asks of a driver with one thread.
const BURST: usize = 64;

/// What an acknowledgement promises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// The message was taken and decided, without a wait for any disk.
    None,
    /// The message is on the node's disk.
    Disk,
    /// A majority of three nodes have the message on disk.
    Quorum,
}

impl Level {
    /// The level a command line names, if it names one.
    pub fn parse(name: &str) -> Option<Level> {
        match name {
            "none" => Some(Level::None),
            "disk" => Some(Level::Disk),
            "quorum" => Some(Level::Quorum),
            _ => None,
        }
    }

    /// The level as the output names it.
    pub fn name(&self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Disk => "disk",
            Level::Quorum => "quorum",
        }
    }

    /// How many nodes the level runs.
    pub fn nodes(&self) -> usize {
        match self {
            Level::None | Level::Disk => 1,
            Level::Quorum => crate::REPLICAS,
        }
    }
}

/// One run of the shape.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shape {
    /// The size of each message, in bytes: 8 at least.
    pub payload: usize,
    /// How many messages are due each second.
    pub rate: u64,
    /// How long the run is: the messages due in this time are measured.
    pub run: Duration,
    /// How long the writer sends before the run, at the same rate, without
    /// measuring.
    pub warmup: Duration,
    /// How long after the last message was due the writer goes on sending
    /// what it is behind with and taking acknowledgements.
    pub grace: Duration,
}

impl Shape {
    /// The first run of the shape's list: 100 bytes at 100,000 a second for
    /// 1,800 seconds, after 60 seconds of warm-up.
    pub fn standard() -> Shape {
        Shape {
            payload: 100,
            rate: 100_000,
            run: Duration::from_secs(1800),
            warmup: Duration::from_secs(60),
            grace: Duration::from_secs(30),
        }
    }

    /// Why the shape cannot be run, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        if self.payload < SMALLEST {
            return Err(format!(
                "a message of {} bytes: it carries its number, so {SMALLEST} at least",
                self.payload
            ));
        }
        if self.rate == 0 || self.rate > FASTEST {
            return Err(format!(
                "{} messages a second: from 1 to {FASTEST}",
                self.rate
            ));
        }
        Ok(())
    }

    /// How many messages are due in `time`.
    fn due_in(&self, time: Duration) -> u64 {
        u64::try_from(time.as_nanos() * u128::from(self.rate) / 1_000_000_000).unwrap_or(u64::MAX)
    }

    /// The messages of the run.
    pub fn scheduled(&self) -> u64 {
        self.due_in(self.run)
    }

    /// The messages sent before the run, which are not measured.
    pub fn warmup_messages(&self) -> u64 {
        self.due_in(self.warmup)
    }
}

/// How long after the start of a schedule of `rate` messages a second
/// message `n` is due, rounded down to a nanosecond. Whole seconds are set
/// apart first, so that no run is long enough to overflow.
fn due_after(n: u64, rate: u64) -> Duration {
    let rate = rate.clamp(1, FASTEST);
    Duration::new(n / rate, ((n % rate) * 1_000_000_000 / rate) as u32)
}

/// Message `n`: `size` bytes, of which the first eight are `n`, least
/// significant byte first, and the rest are `0xAB`.
pub fn message(n: u64, size: usize) -> Vec<u8> {
    let mut bytes = vec![FILL; size];
    let head = size.min(SMALLEST);
    bytes[..head].copy_from_slice(&n.to_le_bytes()[..head]);
    bytes
}

/// What a run measured.
pub struct Measured {
    /// The messages of the run.
    pub scheduled: u64,
    /// The messages acknowledged.
    pub acked: u64,
    /// The messages the system turned down.
    pub refused: u64,
    /// The messages handed over that had no answer when the writer stopped.
    pub unanswered: u64,
    /// The messages the writer had not handed over when it stopped.
    pub unsent: u64,
    /// The furthest the writer was behind its schedule when it handed a
    /// message of the run over, in nanoseconds.
    pub behind_max: u64,
    /// The refused messages, counted by the reason.
    pub refusals: BTreeMap<String, u64>,
    /// The latency of each acknowledged message, from when it was due, in
    /// nanoseconds.
    pub latency: Histogram,
}

impl Measured {
    /// The messages that were not acknowledged.
    pub fn missed(&self) -> u64 {
        self.refused + self.unanswered + self.unsent
    }
}

impl fmt::Display for Measured {
    /// The run for a person to read. [`line()`] is what a program reads.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = &self.latency;
        let micros = |nanos: u64| nanos as f64 / 1000.0;
        write!(
            f,
            "  {} messages due: {} acknowledged, {} refused, {} unanswered, {} unsent",
            self.scheduled, self.acked, self.refused, self.unanswered, self.unsent
        )?;
        if !self.refusals.is_empty() {
            let why: Vec<String> = self
                .refusals
                .iter()
                .map(|(reason, n)| format!("{reason} {n}"))
                .collect();
            write!(f, " ({})", why.join(", "))?;
        }
        writeln!(
            f,
            "; the writer was at most {:.1} µs behind its schedule",
            micros(self.behind_max)
        )?;
        write!(
            f,
            "  latency µs from when each was due: p50 {:.1}  p99 {:.1}  p99.9 {:.1}  p99.99 {:.1}  \
             max {:.1}  mean {:.1}  samples {}",
            micros(h.quantile(0.5)),
            micros(h.quantile(0.99)),
            micros(h.quantile(0.999)),
            micros(h.quantile(0.9999)),
            micros(h.max()),
            h.mean() / 1000.0,
            h.count(),
        )
    }
}

/// The one line every driver of the shape prints for a run, with the
/// fields the shape names in the order it names them. `own` is the fields
/// this driver adds after them.
pub fn line(level: Level, shape: &Shape, measured: &Measured, own: &str) -> String {
    let h = &measured.latency;
    let mut line = format!(
        "compare system=zero-rs version={} level={} nodes={} transport=inproc payload={} rate={} \
         seconds={} warmup={} scheduled={} acked={} refused={} unanswered={} unsent={} missed={} \
         behind_max_ns={} count={} mean_ns={:.0} p50_ns={} p99_ns={} p99.9_ns={} p99.99_ns={} \
         max_ns={}",
        env!("CARGO_PKG_VERSION"),
        level.name(),
        level.nodes(),
        shape.payload,
        shape.rate,
        shape.run.as_secs_f64(),
        shape.warmup.as_secs_f64(),
        measured.scheduled,
        measured.acked,
        measured.refused,
        measured.unanswered,
        measured.unsent,
        measured.missed(),
        measured.behind_max,
        h.count(),
        h.mean(),
        h.quantile(0.5),
        h.quantile(0.99),
        h.quantile(0.999),
        h.quantile(0.9999),
        h.max(),
    );
    if !own.is_empty() {
        line.push(' ');
        line.push_str(own);
    }
    line
}

/// Sends the messages of `shape`, each when it is due, and takes their
/// acknowledgements, all on the calling thread.
///
/// `submit` hands a message to the system, and returns the call with
/// whatever `answered` is to be told of the message when its outcome is
/// taken. An outcome is an acknowledgement if it is an acceptance.
///
/// The outcomes of one partition come in the order its commands went in,
/// so the calls wait in one queue and only its front is looked at. A call
/// answered at once, as a refusal at the door is, is taken at once. While
/// the primary of a group moves, two nodes answer for a moment, and an
/// acknowledgement from the new one is then taken, and timed, only after
/// the old one's refusals ahead of it in the queue.
///
/// The writer never sleeps: between a look for acknowledgements and the
/// next message's time it spins.
pub fn write<S>(
    shape: &Shape,
    mut submit: impl FnMut(Vec<u8>) -> (S, Call<Outcome<Ledger>>),
    mut answered: impl FnMut(S, &Outcome<Ledger>),
) -> Measured {
    let warm = shape.warmup_messages();
    let total = warm.saturating_add(shape.scheduled());
    let mut measured = Measured {
        scheduled: total - warm,
        acked: 0,
        refused: 0,
        unanswered: 0,
        unsent: 0,
        behind_max: 0,
        refusals: BTreeMap::new(),
        latency: Histogram::new(),
    };
    let mut take = |measured: &mut Measured,
                    n: u64,
                    was_due: Instant,
                    about: S,
                    call: Call<Outcome<Ledger>>| {
        let outcome = call.wait();
        // The clock is read once the answer is in hand.
        let took = was_due.elapsed().as_nanos() as u64;
        if n >= warm {
            if matches!(outcome, Outcome::Accepted { .. }) {
                measured.acked += 1;
                measured.latency.record(took);
            } else {
                measured.refused += 1;
                tally(&outcome, &mut measured.refusals);
            }
        }
        answered(about, &outcome);
    };
    let mut waiting: VecDeque<(u64, Instant, S, Call<Outcome<Ledger>>)> = VecDeque::new();
    let started = Instant::now();
    let due_at = |n: u64| started + due_after(n, shape.rate);
    // The writer stops this long after its last message was due.
    let give_up = due_at(total.saturating_sub(1)) + shape.grace;
    let mut next = 0u64;
    let mut due = started;
    loop {
        let mut now = Instant::now();
        let mut burst = 0;
        while next < total && due <= now && now < give_up && burst < BURST {
            if next >= warm {
                let behind = now.duration_since(due).as_nanos() as u64;
                measured.behind_max = measured.behind_max.max(behind);
            }
            let (about, call) = submit(message(next, shape.payload));
            if call.is_ready() {
                take(&mut measured, next, due, about, call);
            } else {
                waiting.push_back((next, due, about, call));
            }
            next += 1;
            due = due_at(next);
            burst += 1;
            now = Instant::now();
        }
        while waiting
            .front()
            .is_some_and(|(_, _, _, call)| call.is_ready())
        {
            let (n, was_due, about, call) = waiting.pop_front().expect("the front is there");
            take(&mut measured, n, was_due, about, call);
        }
        if (next >= total && waiting.is_empty()) || now >= give_up {
            break;
        }
        std::hint::spin_loop();
    }
    measured.unsent = total - next.max(warm);
    measured.unanswered = waiting.iter().filter(|(n, ..)| *n >= warm).count() as u64;
    measured
}

/// Runs `shape` against one runtime: each message is the ledger's `memo`
/// for the one account, with the message as its payload.
pub fn write_to(handle: &Handle<Ledger>, shape: &Shape) -> Measured {
    write(
        shape,
        |payload| ((), handle.command(KEY, Command::Memo(payload))),
        |(), _| {},
    )
}

/// Runs `shape` against a group of three nodes: each message goes to the
/// node that is the primary of the account's partition. A message that a
/// node refuses because it is not the primary is not sent again, and what
/// follows goes to the node the refusal names.
pub fn write_to_group(group: &LocalGroup, shape: &Shape) -> Measured {
    let partition = group.handles()[0].partition_of(KEY.as_bytes()) as usize;
    write(
        shape,
        |payload| {
            let node = group.route(partition);
            let call = group.handles()[node].command(KEY, Command::Memo(payload));
            (node, call)
        },
        |node, outcome| group.heard(partition, node, outcome),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_runtime::Runtime;
    use zr_testkit::ledger::{Answer, Query};

    #[test]
    fn a_message_is_due_at_its_place_in_the_schedule_however_long_the_run() {
        assert_eq!(due_after(0, 1_000), Duration::ZERO);
        assert_eq!(due_after(1, 1_000), Duration::from_millis(1));
        assert_eq!(due_after(1, 3), Duration::from_nanos(333_333_333));
        assert_eq!(due_after(2, 3), Duration::from_nanos(666_666_666));
        assert_eq!(due_after(3, 3), Duration::from_secs(1));
        assert_eq!(due_after(7, 0), Duration::from_secs(7));
        // 30 minutes at 100,000,000 a second, and a year at 1,000,000.
        assert_eq!(
            due_after(180_000_000_000, 100_000_000),
            Duration::from_secs(1800)
        );
        assert_eq!(
            due_after(31_536_000_000_000 + 1, 1_000_000),
            Duration::new(31_536_000, 1_000)
        );
        assert_eq!(
            due_after(u64::MAX, FASTEST),
            Duration::new(u64::MAX / FASTEST, (u64::MAX % FASTEST) as u32)
        );
    }

    #[test]
    fn a_message_is_its_number_and_then_filling() {
        let bytes = message(0x0102_0304_0506_0708, 12);
        assert_eq!(bytes, [8, 7, 6, 5, 4, 3, 2, 1, FILL, FILL, FILL, FILL]);
        assert_eq!(message(1, 8), [1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(message(7, 1024).len(), 1024);
    }

    #[test]
    fn a_shape_counts_the_messages_due_in_its_run_and_its_warm_up() {
        let standard = Shape::standard();
        assert_eq!(standard.check(), Ok(()));
        assert_eq!(standard.scheduled(), 180_000_000);
        assert_eq!(standard.warmup_messages(), 6_000_000);
        let slow = Shape {
            payload: 8,
            rate: 3,
            run: Duration::from_millis(1_500),
            warmup: Duration::ZERO,
            grace: Duration::ZERO,
        };
        assert_eq!(slow.check(), Ok(()));
        assert_eq!((slow.scheduled(), slow.warmup_messages()), (4, 0));
        let too_small = Shape { payload: 7, ..slow };
        let none = Shape { rate: 0, ..slow };
        let too_fast = Shape {
            rate: FASTEST + 1,
            ..slow
        };
        for refused in [too_small, none, too_fast] {
            assert!(refused.check().is_err(), "{refused:?}");
        }
    }

    fn tiny() -> Shape {
        Shape {
            payload: 64,
            rate: 2_000,
            run: Duration::from_millis(200),
            warmup: Duration::from_millis(100),
            grace: Duration::from_secs(30),
        }
    }

    fn one_partition() -> Runtime<Ledger> {
        Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .start()
            .expect("the runtime starts")
    }

    #[test]
    fn every_message_of_a_run_is_sent_once_and_only_the_run_is_measured() {
        let runtime = one_partition();
        let handle = runtime.handle();
        let shape = tiny();
        let measured = write_to(&handle, &shape);
        assert_eq!(measured.scheduled, 400);
        assert_eq!(measured.acked, 400, "{measured}");
        assert_eq!(measured.missed(), 0, "{measured}");
        assert_eq!(measured.latency.count(), 400);
        assert!(measured.latency.min() > 0);
        // The warm-up's 200 messages were sent too: each adds 1.
        match handle.query(KEY, Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(balance),
                ..
            } => assert_eq!(balance, 600),
            other => panic!("expected an answer, got {other:?}"),
        }
        let line = line(Level::None, &shape, &measured, "durability=strict");
        assert!(
            line.starts_with(&format!(
                "compare system=zero-rs version={} level=none nodes=1 transport=inproc \
                 payload=64 rate=2000 seconds=0.2 warmup=0.1 scheduled=400 acked=400 refused=0 \
                 unanswered=0 unsent=0 missed=0 behind_max_ns=",
                env!("CARGO_PKG_VERSION")
            )),
            "{line}"
        );
        assert!(line.contains(" count=400 mean_ns="), "{line}");
        assert!(line.ends_with(" durability=strict"), "{line}");
        drop(handle);
        runtime.shutdown();
    }

    #[test]
    fn a_message_the_system_turns_down_is_counted_as_refused_and_not_timed() {
        let runtime = one_partition();
        let handle = runtime.handle();
        // Nothing can be taken from an empty account.
        let measured = write(
            &tiny(),
            |_| ((), handle.command(KEY, Command::Withdraw(1))),
            |(), _| {},
        );
        assert_eq!(
            (measured.scheduled, measured.acked, measured.refused),
            (400, 0, 400),
            "{measured}"
        );
        assert_eq!(measured.missed(), 400);
        assert_eq!(measured.refusals.get("Rejected"), Some(&400));
        assert_eq!(measured.latency.count(), 0);
        drop(handle);
        runtime.shutdown();
    }

    #[test]
    fn a_writer_that_is_held_up_falls_behind_and_leaves_messages_unsent() {
        const HELD: Duration = Duration::from_millis(50);
        let runtime = one_partition();
        let handle = runtime.handle();
        // 50 messages due in 500 ms, and each takes 50 ms to hand over.
        let shape = Shape {
            payload: 8,
            rate: 100,
            run: Duration::from_millis(500),
            warmup: Duration::ZERO,
            grace: Duration::ZERO,
        };
        let measured = write(
            &shape,
            |payload| {
                std::thread::sleep(HELD);
                ((), handle.command(KEY, Command::Memo(payload)))
            },
            |(), _| {},
        );
        assert_eq!(measured.scheduled, 50);
        assert!(measured.unsent >= 30, "{measured}");
        assert_eq!(
            measured.acked + measured.refused + measured.unanswered + measured.unsent,
            50,
            "{measured}"
        );
        // A machine that stalls the writer for most of the run leaves it fewer sends than the
        // schedule allows, so what follows from the sends is asserted only for the sends there were.
        let sent = measured.scheduled - measured.unsent;
        if sent >= 3 {
            // The third message was due at 20 ms and could not be handed over before 100 ms, by
            // when the first one's answer has long been ready.
            assert!(measured.behind_max >= HELD.as_nanos() as u64, "{measured}");
            assert!(measured.acked >= 1, "{measured}");
        }
        if measured.acked >= 1 {
            // A message that was sent late is timed from when it was due.
            assert!(
                measured.latency.max() >= HELD.as_nanos() as u64,
                "{measured}"
            );
        }
        drop(handle);
        runtime.shutdown();
    }
}
