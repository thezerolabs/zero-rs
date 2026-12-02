//! What a command line asks `zr-bench` to run.

use std::time::Duration;

use crate::{Args, Load};

/// The runs `zr-bench` has, but for `compare`, which reads its own options.
const RUNS: &[&str] = &[
    "closed", "open", "network", "h3", "allocs", "cluster", "all",
];

/// The options of those runs. A run is not refused an option it has no use
/// for, so that one command line serves several runs, as it always has; an
/// option that no run has is refused.
const KNOWN: &[&str] = &[
    "partitions",
    "seconds",
    "duration",
    "keys",
    "payload",
    "idem",
    "subscribers",
    "threads",
    "depth",
    "rate",
    "senders",
    "clients",
    "edges",
    "batch",
    "bell",
    "profile",
    "pin-from",
    "dir",
    "sync",
    "uring",
    "ring",
    "direct-io",
    "shared-flush",
];

/// How many commands each caller of the closed loop and of `cluster` keeps
/// on their way, unless `--depth` says.
const CLOSED_DEPTH: usize = 64;

/// How many commands each client of `network` keeps on their way, unless
/// `--depth` says.
const NETWORK_DEPTH: usize = 1;

/// What a command line asks `zr-bench` to run, with the default of
/// everything the line leaves out.
///
/// The defaults are the load that every figure from before there was a
/// choice was measured with: a test pins them, so that a later figure can
/// be set beside an earlier one (DX10004). How the files under `--dir` are
/// written is read apart from this, by the program.
#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    /// Which run: `all`, unless the first word names one.
    pub what: String,
    /// `--partitions`: how many partitions the runtime has, or each node of
    /// the group.
    pub partitions: u32,
    /// `--seconds`, or `--duration`, which is another name for it: how long
    /// each loop runs.
    pub seconds: f64,
    /// `--keys`, `--payload` and `--idem`: what each command is.
    pub load: Load,
    /// `--subscribers`: how many subscribers each key has.
    pub subscribers: usize,
    /// `--threads`: the callers of the closed loop and of `cluster`.
    pub threads: usize,
    /// `--depth`, where it is given: how many commands each caller or
    /// client keeps on their way.
    pub depth: Option<usize>,
    /// `--rate`: the commands a second of the open loop.
    pub rate: u64,
    /// `--senders`: the threads the open loop deals its commands to.
    pub senders: usize,
    /// `--clients`: the connections of `network` and of `h3`.
    pub clients: usize,
    /// `--edges`: the edge threads of the server that `network` and `h3`
    /// start.
    pub edges: usize,
    /// `--batch`: how many commands the clients of `network` send to a
    /// frame, or 0 for one to a frame.
    pub batch: usize,
    /// `--bell`: whether a partition whose write is on its way sleeps in
    /// its log until a sender rings its bell.
    pub bell: bool,
}

impl Options {
    /// Reads the options of a command line. Panics on a run or an option
    /// that there is none of, and on a value that cannot be read, so that
    /// a mistyped line does not run another benchmark than the one asked
    /// for.
    pub fn from_args(args: &Args) -> Options {
        args.only(KNOWN);
        let what = args.words.first().map_or("all", String::as_str);
        assert!(
            RUNS.contains(&what) && args.words.len() <= 1,
            "{}: one of {}, or compare",
            args.words.join(" "),
            RUNS.join(", ")
        );
        assert!(
            args.get("seconds").is_none() || args.get("duration").is_none(),
            "--seconds and --duration are two names for one option: give one"
        );
        let seconds = match args.get("duration") {
            Some(_) => args.num("duration", 5.0),
            None => args.num("seconds", 5.0),
        };
        Options {
            what: what.to_string(),
            partitions: args.num("partitions", 4),
            seconds,
            load: Load {
                keys: args.num("keys", 10_000),
                payload: args.num("payload", 0),
                idem: args.switch("idem", false),
            },
            subscribers: args.num("subscribers", 0),
            threads: args.num("threads", 4),
            depth: args.get("depth").map(|_| args.num("depth", 0)),
            rate: args.num("rate", 100_000),
            senders: args.num("senders", 2),
            clients: args.num("clients", 16),
            edges: args.num("edges", 1),
            batch: args.num("batch", 0),
            bell: args.switch("bell", true),
        }
    }

    /// How long each loop runs.
    pub fn duration(&self) -> Duration {
        Duration::from_secs_f64(self.seconds)
    }

    /// How many commands each caller of the closed loop and of `cluster`
    /// keeps on their way: 64 unless `--depth` says.
    pub fn closed_depth(&self) -> usize {
        self.depth.unwrap_or(CLOSED_DEPTH)
    }

    /// How many commands each client of `network` keeps on their way: 1
    /// unless `--depth` says.
    pub fn network_depth(&self) -> usize {
        self.depth.unwrap_or(NETWORK_DEPTH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_testkit::ledger::Command;

    fn options(words: &[&str]) -> Options {
        Options::from_args(&Args::from_words(words.iter().map(|w| w.to_string())))
    }

    #[test]
    fn the_default_command_line_is_the_load_every_earlier_figure_was_measured_with() {
        let defaults = options(&[]);
        assert_eq!(
            defaults,
            Options {
                what: "all".to_string(),
                partitions: 4,
                seconds: 5.0,
                load: Load {
                    keys: 10_000,
                    payload: 0,
                    idem: false,
                },
                subscribers: 0,
                threads: 4,
                depth: None,
                rate: 100_000,
                senders: 2,
                clients: 16,
                edges: 1,
                batch: 0,
                bell: true,
            }
        );
        assert_eq!(defaults.duration(), Duration::from_secs(5));
        assert_eq!((defaults.closed_depth(), defaults.network_depth()), (64, 1));
        // Each command is a deposit of 1 with no idempotency key.
        assert!(defaults.load.is_plain());
        assert_eq!(defaults.load, Load::deposits(10_000));
        assert_eq!(defaults.load.command(), Command::Deposit(1));
        assert!(defaults.load.idem_keys().next_key().is_none());
        // Naming a run changes which loops run, and nothing of the load.
        for &what in RUNS {
            assert_eq!(
                options(&[what]),
                Options {
                    what: what.to_string(),
                    ..defaults.clone()
                }
            );
        }
    }

    #[test]
    fn the_options_of_a_load_are_taken_as_given() {
        let given = options(&[
            "closed",
            "--keys",
            "7",
            "--payload",
            "1024",
            "--idem",
            "on",
            "--subscribers",
            "3",
            "--depth",
            "8",
        ]);
        assert_eq!(
            given.load,
            Load {
                keys: 7,
                payload: 1024,
                idem: true,
            }
        );
        assert_eq!(given.subscribers, 3);
        assert_eq!((given.closed_depth(), given.network_depth()), (8, 8));
        assert_eq!(given.load.command(), Command::Memo(vec![0xAB; 1024]));
        assert!(given.load.idem_keys().next_key().is_some());
    }

    #[test]
    fn duration_is_another_name_for_seconds() {
        assert_eq!(options(&["--seconds", "0.5"]).seconds, 0.5);
        assert_eq!(options(&["--duration", "1800"]).seconds, 1800.0);
        assert_eq!(
            options(&["open", "--duration", "0.25"]).duration(),
            Duration::from_millis(250)
        );
    }

    #[test]
    #[should_panic(expected = "two names for one option")]
    fn seconds_and_duration_together_are_refused() {
        options(&["--seconds", "5", "--duration", "5"]);
    }

    #[test]
    #[should_panic(expected = "--paylod: no such option")]
    fn an_option_that_no_run_has_is_refused() {
        options(&["closed", "--paylod", "100"]);
    }

    #[test]
    #[should_panic(expected = "closd: one of closed, open")]
    fn a_run_that_there_is_none_of_is_refused() {
        options(&["closd"]);
    }
}
