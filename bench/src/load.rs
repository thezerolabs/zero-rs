//! What the commands of a run are, the subscribers that listen to them, and
//! what the engines counted of both.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zr_client::Message;
use zr_core::{IdemKey, PartitionId};
use zr_runtime::{Call, Handle, Outcome, Subscription};
use zr_testkit::Ledger;
use zr_testkit::ledger::Command;

use crate::KeyBuf;

/// The byte a payload is filled with.
pub(crate) const FILL: u8 = 0xAB;

/// What each command of a run is.
///
/// Without a payload a command is a deposit of 1, which is what every
/// figure from before there was a choice was measured with (DX10004). With
/// a payload it is the ledger's `memo`: a deposit of 1 that carries that
/// many bytes, which its record keeps beside the deposit. Either way a
/// subscriber to the account is sent the ledger's notice of the deposit,
/// 11 bytes, and not the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    /// How many keys the commands are spread over.
    pub keys: u64,
    /// How many bytes of payload each command carries. With 0, a command is
    /// a plain deposit.
    pub payload: usize,
    /// Whether each command carries an idempotency key, a new one every
    /// time, so that its partition remembers the command and its reply.
    pub idem: bool,
}

impl Load {
    /// Plain deposits spread over `keys` keys, with no payload and no
    /// idempotency keys.
    pub fn deposits(keys: u64) -> Load {
        Load {
            keys,
            payload: 0,
            idem: false,
        }
    }

    /// Whether the commands are plain deposits with no idempotency keys.
    pub fn is_plain(&self) -> bool {
        self.payload == 0 && !self.idem
    }

    /// One command of the load.
    pub fn command(&self) -> Command {
        if self.payload == 0 {
            Command::Deposit(1)
        } else {
            Command::Memo(vec![FILL; self.payload])
        }
    }

    /// The idempotency keys for one thread of a run.
    pub(crate) fn idem_keys(&self) -> IdemKeys {
        IdemKeys::new(self.idem)
    }

    /// Sends one command of the load for `key` to `handle`.
    #[inline]
    pub(crate) fn send(
        &self,
        handle: &Handle<Ledger>,
        key: &KeyBuf,
        idem: &mut IdemKeys,
    ) -> Call<Outcome<Ledger>> {
        match idem.next_key() {
            None => handle.command(key.as_bytes(), self.command()),
            Some(idem) => handle.command_once(key.as_bytes(), idem, self.command()),
        }
    }

    /// The name the load's command has over a gateway.
    pub(crate) fn name(&self) -> &'static str {
        if self.payload == 0 { "deposit" } else { "memo" }
    }

    /// The body the load's command has over a gateway: the amount of a
    /// plain deposit, or the payload.
    pub(crate) fn body(&self) -> Vec<u8> {
        if self.payload == 0 {
            b"1".to_vec()
        } else {
            vec![FILL; self.payload]
        }
    }

    /// One command of the load for `key`, as a message of the native
    /// protocol.
    pub(crate) fn message(&self, key: &KeyBuf, idem: &mut IdemKeys) -> Message {
        let key = key.as_str().to_owned();
        let message = if self.payload == 0 {
            Message::command(0, "deposit", key, "1")
        } else {
            Message::command(0, "memo", key, self.body())
        };
        match idem.next_key() {
            None => message,
            Some(idem) => message.with_idem(idem),
        }
    }
}

impl fmt::Display for Load {
    /// The load as the name of a run gives it. Plain deposits are named by
    /// their keys alone, as they were before there was a choice.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} keys", self.keys)?;
        if self.payload > 0 {
            write!(f, ", payloads of {} bytes", self.payload)?;
        }
        if self.idem {
            write!(f, ", an idempotency key each")?;
        }
        Ok(())
    }
}

/// The idempotency keys of one thread of a run: a new one for each command,
/// or none where the load has none.
///
/// A key is never given twice, by any thread of the program or by an
/// earlier run of it. A partition answers a key it remembers with the reply
/// it gave then, and writes nothing; and a directory that a run left
/// remembers that run's keys. So the upper half of a key is the time the
/// program first asked for keys, in nanoseconds since 1970, plus the number
/// of the thread among those that asked, and the lower half counts the
/// thread's commands.
pub(crate) struct IdemKeys {
    next: Option<u128>,
}

impl IdemKeys {
    fn new(on: bool) -> IdemKeys {
        static STARTED: OnceLock<u64> = OnceLock::new();
        static THREADS: AtomicU64 = AtomicU64::new(0);
        if !on {
            return IdemKeys { next: None };
        }
        let started = *STARTED.get_or_init(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos() as u64)
        });
        let upper = started.wrapping_add(THREADS.fetch_add(1, Ordering::Relaxed));
        IdemKeys {
            next: Some(u128::from(upper) << 64),
        }
    }

    /// The next key, or `None` where the load has none.
    #[inline]
    pub(crate) fn next_key(&mut self) -> Option<IdemKey> {
        let key = self.next?;
        self.next = Some(key.wrapping_add(1));
        Some(IdemKey(key))
    }
}

/// What the engines behind a run have counted, added up over its
/// partitions. The difference between two of these, taken around a loop, is
/// what the loop's load came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// Records written.
    pub records: u64,
    /// Commands answered with the reply remembered for their idempotency
    /// key, and not carried out. A run gives every command a key of its
    /// own, so it finds none.
    pub duplicates: u64,
    /// Items queued for subscribers.
    pub pushes: u64,
    /// Subscribers dropped for lagging.
    pub lagged: u64,
    /// Commands remembered for idempotency, now.
    pub remembered: usize,
    /// Subscriptions held, now.
    pub subscriptions: usize,
}

impl Counted {
    /// What the partitions of `handle` have counted so far.
    pub fn of(handle: &Handle<Ledger>) -> Counted {
        let mut sum = Counted::default();
        for partition in 0..handle.partitions() {
            sum.add(handle, partition);
        }
        sum
    }

    /// Adds what one partition of `handle` has counted so far.
    pub(crate) fn add(&mut self, handle: &Handle<Ledger>, partition: PartitionId) {
        let engine = handle.stats_snapshot(partition).unwrap_or_default().engine;
        self.records += engine.records;
        self.duplicates += engine.duplicates;
        self.pushes += engine.pushes;
        self.lagged += engine.lagged;
        self.remembered += engine.remembered;
        self.subscriptions += engine.subscriptions;
    }
}

/// How many subscriptions are asked for before each of them is waited for:
/// fewer than a partition's queue holds, so that none is refused for want
/// of room in it.
const AT_A_TIME: usize = 1000;

/// How long a subscription may take to be in place.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long the reading thread sleeps after a pass in which nothing came.
const IDLE: Duration = Duration::from_micros(100);

/// The most items the reading thread takes from one subscription before it
/// looks at the next.
const BURST: usize = 1024;

/// What the subscriptions of [`Listeners`] have been sent, and how many of
/// them are over.
#[derive(Default)]
struct Taken {
    delivered: AtomicU64,
    ended: AtomicU64,
}

/// Subscribers to every key of a load: a number of subscriptions to each
/// key, made in this process and read in turn by one thread, which counts
/// what they are sent.
///
/// A partition drops a subscription as lagging once more items wait for it
/// than its buffer holds, and the run would then go on with fewer
/// subscribers than it names. [`Listeners::ended`] counts those, so that a
/// run can say so.
pub struct Listeners {
    taken: Arc<Taken>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    subscriptions: usize,
}

impl Listeners {
    /// Subscribes `per_key` times to each of `keys` keys, each through the
    /// handle that `handle_of` gives for the key, and returns once every
    /// subscription is in place.
    pub fn start<'a>(
        keys: u64,
        per_key: usize,
        handle_of: impl Fn(&[u8]) -> &'a Handle<Ledger>,
    ) -> io::Result<Listeners> {
        let mut asked = Vec::with_capacity(AT_A_TIME);
        let mut ready = Vec::new();
        for k in 0..keys.max(1) {
            let key = KeyBuf::new(k, keys);
            for _ in 0..per_key {
                asked.push(handle_of(key.as_bytes()).subscribe(key.as_bytes()));
                if asked.len() == AT_A_TIME {
                    confirm(&mut asked, &mut ready)?;
                }
            }
        }
        confirm(&mut asked, &mut ready)?;
        let taken = Arc::new(Taken::default());
        let stop = Arc::new(AtomicBool::new(false));
        let subscriptions = ready.len();
        let reader = {
            let (taken, stop) = (taken.clone(), stop.clone());
            std::thread::Builder::new()
                .name("zr-bench-listeners".to_string())
                .spawn(move || read(ready, &taken, &stop))?
        };
        Ok(Listeners {
            taken,
            stop,
            reader: Some(reader),
            subscriptions,
        })
    }

    /// How many subscriptions were put in place.
    pub fn subscriptions(&self) -> usize {
        self.subscriptions
    }

    /// How many items the subscriptions have been sent and the reading
    /// thread has taken, so far.
    pub fn delivered(&self) -> u64 {
        self.taken.delivered.load(Ordering::Relaxed)
    }

    /// How many of the subscriptions are over: dropped as lagging, or ended
    /// by their partition.
    pub fn ended(&self) -> u64 {
        self.taken.ended.load(Ordering::Relaxed)
    }

    /// Waits until the reading thread has taken `items` items in all, for
    /// at most `patience`, and returns how many it has taken by then.
    pub fn wait_delivered(&self, items: u64, patience: Duration) -> u64 {
        let deadline = Instant::now() + patience;
        loop {
            let delivered = self.delivered();
            if delivered >= items || Instant::now() >= deadline {
                return delivered;
            }
            std::thread::sleep(IDLE);
        }
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Waits for each subscription of `asked` to be in place and moves it to
/// `ready`.
fn confirm(
    asked: &mut Vec<Subscription<Ledger>>,
    ready: &mut Vec<Subscription<Ledger>>,
) -> io::Result<()> {
    for mut subscription in asked.drain(..) {
        let why = match subscription.recv_timeout(PATIENCE) {
            Ok(Some(Outcome::Subscribed { .. })) => {
                ready.push(subscription);
                continue;
            }
            Ok(Some(Outcome::Refused(refusal))) => {
                format!("was refused: {:?}, {}", refusal.code, refusal.detail)
            }
            Ok(_) => "ended before it was in place".to_string(),
            Err(_) => format!("was not in place after {PATIENCE:?}"),
        };
        return Err(io::Error::other(format!(
            "a subscription to {} {why}",
            String::from_utf8_lossy(subscription.key())
        )));
    }
    Ok(())
}

/// Takes what the subscriptions are sent, in turn, until `stop` is set and
/// one more pass has been made.
fn read(mut subscriptions: Vec<Subscription<Ledger>>, taken: &Taken, stop: &AtomicBool) {
    loop {
        let stopping = stop.load(Ordering::Relaxed);
        let mut delivered = 0u64;
        let mut at = 0;
        while at < subscriptions.len() {
            let mut over = false;
            for _ in 0..BURST {
                match subscriptions[at].try_recv() {
                    Some(Outcome::Push { .. }) => delivered += 1,
                    Some(Outcome::Lagged { .. } | Outcome::Ended { .. } | Outcome::Refused(_)) => {
                        over = true;
                        break;
                    }
                    Some(_) => {}
                    None => {
                        over = subscriptions[at].is_ended();
                        break;
                    }
                }
            }
            if over {
                taken.ended.fetch_add(1, Ordering::Relaxed);
                drop(subscriptions.swap_remove(at));
            } else {
                at += 1;
            }
        }
        taken.delivered.fetch_add(delivered, Ordering::Relaxed);
        if stopping {
            return;
        }
        if delivered == 0 {
            std::thread::sleep(IDLE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_deposits_are_named_by_their_keys_alone() {
        assert_eq!(Load::deposits(10_000).to_string(), "10000 keys");
        let load = Load {
            keys: 7,
            payload: 100,
            idem: true,
        };
        assert_eq!(
            load.to_string(),
            "7 keys, payloads of 100 bytes, an idempotency key each"
        );
    }

    #[test]
    fn a_command_is_a_deposit_of_one_or_a_memo_of_the_payloads_size() {
        let plain = Load::deposits(3);
        assert!(plain.is_plain());
        assert_eq!(plain.command(), Command::Deposit(1));
        assert_eq!((plain.name(), plain.body()), ("deposit", b"1".to_vec()));
        let padded = Load {
            payload: 100,
            ..plain
        };
        assert!(!padded.is_plain());
        assert_eq!(padded.command(), Command::Memo(vec![FILL; 100]));
        assert_eq!((padded.name(), padded.body()), ("memo", vec![FILL; 100]));
    }

    #[test]
    fn no_idempotency_key_is_given_twice() {
        let load = Load {
            idem: true,
            ..Load::deposits(1)
        };
        let (mut a, mut b) = (load.idem_keys(), load.idem_keys());
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(a.next_key().expect("a key").0));
            assert!(seen.insert(b.next_key().expect("a key").0));
        }
        assert!(Load::deposits(1).idem_keys().next_key().is_none());
    }
}
