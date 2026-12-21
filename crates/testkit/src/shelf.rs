//! A small application with tables, for tests and measurements of the
//! partition's state: items on a shelf, counters, and tags.
//!
//! It declares three tables: [`ITEMS`], records read by range and by
//! `apply` through `named`; [`TAGS`], records read by key only; and
//! [`COUNTS`], counters of one lane. Its commands read through the store
//! and reply with what they read, so a wrong read shows in a reply or in a
//! fact, and its state counts the facts applied, so the kernel's snapshot
//! has something of its own.
//!
//! A number stored in a record is its first eight bytes, little-endian,
//! with the bytes missing read as zero.

use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, KeyRange, NotLoaded,
    PartitionId, QueryCtx, ReadSet, SnapshotCtx, TableId, TableSpec, Timer, Timestamp, limits,
};

/// Items: records, read by key, by range, and by `apply` when named.
pub const ITEMS: TableId = TableId(1);
/// Tags: records read by key only.
pub const TAGS: TableId = TableId(2);
/// Counters of one lane.
pub const COUNTS: TableId = TableId(3);

/// The most records a [`Command::Sum`] reads.
pub const SUM_LIMIT: usize = 64;

/// The rejection of a run that read data not in memory. The engine
/// discards that run, so it is never seen.
pub const MISSED: &str = "missed";

/// The sample application.
#[derive(Clone, Debug)]
pub struct Shelf {
    tables: Vec<TableSpec>,
}

impl Default for Shelf {
    fn default() -> Shelf {
        Shelf::new()
    }
}

impl Shelf {
    /// The application, with its three tables.
    pub fn new() -> Shelf {
        Shelf {
            tables: vec![
                TableSpec::records(ITEMS, "items").read_by_apply(),
                TableSpec::records(TAGS, "tags").point_only(),
                TableSpec::counters(COUNTS, "counts", 1),
            ],
        }
    }
}

/// What a caller may ask a [`Shelf`] to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Puts an item, blind. Replies 0.
    Put {
        /// The item's key.
        item: Vec<u8>,
        /// Its value.
        value: Vec<u8>,
    },
    /// Reads an item's number and puts it back one higher. Replies the
    /// number read.
    Bump {
        /// The item's key.
        item: Vec<u8>,
    },
    /// Reads an item and deletes it. Rejected if there is none; replies
    /// its number.
    Take {
        /// The item's key.
        item: Vec<u8>,
    },
    /// Deletes an item, blind. Replies 0.
    Del {
        /// The item's key.
        item: Vec<u8>,
    },
    /// Deletes the items from `from`, included, to `to`, not included,
    /// blind. Replies 0.
    Clear {
        /// The first key.
        from: Vec<u8>,
        /// The key after the last.
        to: Vec<u8>,
    },
    /// Reads at most [`SUM_LIMIT`] items from `from` to `to` and puts the
    /// sum of their numbers, and how many there were, under `tag`.
    /// Replies the sum.
    Sum {
        /// The first key.
        from: Vec<u8>,
        /// The key after the last.
        to: Vec<u8>,
        /// Where the sum goes.
        tag: Vec<u8>,
    },
    /// Adds to a counter, blind. Replies 0.
    Add {
        /// The counter's key.
        counter: Vec<u8>,
        /// What to add.
        n: i64,
    },
    /// Reads a counter and puts its value under `tag`. Replies the value.
    Count {
        /// The counter's key.
        counter: Vec<u8>,
        /// Where its value goes.
        tag: Vec<u8>,
    },
    /// A fact whose `apply` reads an item through `named` and puts what it
    /// saw under `tag`. Replies 0.
    Copy {
        /// The item's key.
        item: Vec<u8>,
        /// Where it goes.
        tag: Vec<u8>,
    },
    /// The store's five operations in one command: reads an item and a
    /// counter, then puts the item one higher, adds one to the counter and
    /// puts the item's number under `tag`. Replies the item's number.
    Five {
        /// The item's key.
        item: Vec<u8>,
        /// The counter's key.
        counter: Vec<u8>,
        /// The tag's key.
        tag: Vec<u8>,
    },
    /// Sets timer `id`, due `after` nanoseconds from the command's time,
    /// to bump `item` when it fires. Replies 0.
    Remind {
        /// The timer's id.
        id: u64,
        /// How long from now, in nanoseconds.
        after: u64,
        /// The item it bumps.
        item: Vec<u8>,
    },
    /// Cancels timer `id`. Replies 0.
    Forget {
        /// The timer's id.
        id: u64,
    },
}

/// What a [`Shelf`] records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// A record put into [`ITEMS`].
    Item(Vec<u8>, Vec<u8>),
    /// A record put into [`TAGS`].
    Tag(Vec<u8>, Vec<u8>),
    /// An item deleted.
    Gone(Vec<u8>),
    /// Items deleted from the first key to the second.
    Cleared(Vec<u8>, Vec<u8>),
    /// A counter added to.
    Added(Vec<u8>, i64),
    /// An item, named ahead, copied under a tag by `apply`.
    Copied(Vec<u8>, Vec<u8>),
    /// A timer set: its id, when it is due, the routing key and the item.
    Timer(u64, u64, Vec<u8>, Vec<u8>),
    /// A timer cancelled.
    Cancelled(u64),
}

/// What a caller may ask of a [`Shelf`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    /// An item.
    Item(Vec<u8>),
    /// A tag.
    Tag(Vec<u8>),
    /// A counter.
    Count(Vec<u8>),
    /// The items from the first key to the second, at most [`SUM_LIMIT`].
    Scan(Vec<u8>, Vec<u8>),
}

/// The answer to a [`Query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A record, or none.
    Value(Option<Vec<u8>>),
    /// A counter's value.
    Count(i128),
    /// Records in order.
    Rows(Vec<(Vec<u8>, Vec<u8>)>),
}

/// The number a record holds: its first eight bytes, little-endian.
pub fn number(value: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    let n = value.len().min(8);
    bytes[..n].copy_from_slice(&value[..n]);
    u64::from_le_bytes(bytes)
}

fn missed(_: NotLoaded) -> String {
    MISSED.to_string()
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.0.len() < n {
            return Err(CodecError::new("a fact of the shelf ends early"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let mut len = [0u8; 4];
        len.copy_from_slice(self.take(4)?);
        Ok(self.take(u32::from_le_bytes(len) as usize)?.to_vec())
    }

    fn end(&self) -> Result<(), CodecError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CodecError::new(
                "a fact of the shelf has bytes after its end",
            ))
        }
    }
}

impl App for Shelf {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = u64;
    type Answer = Answer;
    type Rejection = String;
    /// How many facts have been applied.
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, String> {
        let store = ctx.store;
        match command {
            Command::Put { item, value } => {
                facts.push(Fact::Item(item.clone(), value.clone()));
                Ok(0)
            }
            Command::Bump { item } => {
                let n = store.get(ITEMS, item).map_err(missed)?.map_or(0, number);
                facts.push(Fact::Item(
                    item.clone(),
                    n.wrapping_add(1).to_le_bytes().to_vec(),
                ));
                Ok(n)
            }
            Command::Take { item } => match store.get(ITEMS, item).map_err(missed)? {
                Some(value) => {
                    facts.push(Fact::Gone(item.clone()));
                    Ok(number(value))
                }
                None => Err("there is no such item".to_string()),
            },
            Command::Del { item } => {
                facts.push(Fact::Gone(item.clone()));
                Ok(0)
            }
            Command::Clear { from, to } => {
                facts.push(Fact::Cleared(from.clone(), to.clone()));
                Ok(0)
            }
            Command::Sum { from, to, tag } => {
                let (mut sum, mut rows) = (0u64, 0u64);
                store
                    .range(
                        ITEMS,
                        KeyRange::between(from, to),
                        SUM_LIMIT,
                        &mut |_, v| {
                            sum = sum.wrapping_add(number(v));
                            rows += 1;
                        },
                    )
                    .map_err(missed)?;
                let mut value = sum.to_le_bytes().to_vec();
                value.extend_from_slice(&rows.to_le_bytes());
                facts.push(Fact::Tag(tag.clone(), value));
                Ok(sum)
            }
            Command::Add { counter, n } => {
                facts.push(Fact::Added(counter.clone(), *n));
                Ok(0)
            }
            Command::Count { counter, tag } => {
                let mut lanes = [0i128; 1];
                store.count(COUNTS, counter, &mut lanes).map_err(missed)?;
                facts.push(Fact::Tag(tag.clone(), lanes[0].to_le_bytes().to_vec()));
                Ok(lanes[0] as u64)
            }
            Command::Copy { item, tag } => {
                facts.push(Fact::Copied(item.clone(), tag.clone()));
                Ok(0)
            }
            Command::Five { item, counter, tag } => {
                let n = store.get(ITEMS, item).map_err(missed)?.map_or(0, number);
                let mut lanes = [0i128; 1];
                store.count(COUNTS, counter, &mut lanes).map_err(missed)?;
                facts.push(Fact::Item(
                    item.clone(),
                    n.wrapping_add(1).to_le_bytes().to_vec(),
                ));
                facts.push(Fact::Added(counter.clone(), 1));
                facts.push(Fact::Tag(tag.clone(), n.to_le_bytes().to_vec()));
                Ok(n)
            }
            Command::Remind { id, after, item } => {
                facts.push(Fact::Timer(
                    *id,
                    ctx.now.0.saturating_add(*after),
                    ctx.key.to_vec(),
                    item.clone(),
                ));
                Ok(0)
            }
            Command::Forget { id } => {
                facts.push(Fact::Cancelled(*id));
                Ok(0)
            }
        }
    }

    fn apply(&self, state: &mut u64, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        *state += 1;
        let store = &mut *ctx.store;
        match fact {
            Fact::Item(key, value) => store.put(ITEMS, key, value),
            Fact::Tag(key, value) => store.put(TAGS, key, value),
            Fact::Gone(key) => store.delete(ITEMS, key),
            Fact::Cleared(from, to) => store.delete_range(ITEMS, from, to),
            Fact::Added(key, n) => store.add(COUNTS, key, &[i128::from(*n)]),
            Fact::Copied(item, tag) => {
                let seen = store.named(ITEMS, item).map(<[u8]>::to_vec);
                store.put(TAGS, tag, seen.as_deref().unwrap_or(b"-"));
            }
            Fact::Timer(id, due, key, item) => {
                ctx.timers
                    .set(Timer::new(*id, Timestamp(*due), key.clone(), item.clone()));
            }
            Fact::Cancelled(id) => {
                ctx.timers.cancel(*id);
            }
        }
    }

    fn query(&self, _state: &u64, query: &Query, ctx: &QueryCtx<'_>) -> Answer {
        let store = ctx.store;
        let found = match query {
            Query::Item(key) => store
                .get(ITEMS, key)
                .map(|v| Answer::Value(v.map(<[u8]>::to_vec))),
            Query::Tag(key) => store
                .get(TAGS, key)
                .map(|v| Answer::Value(v.map(<[u8]>::to_vec))),
            Query::Count(key) => {
                let mut lanes = [0i128; 1];
                store
                    .count(COUNTS, key, &mut lanes)
                    .map(|_| Answer::Count(lanes[0]))
            }
            Query::Scan(from, to) => {
                let mut rows = Vec::new();
                store
                    .range(
                        ITEMS,
                        KeyRange::between(from, to),
                        SUM_LIMIT.min(limits::RANGE_RECORDS),
                        &mut |k, v| rows.push((k.to_vec(), v.to_vec())),
                    )
                    .map(|_| Answer::Rows(rows))
            }
        };
        // A query that misses runs again once its data is in; this answer
        // is discarded with the run.
        found.unwrap_or(Answer::Value(None))
    }

    fn on_timer(&self, _state: &u64, timer: &Timer) -> Option<Command> {
        Some(Command::Bump {
            item: timer.payload.clone(),
        })
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            Fact::Item(k, v) => {
                out.push(1);
                put_bytes(out, k);
                put_bytes(out, v);
            }
            Fact::Tag(k, v) => {
                out.push(2);
                put_bytes(out, k);
                put_bytes(out, v);
            }
            Fact::Gone(k) => {
                out.push(3);
                put_bytes(out, k);
            }
            Fact::Cleared(from, to) => {
                out.push(4);
                put_bytes(out, from);
                put_bytes(out, to);
            }
            Fact::Added(k, n) => {
                out.push(5);
                put_bytes(out, k);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Fact::Copied(item, tag) => {
                out.push(6);
                put_bytes(out, item);
                put_bytes(out, tag);
            }
            Fact::Timer(id, due, key, item) => {
                out.push(7);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                put_bytes(out, key);
                put_bytes(out, item);
            }
            Fact::Cancelled(id) => {
                out.push(8);
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(CodecError::new("an empty fact of the shelf"));
        };
        let mut c = Cursor(rest);
        let fact = match tag {
            1 => Fact::Item(c.bytes()?, c.bytes()?),
            2 => Fact::Tag(c.bytes()?, c.bytes()?),
            3 => Fact::Gone(c.bytes()?),
            4 => Fact::Cleared(c.bytes()?, c.bytes()?),
            5 => Fact::Added(c.bytes()?, c.u64()? as i64),
            6 => Fact::Copied(c.bytes()?, c.bytes()?),
            7 => Fact::Timer(c.u64()?, c.u64()?, c.bytes()?, c.bytes()?),
            8 => Fact::Cancelled(c.u64()?),
            other => {
                return Err(CodecError::new(format!(
                    "unknown fact {other} of the shelf"
                )));
            }
        };
        c.end()?;
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let mut c = Cursor(bytes);
        let reply = c.u64()?;
        c.end()?;
        Ok(DecodeOutcome::Value(reply))
    }

    fn snapshot(&self, state: &u64, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.to_le_bytes());
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<u64, CodecError> {
        let mut c = Cursor(bytes);
        let state = c.u64()?;
        c.end()?;
        Ok(state)
    }

    fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    fn prefetch(&self, command: &Command, _key: &[u8], reads: &mut ReadSet) {
        match command {
            Command::Bump { item } | Command::Take { item } => reads.key(ITEMS, item),
            Command::Sum { from, to, .. } => reads.range(ITEMS, KeyRange::between(from, to)),
            Command::Count { counter, .. } => reads.key(COUNTS, counter),
            Command::Five { item, counter, .. } => {
                reads.key(ITEMS, item);
                reads.key(COUNTS, counter);
            }
            _ => {}
        }
    }

    fn prefetch_query(&self, query: &Query, _key: &[u8], reads: &mut ReadSet) {
        match query {
            Query::Item(key) => reads.key(ITEMS, key),
            Query::Tag(key) => reads.key(TAGS, key),
            Query::Count(key) => reads.key(COUNTS, key),
            Query::Scan(from, to) => reads.range(ITEMS, KeyRange::between(from, to)),
        }
    }

    fn apply_reads(&self, fact: &Fact, reads: &mut ReadSet) {
        if let Fact::Copied(item, _) = fact {
            reads.key(ITEMS, item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{At, MapStore, TimerLog};
    use zr_core::{Lsn, Position};

    fn ctx(key: &[u8]) -> DecideCtx<'_> {
        DecideCtx::new(Timestamp(100), 0, Lsn(1), key, b"", b"")
    }

    #[test]
    fn a_unit_test_of_the_shelf_on_a_store_in_memory() {
        let app = Shelf::new();
        let mut store = MapStore::for_app(&app);
        let mut state = app.init(0);
        let mut timers = TimerLog::default();
        let mut lsn = 0;
        let mut run = |store: &mut MapStore, state: &mut u64, timers: &mut TimerLog, c: Command| {
            let (reply, facts) = store.decide(&app, state, &c, ctx(b"k"));
            lsn += 1;
            let at = At {
                lsn: Lsn(lsn),
                time: Timestamp(100),
                key: b"k",
            };
            store.apply(&app, state, &facts, at, timers);
            let cctx = CodecCtx::new(
                0,
                b"k",
                Position {
                    partition: 0,
                    lsn: Lsn(lsn),
                },
            );
            let fact_count = facts.len() as u32;
            for (idx, fact) in facts.iter().enumerate() {
                let mut bytes = Vec::new();
                let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
                app.encode_fact(fact, &fact_ctx, &mut bytes);
                assert_eq!(
                    app.decode_fact(&bytes, &fact_ctx).unwrap(),
                    DecodeOutcome::Value(fact.clone())
                );
            }
            reply
        };
        let item = b"a".to_vec();
        for n in 0..3 {
            let got = run(
                &mut store,
                &mut state,
                &mut timers,
                Command::Bump { item: item.clone() },
            );
            assert_eq!(got, Ok(n));
        }
        let sum = Command::Sum {
            from: b"a".to_vec(),
            to: b"b".to_vec(),
            tag: b"s".to_vec(),
        };
        assert_eq!(run(&mut store, &mut state, &mut timers, sum), Ok(3));
        let copy = Command::Copy {
            item: item.clone(),
            tag: b"c".to_vec(),
        };
        run(&mut store, &mut state, &mut timers, copy).unwrap();
        assert_eq!(store.value(TAGS, b"c"), Some(&3u64.to_le_bytes()[..]));
        let remind = Command::Remind {
            id: 7,
            after: 5,
            item: item.clone(),
        };
        run(&mut store, &mut state, &mut timers, remind).unwrap();
        assert_eq!(timers.set[&7].due, Timestamp(105));
        assert_eq!(
            app.on_timer(&state, &timers.set[&7]),
            Some(Command::Bump { item: item.clone() })
        );
        assert_eq!(
            run(
                &mut store,
                &mut state,
                &mut timers,
                Command::Take { item: item.clone() }
            ),
            Ok(3)
        );
        assert!(run(&mut store, &mut state, &mut timers, Command::Take { item }).is_err());
        assert_eq!(state, 7);
    }
}
