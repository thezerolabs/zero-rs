//! A counter per key, used from the same process.
//!
//! ```text
//! cargo run -p zero-rs --example counter
//! ```

use std::collections::HashMap;

use zero_rs::prelude::*;

/// The application: its commands, facts, state and queries.
struct Counter;

#[derive(Debug)]
enum Command {
    Add(u64),
}

#[derive(Debug)]
enum Fact {
    Added(u64),
}

#[derive(Debug)]
enum Query {
    Value,
}

impl App for Counter {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = u64;
    type Answer = u64;
    type Rejection = String;
    type State = HashMap<Vec<u8>, u64>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        HashMap::new()
    }

    /// Decides a command against the state. No I/O, no clock, no randomness:
    /// the same command on the same state always decides the same way.
    fn decide(
        &self,
        state: &Self::State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, String> {
        let Command::Add(n) = command;
        if *n == 0 {
            return Err("nothing to add".into());
        }
        facts.push(Fact::Added(*n));
        Ok(state.get(ctx.key).copied().unwrap_or(0) + n)
    }

    /// Folds a fact into the state, live and on replay.
    fn apply(&self, state: &mut Self::State, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        let Fact::Added(n) = fact;
        *state.entry(ctx.key.to_vec()).or_default() += n;
    }

    fn query(&self, state: &Self::State, _query: &Query, ctx: &QueryCtx<'_>) -> u64 {
        state.get(ctx.key).copied().unwrap_or(0)
    }

    /// How a fact is written to the log.
    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let Fact::Added(n) = fact;
        out.extend_from_slice(&n.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("a fact is 8 bytes"))?;
        Ok(DecodeOutcome::Value(Fact::Added(u64::from_le_bytes(bytes))))
    }

    /// How a reply is kept for a command that may be sent again.
    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let bytes: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("a reply is 8 bytes"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(bytes)))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Four partitions, each on its own thread; the log is kept in memory.
    // `.dir("data")` keeps it on disk instead.
    let runtime = Runtime::builder(Counter).partitions(4).memory().start()?;
    let handle = runtime.handle();

    // Answered once the fact is durable.
    match handle.command("apples", Command::Add(3)).wait() {
        Outcome::Accepted {
            reply, position, ..
        } => println!("apples: {reply} at {position:?}"),
        other => println!("{other:?}"),
    }

    // Sent twice with the same idempotency key, decided once.
    for _ in 0..2 {
        let outcome = handle
            .command_once("apples", IdemKey(42), Command::Add(2))
            .wait();
        if let Outcome::Accepted {
            reply, duplicate, ..
        } = outcome
        {
            println!("apples: {reply} (repeat: {duplicate})");
        }
    }

    // A rejection is an answer too; nothing is written for it.
    if let Outcome::Rejected(why) = handle.command("apples", Command::Add(0)).wait() {
        println!("rejected: {why}");
    }

    match handle.query("apples", Query::Value).wait() {
        Outcome::Answer { answer, .. } => println!("apples now: {answer}"),
        other => println!("{other:?}"),
    }

    runtime.shutdown();
    Ok(())
}
