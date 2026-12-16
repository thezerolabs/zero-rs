//! Seeded simulation test of 500 MiB large-state promotions verifying that a
//! 3-replica group keeps a single view change per primary kill (`#263`).

#![forbid(unsafe_code)]

use zero_rs_sim::{ShippedClusterConfig, ShippedClusterWorld};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Nanos, PartitionId,
    QueryCtx, SnapshotCtx,
};
use zr_engine::Outcome;

const MS: Nanos = 1_000_000;
const DEFAULT_SEEDS: u64 = 4;
const STATE_BYTES_500_MIB: usize = 500 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default)]
struct SlabApp;

#[derive(Clone, Debug, Default)]
struct SlabState {
    buf: Vec<u8>,
    ops: u64,
    checksum: u64,
}

#[derive(Clone, Debug)]
enum SlabCommand {
    Fill { total_bytes: usize, seed: u64 },
    Probe { offset: usize, xor: u8 },
}

#[derive(Clone, Copy, Debug)]
struct SlabQuery;

type SlabSummary = (u64, u64, u64);

const TAG_FILL: u8 = 1;
const TAG_PROBE: u8 = 2;

impl SlabState {
    fn fill_checksum(total_bytes: usize, seed: u64) -> u64 {
        let mut csum = seed ^ (total_bytes as u64);
        let mut off = 0usize;
        while off < total_bytes {
            let tag = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(off as u64);
            csum = csum.rotate_left(7) ^ tag;
            off += 4096;
        }
        csum
    }

    fn apply_fill(&mut self, total_bytes: usize, seed: u64) {
        let base = ((seed & 0x7f) as u8) | 0x21;
        self.buf.clear();
        self.buf.resize(total_bytes, base);
        let mut off = 0usize;
        while off < total_bytes {
            let tag = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(off as u64);
            let bytes = tag.to_le_bytes();
            let take = bytes.len().min(total_bytes - off);
            self.buf[off..off + take].copy_from_slice(&bytes[..take]);
            off += 4096;
        }
        self.ops += 1;
        self.checksum ^= Self::fill_checksum(total_bytes, seed);
    }

    fn apply_probe(&mut self, offset: usize, xor: u8) {
        if !self.buf.is_empty() {
            let idx = offset % self.buf.len();
            self.buf[idx] ^= xor;
            self.checksum = self
                .checksum
                .rotate_left(13)
                .wrapping_add(u64::from(self.buf[idx]))
                ^ (idx as u64);
        }
        self.ops += 1;
    }
}

impl App for SlabApp {
    type Command = SlabCommand;
    type Query = SlabQuery;
    type Fact = SlabCommand;
    type Reply = SlabSummary;
    type Answer = SlabSummary;
    type Rejection = ();
    type State = SlabState;

    fn init(&self, _partition: PartitionId) -> SlabState {
        SlabState::default()
    }

    fn decide(
        &self,
        state: &SlabState,
        command: &SlabCommand,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<SlabCommand>,
    ) -> Result<SlabSummary, ()> {
        facts.push(command.clone());
        let next_ops = state.ops + 1;
        match *command {
            SlabCommand::Fill { total_bytes, seed } => Ok((
                next_ops,
                total_bytes as u64,
                state.checksum ^ SlabState::fill_checksum(total_bytes, seed),
            )),
            SlabCommand::Probe { offset, xor } => {
                let mut next_csum = state.checksum;
                if !state.buf.is_empty() {
                    let idx = offset % state.buf.len();
                    let updated = state.buf[idx] ^ xor;
                    next_csum =
                        next_csum.rotate_left(13).wrapping_add(u64::from(updated)) ^ (idx as u64);
                }
                Ok((next_ops, state.buf.len() as u64, next_csum))
            }
        }
    }

    fn apply(&self, state: &mut SlabState, fact: &SlabCommand, _ctx: &mut ApplyCtx<'_>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => state.apply_fill(total_bytes, seed),
            SlabCommand::Probe { offset, xor } => state.apply_probe(offset, xor),
        }
    }

    fn query(&self, state: &SlabState, _query: &SlabQuery, _ctx: &QueryCtx<'_>) -> SlabSummary {
        (state.ops, state.buf.len() as u64, state.checksum)
    }

    fn encode_fact(&self, fact: &SlabCommand, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => {
                out.push(TAG_FILL);
                out.extend_from_slice(&(total_bytes as u64).to_le_bytes());
                out.extend_from_slice(&seed.to_le_bytes());
            }
            SlabCommand::Probe { offset, xor } => {
                out.push(TAG_PROBE);
                out.extend_from_slice(&(offset as u64).to_le_bytes());
                out.push(xor);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabCommand>, CodecError> {
        match bytes.first().copied() {
            Some(TAG_FILL) if bytes.len() == 17 => Ok(DecodeOutcome::Value(SlabCommand::Fill {
                total_bytes: u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize,
                seed: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
            })),
            Some(TAG_PROBE) if bytes.len() == 10 => Ok(DecodeOutcome::Value(SlabCommand::Probe {
                offset: u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize,
                xor: bytes[9],
            })),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_reply(&self, reply: &SlabSummary, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.0.to_le_bytes());
        out.extend_from_slice(&reply.1.to_le_bytes());
        out.extend_from_slice(&reply.2.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabSummary>, CodecError> {
        if bytes.len() != 24 {
            return Err(CodecError::unsupported());
        }
        Ok(DecodeOutcome::Value((
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        )))
    }

    fn snapshot(&self, state: &SlabState, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.reserve(24 + state.buf.len());
        out.extend_from_slice(&state.ops.to_le_bytes());
        out.extend_from_slice(&state.checksum.to_le_bytes());
        out.extend_from_slice(&(state.buf.len() as u64).to_le_bytes());
        out.extend_from_slice(&state.buf);
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<SlabState, CodecError> {
        if bytes.len() < 24 {
            return Err(CodecError::unsupported());
        }
        let ops = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let checksum = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        if bytes.len() != 24 + len {
            return Err(CodecError::unsupported());
        }
        Ok(SlabState {
            buf: bytes[24..].to_vec(),
            ops,
            checksum,
        })
    }
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn seed_list(base: u64) -> Vec<u64> {
    if let Some(one) = env_u64("ZR_SIM_SEED") {
        return vec![one];
    }
    let count = env_u64("ZR_SIM_SEEDS").unwrap_or(DEFAULT_SEEDS).max(1);
    (0..count).map(|i| base + i).collect()
}

#[track_caller]
fn wait_primary(world: &mut ShippedClusterWorld<SlabApp>, within: Nanos) -> usize {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(p) = world.primary() {
            world.advance(10 * MS);
            if world.primary() == Some(p) {
                return p;
            }
        }
        world.advance(5 * MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

#[track_caller]
fn commit_slab_cmd(
    world: &mut ShippedClusterWorld<SlabApp>,
    idem: u128,
    cmd: SlabCommand,
) -> (usize, SlabSummary) {
    let deadline = world.now() + 10_000 * MS;
    while world.now() < deadline {
        let p = wait_primary(world, 3_000 * MS);
        if let Some(tok) = world.submit_command(p, b"slab", Some(IdemKey(idem)), cmd.clone()) {
            let sub_deadline = world.now() + 2_000 * MS;
            while world.now() < sub_deadline {
                if let Some(out) = world.take_outcome(tok) {
                    match out {
                        Outcome::Accepted { reply, .. } => return (p, reply),
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected command outcome: {other:?}"),
                    }
                }
                world.advance(10 * MS);
            }
        }
        world.advance(10 * MS);
    }
    panic!("SlabCommand idem={idem} did not commit within budget");
}

fn max_cluster_view(world: &ShippedClusterWorld<SlabApp>) -> u64 {
    (0..world.node_count())
        .filter_map(|slot| world.replica(slot).map(|r| r.view()))
        .max()
        .unwrap_or(0)
}

#[test]
fn sim_500_mib_large_state_promotes_with_one_view_change_per_kill_across_seeds() {
    for seed in seed_list(0x0263_0000) {
        let cfg = ShippedClusterConfig::calm(seed, 3, &[]);
        let mut world = ShippedClusterWorld::with_app(SlabApp, cfg);
        assert!(
            world.settle(5_000 * MS),
            "seed {seed}: initial settle failed"
        );

        let (_, fill_summary) = commit_slab_cmd(
            &mut world,
            1,
            SlabCommand::Fill {
                total_bytes: STATE_BYTES_500_MIB,
                seed: 0x5000_0000 ^ seed,
            },
        );
        assert_eq!(fill_summary.1, STATE_BYTES_500_MIB as u64);

        let (primary1, summary1) = commit_slab_cmd(
            &mut world,
            2,
            SlabCommand::Probe {
                offset: 311 * 1024 * 1024 + 5,
                xor: 0x4B,
            },
        );
        assert!(
            world.settle(5_000 * MS),
            "seed {seed}: settle after 500 MiB fill failed"
        );
        for slot in 0..3 {
            let st = world.standby_state(slot).expect("standby running");
            assert_eq!(st.buf.len(), STATE_BYTES_500_MIB);
            assert_eq!(st.checksum, summary1.2);
        }

        // Kill #1: crash primary1 (held down for 30 s simulated while promotion completes).
        let view_before_kill1 = max_cluster_view(&world);
        world.crash(primary1, 30_000 * MS);

        let (primary2, summary2) = commit_slab_cmd(
            &mut world,
            3,
            SlabCommand::Probe {
                offset: 488 * 1024 * 1024 + 19,
                xor: 0x2D,
            },
        );
        assert_ne!(primary2, primary1);
        assert_eq!(summary2.0, summary1.0 + 1);
        assert_eq!(summary2.1, STATE_BYTES_500_MIB as u64);
        let view_after_kill1 = max_cluster_view(&world);
        assert_eq!(
            view_after_kill1,
            view_before_kill1 + 1,
            "seed {seed}: first 500 MiB primary kill must advance view by 1 (before={view_before_kill1}, after={view_after_kill1})"
        );

        // Reboot primary1 and let all 3 nodes settle at `summary2` before Kill #2.
        world.restart_node(primary1);
        assert!(
            world.settle(10_000 * MS),
            "seed {seed}: settle after restarting node {primary1} failed"
        );
        let view_before_kill2 = max_cluster_view(&world);
        assert_eq!(view_before_kill2, view_after_kill1);

        let active_primary = world.primary().expect("settled primary");
        world.crash(active_primary, 30_000 * MS);

        let (primary3, summary3) = commit_slab_cmd(
            &mut world,
            4,
            SlabCommand::Probe {
                offset: 17 * 1024 * 1024 + 7,
                xor: 0x67,
            },
        );
        assert_ne!(primary3, active_primary);
        assert_eq!(summary3.0, summary2.0 + 1);
        assert_eq!(summary3.1, STATE_BYTES_500_MIB as u64);
        let view_after_kill2 = max_cluster_view(&world);
        assert_eq!(
            view_after_kill2,
            view_before_kill2 + 1,
            "seed {seed}: second 500 MiB primary kill must advance view by 1 (before={view_before_kill2}, after={view_after_kill2})"
        );
        assert!(
            world.violations().is_empty(),
            "seed {seed}: cluster rule violations: {:?}",
            world.violations()
        );
        drop(world);
    }
}
