//! Operational `zr-ctl` commands: `format`, `drain`, `placement`, `move`,
//! `rebalance`, `rebuild-view`, and `accept-loss`.
//!
//! All online commands share the hardened HTTP/1.1 + TLS client and strict JSON
//! codec from [`crate::members_cli`], use [`zr_core::placement`] directly for
//! move sequencing (`MoveStep`), fleet rebalancing (`plan`), and primary spread
//! (`preferred_leaders`), and work identically under both default features and
//! `--no-default-features`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_client::ctl::{NO_NODE, verify_node_number};
use zero_rs_client::move_state::{
    self, CombineMoveParams, ObservedActiveSlot, ObservedLearnerMove, ObservedMemberAddr,
    ObservedMemberEntry, ObservedPendingChange, ObservedSlotSnapshot,
};
use zr_core::placement::{
    Change, JoinAnswer, Learner, Lists, MAX_PARTITIONS, Marks, MemberState, Move, MoveStep,
    NodeEntry, NodeId, Plan, PlanStop, Step, Stop, Wait, join as check_learner_join,
    plan as plan_rebalance, ring as placement_ring,
};
use zr_core::{PartitionRule, RoutingSeed};
use zr_io::{Dir, StdDir, StdOptions, check_write_unit};

use crate::members_cli::{
    DEFAULT_HOLD_NS, EXIT_CONNECT, EXIT_CREDENTIAL, EXIT_OK, EXIT_REFUSED, EXIT_USAGE, HttpClient,
    HttpOpts, JsonVal, MAX_HOLD_NS, MemberAddr, MemberEntry, apply_endpoint_schemes,
    drop_change_on_primary, extract_error_detail, format_members_summary, http_err_code,
    is_deadline_timeout, merge_addresses, parse_addresses_val, parse_duration, parse_json,
    parse_member_spec, parse_members_from_record, parse_node_pos, parse_u32_pos, quorum,
    resolve_primary, sleep_bounded, submit_change_following_leader, survives, write_json_str,
};

const OPS_SUBCOMMANDS: &[&str] = &[
    "format",
    "drain",
    "placement",
    "move",
    "rebalance",
    "rebuild-view",
    "accept-loss",
];

const DEFAULT_MAX_MOVES: usize = 2;
const MAX_CLI_PARTITIONS: u32 = 1_048_576;
const MAX_REPLICAS: usize = 15;
const MAX_ADDRESS_LEN: usize = 128;
const MAX_AREA_ADDRESSES: usize = 4;
const GROUP_AREA_VERSION: u8 = 1;
const GROUP_AREA_ENCODED_MAX: usize = 8_026;

const SUPERBLOCK_NAME: &str = "superblock";
const SUPERBLOCK_TWIN_NAME: &str = "superblock.1";
const SUPERBLOCK_NEW_NAME: &str = "superblock.new";
const SUPERBLOCK_MARK_NAME: &str = "superblock.unsynced";
const SUPERBLOCK_PREFIX: [u8; 7] = *b"ZRSUP\0\0";
const SUPERBLOCK_VERSION: u8 = 4;
const SUPERBLOCK_BLOCK: usize = 4096;
const SUPERBLOCK_COPY: usize = 3 * SUPERBLOCK_BLOCK;
const SUPERBLOCK_CRC_AT: usize = 4092;
const SUPERBLOCK_AREA_AT: usize = SUPERBLOCK_BLOCK;
const SUPERBLOCK_AREA_LEN_AT: usize = 80;
const STORE_BATCH_FILES: u8 = 0;
const STORE_SEGMENTS: u8 = 1;

const FLEET_BLOCK_NAME: &str = "fleet.block";
const FLEET_BLOCK_TWIN_NAME: &str = "fleet.block.1";
const FLEET_BLOCK_TEMP_NAME: &str = "fleet.block.tmp";
const FLEET_BLOCK_MAGIC: [u8; 8] = *b"ZRFLTB01";
const FLEET_BLOCK_VERSION: u32 = 1;
const MAX_FLEET_BLOCK_BYTES: usize = 64 * 1024 * 1024;
const MIN_FLEET_BLOCK_BYTES: usize = 70;

/// Returns whether `raw_args` invokes one of the operational commands handled
/// by this module (`format`, `drain`, `placement`, `move`, `rebalance`,
/// `rebuild-view`, `accept-loss`).
pub(crate) fn matches(raw_args: &[OsString]) -> bool {
    find_subcommand(raw_args).is_some()
}

fn find_subcommand(raw_args: &[OsString]) -> Option<&str> {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].to_str()?;
        if arg == "-h" || arg == "--help" {
            i += 1;
            continue;
        }
        if arg == "--" {
            return raw_args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .filter(|s| OPS_SUBCOMMANDS.contains(s));
        }
        if arg.starts_with("--") {
            let name = arg.split_once('=').map_or(arg, |(k, _)| k);
            let takes_value = matches!(
                name,
                "--addr"
                    | "--admin"
                    | "--token-file"
                    | "--ca"
                    | "--roots"
                    | "--cert"
                    | "--key"
                    | "--server-name"
                    | "--client-crls"
                    | "--peer-crls"
                    | "--admin-crls"
                    | "--expect-node"
                    | "--until-ns"
                    | "--blobs"
                    | "--view"
                    | "--views"
                    | "--partition"
                    | "--partitions"
                    | "--replicas"
                    | "--routing-seed"
                    | "--timeout"
                    | "--hold"
                    | "--at"
                    | "--from-admin"
                    | "--peer"
                    | "--client"
                    | "--admin-addr"
                    | "--stint"
                    | "--old-stint"
                    | "--from-stint"
                    | "--node"
                    | "--member"
                    | "--members"
                    | "--dir"
                    | "--cluster-id"
                    | "--peer-admin"
                    | "--store"
                    | "--max-moves"
                    | "--without"
                    | "--stop-after"
            );
            if takes_value && !arg.contains('=') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return OPS_SUBCOMMANDS.contains(&arg).then_some(arg);
    }
    None
}

// ---------------------------------------------------------------------------
// CLI argument parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MoveStopAfter {
    Join,
    CatchUp,
    Views,
    Transfer,
    Register,
    Commit,
    Forget,
}

impl MoveStopAfter {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "join" => Ok(Self::Join),
            "catch-up" | "catch_up" | "catchup" => Ok(Self::CatchUp),
            "views" | "views-and-sinks" => Ok(Self::Views),
            "transfer" => Ok(Self::Transfer),
            "register" => Ok(Self::Register),
            "commit" => Ok(Self::Commit),
            "forget" => Ok(Self::Forget),
            _ => Err(format!(
                "invalid --stop-after {raw:?} (expected join, catch-up, views, transfer, register, \
                 commit, or forget)"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Join => "join",
            Self::CatchUp => "catch-up",
            Self::Views => "views",
            Self::Transfer => "transfer",
            Self::Register => "register",
            Self::Commit => "commit",
            Self::Forget => "forget",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Join => 1,
            Self::CatchUp => 2,
            Self::Views => 3,
            Self::Transfer => 4,
            Self::Register => 5,
            Self::Commit => 6,
            Self::Forget => 7,
        }
    }
}

fn step_rank(step: &Step) -> Option<u8> {
    match step {
        Step::Join => Some(1),
        Step::CatchUp => Some(2),
        Step::ViewsAndSinks => Some(3),
        Step::Transfer | Step::Wait(_) => Some(4),
        Step::Register => Some(5),
        Step::Commit => Some(6),
        Step::Forget => Some(7),
        _ => None,
    }
}

#[derive(Debug, Default)]
struct OpsArgs {
    subcommand: String,
    positionals: Vec<String>,
    http: HttpOpts,
    addr: Option<String>,
    dir: Option<PathBuf>,
    cluster_id: Option<u64>,
    partition_opt: Option<u32>,
    partitions_opt: Option<u32>,
    replicas_opt: Option<usize>,
    routing_seed: Option<RoutingSeed>,
    node_opt: Option<u16>,
    node_addrs: Vec<(u16, String)>,
    members: Vec<MemberEntry>,
    peer_admins: Vec<String>,
    store_kind: u8,
    confirm_unreachable: bool,
    no_peer_check: bool,
    at: Option<String>,
    from_admin: Option<String>,
    peer: Option<String>,
    client_addr: Option<String>,
    admin_addr: Option<String>,
    from_stint: Option<u64>,
    hold_ns: u64,
    max_moves: usize,
    views: Vec<String>,
    view_opt: Option<String>,
    without: Vec<u16>,
    plan: bool,
    apply: bool,
    now: bool,
    keep: bool,
    keep_learner: bool,
    yes: bool,
    cancel: bool,
    stop_after: Option<MoveStopAfter>,
    json: bool,
    help: bool,
}

fn parse_node_id(raw: &str, flag: &str) -> Result<u16, String> {
    let n: u16 = raw
        .parse()
        .map_err(|_| format!("invalid {flag} value {raw:?}"))?;
    if n == NO_NODE {
        return Err("node number 65535 is reserved".to_string());
    }
    Ok(n)
}

fn parse_node_addr_binding(raw: &str) -> Result<(u16, String), String> {
    let sep = raw.find('=').or_else(|| raw.find(','));
    let Some(idx) = sep else {
        return Err(format!(
            "invalid --node binding {raw:?} (expected <node>=<admin-addr>)"
        ));
    };
    let node = parse_node_id(raw[..idx].trim(), "--node")?;
    let addr = raw[idx + 1..].trim();
    if addr.is_empty() {
        return Err(format!("empty admin address in --node {raw:?}"));
    }
    Ok((node, addr.to_string()))
}

fn parse_members_arg(raw: &str, out: &mut Vec<MemberEntry>) -> Result<(), String> {
    let mut added = 0usize;
    for chunk in raw.split(';') {
        let trimmed = chunk.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_member_spec(trimmed)?);
        added += 1;
    }
    if added == 0 {
        return Err(format!("empty --members specification {raw:?}"));
    }
    Ok(())
}

fn parse_ops_cli(raw_args: &[OsString]) -> Result<OpsArgs, String> {
    let mut parsed = OpsArgs {
        hold_ns: DEFAULT_HOLD_NS,
        max_moves: DEFAULT_MAX_MOVES,
        store_kind: STORE_BATCH_FILES,
        ..OpsArgs::default()
    };
    let mut iter = raw_args.iter().peekable();
    let take_val = |flag: &str,
                    inline: Option<&str>,
                    it: &mut std::iter::Peekable<std::slice::Iter<'_, OsString>>|
     -> Result<String, String> {
        if let Some(v) = inline {
            return Ok(v.to_string());
        }
        let next = it
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        next.to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{flag} value must be valid UTF-8"))
    };
    let take_os_val = |flag: &str,
                       inline: Option<&str>,
                       it: &mut std::iter::Peekable<std::slice::Iter<'_, OsString>>|
     -> Result<PathBuf, String> {
        if let Some(v) = inline {
            return Ok(PathBuf::from(v));
        }
        let next = it
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        Ok(PathBuf::from(next))
    };

    while let Some(raw) = iter.next() {
        let arg = raw
            .to_str()
            .ok_or_else(|| "arguments must be valid UTF-8".to_string())?;
        if arg == "--" {
            for rest in iter {
                let s = rest
                    .to_str()
                    .ok_or_else(|| "arguments must be valid UTF-8".to_string())?;
                if parsed.subcommand.is_empty() {
                    parsed.subcommand = s.to_string();
                } else {
                    parsed.positionals.push(s.to_string());
                }
            }
            break;
        }
        if arg == "-h" || arg == "--help" {
            parsed.help = true;
            continue;
        }
        if arg.starts_with("--") {
            let (name, inline) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            };
            let no_val = |flag: &str| -> Result<(), String> {
                if inline.is_some() {
                    return Err(format!("{flag} takes no value"));
                }
                Ok(())
            };
            match name {
                "--addr" | "--admin" => {
                    parsed.addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--dir" => {
                    parsed.dir = Some(take_os_val(name, inline, &mut iter)?);
                }
                "--cluster-id" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let id: u64 = v
                        .parse()
                        .map_err(|_| format!("invalid --cluster-id {v:?}"))?;
                    if id == 0 {
                        return Err("--cluster-id must be non-zero".to_string());
                    }
                    parsed.cluster_id = Some(id);
                }
                "--partition" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.partition_opt = Some(
                        v.parse()
                            .map_err(|_| format!("invalid --partition {v:?}"))?,
                    );
                }
                "--partitions" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let n: u32 = v
                        .parse()
                        .map_err(|_| format!("invalid --partitions {v:?}"))?;
                    if n == 0 || n > MAX_CLI_PARTITIONS {
                        return Err(format!("--partitions must be in 1..={MAX_CLI_PARTITIONS}"));
                    }
                    parsed.partitions_opt = Some(n);
                }
                "--replicas" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let r: usize = v.parse().map_err(|_| format!("invalid --replicas {v:?}"))?;
                    if r == 0 || r > MAX_REPLICAS || r.is_multiple_of(2) {
                        return Err(format!(
                            "--replicas must be an odd number in 1..={MAX_REPLICAS}"
                        ));
                    }
                    parsed.replicas_opt = Some(r);
                }
                "--routing-seed" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let trimmed = v.trim();
                    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(
                            "--routing-seed must be 32 non-zero hex digits (16 bytes)".to_string()
                        );
                    }
                    let mut bytes = [0u8; 16];
                    for (idx, slot) in bytes.iter_mut().enumerate() {
                        *slot = u8::from_str_radix(&trimmed[2 * idx..2 * idx + 2], 16)
                            .map_err(|_| format!("invalid --routing-seed {v:?}"))?;
                    }
                    let seed = RoutingSeed::from_bytes(bytes);
                    if seed.is_none() {
                        return Err("--routing-seed must not be all zeros".to_string());
                    }
                    parsed.routing_seed = Some(seed);
                }
                "--node" => {
                    let v = take_val(name, inline, &mut iter)?;
                    if v.contains('=') || v.contains(',') {
                        parsed.node_addrs.push(parse_node_addr_binding(&v)?);
                    } else {
                        parsed.node_opt = Some(parse_node_id(&v, "--node")?);
                    }
                }
                "--members" | "--member" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parse_members_arg(&v, &mut parsed.members)?;
                }
                "--peer-admin" => {
                    let v = take_val(name, inline, &mut iter)?;
                    for item in v.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            parsed.peer_admins.push(trimmed.to_string());
                        }
                    }
                }
                "--store" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.store_kind = match v.as_str() {
                        "batches" | "batch" | "batch_files" => STORE_BATCH_FILES,
                        "segments" | "segment" => STORE_SEGMENTS,
                        _ => {
                            return Err(format!(
                                "invalid --store {v:?} (expected batches or segments)"
                            ));
                        }
                    };
                }
                "--confirm-unreachable" => {
                    no_val(name)?;
                    parsed.confirm_unreachable = true;
                }
                "--no-peer-check" => {
                    no_val(name)?;
                    parsed.no_peer_check = true;
                }
                "--at" => {
                    parsed.at = Some(take_val(name, inline, &mut iter)?);
                }
                "--from-admin" => {
                    parsed.from_admin = Some(take_val(name, inline, &mut iter)?);
                }
                "--peer" => {
                    parsed.peer = Some(take_val(name, inline, &mut iter)?);
                }
                "--client" => {
                    parsed.client_addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--admin-addr" => {
                    parsed.admin_addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--from-stint" | "--old-stint" | "--stint" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.from_stint =
                        Some(v.parse().map_err(|_| format!("invalid {name} {v:?}"))?);
                }
                "--hold" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let d = parse_duration(&v)?;
                    let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
                    if ns > MAX_HOLD_NS {
                        return Err("--hold must be at most 60s".to_string());
                    }
                    parsed.hold_ns = ns;
                }
                "--max-moves" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let n: usize = v
                        .parse()
                        .map_err(|_| format!("invalid --max-moves {v:?}"))?;
                    if n == 0 {
                        return Err("--max-moves must be at least 1".to_string());
                    }
                    parsed.max_moves = n;
                }
                "--views" => {
                    let v = take_val(name, inline, &mut iter)?;
                    for item in v.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            parsed.views.push(trimmed.to_string());
                        }
                    }
                }
                "--view" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.view_opt = Some(v);
                }
                "--without" => {
                    let v = take_val(name, inline, &mut iter)?;
                    for item in v.split(',') {
                        let trimmed = item.trim();
                        if !trimmed.is_empty() {
                            parsed.without.push(parse_node_id(trimmed, "--without")?);
                        }
                    }
                }
                "--stop-after" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.stop_after = Some(MoveStopAfter::parse(&v)?);
                }
                "--plan" => {
                    no_val(name)?;
                    parsed.plan = true;
                }
                "--apply" => {
                    no_val(name)?;
                    parsed.apply = true;
                }
                "--now" => {
                    no_val(name)?;
                    parsed.now = true;
                }
                "--keep" => {
                    no_val(name)?;
                    parsed.keep = true;
                }
                "--keep-learner" => {
                    no_val(name)?;
                    parsed.keep_learner = true;
                }
                "--yes" => {
                    no_val(name)?;
                    parsed.yes = true;
                }
                "--cancel" => {
                    no_val(name)?;
                    parsed.cancel = true;
                }
                "--json" => {
                    no_val(name)?;
                    parsed.json = true;
                }
                "--token-file" => {
                    parsed.http.token = Some(take_val(name, inline, &mut iter)?);
                }
                "--tls" => {
                    no_val(name)?;
                    parsed.http.tls = true;
                }
                "--ca" | "--roots" => {
                    parsed.http.ca = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--cert" => {
                    parsed.http.cert = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--key" => {
                    parsed.http.key = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--server-name" => {
                    parsed.http.server_name = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--timeout" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.http.timeout = parse_duration(&v)?;
                }
                other => return Err(format!("unknown option {other:?}")),
            }
            continue;
        }
        if parsed.subcommand.is_empty() {
            parsed.subcommand = arg.to_string();
        } else {
            parsed.positionals.push(arg.to_string());
        }
    }
    if parsed.subcommand.is_empty() {
        return Err("missing operational subcommand".to_string());
    }
    if parsed.no_peer_check && parsed.subcommand != "format" {
        return Err("--no-peer-check is only valid for format".to_string());
    }
    if parsed.now && parsed.subcommand != "rebalance" {
        return Err("--now is only valid for rebalance".to_string());
    }
    if !parsed.help {
        let mut endpoints: Vec<(&'static str, &mut String)> = Vec::new();
        if let Some(addr) = parsed.addr.as_mut() {
            endpoints.push(("--addr", addr));
        }
        if let Some(at) = parsed.at.as_mut() {
            endpoints.push(("--at", at));
        }
        if let Some(from_admin) = parsed.from_admin.as_mut() {
            endpoints.push(("--from-admin", from_admin));
        }
        for peer_admin in &mut parsed.peer_admins {
            endpoints.push(("--peer-admin", peer_admin));
        }
        for (_, node_admin) in &mut parsed.node_addrs {
            endpoints.push(("--node", node_admin));
        }
        apply_endpoint_schemes(&mut parsed.http, endpoints)?;
    }
    Ok(parsed)
}

/// Runs an operational CLI command (`format`, `drain`, `placement`, `move`,
/// `rebalance`, `rebuild-view`, or `accept-loss`) and returns the process exit
/// status.
pub(crate) fn run(raw_args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match parse_ops_cli(raw_args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            return EXIT_USAGE;
        }
    };
    if parsed.help {
        print_help(&parsed.subcommand, out);
        return EXIT_OK;
    }
    let client = match HttpClient::build(&parsed.http) {
        Ok(c) => c,
        Err((code, msg)) => {
            let _ = writeln!(err, "error: {msg}");
            return code;
        }
    };
    let deadline = Instant::now() + client.timeout;
    let res = match parsed.subcommand.as_str() {
        "format" => cmd_format(&client, &parsed, out, err),
        "drain" => cmd_drain(&client, &parsed, deadline, out),
        "placement" => cmd_placement(&client, &parsed, deadline, out),
        "move" => cmd_move(&client, &parsed, deadline, out),
        "rebalance" => cmd_rebalance(&client, &parsed, deadline, out),
        "rebuild-view" => cmd_rebuild_view(&client, &parsed, deadline, out),
        "accept-loss" => cmd_accept_loss(&client, &parsed, deadline, out),
        other => Err((EXIT_USAGE, format!("unknown subcommand {other:?}"))),
    };
    match res {
        Ok(()) => EXIT_OK,
        Err((code, msg)) => {
            let _ = writeln!(err, "error: {msg}");
            code
        }
    }
}

fn print_help(subcommand: &str, out: &mut dyn Write) {
    let line = match subcommand {
        "format" => {
            "usage: zr-ctl format --dir <path> --cluster-id <id> (--partition <p> | --partitions <P> [--replicas <R>]) \
             --node <id> --members <spec> [--routing-seed <32-hex>] [--peer-admin <addr>...] \
             [--store <batches|segments>] [--confirm-unreachable] [--no-peer-check] [--json]"
        }
        "drain" => {
            "usage: zr-ctl --addr <admin> drain <node> [--partitions <n>] [--timeout <dur>] [--json]"
        }
        "placement" => {
            "usage: zr-ctl --addr <admin> placement [--partition <p>] [--node <id>] \
             [--timeout <dur>] [--json]"
        }
        "move" => {
            "usage: zr-ctl --addr <admin> move <partition> <from> <to> [--at <to-admin>] \
             [--from-admin <addr>] [--peer <addr>] [--client <addr>] [--admin-addr <addr>] \
             [--from-stint <u64>] [--hold <dur>] [--max-moves <n>] [--views <v1,v2>] \
             [--keep] [--keep-learner] [--yes] [--cancel] [--stop-after <step>] \
             [--timeout <dur>] [--json]"
        }
        "rebalance" => {
            "usage: zr-ctl --addr <admin> rebalance (--plan | --apply) [--now] [--without <node>...] \
             [--node <id=admin>...] [--max-moves <n>] [--hold <dur>] [--keep] [--yes] \
             [--timeout <dur>] [--json]"
        }
        "rebuild-view" => {
            "usage: zr-ctl --addr <admin> rebuild-view <partition> <view> [--timeout <dur>] [--json]"
        }
        "accept-loss" => {
            "usage: zr-ctl --addr <admin> [--peer-admin <addr>...] accept-loss <partition> \
             [--timeout <dur>] [--json]"
        }
        _ => "usage: zr-ctl <format|drain|placement|move|rebalance|rebuild-view|accept-loss> ...",
    };
    let _ = writeln!(out, "{line}");
    if subcommand == "rebalance" {
        let _ = writeln!(
            out,
            "note: --apply transfers leaders directly; --now is accepted as a compatibility alias."
        );
    }
    let _ = writeln!(
        out,
        "common options: [--timeout <dur>] [--token-file <file>] [--tls --roots|--ca <file> \
         [--server-name <name>] [--cert <file> --key <file>]] [--json]"
    );
    let _ = writeln!(
        out,
        "endpoints (--addr, --at, --from-admin, --peer-admin, --node id=addr) accept host:port, \
         http://host:port, or https://host:port (https:// enables TLS; http:// with --tls is rejected)."
    );
}

fn require_addr(parsed: &OpsArgs) -> Result<&str, (i32, String)> {
    parsed
        .addr
        .as_deref()
        .ok_or_else(|| (EXIT_USAGE, "--addr <host:port> is required".to_string()))
}

// ---------------------------------------------------------------------------
// Shared HTTP admin command & placement helpers
// ---------------------------------------------------------------------------

fn map_deadline<T>(
    res: Result<T, (i32, String)>,
    deadline: Instant,
    on_timeout: impl FnOnce() -> (i32, String),
) -> Result<T, (i32, String)> {
    match res {
        Ok(v) => Ok(v),
        Err(err) if is_deadline_timeout(&err, deadline) && !err.1.contains("outcome unknown") => {
            Err(on_timeout())
        }
        Err(err) => Err(err),
    }
}

enum PostCmdErr {
    PostTransport(String),
    Other((i32, String)),
}

/// Submits a POST admin command that either responds synchronously (`200` with
/// `{"status": "done"|"refused", ...}`) or asynchronously (`202` with
/// `{"command": <id>}` polled on `/admin/commands/<id>` or
/// `/admin/members/status/<id>`). Distinguishes a transport failure on the
/// initial POST from HTTP errors or post-`202` poll failures.
fn post_admin_cmd_inner(
    client: &HttpClient,
    addr: &str,
    path: &str,
    body: &str,
    deadline: Instant,
) -> Result<JsonVal, PostCmdErr> {
    let reply = client
        .request(addr, "POST", path, Some(body.as_bytes()), deadline)
        .map_err(PostCmdErr::PostTransport)?;
    if reply.status == 200 {
        let val = parse_json(&reply.body)
            .map_err(|e| PostCmdErr::Other((EXIT_REFUSED, format!("{addr} POST {path}: {e}"))))?;
        return match val.str_field("status") {
            Some("done" | "refused") => Ok(val),
            other => Err(PostCmdErr::Other((
                EXIT_REFUSED,
                format!("{addr} POST {path}: unexpected status {other:?}"),
            ))),
        };
    }
    if reply.status != 202 {
        return Err(PostCmdErr::Other((
            http_err_code(reply.status),
            format!(
                "{addr} POST {path} returned HTTP {}: {}",
                reply.status,
                extract_error_detail(&reply.body)
            ),
        )));
    }
    let accepted = parse_json(&reply.body)
        .map_err(|e| PostCmdErr::Other((EXIT_REFUSED, format!("{addr} POST {path}: {e}"))))?;
    let cmd_id = accepted.u64_field("command").ok_or_else(|| {
        PostCmdErr::Other((
            EXIT_REFUSED,
            format!("{addr} POST {path}: missing command id"),
        ))
    })?;
    let mut poll_path = format!("/admin/commands/{cmd_id}");
    let mut tried_fallback = false;
    let mut backoff = Duration::from_millis(10);
    loop {
        let status_reply = match client.request(addr, "GET", &poll_path, None, deadline) {
            Ok(r) => r,
            Err(e) => {
                let err = (EXIT_CONNECT, e);
                if is_deadline_timeout(&err, deadline) {
                    return Err(PostCmdErr::Other((
                        EXIT_CONNECT,
                        format!(
                            "timed out waiting for command {cmd_id} on {addr} \
                             (outcome unknown; poll GET {poll_path})"
                        ),
                    )));
                }
                return Err(PostCmdErr::Other((
                    EXIT_CONNECT,
                    format!(
                        "lost connection waiting for command {cmd_id} on {addr} \
                         (outcome unknown; poll GET {poll_path}): {}",
                        err.1
                    ),
                )));
            }
        };
        if status_reply.status == 404 && !tried_fallback {
            tried_fallback = true;
            poll_path = format!("/admin/members/status/{cmd_id}");
            continue;
        }
        if status_reply.status != 200 {
            return Err(PostCmdErr::Other((
                http_err_code(status_reply.status),
                format!(
                    "{addr} GET {poll_path} returned HTTP {} while waiting for command {cmd_id} \
                     (outcome unknown): {}",
                    status_reply.status,
                    extract_error_detail(&status_reply.body)
                ),
            )));
        }
        let val = parse_json(&status_reply.body).map_err(|e| {
            PostCmdErr::Other((
                EXIT_CONNECT,
                format!(
                    "{addr} GET {poll_path} returned invalid JSON for command {cmd_id} \
                     (outcome unknown): {e}"
                ),
            ))
        })?;
        match val.str_field("status") {
            Some("pending") => {
                sleep_bounded(backoff, deadline);
                if Instant::now() >= deadline {
                    return Err(PostCmdErr::Other((
                        EXIT_CONNECT,
                        format!(
                            "timed out waiting for command {cmd_id} on {addr} \
                             (outcome unknown; poll GET {poll_path})"
                        ),
                    )));
                }
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Some("done" | "refused") => return Ok(val),
            other => {
                return Err(PostCmdErr::Other((
                    EXIT_CONNECT,
                    format!(
                        "{addr} GET {poll_path}: unexpected status {other:?} for command {cmd_id} \
                         (outcome unknown)"
                    ),
                )));
            }
        }
    }
}

fn post_admin_cmd(
    client: &HttpClient,
    addr: &str,
    path: &str,
    body: &str,
    deadline: Instant,
) -> Result<JsonVal, (i32, String)> {
    post_admin_cmd_inner(client, addr, path, body, deadline).map_err(|err| match err {
        PostCmdErr::PostTransport(e) => (EXIT_CONNECT, e),
        PostCmdErr::Other(e) => e,
    })
}

/// Issues `POST /admin/members/transfer-leadership` following `not_primary` /
/// `leader_admin` redirects. Returns `Ok((used_addr, reply))`.
fn post_transfer_following_leader(
    client: &HttpClient,
    start_addr: &str,
    partition: u32,
    target: u16,
    deadline: Instant,
) -> Result<(String, JsonVal), (i32, String)> {
    let body = format!("{{\"partition\":{partition},\"target\":{target}}}");
    let mut cur_addr = start_addr.to_string();
    for attempt in 0..10 {
        let res = match post_admin_cmd(
            client,
            &cur_addr,
            "/admin/members/transfer-leadership",
            &body,
            deadline,
        ) {
            Ok(r) => r,
            Err(err)
                if attempt > 0
                    && is_deadline_timeout(&err, deadline)
                    && !err.1.contains("outcome unknown") =>
            {
                return Err((
                    EXIT_CONNECT,
                    format!("timed out waiting for primary for partition {partition}"),
                ));
            }
            Err(err) => return Err(err),
        };
        if res.str_field("status") == Some("done") {
            return Ok((cur_addr, res));
        }
        let reason = res.str_field("reason").unwrap_or("refused");
        if reason == "not_primary" {
            if let Some(leader_admin) = res.str_field("leader_admin")
                && !leader_admin.is_empty()
                && leader_admin != cur_addr
            {
                cur_addr = leader_admin.to_string();
                continue;
            }
            sleep_bounded(Duration::from_millis(25), deadline);
            if Instant::now() >= deadline {
                return Err((
                    EXIT_CONNECT,
                    format!("timed out waiting for primary for partition {partition}"),
                ));
            }
            if let Ok((next_addr, _)) = resolve_primary(client, &cur_addr, partition, deadline) {
                cur_addr = next_addr;
                continue;
            }
        }
        let detail = res
            .str_field("detail")
            .unwrap_or("leadership transfer refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    }
    Err((
        EXIT_REFUSED,
        format!("could not reach primary for partition {partition} after redirects"),
    ))
}

#[derive(Clone, Debug)]
struct PlacementMember {
    node: u16,
    stint: u64,
    peer_addr: Option<String>,
    client_addr: Option<String>,
    admin_addr: Option<String>,
}

#[derive(Clone, Debug)]
struct PlacementEntry {
    partition: u32,
    epoch: u64,
    view: Option<u64>,
    leader: Option<u16>,
    source: Option<String>,
    members: Vec<PlacementMember>,
}

#[derive(Clone, Debug)]
struct PlacementNode {
    node: u16,
    version: u64,
    counter: u64,
    draining: bool,
    caught_up: bool,
    archive_full: bool,
    unheard: Vec<u16>,
    admin_addr: Option<String>,
}

#[derive(Clone, Debug)]
struct PlacementReport {
    cluster_id: u64,
    partitions: u32,
    table_version: Option<u64>,
    entries: Vec<PlacementEntry>,
    nodes: Vec<PlacementNode>,
    raw: JsonVal,
}

impl PlacementReport {
    fn admin_map(&self) -> BTreeMap<u16, String> {
        let mut map = BTreeMap::new();
        for n in &self.nodes {
            if let Some(addr) = &n.admin_addr {
                map.insert(n.node, addr.clone());
            }
        }
        for e in &self.entries {
            for m in &e.members {
                if let Some(addr) = &m.admin_addr {
                    map.entry(m.node).or_insert_with(|| addr.clone());
                }
            }
        }
        map
    }

    fn member_addrs_for(&self, node: u16) -> Vec<MemberAddr> {
        let mut out = Vec::new();
        for e in &self.entries {
            for m in &e.members {
                if m.node != node {
                    continue;
                }
                if let Some(p) = &m.peer_addr
                    && !out.iter().any(|a: &MemberAddr| a.use_kind == "peer")
                {
                    out.push(MemberAddr {
                        use_kind: "peer".to_string(),
                        address: p.clone(),
                    });
                }
                if let Some(c) = &m.client_addr
                    && !out.iter().any(|a: &MemberAddr| a.use_kind == "client")
                {
                    out.push(MemberAddr {
                        use_kind: "client".to_string(),
                        address: c.clone(),
                    });
                }
                if let Some(a) = &m.admin_addr
                    && !out.iter().any(|a: &MemberAddr| a.use_kind == "admin")
                {
                    out.push(MemberAddr {
                        use_kind: "admin".to_string(),
                        address: a.clone(),
                    });
                }
            }
        }
        out
    }

    fn build_lists_and_marks(&self) -> Result<(Lists, Marks, Vec<u16>), (i32, String)> {
        if self.partitions == 0
            || self.partitions > MAX_PARTITIONS
            || self.partitions > MAX_CLI_PARTITIONS
        {
            return Err((
                EXIT_REFUSED,
                format!(
                    "placement partition count {} is out of range",
                    self.partitions
                ),
            ));
        }
        let mut raw_lists: Vec<Vec<NodeId>> = vec![Vec::new(); self.partitions as usize];
        let mut leaders: Vec<Option<NodeId>> = vec![None; self.partitions as usize];
        let mut fleet_set: BTreeSet<NodeId> = BTreeSet::new();
        for n in &self.nodes {
            fleet_set.insert(n.node);
        }
        for e in &self.entries {
            let idx = e.partition as usize;
            if idx >= raw_lists.len() {
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "placement entry partition {} exceeds partition count {}",
                        e.partition, self.partitions
                    ),
                ));
            }
            let ms: Vec<NodeId> = e.members.iter().map(|m| m.node).collect();
            for &n in &ms {
                fleet_set.insert(n);
            }
            leaders[idx] = e.leader.filter(|l| ms.contains(l));
            raw_lists[idx] = ms;
        }
        let mut lists = Lists::new(raw_lists)
            .map_err(|e| (EXIT_REFUSED, format!("invalid placement lists: {e}")))?;
        lists
            .set_leaders(&leaders)
            .map_err(|e| (EXIT_REFUSED, format!("invalid placement leaders: {e}")))?;
        let mut marks = Marks::new();
        for n in &self.nodes {
            if let Ok(entry) = NodeEntry::new(
                n.node,
                n.version,
                n.counter,
                n.draining,
                n.caught_up,
                n.unheard.clone(),
            ) {
                marks.insert(entry.with_archive_full(n.archive_full));
            }
        }
        Ok((lists, marks, fleet_set.into_iter().collect()))
    }
}

fn fetch_placement(
    client: &HttpClient,
    addr: &str,
    deadline: Instant,
) -> Result<PlacementReport, (i32, String)> {
    let reply = client
        .request(addr, "GET", "/admin/placement", None, deadline)
        .map_err(|e| (EXIT_CONNECT, e))?;
    if reply.status != 200 {
        return Err((
            http_err_code(reply.status),
            format!(
                "{addr} GET /admin/placement returned HTTP {}: {}",
                reply.status,
                extract_error_detail(&reply.body)
            ),
        ));
    }
    let val = parse_json(&reply.body)
        .map_err(|e| (EXIT_REFUSED, format!("{addr} GET /admin/placement: {e}")))?;
    parse_placement_report(val)
}

fn parse_placement_member(item: &JsonVal) -> Result<PlacementMember, (i32, String)> {
    match item {
        JsonVal::Num(n) => {
            let node = u16::try_from(*n)
                .map_err(|_| (EXIT_REFUSED, format!("invalid member node number {n}")))?;
            Ok(PlacementMember {
                node,
                stint: 0,
                peer_addr: None,
                client_addr: None,
                admin_addr: None,
            })
        }
        JsonVal::Obj(_) => {
            let node = item.u16_field("node").ok_or_else(|| {
                (
                    EXIT_REFUSED,
                    "placement member is missing 'node'".to_string(),
                )
            })?;
            let stint = item.u64_field("stint").unwrap_or(0);
            let mut peer_addr = item
                .str_field("peer_addr")
                .or_else(|| item.str_field("peer"))
                .map(str::to_string);
            let mut client_addr = item
                .str_field("client_addr")
                .or_else(|| item.str_field("client"))
                .map(str::to_string);
            let mut admin_addr = item
                .str_field("admin_addr")
                .or_else(|| item.str_field("admin"))
                .map(str::to_string);
            if let Some(addrs) = item.get("addresses") {
                for a in parse_addresses_val(addrs) {
                    match a.use_kind.as_str() {
                        "peer" if peer_addr.is_none() => peer_addr = Some(a.address),
                        "client" if client_addr.is_none() => client_addr = Some(a.address),
                        "admin" if admin_addr.is_none() => admin_addr = Some(a.address),
                        _ => {}
                    }
                }
            }
            Ok(PlacementMember {
                node,
                stint,
                peer_addr,
                client_addr,
                admin_addr,
            })
        }
        _ => Err((
            EXIT_REFUSED,
            "placement member must be an object or node number".to_string(),
        )),
    }
}

fn parse_placement_report(raw: JsonVal) -> Result<PlacementReport, (i32, String)> {
    let cluster_id = raw
        .u64_field("cluster_id")
        .or_else(|| raw.u64_field("cluster"))
        .ok_or_else(|| {
            (
                EXIT_REFUSED,
                "placement response missing 'cluster_id'".to_string(),
            )
        })?;
    let partitions = raw.u32_field("partitions").ok_or_else(|| {
        (
            EXIT_REFUSED,
            "placement response missing 'partitions'".to_string(),
        )
    })?;
    if partitions == 0 || partitions > MAX_PARTITIONS || partitions > MAX_CLI_PARTITIONS {
        return Err((
            EXIT_REFUSED,
            format!("placement response partition count {partitions} is out of range"),
        ));
    }
    let table_version = raw.u64_field("table_version");
    let entries_arr = raw
        .get("entries")
        .and_then(JsonVal::as_arr)
        .ok_or_else(|| {
            (
                EXIT_REFUSED,
                "placement response missing 'entries' array".to_string(),
            )
        })?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let partition = item.u32_field("partition").ok_or_else(|| {
            (
                EXIT_REFUSED,
                "placement entry missing 'partition'".to_string(),
            )
        })?;
        let epoch = item.u64_field("epoch").unwrap_or(0);
        let view = item.u64_field("view");
        let leader = item
            .u16_field("primary")
            .or_else(|| item.u16_field("leader"))
            .filter(|&n| n != NO_NODE);
        let source = item.str_field("source").map(str::to_string);
        let members_arr = item
            .get("members")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| {
                (
                    EXIT_REFUSED,
                    format!("placement entry for partition {partition} missing 'members'"),
                )
            })?;
        let mut members = Vec::with_capacity(members_arr.len());
        for m in members_arr {
            members.push(parse_placement_member(m)?);
        }
        entries.push(PlacementEntry {
            partition,
            epoch,
            view,
            leader,
            source,
            members,
        });
    }
    entries.sort_by_key(|e| e.partition);

    let nodes_arr = raw.get("nodes").and_then(JsonVal::as_arr).ok_or_else(|| {
        (
            EXIT_REFUSED,
            "placement response missing 'nodes' array".to_string(),
        )
    })?;
    let mut nodes = Vec::with_capacity(nodes_arr.len());
    for item in nodes_arr {
        match item {
            JsonVal::Num(n) => {
                let node = u16::try_from(*n)
                    .map_err(|_| (EXIT_REFUSED, format!("invalid node number {n}")))?;
                nodes.push(PlacementNode {
                    node,
                    version: 0,
                    counter: 0,
                    draining: false,
                    caught_up: true,
                    archive_full: false,
                    unheard: Vec::new(),
                    admin_addr: None,
                });
            }
            JsonVal::Obj(_) => {
                let node = item
                    .u16_field("node")
                    .ok_or_else(|| (EXIT_REFUSED, "placement node missing 'node'".to_string()))?;
                let version = item.u64_field("version").unwrap_or(0);
                let counter = item.u64_field("counter").unwrap_or(0);
                let draining = item.bool_field("draining").unwrap_or(false);
                let caught_up = item.bool_field("caught_up").unwrap_or(true);
                let archive_full = item.bool_field("archive_full").unwrap_or(false);
                let mut unheard: Vec<u16> = item
                    .get("unheard")
                    .and_then(JsonVal::as_arr)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| match v {
                                JsonVal::Num(n) => u16::try_from(*n).ok(),
                                _ => None,
                            })
                            .filter(|&u| u != node && u != NO_NODE)
                            .collect()
                    })
                    .unwrap_or_default();
                unheard.sort_unstable();
                unheard.dedup();
                let admin_addr = item
                    .str_field("admin_addr")
                    .or_else(|| item.str_field("admin"))
                    .map(str::to_string);
                nodes.push(PlacementNode {
                    node,
                    version,
                    counter,
                    draining,
                    caught_up,
                    archive_full,
                    unheard,
                    admin_addr,
                });
            }
            _ => {
                return Err((
                    EXIT_REFUSED,
                    "placement node entry must be an object or node number".to_string(),
                ));
            }
        }
    }
    nodes.sort_by_key(|n| n.node);

    Ok(PlacementReport {
        cluster_id,
        partitions,
        table_version,
        entries,
        nodes,
        raw,
    })
}

// ---------------------------------------------------------------------------
// Command 1: `zr-ctl format`
// ---------------------------------------------------------------------------

fn crc32c_append(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !c
}

fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_append(0, bytes)
}

fn valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let mut all_numeric = true;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        if bytes.iter().any(|b| !b.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    !all_numeric
}

fn valid_member_address(address: &str) -> bool {
    if address.is_empty() || address.len() > MAX_ADDRESS_LEN {
        return false;
    }
    if address
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii())
    {
        return false;
    }
    let Some((host, port_str)) = address.rsplit_once(':') else {
        return false;
    };
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
    }
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()) {
        return true;
    }
    valid_hostname(host)
}

fn encode_formation_group_area(node: u16, members: &[MemberEntry]) -> Result<Vec<u8>, String> {
    if members.is_empty() {
        return Err("format requires at least one member in --members".to_string());
    }
    if members.len() > MAX_REPLICAS {
        return Err(format!(
            "format accepts at most {MAX_REPLICAS} members (got {})",
            members.len()
        ));
    }
    if members.len().is_multiple_of(2) {
        return Err(format!(
            "format requires an odd number of members (got {})",
            members.len()
        ));
    }
    let mut seen_nodes = BTreeSet::new();
    let mut contains_self = false;
    for m in members {
        if m.node == NO_NODE {
            return Err("node number 65535 is reserved".to_string());
        }
        if !seen_nodes.insert(m.node) {
            return Err(format!("duplicate member node {} in --members", m.node));
        }
        if m.node == node {
            contains_self = true;
        }
        if m.addresses.len() > MAX_AREA_ADDRESSES {
            return Err(format!(
                "member {} lists too many addresses (max {MAX_AREA_ADDRESSES})",
                m.node
            ));
        }
        let mut seen_uses = BTreeSet::new();
        for a in &m.addresses {
            if !seen_uses.insert(a.use_kind.as_str()) {
                return Err(format!(
                    "member {} lists duplicate {} address",
                    m.node, a.use_kind
                ));
            }
            if !valid_member_address(&a.address) {
                return Err(format!(
                    "member {} has invalid {} address {:?}",
                    m.node, a.use_kind, a.address
                ));
            }
        }
        if !seen_uses.contains("peer") {
            return Err(format!("member {} is missing its peer address", m.node));
        }
    }
    if !contains_self {
        return Err(format!("--node {node} must be listed among --members"));
    }

    let mut out = Vec::with_capacity(64 + members.len() * 64);
    out.push(GROUP_AREA_VERSION);
    out.push(0u8); // MemberRole::Member
    out.push(0u8); // AreaMark::None
    out.push(0u8); // reserved
    out.extend_from_slice(&node.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // formation stint = 0
    out.extend_from_slice(&0u64.to_le_bytes()); // mark_view = 0
    out.extend_from_slice(&0u64.to_le_bytes()); // mark_pos = 0
    // Epoch-0 GroupRecord: epoch=0, q=0, hash=0, first_view=0.
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    // Ordered formation member list.
    out.push(members.len() as u8);
    for m in members {
        out.extend_from_slice(&m.node.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // formation stint = 0
        out.push(m.addresses.len() as u8);
        for a in &m.addresses {
            let use_byte = match a.use_kind.as_str() {
                "peer" => 1u8,
                "client" => 2u8,
                "admin" => 3u8,
                other => return Err(format!("unknown address use {other:?}")),
            };
            out.push(use_byte);
            out.push(a.address.len() as u8);
            out.extend_from_slice(a.address.as_bytes());
        }
    }
    if out.len() > GROUP_AREA_ENCODED_MAX {
        return Err(format!(
            "encoded group area ({} bytes) exceeds maximum ({GROUP_AREA_ENCODED_MAX} bytes)",
            out.len()
        ));
    }
    Ok(out)
}

fn encode_superblock_v4(
    generation: u64,
    cluster_id: u64,
    partition: u32,
    store_kind: u8,
    area: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[..7].copy_from_slice(&SUPERBLOCK_PREFIX);
    b[7] = SUPERBLOCK_VERSION;
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&partition.to_le_bytes());
    b[28] = store_kind;
    // Byte 29: state bits (recovering=false, exposed=false); byte 30: q_rec=0.
    // Bytes 32..80: view=0, voted_view=0, commit_lsn=0, commit_chain_hash=0, base=0, base_chain_hash=0.
    b[SUPERBLOCK_AREA_LEN_AT..SUPERBLOCK_AREA_LEN_AT + 4]
        .copy_from_slice(&(area.len() as u32).to_le_bytes());
    b[SUPERBLOCK_AREA_AT..SUPERBLOCK_AREA_AT + area.len()].copy_from_slice(area);
    let crc = crc32c_append(crc32c(&b[..SUPERBLOCK_CRC_AT]), &b[SUPERBLOCK_AREA_AT..]);
    b[SUPERBLOCK_CRC_AT..SUPERBLOCK_AREA_AT].copy_from_slice(&crc.to_le_bytes());
    b
}

fn dir_has_entries(path: &Path) -> Result<bool, String> {
    match fs::read_dir(path) {
        Ok(mut rd) => Ok(rd.next().is_some()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("reading directory {}: {e}", path.display())),
    }
}

fn check_unformatted_on_disk(root: &Path, partition: u32) -> Result<(), (i32, String)> {
    let replica = root.join(format!("p{partition:04}")).join("replica");
    let meta = replica.join("meta");
    if meta.join(SUPERBLOCK_NAME).exists() || meta.join(SUPERBLOCK_TWIN_NAME).exists() {
        return Err((
            EXIT_REFUSED,
            format!(
                "refusing to format {}: partition {partition} already has a superblock",
                root.display()
            ),
        ));
    }
    let batches = replica.join("batches");
    if dir_has_entries(&batches).map_err(|e| (EXIT_REFUSED, e))? {
        return Err((
            EXIT_REFUSED,
            format!(
                "refusing to format {}: partition {partition} log directory {} is not empty",
                root.display(),
                batches.display()
            ),
        ));
    }
    let snap = replica.join("snap");
    if dir_has_entries(&snap).map_err(|e| (EXIT_REFUSED, e))? {
        return Err((
            EXIT_REFUSED,
            format!(
                "refusing to format {}: partition {partition} snapshot directory {} is not empty",
                root.display(),
                snap.display()
            ),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliFleetMember {
    node_id: u16,
    peer_addr: String,
    client_addr: Option<String>,
    admin_addr: Option<String>,
}

impl CliFleetMember {
    fn from_member_entry(m: &MemberEntry) -> Result<Self, String> {
        if m.node == NO_NODE {
            return Err("node number 65535 is reserved".to_string());
        }
        if m.addresses.len() > MAX_AREA_ADDRESSES {
            return Err(format!(
                "member {} lists too many addresses (max {MAX_AREA_ADDRESSES})",
                m.node
            ));
        }
        let mut seen_uses = BTreeSet::new();
        for a in &m.addresses {
            if !seen_uses.insert(a.use_kind.as_str()) {
                return Err(format!(
                    "member {} lists duplicate {} address",
                    m.node, a.use_kind
                ));
            }
            if !matches!(a.use_kind.as_str(), "peer" | "client" | "admin") {
                return Err(format!("unknown address use {:?}", a.use_kind));
            }
            if !valid_member_address(&a.address) {
                return Err(format!(
                    "member {} has invalid {} address {:?}",
                    m.node, a.use_kind, a.address
                ));
            }
        }
        let Some(peer) = m.addr("peer") else {
            return Err(format!("member {} is missing its peer address", m.node));
        };
        Ok(Self {
            node_id: m.node,
            peer_addr: peer.to_string(),
            client_addr: m.addr("client").map(str::to_string),
            admin_addr: m.addr("admin").map(str::to_string),
        })
    }

    fn to_member_entry(&self) -> MemberEntry {
        let mut addresses = vec![MemberAddr {
            use_kind: "peer".to_string(),
            address: self.peer_addr.clone(),
        }];
        if let Some(ref c) = self.client_addr {
            addresses.push(MemberAddr {
                use_kind: "client".to_string(),
                address: c.clone(),
            });
        }
        if let Some(ref a) = self.admin_addr {
            addresses.push(MemberAddr {
                use_kind: "admin".to_string(),
                address: a.clone(),
            });
        }
        MemberEntry {
            node: self.node_id,
            stint: 0,
            addresses,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CliFleetBlock {
    generation: u64,
    cluster_id: u64,
    node_id: u16,
    partitions: u32,
    routing_seed: RoutingSeed,
    partition_rule: PartitionRule,
    formatted_at_ms: u64,
    formation: Vec<Vec<CliFleetMember>>,
}

fn cli_now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn cli_put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn cli_put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(t) => cli_put_str(out, t),
        None => out.extend_from_slice(&0u16.to_le_bytes()),
    }
}

impl CliFleetBlock {
    fn encode(&self) -> Result<Vec<u8>, String> {
        if self.generation == 0 {
            return Err("fleet block generation must be at least 1".to_string());
        }
        if self.node_id == NO_NODE {
            return Err("node number 65535 is reserved".to_string());
        }
        if self.partitions == 0 || self.partitions > MAX_CLI_PARTITIONS {
            return Err(format!(
                "partitions must be in 1..={MAX_CLI_PARTITIONS} (got {})",
                self.partitions
            ));
        }
        if self.formation.len() != self.partitions as usize {
            return Err("fleet block formation length must equal partitions".to_string());
        }
        let (rule_buf, rule_len) = self
            .partition_rule
            .to_wire_bytes()
            .map_err(|_| "invalid partition_rule".to_string())?;
        let mut body = Vec::new();
        for members in &self.formation {
            if members.is_empty() || members.len() > MAX_REPLICAS {
                return Err("each partition must have 1..=15 formation members".to_string());
            }
            body.push(members.len() as u8);
            for m in members {
                body.extend_from_slice(&m.node_id.to_le_bytes());
                cli_put_str(&mut body, &m.peer_addr);
                cli_put_opt_str(&mut body, m.client_addr.as_deref());
                cli_put_opt_str(&mut body, m.admin_addr.as_deref());
            }
        }
        let body_len = u32::try_from(body.len())
            .map_err(|_| "fleet block body exceeds u32 length".to_string())?;
        let total_len = 65usize
            .checked_add(rule_len)
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(body.len()))
            .ok_or_else(|| "fleet block length overflow".to_string())?;
        if total_len > MAX_FLEET_BLOCK_BYTES {
            return Err("fleet block exceeds MAX_FLEET_BLOCK_BYTES".to_string());
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&FLEET_BLOCK_MAGIC);
        out.extend_from_slice(&FLEET_BLOCK_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.extend_from_slice(&self.node_id.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.partitions.to_le_bytes());
        out.extend_from_slice(&self.routing_seed.to_bytes());
        out.extend_from_slice(&self.formatted_at_ms.to_le_bytes());
        out.push(rule_len as u8);
        out.extend_from_slice(&rule_buf[..rule_len]);
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&body);
        let crc = crc32c_append(crc32c(&out[..12]), &out[16..]);
        out[12..16].copy_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_FLEET_BLOCK_BYTES || bytes.len() < MIN_FLEET_BLOCK_BYTES {
            return Err(format!("invalid fleet block length {}", bytes.len()));
        }
        if bytes[..8] != FLEET_BLOCK_MAGIC {
            return Err("invalid fleet block magic".to_string());
        }
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let stored_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let actual_crc = crc32c_append(crc32c(&bytes[..12]), &bytes[16..]);
        if actual_crc != stored_crc {
            return Err("fleet block checksum mismatch".to_string());
        }
        if version != FLEET_BLOCK_VERSION {
            return Err(format!("unsupported fleet block version {version}"));
        }
        let mut g8 = [0u8; 8];
        g8.copy_from_slice(&bytes[16..24]);
        let generation = u64::from_le_bytes(g8);
        if generation == 0 {
            return Err("fleet block generation is 0".to_string());
        }
        g8.copy_from_slice(&bytes[24..32]);
        let cluster_id = u64::from_le_bytes(g8);
        let node_id = u16::from_le_bytes([bytes[32], bytes[33]]);
        let reserved = u16::from_le_bytes([bytes[34], bytes[35]]);
        if node_id == NO_NODE || reserved != 0 {
            return Err("invalid fleet block node_id or reserved field".to_string());
        }
        let partitions = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if partitions == 0 || partitions > MAX_CLI_PARTITIONS {
            return Err(format!("invalid fleet block partitions {partitions}"));
        }
        let mut sb = [0u8; 16];
        sb.copy_from_slice(&bytes[40..56]);
        let routing_seed = RoutingSeed::from_bytes(sb);
        g8.copy_from_slice(&bytes[56..64]);
        let formatted_at_ms = u64::from_le_bytes(g8);

        let mut pos = 64usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| "truncated fleet block".to_string())?;
            let s = &bytes[*pos..end];
            *pos = end;
            Ok(s)
        };
        let rule_len = usize::from(take(&mut pos, 1)?[0]);
        if rule_len == 0 || rule_len > 3 {
            return Err("invalid fleet block partition_rule length".to_string());
        }
        let rule_slice = take(&mut pos, rule_len)?;
        let partition_rule = PartitionRule::from_wire_parts(rule_slice[0], &rule_slice[1..])
            .ok_or_else(|| "invalid fleet block partition_rule".to_string())?;
        let bl = take(&mut pos, 4)?;
        let body_len = u32::from_le_bytes([bl[0], bl[1], bl[2], bl[3]]) as usize;
        if body_len != bytes.len().saturating_sub(pos) {
            return Err("fleet block body_len mismatch".to_string());
        }
        let take_u16 = |pos: &mut usize| -> Result<u16, String> {
            let s = take(pos, 2)?;
            Ok(u16::from_le_bytes([s[0], s[1]]))
        };
        let take_str = |pos: &mut usize, req: bool| -> Result<Option<String>, String> {
            let len = usize::from(take_u16(pos)?);
            if len == 0 {
                return if req {
                    Err("empty required peer_addr in fleet block".to_string())
                } else {
                    Ok(None)
                };
            }
            if len > MAX_ADDRESS_LEN {
                return Err("address in fleet block exceeds 128 bytes".to_string());
            }
            let raw = take(pos, len)?;
            let text = std::str::from_utf8(raw)
                .map_err(|_| "non-UTF-8 address in fleet block".to_string())?;
            Ok(Some(text.to_string()))
        };
        let mut formation = Vec::with_capacity(partitions as usize);
        for _ in 0..partitions {
            let count = usize::from(take(&mut pos, 1)?[0]);
            if count == 0 || count > MAX_REPLICAS {
                return Err("invalid member count in fleet block".to_string());
            }
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                let mnode = take_u16(&mut pos)?;
                if mnode == NO_NODE
                    || members
                        .iter()
                        .any(|prev: &CliFleetMember| prev.node_id == mnode)
                {
                    return Err("invalid or duplicate member in fleet block".to_string());
                }
                let peer_addr = take_str(&mut pos, true)?.expect("required");
                let client_addr = take_str(&mut pos, false)?;
                let admin_addr = take_str(&mut pos, false)?;
                members.push(CliFleetMember {
                    node_id: mnode,
                    peer_addr,
                    client_addr,
                    admin_addr,
                });
            }
            formation.push(members);
        }
        if pos != bytes.len() {
            return Err("trailing bytes in fleet block".to_string());
        }
        Ok(Self {
            generation,
            cluster_id,
            node_id,
            partitions,
            routing_seed,
            partition_rule,
            formatted_at_ms,
            formation,
        })
    }
}

type CliResult<T> = Result<T, (i32, String)>;
type CliFleetCopy = Option<(CliFleetBlock, Vec<u8>)>;
type CliFleetPairState = (Option<CliFleetBlock>, Option<u64>, Option<u64>);

fn read_cli_fleet_copy(dir: &dyn Dir, name: &str) -> CliResult<CliFleetCopy> {
    let io_err = |what: &str, e: std::io::Error| (EXIT_REFUSED, format!("{what} ({name}): {e}"));
    let file = match dir.open(name) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("open fleet block", e)),
    };
    let len = file.len().map_err(|e| io_err("stat fleet block", e))?;
    if len > MAX_FLEET_BLOCK_BYTES as u64 {
        return Err((
            EXIT_REFUSED,
            format!("corrupt fleet file {name}: exceeds size limit"),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    let mut off = 0usize;
    while off < buf.len() {
        let n = file
            .read_at(off as u64, &mut buf[off..])
            .map_err(|e| io_err("read fleet block", e))?;
        if n == 0 {
            return Err((
                EXIT_REFUSED,
                format!("corrupt fleet file {name}: unexpected EOF"),
            ));
        }
        off += n;
    }
    let block = CliFleetBlock::decode(&buf)
        .map_err(|why| (EXIT_REFUSED, format!("corrupt fleet file {name}: {why}")))?;
    Ok(Some((block, buf)))
}

fn write_cli_fleet_copy_atomic(
    dir: &dyn Dir,
    target_name: &str,
    bytes: &[u8],
) -> Result<(), (i32, String)> {
    let io_err =
        |what: &str, e: std::io::Error| (EXIT_REFUSED, format!("{what} ({target_name}): {e}"));
    match dir.remove(FLEET_BLOCK_TEMP_NAME) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err("remove temp fleet block", e)),
    }
    let mut file = dir
        .create(FLEET_BLOCK_TEMP_NAME)
        .map_err(|e| io_err("create temp fleet block", e))?;
    file.write_at(0, bytes)
        .map_err(|e| io_err("write temp fleet block", e))?;
    file.sync()
        .map_err(|e| io_err("sync temp fleet block", e))?;
    drop(file);
    dir.rename(FLEET_BLOCK_TEMP_NAME, target_name)
        .map_err(|e| io_err("rename fleet block", e))?;
    dir.sync().map_err(|e| io_err("sync root dir", e))
}

/// Reads any existing fleet block pair in `dir` (reporting `(active_block, copy0_gen, copy1_gen)`),
/// refusing if existing copies are corrupt or disagree at the same generation.
fn inspect_cli_fleet_pair(dir: &dyn Dir) -> CliResult<CliFleetPairState> {
    let c0 = read_cli_fleet_copy(dir, FLEET_BLOCK_NAME);
    let c1 = read_cli_fleet_copy(dir, FLEET_BLOCK_TWIN_NAME);
    match (c0, c1) {
        (Ok(None), Ok(None)) => Ok((None, None, None)),
        (Err(e0), Err(_)) => Err(e0),
        (Err(e0), Ok(None)) => Err(e0),
        (Ok(None), Err(e1)) => Err(e1),
        (Ok(Some((b0, _))), Ok(None) | Err(_)) => {
            let g0 = b0.generation;
            Ok((Some(b0), Some(g0), None))
        }
        (Ok(None) | Err(_), Ok(Some((b1, _)))) => {
            let g1 = b1.generation;
            Ok((Some(b1), None, Some(g1)))
        }
        (Ok(Some((b0, raw0))), Ok(Some((b1, raw1)))) => {
            let g0 = b0.generation;
            let g1 = b1.generation;
            if g0 > g1 {
                Ok((Some(b0), Some(g0), Some(g1)))
            } else if g1 > g0 {
                Ok((Some(b1), Some(g0), Some(g1)))
            } else if raw0 != raw1 {
                Err((
                    EXIT_REFUSED,
                    format!(
                        "corrupt fleet files {FLEET_BLOCK_NAME}, {FLEET_BLOCK_TWIN_NAME}: \
                         conflicting payloads at generation {g0}"
                    ),
                ))
            } else {
                Ok((Some(b0), Some(g0), Some(g1)))
            }
        }
    }
}

fn persist_cli_fleet_pair(
    dir: &dyn Dir,
    block: &CliFleetBlock,
    g0: Option<u64>,
    g1: Option<u64>,
) -> Result<(), (i32, String)> {
    let bytes = block.encode().map_err(|e| (EXIT_REFUSED, e))?;
    let copy1_first = match (g0, g1) {
        (Some(_), None) => true,
        (Some(a), Some(b)) if a > b => true,
        _ => false,
    };
    let order = if copy1_first {
        [FLEET_BLOCK_TWIN_NAME, FLEET_BLOCK_NAME]
    } else {
        [FLEET_BLOCK_NAME, FLEET_BLOCK_TWIN_NAME]
    };
    write_cli_fleet_copy_atomic(dir, order[0], &bytes)?;
    write_cli_fleet_copy_atomic(dir, order[1], &bytes)?;
    Ok(())
}

fn write_partition_superblock_in_locked_root(
    root: &StdDir,
    cluster_id: u64,
    partition: u32,
    store_kind: u8,
    area: &[u8],
) -> Result<(), (i32, String)> {
    let io_err = |what: &str, e: std::io::Error| (EXIT_REFUSED, format!("{what}: {e}"));
    let part_name = format!("p{partition:04}");
    let part_dir = root
        .subdir(&part_name)
        .map_err(|e| io_err("create partition dir", e))?;
    let replica_dir = part_dir
        .subdir("replica")
        .map_err(|e| io_err("create replica dir", e))?;
    let batches_dir = replica_dir
        .subdir("batches")
        .map_err(|e| io_err("create batches dir", e))?;
    let meta_dir = replica_dir
        .subdir("meta")
        .map_err(|e| io_err("create meta dir", e))?;
    let snap_dir = replica_dir
        .subdir("snap")
        .map_err(|e| io_err("create snap dir", e))?;

    if meta_dir
        .exists(SUPERBLOCK_NAME)
        .map_err(|e| io_err("check superblock", e))?
        || meta_dir
            .exists(SUPERBLOCK_TWIN_NAME)
            .map_err(|e| io_err("check superblock.1", e))?
    {
        return Err((
            EXIT_REFUSED,
            format!("partition {partition} is already formatted"),
        ));
    }

    let unit = check_write_unit(meta_dir.write_unit())
        .map_err(|e| (EXIT_REFUSED, format!("unsupported write unit: {e}")))?;
    let len = SUPERBLOCK_COPY.next_multiple_of(unit);
    let copy1 = encode_superblock_v4(1, cluster_id, partition, store_kind, area, len);
    let copy2 = encode_superblock_v4(2, cluster_id, partition, store_kind, area, len);

    // Crash-safe format sequence matching `zr_wal::Superblock::format`.
    if !meta_dir
        .exists(SUPERBLOCK_MARK_NAME)
        .map_err(|e| io_err("check unsynced mark", e))?
    {
        let _mark = meta_dir
            .create(SUPERBLOCK_MARK_NAME)
            .map_err(|e| io_err("create unsynced mark", e))?;
    }
    if meta_dir
        .exists(SUPERBLOCK_NEW_NAME)
        .map_err(|e| io_err("check superblock.new", e))?
    {
        meta_dir
            .remove(SUPERBLOCK_NEW_NAME)
            .map_err(|e| io_err("remove stale superblock.new", e))?;
    }

    let mut twin = meta_dir
        .create(SUPERBLOCK_TWIN_NAME)
        .map_err(|e| io_err("create superblock.1", e))?;
    twin.write_at(0, &copy1)
        .map_err(|e| io_err("write superblock.1", e))?;
    twin.sync().map_err(|e| io_err("sync superblock.1", e))?;
    drop(twin);

    let mut fresh = meta_dir
        .create(SUPERBLOCK_NEW_NAME)
        .map_err(|e| io_err("create superblock.new", e))?;
    fresh
        .write_at(0, &copy2)
        .map_err(|e| io_err("write superblock.new", e))?;
    fresh.sync().map_err(|e| io_err("sync superblock.new", e))?;
    drop(fresh);

    meta_dir
        .rename(SUPERBLOCK_NEW_NAME, SUPERBLOCK_NAME)
        .map_err(|e| io_err("rename superblock", e))?;
    meta_dir.sync().map_err(|e| io_err("sync meta dir", e))?;
    batches_dir
        .sync()
        .map_err(|e| io_err("sync batches dir", e))?;
    snap_dir.sync().map_err(|e| io_err("sync snap dir", e))?;
    replica_dir
        .sync()
        .map_err(|e| io_err("sync replica dir", e))?;
    part_dir
        .sync()
        .map_err(|e| io_err("sync partition dir", e))?;
    root.sync().map_err(|e| io_err("sync root dir", e))?;

    if meta_dir
        .exists(SUPERBLOCK_MARK_NAME)
        .map_err(|e| io_err("check unsynced mark", e))?
    {
        let _ = meta_dir.remove(SUPERBLOCK_MARK_NAME);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_formatted_partition(
    root_path: &Path,
    cluster_id: u64,
    node: u16,
    partition: u32,
    total_partitions_opt: Option<u32>,
    routing_seed_opt: Option<RoutingSeed>,
    fleet_members: Vec<CliFleetMember>,
    store_kind: u8,
    area: &[u8],
) -> Result<(), (i32, String)> {
    let io_err = |what: &str, e: std::io::Error| (EXIT_REFUSED, format!("{what}: {e}"));
    let root =
        StdDir::open(root_path, StdOptions::default()).map_err(|e| io_err("open --dir", e))?;
    let _lock = root
        .lock("lock")
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                (
                    EXIT_REFUSED,
                    format!(
                        "refusing to format {}: directory is locked by a running process ({e})",
                        root_path.display()
                    ),
                )
            } else {
                io_err("lock --dir", e)
            }
        })?
        .ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!(
                    "refusing to format {}: directory does not support exclusive locking",
                    root_path.display()
                ),
            )
        })?;

    // Re-check under the exclusive directory lock before writing anything.
    check_unformatted_on_disk(root_path, partition)?;

    let (existing, g0, g1) = inspect_cli_fleet_pair(&*root)?;
    let next_block = match existing {
        Some(mut cur) => {
            if cur.cluster_id != cluster_id {
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "refusing to format {}: fleet block belongs to cluster {}, not {cluster_id}",
                        root_path.display(),
                        cur.cluster_id
                    ),
                ));
            }
            if cur.node_id != node {
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "refusing to format {}: fleet block belongs to node {}, not {node}",
                        root_path.display(),
                        cur.node_id
                    ),
                ));
            }
            if let Some(given_seed) = routing_seed_opt {
                if !cur.routing_seed.is_none() && cur.routing_seed != given_seed {
                    return Err((
                        EXIT_REFUSED,
                        format!(
                            "refusing to format {}: fleet block routing seed (fingerprint {:016x}) \
                             disagrees with --routing-seed (fingerprint {:016x})",
                            root_path.display(),
                            cur.routing_seed.fingerprint(),
                            given_seed.fingerprint()
                        ),
                    ));
                }
                cur.routing_seed = given_seed;
            }
            if let Some(total) = total_partitions_opt
                && total < cur.partitions
            {
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "refusing to format {}: fleet block already declares {} partitions \
                         (cannot shrink to {total})",
                        root_path.display(),
                        cur.partitions
                    ),
                ));
            }
            let target_total = total_partitions_opt
                .unwrap_or_else(|| cur.partitions.max(partition.saturating_add(1)));
            if partition >= target_total {
                return Err((
                    EXIT_USAGE,
                    format!(
                        "--partition {partition} is out of range for --partitions {target_total}"
                    ),
                ));
            }
            if total_partitions_opt.is_none() && partition > cur.partitions {
                return Err((
                    EXIT_USAGE,
                    format!(
                        "cannot format partition {partition} after {} partitions without --partitions",
                        cur.partitions
                    ),
                ));
            }
            while cur.formation.len() < target_total as usize {
                cur.formation.push(fleet_members.clone());
            }
            cur.partitions = target_total;
            cur.formation[partition as usize] = fleet_members;
            cur.generation = g0.unwrap_or(0).max(g1.unwrap_or(0)).saturating_add(1);
            cur
        }
        None => {
            if let Some(total) = total_partitions_opt
                && partition >= total
            {
                return Err((
                    EXIT_USAGE,
                    format!("--partition {partition} is out of range for --partitions {total}"),
                ));
            }
            let target_total = total_partitions_opt.unwrap_or(partition.saturating_add(1));
            CliFleetBlock {
                generation: 1,
                cluster_id,
                node_id: node,
                partitions: target_total,
                routing_seed: routing_seed_opt.unwrap_or(RoutingSeed::NONE),
                partition_rule: PartitionRule::WholeKey,
                formatted_at_ms: cli_now_wall_ms(),
                formation: vec![fleet_members; target_total as usize],
            }
        }
    };
    persist_cli_fleet_pair(&*root, &next_block, g0, g1)?;
    write_partition_superblock_in_locked_root(&root, cluster_id, partition, store_kind, area)
}

fn write_formatted_fleet_node(
    root_path: &Path,
    block: &CliFleetBlock,
    store_kind: u8,
    local_areas: &[(u32, Vec<u8>)],
) -> Result<(), (i32, String)> {
    let io_err = |what: &str, e: std::io::Error| (EXIT_REFUSED, format!("{what}: {e}"));
    let root =
        StdDir::open(root_path, StdOptions::default()).map_err(|e| io_err("open --dir", e))?;
    let _lock = root
        .lock("lock")
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                (
                    EXIT_REFUSED,
                    format!(
                        "refusing to format {}: directory is locked by a running process ({e})",
                        root_path.display()
                    ),
                )
            } else {
                io_err("lock --dir", e)
            }
        })?
        .ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!(
                    "refusing to format {}: directory does not support exclusive locking",
                    root_path.display()
                ),
            )
        })?;
    for name in [FLEET_BLOCK_NAME, FLEET_BLOCK_TWIN_NAME] {
        if root
            .exists(name)
            .map_err(|e| io_err("check fleet block", e))?
        {
            return Err((
                EXIT_REFUSED,
                format!(
                    "refusing to format {}: directory already has {name}",
                    root_path.display()
                ),
            ));
        }
    }
    for p in 0..block.partitions {
        check_unformatted_on_disk(root_path, p)?;
    }
    persist_cli_fleet_pair(&*root, block, None, None)?;
    for (p, area) in local_areas {
        write_partition_superblock_in_locked_root(&root, block.cluster_id, *p, store_kind, area)?;
    }
    Ok(())
}

fn check_format_peers_before_disk(
    client: &HttpClient,
    peers: &[String],
    cluster_id: u64,
    partitions_to_check: &[u32],
    confirm_unreachable: bool,
    err: &mut dyn Write,
) -> Result<Vec<(String, String)>, (i32, String)> {
    let mut formed_peers: Vec<String> = Vec::new();
    let mut unreachable_peers: Vec<(String, String)> = Vec::new();
    let peer_count = u32::try_from(peers.len().max(1)).unwrap_or(u32::MAX);
    let per_peer_budget = (client.timeout / peer_count)
        .max(Duration::from_secs(2))
        .min(client.timeout);
    for peer_addr in peers {
        let peer_deadline = Instant::now() + per_peer_budget;
        for &partition in partitions_to_check {
            let path = format!("/admin/members/{partition}");
            match client.request(peer_addr, "GET", &path, None, peer_deadline) {
                Ok(reply) if matches!(reply.status, 401 | 403) => {
                    return Err((
                        EXIT_CREDENTIAL,
                        format!(
                            "{peer_addr} GET {path} returned HTTP {}: {}",
                            reply.status,
                            extract_error_detail(&reply.body)
                        ),
                    ));
                }
                Ok(reply) if reply.status == 200 => match parse_json(&reply.body) {
                    Ok(snap) => {
                        let peer_cluster = snap.u64_field("cluster");
                        let state = snap.str_field("state");
                        let role = snap.str_field("role").unwrap_or("unknown");
                        match (peer_cluster, state) {
                            (Some(pc), Some(st))
                                if pc == cluster_id
                                    && (st == "active" || st == "retired" || role == "member") =>
                            {
                                let peer_node = snap
                                    .u16_field("node")
                                    .map_or_else(|| "?".to_string(), |n| n.to_string());
                                let epoch = snap.u32_field("epoch").unwrap_or(0);
                                formed_peers.push(format!(
                                    "{peer_addr} (partition={partition}, node={peer_node}, state={st}, role={role}, epoch={epoch})"
                                ));
                                break;
                            }
                            (Some(_), Some("empty" | "active" | "retired")) => {}
                            _ => {
                                unreachable_peers.push((
                                    peer_addr.clone(),
                                    format!(
                                        "unexpected membership payload (cluster={peer_cluster:?}, \
                                         state={state:?})"
                                    ),
                                ));
                                break;
                            }
                        }
                    }
                    Err(why) => {
                        unreachable_peers
                            .push((peer_addr.clone(), format!("malformed response: {why}")));
                        break;
                    }
                },
                Ok(reply) if reply.status == 404 => {
                    let expected_detail = format!("no membership state for partition {partition}");
                    let is_missing_partition = parse_json(&reply.body).is_ok_and(|json| {
                        json.str_field("error") == Some("notfound")
                            && json.str_field("detail") == Some(expected_detail.as_str())
                    });
                    if !is_missing_partition {
                        unreachable_peers.push((
                            peer_addr.clone(),
                            format!(
                                "HTTP 404 (not admin membership notfound): {}",
                                extract_error_detail(&reply.body)
                            ),
                        ));
                        break;
                    }
                }
                Ok(reply) => {
                    unreachable_peers.push((
                        peer_addr.clone(),
                        format!(
                            "HTTP {}: {}",
                            reply.status,
                            extract_error_detail(&reply.body)
                        ),
                    ));
                    break;
                }
                Err(why) => {
                    unreachable_peers.push((peer_addr.clone(), why));
                    break;
                }
            }
        }
    }

    if !formed_peers.is_empty() {
        let label = match partitions_to_check {
            [single] => format!("partition {single}"),
            _ => "fleet".to_string(),
        };
        return Err((
            EXIT_REFUSED,
            format!(
                "refusing to format {label} for cluster {cluster_id}: active formed \
                 group already exists on peer(s): {}",
                formed_peers.join(", ")
            ),
        ));
    }

    if !unreachable_peers.is_empty() {
        for (addr, why) in &unreachable_peers {
            let _ = writeln!(err, "warning: unreachable peer {addr}: {why}");
        }
        if !confirm_unreachable {
            let names: Vec<&str> = unreachable_peers.iter().map(|(a, _)| a.as_str()).collect();
            return Err((
                EXIT_REFUSED,
                format!(
                    "refusing to format while peer(s) are unreachable: {}; pass \
                     --confirm-unreachable after verifying no formed group exists",
                    names.join(", ")
                ),
            ));
        }
    }
    Ok(unreachable_peers)
}

fn cmd_format(
    client: &HttpClient,
    parsed: &OpsArgs,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let dir = parsed
        .dir
        .as_deref()
        .ok_or_else(|| (EXIT_USAGE, "format requires --dir <path>".to_string()))?;
    let cluster_id = parsed
        .cluster_id
        .ok_or_else(|| (EXIT_USAGE, "format requires --cluster-id <u64>".to_string()))?;
    if cluster_id == 0 {
        return Err((EXIT_USAGE, "--cluster-id must be non-zero".to_string()));
    }
    if parsed.partition_opt.is_none() && parsed.partitions_opt.is_none() {
        return Err((
            EXIT_USAGE,
            "format requires --partition <u32> (or --partitions <u32> for whole-node fleet format)"
                .to_string(),
        ));
    }
    let node = parsed
        .node_opt
        .ok_or_else(|| (EXIT_USAGE, "format requires --node <u16>".to_string()))?;
    if parsed.members.is_empty() {
        return Err((
            EXIT_USAGE,
            "format requires --members <spec> (e.g. '0,peer=127.0.0.1:7000,admin=127.0.0.1:8000;1,peer=127.0.0.1:7001,admin=127.0.0.1:8001;2,peer=127.0.0.1:7002,admin=127.0.0.1:8002', or pass --peer-admin <addr>)"
                .to_string(),
        ));
    }

    // Collect explicit `--peer-admin` listeners and any non-self `admin`
    // addresses listed in `--members`, deduplicated preserving operator order.
    let mut peers = Vec::new();
    for p in &parsed.peer_admins {
        if !peers.iter().any(|existing| existing == p) {
            peers.push(p.clone());
        }
    }
    for m in &parsed.members {
        if m.node != node
            && let Some(admin_addr) = m.addr("admin")
            && !peers.iter().any(|existing| existing == admin_addr)
        {
            peers.push(admin_addr.to_string());
        }
    }

    if parsed.members.iter().any(|m| m.node != node) && peers.is_empty() && !parsed.no_peer_check {
        return Err((
            EXIT_REFUSED,
            "refusing to format multi-member group without checking peers: give --peer-admin <addr> (or admin=<addr> in --members), or pass --no-peer-check for offline initial bootstrap".to_string(),
        ));
    }

    if let Some(partition) = parsed.partition_opt {
        let area =
            encode_formation_group_area(node, &parsed.members).map_err(|e| (EXIT_USAGE, e))?;
        let fleet_members: Vec<CliFleetMember> = parsed
            .members
            .iter()
            .map(CliFleetMember::from_member_entry)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| (EXIT_USAGE, e))?;
        if let Some(total) = parsed.partitions_opt
            && partition >= total
        {
            return Err((
                EXIT_USAGE,
                format!("--partition {partition} is out of range for --partitions {total}"),
            ));
        }

        let unreachable_peers = check_format_peers_before_disk(
            client,
            &peers,
            cluster_id,
            &[partition],
            parsed.confirm_unreachable,
            err,
        )?;

        // Refuse before creating/touching files if storage already holds state.
        check_unformatted_on_disk(dir, partition)?;

        write_formatted_partition(
            dir,
            cluster_id,
            node,
            partition,
            parsed.partitions_opt,
            parsed.routing_seed,
            fleet_members,
            parsed.store_kind,
            &area,
        )?;

        if parsed.json {
            let mut obj = BTreeMap::new();
            obj.insert("formatted".to_string(), JsonVal::Bool(true));
            obj.insert("dir".to_string(), JsonVal::Str(dir.display().to_string()));
            obj.insert("cluster_id".to_string(), JsonVal::Num(cluster_id));
            obj.insert("partition".to_string(), JsonVal::Num(u64::from(partition)));
            obj.insert("node".to_string(), JsonVal::Num(u64::from(node)));
            obj.insert(
                "members".to_string(),
                JsonVal::Arr(
                    parsed
                        .members
                        .iter()
                        .map(MemberEntry::to_json_val)
                        .collect(),
                ),
            );
            obj.insert(
                "unreachable_peers".to_string(),
                JsonVal::Arr(
                    unreachable_peers
                        .iter()
                        .map(|(a, _)| JsonVal::Str(a.clone()))
                        .collect(),
                ),
            );
            let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
        } else {
            let _ = writeln!(
                out,
                "formatted {}: cluster={cluster_id} partition={partition} node={node} \
                 survives={} members=[{}]",
                dir.display(),
                survives(parsed.members.len()),
                format_members_summary(&parsed.members)
            );
        }
        return Ok(());
    }

    // Whole-node / empty-node ring format (`--partitions <P> [--replicas <R>]` without `--partition`).
    let total_partitions = parsed.partitions_opt.expect("checked above");
    let mut by_id = BTreeMap::new();
    let mut member_ids = Vec::with_capacity(parsed.members.len());
    for m in &parsed.members {
        let fm = CliFleetMember::from_member_entry(m).map_err(|e| (EXIT_USAGE, e))?;
        if by_id.insert(fm.node_id, fm).is_some() {
            return Err((
                EXIT_USAGE,
                format!("duplicate member node {} in --members", m.node),
            ));
        }
        member_ids.push(m.node);
    }
    let replicas = match parsed.replicas_opt {
        Some(r) => {
            if r > member_ids.len() {
                return Err((
                    EXIT_USAGE,
                    format!(
                        "--replicas {r} exceeds number of --members ({})",
                        member_ids.len()
                    ),
                ));
            }
            r
        }
        None => {
            let n = member_ids.len();
            if n >= 3 {
                3
            } else if n == 1 {
                1
            } else {
                return Err((
                    EXIT_USAGE,
                    format!(
                        "whole-node format requires at least 3 --members (or 1, or explicit odd --replicas; got {n})"
                    ),
                ));
            }
        }
    };
    let ring_lists = placement_ring(&member_ids, total_partitions, replicas)
        .map_err(|e| (EXIT_USAGE, format!("ring placement failed: {e}")))?;
    let mut formation = Vec::with_capacity(ring_lists.len());
    let mut local_areas = Vec::new();
    for (idx, list) in ring_lists.into_iter().enumerate() {
        let p = idx as u32;
        let part_fms: Vec<CliFleetMember> = list
            .iter()
            .map(|id| by_id.get(id).cloned().expect("ring member exists"))
            .collect();
        if part_fms.iter().any(|fm| fm.node_id == node) {
            let entries: Vec<MemberEntry> = part_fms
                .iter()
                .map(CliFleetMember::to_member_entry)
                .collect();
            let area = encode_formation_group_area(node, &entries).map_err(|e| (EXIT_USAGE, e))?;
            local_areas.push((p, area));
        }
        formation.push(part_fms);
    }

    let check_parts: Vec<u32> = (0..total_partitions.min(64)).collect();
    let unreachable_peers = check_format_peers_before_disk(
        client,
        &peers,
        cluster_id,
        &check_parts,
        parsed.confirm_unreachable,
        err,
    )?;

    if dir.join(FLEET_BLOCK_NAME).exists() || dir.join(FLEET_BLOCK_TWIN_NAME).exists() {
        return Err((
            EXIT_REFUSED,
            format!(
                "refusing to format {}: directory already has a fleet block",
                dir.display()
            ),
        ));
    }
    for p in 0..total_partitions {
        check_unformatted_on_disk(dir, p)?;
    }

    let block = CliFleetBlock {
        generation: 1,
        cluster_id,
        node_id: node,
        partitions: total_partitions,
        routing_seed: parsed.routing_seed.unwrap_or(RoutingSeed::NONE),
        partition_rule: PartitionRule::WholeKey,
        formatted_at_ms: cli_now_wall_ms(),
        formation,
    };
    write_formatted_fleet_node(dir, &block, parsed.store_kind, &local_areas)?;

    let local_partitions: Vec<u32> = local_areas.iter().map(|(p, _)| *p).collect();
    if parsed.json {
        let mut obj = BTreeMap::new();
        obj.insert("formatted".to_string(), JsonVal::Bool(true));
        obj.insert("dir".to_string(), JsonVal::Str(dir.display().to_string()));
        obj.insert("cluster_id".to_string(), JsonVal::Num(cluster_id));
        obj.insert(
            "partitions".to_string(),
            JsonVal::Num(u64::from(total_partitions)),
        );
        obj.insert("replicas".to_string(), JsonVal::Num(replicas as u64));
        obj.insert("node".to_string(), JsonVal::Num(u64::from(node)));
        obj.insert(
            "held_partitions".to_string(),
            JsonVal::Arr(
                local_partitions
                    .iter()
                    .map(|&p| JsonVal::Num(u64::from(p)))
                    .collect(),
            ),
        );
        obj.insert(
            "unreachable_peers".to_string(),
            JsonVal::Arr(
                unreachable_peers
                    .iter()
                    .map(|(a, _)| JsonVal::Str(a.clone()))
                    .collect(),
            ),
        );
        let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
    } else {
        let _ = writeln!(
            out,
            "formatted {}: cluster={cluster_id} partitions={total_partitions} replicas={replicas} \
             node={node} held_partitions={local_partitions:?}",
            dir.display()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 2: `zr-ctl drain <node>`
// ---------------------------------------------------------------------------

fn wait_leader_changed(
    client: &HttpClient,
    seed_addr: &str,
    partition: u32,
    avoid_node: u16,
    deadline: Instant,
) -> Result<u16, (i32, String)> {
    loop {
        match resolve_primary(client, seed_addr, partition, deadline) {
            Ok((_, snap))
                if snap.str_field("state") == Some("active")
                    && let Some(leader) = snap.u16_field("leader")
                    && leader != avoid_node =>
            {
                return Ok(leader);
            }
            Err(err) if is_deadline_timeout(&err, deadline) => {
                return Err((
                    EXIT_CONNECT,
                    format!(
                        "timed out waiting for partition {partition} leadership to leave node \
                         {avoid_node}"
                    ),
                ));
            }
            _ => {}
        }
        sleep_bounded(Duration::from_millis(20), deadline);
        if Instant::now() >= deadline {
            return Err((
                EXIT_CONNECT,
                format!(
                    "timed out waiting for partition {partition} leadership to leave node \
                     {avoid_node}"
                ),
            ));
        }
    }
}

fn cmd_drain(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let drain_node = parse_node_pos(&parsed.positionals, 0, "node")?;

    let mut cluster_id = 0u64;
    let mut base_marks = Marks::new();
    let mut admin_hints: BTreeMap<u16, String> = BTreeMap::new();
    let mut part_ids: BTreeSet<u32> = BTreeSet::new();
    let mut part_seeds: BTreeMap<u32, String> = BTreeMap::new();

    if let Ok(report) = fetch_placement(client, addr, deadline) {
        cluster_id = report.cluster_id;
        admin_hints = report.admin_map();
        if let Ok((_, marks, _)) = report.build_lists_and_marks() {
            base_marks = marks;
        }
        for p in 0..report.partitions {
            part_ids.insert(p);
        }
        for e in &report.entries {
            if let Some(a) = e
                .leader
                .and_then(|l| admin_hints.get(&l))
                .or_else(|| e.members.iter().find_map(|m| m.admin_addr.as_ref()))
            {
                part_seeds.insert(e.partition, a.clone());
            }
        }
    }

    if let Some(p_count) = parsed.partitions_opt {
        for p in 0..p_count {
            part_ids.insert(p);
        }
    }
    if part_ids.is_empty() {
        let info = client.get_node(addr, deadline)?;
        if let Some(c) = info.cluster {
            cluster_id = c;
        }
        if info.partitions.is_empty() {
            part_ids.insert(0);
        } else {
            for p in &info.partitions {
                part_ids.insert(p.partition);
            }
        }
    }

    let max_part = part_ids.iter().copied().max().unwrap_or(0);
    if max_part >= MAX_PARTITIONS || max_part >= MAX_CLI_PARTITIONS {
        return Err((
            EXIT_REFUSED,
            format!("partition id {max_part} exceeds maximum supported partition count"),
        ));
    }
    let total_parts = (max_part + 1) as usize;
    let mut member_lists: Vec<Vec<NodeId>> = vec![Vec::new(); total_parts];
    let mut current_primaries: Vec<Option<u16>> = vec![None; total_parts];
    let mut primary_addrs: BTreeMap<u32, String> = BTreeMap::new();

    for p in &part_ids {
        let seed = part_seeds.get(p).map(String::as_str).unwrap_or(addr);
        let (p_addr, snap) = resolve_primary(client, seed, *p, deadline)?;
        if cluster_id == 0
            && let Some(c) = snap.u64_field("cluster")
        {
            cluster_id = c;
        }
        if snap.str_field("state") == Some("active")
            && let Some(rec) = snap.get("record")
        {
            let members = parse_members_from_record(rec)?;
            for m in &members {
                if let Some(a) = m.addr("admin") {
                    admin_hints.entry(m.node).or_insert_with(|| a.to_string());
                }
            }
            member_lists[*p as usize] = members.iter().map(|m| m.node).collect();
            current_primaries[*p as usize] = snap.u16_field("leader");
            primary_addrs.insert(*p, p_addr);
        }
    }

    let lists = Lists::new(member_lists)
        .map_err(|e| (EXIT_REFUSED, format!("invalid partition member lists: {e}")))?;
    let plan = zr_core::placement::plan_drain_transfers(
        cluster_id,
        &lists,
        &base_marks,
        drain_node,
        &current_primaries,
    )
    .map_err(|e| (EXIT_REFUSED, e.to_string()))?;

    let mut transferred: Vec<(u32, u16, u16)> = Vec::with_capacity(plan.len());
    for (p, target) in &plan {
        let start_addr = primary_addrs
            .get(p)
            .or_else(|| admin_hints.get(&drain_node))
            .map(String::as_str)
            .unwrap_or(addr);
        let (used_addr, _) =
            post_transfer_following_leader(client, start_addr, *p, *target, deadline)?;
        let poll_addr = admin_hints
            .get(target)
            .map(String::as_str)
            .unwrap_or(used_addr.as_str());
        let new_leader = wait_leader_changed(client, poll_addr, *p, drain_node, deadline)?;
        let new_primary_addr = admin_hints
            .get(&new_leader)
            .cloned()
            .unwrap_or_else(|| poll_addr.to_string());
        primary_addrs.insert(*p, new_primary_addr);
        transferred.push((*p, *target, new_leader));
        if !parsed.json {
            let _ = writeln!(
                out,
                "drain node {drain_node}: partition {p} transferred to node {new_leader} (target \
                 {target})"
            );
        }
    }

    // Re-verify across all partitions that `drain_node` leads 0 partitions.
    let mut remaining = 0usize;
    for p in &part_ids {
        let seed = primary_addrs
            .get(p)
            .or_else(|| part_seeds.get(p))
            .map(String::as_str)
            .unwrap_or(addr);
        let (_, snap) = resolve_primary(client, seed, *p, deadline)?;
        if snap.str_field("state") == Some("active") && snap.u16_field("leader") == Some(drain_node)
        {
            remaining += 1;
        }
    }
    if remaining > 0 {
        return Err((
            EXIT_REFUSED,
            format!("drain incomplete: node {drain_node} still leads {remaining} partition(s)"),
        ));
    }

    if parsed.json {
        let items: Vec<JsonVal> = transferred
            .iter()
            .map(|&(p, target, new_leader)| {
                let mut m = BTreeMap::new();
                m.insert("partition".to_string(), JsonVal::Num(u64::from(p)));
                m.insert("from".to_string(), JsonVal::Num(u64::from(drain_node)));
                m.insert("target".to_string(), JsonVal::Num(u64::from(target)));
                m.insert(
                    "new_leader".to_string(),
                    JsonVal::Num(u64::from(new_leader)),
                );
                JsonVal::Obj(m)
            })
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert("node".to_string(), JsonVal::Num(u64::from(drain_node)));
        obj.insert("transferred".to_string(), JsonVal::Arr(items));
        obj.insert("remaining_led".to_string(), JsonVal::Num(0));
        let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
    } else {
        let _ = writeln!(
            out,
            "drain node {drain_node}: complete ({} partition(s) transferred, 0 led)",
            transferred.len()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 3: `zr-ctl placement`
// ---------------------------------------------------------------------------

fn cmd_placement(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    if !parsed.node_addrs.is_empty() {
        return Err((
            EXIT_USAGE,
            "placement --node expects a numeric node id, not <node>=<admin>".to_string(),
        ));
    }
    let addr = require_addr(parsed)?;
    let report = fetch_placement(client, addr, deadline)?;
    let filter_p = parsed.partition_opt;
    let filter_node = parsed.node_opt;
    let entries: Vec<&PlacementEntry> = report
        .entries
        .iter()
        .filter(|e| {
            filter_p.is_none_or(|p| e.partition == p)
                && filter_node.is_none_or(|node| {
                    e.leader == Some(node) || e.members.iter().any(|m| m.node == node)
                })
        })
        .collect();
    let nodes: Vec<&PlacementNode> = report
        .nodes
        .iter()
        .filter(|n| filter_node.is_none_or(|node| n.node == node))
        .collect();

    if parsed.json {
        if filter_p.is_none() && filter_node.is_none() {
            let _ = writeln!(out, "{}", report.raw.to_json());
            return Ok(());
        }
        let mut filtered = report.raw.clone();
        if let JsonVal::Obj(ref mut map) = filtered {
            if let Some(JsonVal::Arr(arr)) = map.get_mut("entries") {
                arr.retain(|item| {
                    let p_ok = filter_p.is_none_or(|p| item.u32_field("partition") == Some(p));
                    let n_ok = filter_node.is_none_or(|node| {
                        let primary = item
                            .u16_field("primary")
                            .or_else(|| item.u16_field("leader"))
                            .filter(|&n| n != NO_NODE);
                        primary == Some(node)
                            || item
                                .get("members")
                                .and_then(JsonVal::as_arr)
                                .is_some_and(|ms| {
                                    ms.iter().any(|m| match m {
                                        JsonVal::Num(n) => u16::try_from(*n).ok() == Some(node),
                                        JsonVal::Obj(_) => m.u16_field("node") == Some(node),
                                        _ => false,
                                    })
                                })
                    });
                    p_ok && n_ok
                });
            }
            if let Some(node) = filter_node
                && let Some(JsonVal::Arr(arr)) = map.get_mut("nodes")
            {
                arr.retain(|item| match item {
                    JsonVal::Num(n) => u16::try_from(*n).ok() == Some(node),
                    JsonVal::Obj(_) => item.u16_field("node") == Some(node),
                    _ => false,
                });
            }
        }
        let _ = writeln!(out, "{}", filtered.to_json());
        return Ok(());
    }

    let mut header = format!(
        "cluster_id: {}  partitions: {}  nodes: {}",
        report.cluster_id,
        report.partitions,
        nodes.len()
    );
    if let Some(ver) = report.table_version {
        let _ = write!(header, "  table_version: {ver}");
    }
    let _ = writeln!(out, "{header}");
    let _ = writeln!(out, "PARTITION  EPOCH  VIEW  LEADER  MEMBERS");

    let mut rep_counts: BTreeMap<u16, u32> = BTreeMap::new();
    let mut pri_counts: BTreeMap<u16, u32> = BTreeMap::new();
    for n in &nodes {
        rep_counts.entry(n.node).or_insert(0);
        pri_counts.entry(n.node).or_insert(0);
    }

    for e in &entries {
        for m in &e.members {
            if filter_node.is_none_or(|node| m.node == node) {
                *rep_counts.entry(m.node).or_insert(0) += 1;
            }
        }
        if let Some(l) = e.leader
            && filter_node.is_none_or(|node| l == node)
        {
            *pri_counts.entry(l).or_insert(0) += 1;
        }
        let view_s = e.view.map_or_else(|| "-".to_string(), |v| v.to_string());
        let leader_s = e
            .leader
            .map_or_else(|| "-".to_string(), |l| format!("n{l}"));
        let mut ms = String::new();
        for (i, m) in e.members.iter().enumerate() {
            if i > 0 {
                ms.push(',');
            }
            let _ = write!(ms, "n{}", m.node);
            if m.stint != 0 {
                let _ = write!(ms, ":{}", m.stint);
            }
        }
        let src_s = e
            .source
            .as_deref()
            .map_or_else(String::new, |s| format!("  ({s})"));
        let _ = writeln!(
            out,
            "{:<9}  {:<5}  {:<4}  {:<6}  [{}]{src_s}",
            e.partition, e.epoch, view_s, leader_s, ms
        );
    }

    if !rep_counts.is_empty() {
        let node_map: BTreeMap<u16, &PlacementNode> =
            nodes.iter().copied().map(|n| (n.node, n)).collect();
        let _ = writeln!(
            out,
            "NODE  REPLICAS  PRIMARIES  DRAINING  CAUGHT_UP  UNHEARD"
        );
        for (&node, &reps) in &rep_counts {
            let pris = pri_counts.get(&node).copied().unwrap_or(0);
            let (draining, caught_up, unheard) = match node_map.get(&node) {
                Some(n) => {
                    let u = if n.unheard.is_empty() {
                        "-".to_string()
                    } else {
                        n.unheard
                            .iter()
                            .map(|id| format!("n{id}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    (n.draining, n.caught_up, u)
                }
                None => (false, true, "-".to_string()),
            };
            let _ = writeln!(
                out,
                "n{:<3}  {:<8}  {:<9}  {:<8}  {:<9}  {unheard}",
                node, reps, pris, draining, caught_up
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 4: `zr-ctl move <partition> <from> <to>`
// ---------------------------------------------------------------------------

struct MoveParams {
    seed_addr: String,
    partition: u32,
    from: u16,
    to: u16,
    from_stint: Option<u64>,
    to_admin: Option<String>,
    from_admin: Option<String>,
    peer: Option<String>,
    client_addr: Option<String>,
    admin_addr: Option<String>,
    hold_ns: u64,
    max_moves: usize,
    views: Vec<String>,
    keep: bool,
    keep_learner: bool,
    yes: bool,
    cancel: bool,
    stop_after: Option<MoveStopAfter>,
    json: bool,
}

struct MoveSummary {
    partition: u32,
    from: u16,
    to: u16,
    from_stint: u64,
    to_stint: Option<u64>,
    steps_run: Vec<String>,
    stopped_after: Option<String>,
    final_epoch: Option<u32>,
    forget_pending: bool,
}

fn parse_pending_change(pending: &JsonVal) -> Option<ObservedPendingChange> {
    let ch = pending.get("change")?;
    let handed_out = pending.bool_field("handed_out").unwrap_or(false);
    let change = match ch.str_field("kind")? {
        "add" => {
            let m = ch.get("member")?;
            Change::Add {
                node: m.u16_field("node")?,
                stint: m.u64_field("stint")?,
            }
        }
        "remove" => Change::Remove {
            node: ch.u16_field("node")?,
            stint: ch.u64_field("stint")?,
        },
        "replace" => {
            let new_m = ch.get("new")?;
            Change::Replace {
                from: (ch.u16_field("old_node")?, ch.u64_field("old_stint")?),
                to: (new_m.u16_field("node")?, new_m.u64_field("stint")?),
            }
        }
        _ => return None,
    };
    Some(ObservedPendingChange { change, handed_out })
}

fn parse_open_entry_proposed(open_entry: &JsonVal) -> Option<Vec<(NodeId, u64)>> {
    let proposed_arr = open_entry.get("proposed")?.as_arr()?;
    let mut proposed = Vec::with_capacity(proposed_arr.len());
    for item in proposed_arr {
        proposed.push((item.u16_field("node")?, item.u64_field("stint")?));
    }
    Some(proposed)
}

fn parse_observed_members(rec: &JsonVal) -> Option<Vec<ObservedMemberEntry>> {
    let arr = rec.get("members")?.as_arr()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let node = item.u16_field("node")?;
        let stint = item.u64_field("stint")?;
        let addresses = item
            .get("addresses")
            .map(parse_addresses_val)
            .unwrap_or_default()
            .into_iter()
            .map(|a| ObservedMemberAddr {
                use_kind: a.use_kind,
                address: a.address,
            })
            .collect();
        out.push(ObservedMemberEntry {
            node,
            stint,
            addresses,
        });
    }
    Some(out)
}

fn parse_learner_move_json(val: &JsonVal) -> Option<ObservedLearnerMove> {
    if let Some(rep) = val.get("replace") {
        return Some(ObservedLearnerMove::Replace {
            node: rep.u16_field("node")?,
            stint: rep.u64_field("stint")?,
        });
    }
    if val.get("add").is_some()
        || matches!(val, JsonVal::Str(s) if s == "add")
        || val.str_field("kind") == Some("add")
    {
        return Some(ObservedLearnerMove::Add);
    }
    None
}

fn slot_snapshot_from_json(snap: &JsonVal) -> Option<ObservedSlotSnapshot> {
    match snap.str_field("state")? {
        "empty" => Some(ObservedSlotSnapshot::Empty),
        "retired" => Some(ObservedSlotSnapshot::Retired {
            stint: snap.u64_field("stint"),
            forgotten: snap.bool_field("forgotten") == Some(true),
        }),
        "active" => {
            let role = snap.str_field("role");
            let skipped_views = snap
                .get("skipped_views")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| match item {
                            JsonVal::Str(v) => Some(v.clone()),
                            _ => None,
                        })
                        .collect()
                });
            Some(ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
                partition: snap.u32_field("partition"),
                cluster: snap.u64_field("cluster"),
                node: snap.u16_field("node"),
                is_member: role == Some("member"),
                is_learner: role == Some("learner"),
                is_primary_consensus: snap.str_field("consensus_role") == Some("primary"),
                stint: snap.u64_field("stint"),
                leader: snap.u16_field("leader"),
                leader_admin: snap.str_field("leader_admin").map(str::to_string),
                epoch: snap.u32_field("epoch"),
                durable_epoch: snap.u32_field("durable_epoch"),
                view: snap.u64_field("view"),
                durable_log_view: snap.u64_field("durable_log_view"),
                settling: snap.bool_field("settling"),
                commit: snap.u64_field("commit").unwrap_or(0),
                held: snap.u64_field("held").unwrap_or(0),
                wait_reason: snap.str_field("wait_reason").map(str::to_string),
                learner_move: snap.get("learner_move").and_then(parse_learner_move_json),
                views_live: snap.bool_field("views_live"),
                sinks_live: snap.bool_field("sinks_live"),
                skipped_views,
                record: snap.get("record").and_then(parse_observed_members),
                pending: snap.get("pending").and_then(parse_pending_change),
                open_entry_proposed: snap.get("open_entry").and_then(parse_open_entry_proposed),
            })))
        }
        _ => None,
    }
}

fn parse_learner_from_snap(snap: &JsonVal) -> Option<Learner> {
    slot_snapshot_from_json(snap)
        .as_ref()
        .and_then(ObservedSlotSnapshot::as_active)
        .and_then(ObservedActiveSlot::learner)
}

fn learner_views_and_sinks_live(
    lsnap: &JsonVal,
    params: &MoveParams,
    rebuilt: &BTreeSet<String>,
) -> Result<bool, String> {
    let parsed = slot_snapshot_from_json(lsnap);
    let default_slot = ObservedActiveSlot::default();
    let slot = parsed
        .as_ref()
        .and_then(ObservedSlotSnapshot::as_active)
        .unwrap_or(&default_slot);
    move_state::learner_views_and_sinks_live(
        slot,
        params.partition,
        params.to,
        params.yes,
        &params.views,
        rebuilt,
    )
}

fn stop_reason_text(stop: &Stop, partition: u32, from: u16, to: u16) -> String {
    match stop {
        Stop::FromNotMember => {
            format!("move stopped: node {from} is no longer a member of partition {partition}")
        }
        Stop::ToMember => {
            format!("move stopped: target node {to} is already a member of partition {partition}")
        }
        Stop::SingleMember => format!(
            "move refused: partition {partition} has only 1 member; use `zr-ctl add` then \
             `zr-ctl remove` instead"
        ),
        Stop::Cut => format!(
            "move refused: replacing node {from} with node {to} on partition {partition} would \
             disconnect the sharing graph; pass --yes to override"
        ),
        Stop::OtherChange(c) => format!(
            "move stopped: another membership change is registered on partition {partition}: {c:?}"
        ),
        Stop::OtherLearner(l) => format!(
            "move stopped: target node {to} already holds a learner (stint={}, record={:?}) for \
             another move on partition {partition}; finish it, cancel it, or run `zr-ctl remove`",
            l.stint(),
            l.record()
        ),
        Stop::Committed => format!(
            "cannot cancel move on partition {partition}: change is already handed out or committed"
        ),
        Stop::ChangeDropRefused => format!(
            "cannot cancel move on partition {partition}: primary refused to drop registered change"
        ),
        Stop::TimedOut => format!("move on partition {partition} ({from} -> {to}) timed out"),
        other => format!("move stopped on partition {partition}: {other:?}"),
    }
}

fn choose_transfer_target(
    cluster_id: u64,
    partition: u32,
    from: u16,
    members: &[MemberEntry],
    placement: Option<&PlacementReport>,
) -> Option<u16> {
    let member_ids: Vec<NodeId> = members.iter().map(|m| m.node).collect();
    let built = placement.and_then(|report| report.build_lists_and_marks().ok());
    let lists_and_marks = built.as_ref().map(|(lists, marks, _)| (lists, marks));
    move_state::choose_transfer_target(cluster_id, partition, from, &member_ids, lists_and_marks)
}

fn drop_learner_body(partition: u32, to_stint: u64, from: u16, from_stint: u64) -> String {
    if to_stint > 0 {
        format!(
            "{{\"partition\":{partition},\"stint\":{to_stint},\
             \"expected_move\":{{\"replace\":{{\"node\":{from},\"stint\":{from_stint}}}}}}}"
        )
    } else {
        format!(
            "{{\"partition\":{partition},\
             \"expected_move\":{{\"replace\":{{\"node\":{from},\"stint\":{from_stint}}}}}}}"
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn durable_members_for_epoch(
    client: &HttpClient,
    partition: u32,
    expected_cluster: Option<u64>,
    required_epoch: u32,
    members: &[MemberEntry],
    admin_map: &BTreeMap<u16, String>,
    to_node: u16,
    to_admin: Option<&str>,
    psnap: &JsonVal,
    deadline: Instant,
) -> Vec<u16> {
    let mut member_snaps = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut observed_members = Vec::with_capacity(members.len());
    let psnap_obs = slot_snapshot_from_json(psnap);
    for m in members {
        observed_members.push(ObservedMemberEntry {
            node: m.node,
            stint: m.stint,
            addresses: Vec::new(),
        });
        if !seen.insert(m.node) {
            continue;
        }
        let m_admin = m
            .addr("admin")
            .or_else(|| admin_map.get(&m.node).map(String::as_str))
            .or(if m.node == to_node { to_admin } else { None });
        if let Some(ma) = m_admin {
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(msnap) = client.get_members(ma, partition, deadline)
                && let Some(obs) = slot_snapshot_from_json(&msnap)
            {
                member_snaps.insert(m.node, obs);
            }
        } else if let Some(obs) = psnap_obs.as_ref() {
            member_snaps.insert(m.node, obs.clone());
        }
    }
    move_state::durable_members_for_epoch(
        partition,
        expected_cluster,
        required_epoch,
        &observed_members,
        &member_snaps,
        None,
    )
}

fn execute_move(
    client: &HttpClient,
    params: &MoveParams,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<MoveSummary, (i32, String)> {
    if params.from == params.to {
        return Err((
            EXIT_USAGE,
            format!(
                "source node {} and target node {} must differ",
                params.from, params.to
            ),
        ));
    }

    let placement = fetch_placement(client, &params.seed_addr, deadline).ok();
    let admin_map = placement
        .as_ref()
        .map(PlacementReport::admin_map)
        .unwrap_or_default();

    // Inspect current partition state first to discover stints and addresses.
    let (mut primary_addr, init_snap) =
        resolve_primary(client, &params.seed_addr, params.partition, deadline)?;
    let init_rec = init_snap.get("record").ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!(
                "partition {} is not active on {primary_addr}",
                params.partition
            ),
        )
    })?;
    let init_members = parse_members_from_record(init_rec)?;
    let cluster_id = init_snap
        .u64_field("cluster")
        .or_else(|| placement.as_ref().map(|p| p.cluster_id))
        .unwrap_or(0);

    let to_admin = params
        .to_admin
        .clone()
        .or_else(|| {
            init_members
                .iter()
                .find(|m| m.node == params.to)
                .and_then(|m| m.addr("admin").map(str::to_string))
        })
        .or_else(|| admin_map.get(&params.to).cloned());
    let mut from_admin = params
        .from_admin
        .clone()
        .or_else(|| {
            init_members
                .iter()
                .find(|m| m.node == params.from)
                .and_then(|m| m.addr("admin").map(str::to_string))
        })
        .or_else(|| admin_map.get(&params.from).cloned());

    // Resolve `from_stint` from explicit flag, active record, or existing learner.
    let from_stint = if let Some(s) = params.from_stint {
        s
    } else if let Some(m) = init_members.iter().find(|m| m.node == params.from) {
        m.stint
    } else if let Some(ta) = to_admin.as_deref()
        && let Ok(lsnap) = client.get_members(ta, params.partition, deadline)
        && let Some(learner) = parse_learner_from_snap(&lsnap)
        && let Some((rec_node, rec_stint)) = learner.record()
        && rec_node == params.from
    {
        rec_stint
    } else {
        0
    };

    // If `to` is not yet committed as a member, we must have `to_admin` and
    // verify its node number and cluster id before doing anything on it.
    let to_already_member = init_members.iter().any(|m| m.node == params.to);
    if !to_already_member {
        let Some(ta) = to_admin.as_deref() else {
            return Err((
                EXIT_USAGE,
                format!(
                    "move to node {} requires --at <target-admin-addr> (not found in placement)",
                    params.to
                ),
            ));
        };
        let to_info = client.get_node(ta, deadline)?;
        verify_node_number(ta, &to_info, params.to).map_err(|e| (EXIT_REFUSED, e))?;
        if let Some(tc) = to_info.cluster
            && cluster_id != 0
            && tc != cluster_id
        {
            return Err((
                EXIT_REFUSED,
                format!(
                    "target node {} at {ta} belongs to cluster {tc}, expected cluster {cluster_id}",
                    params.to
                ),
            ));
        }
    }

    let cuts_graph = placement
        .as_ref()
        .and_then(|rep| rep.build_lists_and_marks().ok())
        .is_some_and(|(lists, _, _)| {
            move_state::move_cuts_sharing_graph(&lists, params.partition, params.from, params.to)
        });

    let mut move_step = MoveStep::new(params.partition, params.from, from_stint, params.to)
        .with_keep(params.keep)
        .with_keep_learner(params.keep_learner)
        .with_yes(params.yes);

    let mut target_addrs: Vec<MemberAddr> = placement
        .as_ref()
        .map(|rep| rep.member_addrs_for(params.to))
        .unwrap_or_default();
    let mut rebuilt_views: BTreeSet<String> = BTreeSet::new();
    let mut steps_run: Vec<String> = Vec::new();
    let mut forget_pending = false;

    struct ObservedMove {
        psnap: JsonVal,
        members: Vec<MemberEntry>,
        lsnap: Option<JsonVal>,
        state: MemberState,
    }

    let read_state = |cur_primary: &mut String,
                      cur_from_admin: &mut Option<String>,
                      rebuilt: &BTreeSet<String>|
     -> Result<ObservedMove, (i32, String)> {
        let (mut p_addr, mut psnap) =
            resolve_primary(client, cur_primary, params.partition, deadline)?;
        let mut lsnap_out = None;
        if let Some(ta) = to_admin.as_deref() {
            match client.get_members_if_present(ta, params.partition, deadline) {
                Ok(Some(lsnap)) => {
                    lsnap_out = Some(lsnap);
                }
                Ok(None) => {
                    // 404 (not held on target yet / already dropped) leaves `ms.learner == None`.
                }
                Err(err) if is_deadline_timeout(&err, deadline) => return Err(err),
                Err((EXIT_CREDENTIAL, msg)) => return Err((EXIT_CREDENTIAL, msg)),
                Err((EXIT_CONNECT, msg)) => {
                    let already_in = psnap
                        .get("record")
                        .and_then(|r| parse_members_from_record(r).ok())
                        .is_some_and(|m| m.iter().any(|e| e.node == params.to));
                    if !already_in {
                        return Err((EXIT_CONNECT, msg));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        let primary_obs = slot_snapshot_from_json(&psnap);
        let target_obs = lsnap_out.as_ref().and_then(slot_snapshot_from_json);
        let fallback_empty = ObservedSlotSnapshot::Empty;
        let p_obs = primary_obs.as_ref().unwrap_or(&fallback_empty);
        let combine_params = CombineMoveParams {
            partition: params.partition,
            expected_cluster: Some(cluster_id).filter(|&c| c != 0),
            from: params.from,
            from_stint,
            to: params.to,
            cuts_graph,
            cancel: params.cancel,
            yes: params.yes,
            requested_views: &params.views,
            rebuilt_views: rebuilt,
        };
        let empty_snaps = BTreeMap::new();
        let prelim = move_state::combine_move_snapshots(
            &combine_params,
            p_obs,
            target_obs.as_ref(),
            &empty_snaps,
            None,
        );
        if let Some(ref pre) = prelim
            && pre.promoted_target
            && let Some(ta) = to_admin.as_deref()
            && let Some(lsnap) = lsnap_out.as_ref()
        {
            p_addr = pre
                .primary_leader_admin
                .clone()
                .unwrap_or_else(|| ta.to_string());
            psnap = lsnap.clone();
        }
        *cur_primary = p_addr;
        let rec = psnap.get("record").ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!(
                    "partition {} is not active on {}",
                    params.partition, cur_primary
                ),
            )
        })?;
        let members = parse_members_from_record(rec)?;
        if cur_from_admin.is_none()
            && let Some(a) = members
                .iter()
                .find(|m| m.node == params.from)
                .and_then(|m| m.addr("admin"))
        {
            *cur_from_admin = Some(a.to_string());
        }
        let pre = prelim.ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!(
                    "partition {} is not active on {}",
                    params.partition, cur_primary
                ),
            )
        })?;
        let eff_snap_opt = if pre.promoted_target {
            target_obs.as_ref()
        } else {
            primary_obs.as_ref()
        };
        let eff_obs = eff_snap_opt.and_then(ObservedSlotSnapshot::as_active);
        let eff_node = eff_obs.and_then(|a| a.node);
        let need_view_durable = (params.cancel || pre.state.change.is_some())
            && !pre.state.leader_settling
            && pre.state.learner.is_some()
            && pre.state.members.contains(&(params.from, from_stint))
            && eff_obs.is_some_and(|a| a.epoch.is_some() && a.view.is_some());

        let mut member_snaps = BTreeMap::new();
        let mut from_obs = None;
        if need_view_durable {
            let mut seen = BTreeSet::new();
            for m in &members {
                if !seen.insert(m.node) || eff_node == Some(m.node) {
                    continue;
                }
                let m_admin = m
                    .addr("admin")
                    .or_else(|| admin_map.get(&m.node).map(String::as_str));
                if let Some(ma) = m_admin {
                    if Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(msnap) = client.get_members(ma, params.partition, deadline)
                        && let Some(obs) = slot_snapshot_from_json(&msnap)
                    {
                        member_snaps.insert(m.node, obs);
                    }
                }
            }
        } else if pre.committed {
            let mut seen = BTreeSet::new();
            for m in &members {
                if !seen.insert(m.node) {
                    continue;
                }
                let m_admin = m
                    .addr("admin")
                    .or_else(|| admin_map.get(&m.node).map(String::as_str))
                    .or(if m.node == params.to {
                        to_admin.as_deref()
                    } else {
                        None
                    });
                if let Some(ma) = m_admin {
                    if Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(msnap) = client.get_members(ma, params.partition, deadline)
                        && let Some(obs) = slot_snapshot_from_json(&msnap)
                    {
                        member_snaps.insert(m.node, obs);
                    }
                } else if let Some(obs) = eff_snap_opt {
                    member_snaps.insert(m.node, obs.clone());
                }
            }
            if let Some(fa) = cur_from_admin.as_deref()
                && let Ok(fsnap) = client.get_members(fa, params.partition, deadline)
            {
                from_obs = slot_snapshot_from_json(&fsnap);
            }
        }
        let combined = if need_view_durable || pre.committed {
            move_state::combine_move_snapshots(
                &combine_params,
                p_obs,
                target_obs.as_ref(),
                &member_snaps,
                from_obs.as_ref(),
            )
            .unwrap_or(pre)
        } else {
            pre
        };
        Ok(ObservedMove {
            psnap,
            members,
            lsnap: lsnap_out,
            state: combined.state,
        })
    };

    let move_timed_out = || {
        (
            EXIT_CONNECT,
            stop_reason_text(&Stop::TimedOut, params.partition, params.from, params.to),
        )
    };

    // Handle `--cancel` mode using `MoveStep::cancel`.
    if params.cancel {
        let mut drop_refused = false;
        loop {
            let obs = match read_state(&mut primary_addr, &mut from_admin, &rebuilt_views) {
                Ok(obs) => obs,
                Err(err) if is_deadline_timeout(&err, deadline) => return Err(move_timed_out()),
                Err(err) => return Err(err),
            };
            let state = obs.state;
            if let Some(l) = state.learner
                && l.record() == Some((params.from, from_stint))
                && move_step.to_stint().is_none()
            {
                move_step = move_step.with_to_stint(l.stint());
            }
            match move_step.cancel(&state, drop_refused) {
                Step::DropChange => {
                    let ts = move_step.to_stint().unwrap_or(0);
                    let expected = format!(
                        "{{\"kind\":\"replace\",\"old_node\":{},\"old_stint\":{from_stint},\"new_node\":{},\"new_stint\":{ts}}}",
                        params.from, params.to
                    );
                    match drop_change_on_primary(
                        client,
                        &primary_addr,
                        params.partition,
                        &expected,
                        deadline,
                    ) {
                        Ok(_) => {
                            steps_run.push("drop-change".to_string());
                        }
                        Err(err) if err.1.contains("outcome unknown") => return Err(err),
                        Err(err)
                            if is_deadline_timeout(&err, deadline)
                                || (err.0 == EXIT_CONNECT && err.1.contains("timed out")) =>
                        {
                            return Err(move_timed_out());
                        }
                        Err(err @ (EXIT_CONNECT | EXIT_CREDENTIAL, _)) => return Err(err),
                        Err(_) => {
                            drop_refused = true;
                        }
                    }
                }
                Step::DropLearner => {
                    let Some(ta) = to_admin.as_deref() else {
                        return Err((
                            EXIT_USAGE,
                            "cancel requires --at <target-admin-addr> to drop learner".to_string(),
                        ));
                    };
                    let ts = move_step
                        .to_stint()
                        .or_else(|| state.learner.map(|l| l.stint()))
                        .unwrap_or(0);
                    let body = drop_learner_body(params.partition, ts, params.from, from_stint);
                    let res = match post_admin_cmd(
                        client,
                        ta,
                        "/admin/members/drop-partition",
                        &body,
                        deadline,
                    ) {
                        Ok(res) => res,
                        Err(err) if is_deadline_timeout(&err, deadline) => {
                            return Err(move_timed_out());
                        }
                        Err(err) => return Err(err),
                    };
                    if res.str_field("status") != Some("done") {
                        let reason = res.str_field("reason").unwrap_or("refused");
                        let detail = res.str_field("detail").unwrap_or("drop-partition refused");
                        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
                    }
                    steps_run.push("drop-learner".to_string());
                }
                Step::Done => {
                    return Ok(MoveSummary {
                        partition: params.partition,
                        from: params.from,
                        to: params.to,
                        from_stint,
                        to_stint: move_step.to_stint(),
                        steps_run,
                        stopped_after: None,
                        final_epoch: None,
                        forget_pending: false,
                    });
                }
                Step::Wait(Wait::Leader) | Step::Wait(Wait::OtherChange(_)) => {
                    sleep_bounded(Duration::from_millis(30), deadline);
                    if Instant::now() >= deadline {
                        return Err(move_timed_out());
                    }
                }
                Step::Stop(stop) => {
                    return Err((
                        EXIT_REFUSED,
                        stop_reason_text(&stop, params.partition, params.from, params.to),
                    ));
                }
                other => {
                    return Err((EXIT_REFUSED, format!("unexpected cancel step {other:?}")));
                }
            }
        }
    }

    // Normal 7-step resumable execution loop.
    let mut last_timeout_msg: Option<String> = None;
    loop {
        let ObservedMove {
            psnap,
            members,
            lsnap: lsnap_opt,
            state,
        } = match read_state(&mut primary_addr, &mut from_admin, &rebuilt_views) {
            Ok(obs) => obs,
            Err(err) if is_deadline_timeout(&err, deadline) => {
                // Never drop a learner without a fresh state read; keep the
                // learner and report the move timeout.
                return Err(match last_timeout_msg {
                    Some(msg) => (EXIT_CONNECT, msg),
                    None => move_timed_out(),
                });
            }
            Err(err) => return Err(err),
        };
        last_timeout_msg = None;
        if let Some(l) = state.learner
            && l.record() == Some((params.from, from_stint))
            && move_step.to_stint().is_none()
        {
            move_step = move_step.with_to_stint(l.stint());
        }
        if target_addrs.is_empty()
            && let Some(lsnap) = lsnap_opt.as_ref()
            && let Some(addrs) = lsnap.get("addresses")
        {
            target_addrs = parse_addresses_val(addrs);
        }

        let next_step = move_step.next(&state);
        if let Some(stop_after) = params.stop_after
            && let Some(next_rank) = step_rank(&next_step)
            && next_rank > stop_after.rank()
        {
            return Ok(MoveSummary {
                partition: params.partition,
                from: params.from,
                to: params.to,
                from_stint,
                to_stint: move_step.to_stint(),
                steps_run,
                stopped_after: Some(stop_after.name().to_string()),
                final_epoch: psnap.u32_field("epoch"),
                forget_pending: false,
            });
        }
        match next_step {
            Step::Done => {
                return Ok(MoveSummary {
                    partition: params.partition,
                    from: params.from,
                    to: params.to,
                    from_stint,
                    to_stint: move_step.to_stint(),
                    steps_run,
                    stopped_after: None,
                    final_epoch: psnap.u32_field("epoch"),
                    forget_pending,
                });
            }
            Step::Stop(stop) => {
                return Err((
                    EXIT_REFUSED,
                    stop_reason_text(&stop, params.partition, params.from, params.to),
                ));
            }
            Step::Join => {
                let Some(ta) = to_admin.as_deref() else {
                    return Err((
                        EXIT_USAGE,
                        format!(
                            "move requires --at <target-admin-addr> for node {}",
                            params.to
                        ),
                    ));
                };
                // Enforce `--max-moves` concurrent learners per target node.
                let to_info =
                    map_deadline(client.get_node(ta, deadline), deadline, move_timed_out)?;
                verify_node_number(ta, &to_info, params.to).map_err(|e| (EXIT_REFUSED, e))?;
                let active_learners = to_info
                    .partitions
                    .iter()
                    .filter(|p| p.role == "learner" && p.partition != params.partition)
                    .count();
                match check_learner_join(
                    state.learner.as_ref(),
                    Some((params.from, from_stint)),
                    active_learners,
                    params.max_moves,
                ) {
                    JoinAnswer::Overloaded => {
                        return Err((
                            EXIT_REFUSED,
                            format!(
                                "target node {} already holds {active_learners} learner(s) (limit \
                                 --max-moves={}); wait for an active move to finish or raise \
                                 --max-moves",
                                params.to, params.max_moves
                            ),
                        ));
                    }
                    JoinAnswer::Refused(other) => {
                        return Err((
                            EXIT_REFUSED,
                            stop_reason_text(
                                &Stop::OtherLearner(other),
                                params.partition,
                                params.from,
                                params.to,
                            ),
                        ));
                    }
                    JoinAnswer::Has(existing_stint) => {
                        move_step = move_step.with_to_stint(existing_stint);
                    }
                    JoinAnswer::Join => {
                        let rec = psnap.get("record").ok_or_else(|| {
                            (
                                EXIT_REFUSED,
                                "missing partition record for join".to_string(),
                            )
                        })?;
                        let join_body = format!(
                            "{{\"partition\":{},\"record\":{},\"replace\":{{\"node\":{},\"stint\":{from_stint}}}}}",
                            params.partition,
                            rec.to_json(),
                            params.from
                        );
                        let join_res = map_deadline(
                            post_admin_cmd(client, ta, "/admin/members/join", &join_body, deadline),
                            deadline,
                            move_timed_out,
                        )?;
                        if join_res.str_field("status") != Some("done") {
                            let reason = join_res.str_field("reason").unwrap_or("refused");
                            let detail = join_res.str_field("detail").unwrap_or("join refused");
                            if reason == "already_member"
                                && let Ok(tsnap) =
                                    client.get_members(ta, params.partition, deadline)
                                && tsnap.u32_field("epoch").unwrap_or(0)
                                    > psnap.u32_field("epoch").unwrap_or(0)
                            {
                                sleep_bounded(Duration::from_millis(25), deadline);
                                continue;
                            }
                            return Err((
                                EXIT_REFUSED,
                                format!("join on {ta} refused ({reason}): {detail}"),
                            ));
                        }
                        let join_out = join_res.get("outcome").ok_or_else(|| {
                            (EXIT_REFUSED, "missing outcome in join reply".to_string())
                        })?;
                        let new_stint = join_out.u64_field("stint").ok_or_else(|| {
                            (EXIT_REFUSED, "missing stint in join reply".to_string())
                        })?;
                        if let Some(addrs) = join_out.get("addresses") {
                            target_addrs = parse_addresses_val(addrs);
                        }
                        move_step = move_step.with_to_stint(new_stint);
                        steps_run.push("join".to_string());
                        if !params.json {
                            let _ = writeln!(
                                out,
                                "move partition {}: step 1/7 join complete (node {} stint={new_stint})",
                                params.partition, params.to
                            );
                        }
                        if params.stop_after == Some(MoveStopAfter::Join) {
                            return Ok(MoveSummary {
                                partition: params.partition,
                                from: params.from,
                                to: params.to,
                                from_stint,
                                to_stint: Some(new_stint),
                                steps_run,
                                stopped_after: Some(MoveStopAfter::Join.name().to_string()),
                                final_epoch: psnap.u32_field("epoch"),
                                forget_pending: false,
                            });
                        }
                    }
                    _ => {}
                }
            }
            Step::CatchUp => {
                let timeout_msg = format!(
                    "timed out waiting for learner node {} on partition {} to catch up",
                    params.to, params.partition
                );
                if Instant::now() >= deadline {
                    return Err((EXIT_CONNECT, timeout_msg));
                }
                sleep_bounded(Duration::from_millis(25), deadline);
                let mut caught_up_now = false;
                if let Some(ta) = to_admin.as_deref() {
                    match client.get_members(ta, params.partition, deadline) {
                        Ok(lsnap)
                            if slot_snapshot_from_json(&lsnap)
                                .as_ref()
                                .and_then(ObservedSlotSnapshot::as_active)
                                .zip(
                                    slot_snapshot_from_json(&psnap)
                                        .as_ref()
                                        .and_then(ObservedSlotSnapshot::as_active),
                                )
                                .is_some_and(|(l, p)| move_state::learner_is_caught_up(l, p)) =>
                        {
                            caught_up_now = true;
                        }
                        Err(err) if is_deadline_timeout(&err, deadline) => {
                            return Err((EXIT_CONNECT, timeout_msg));
                        }
                        _ => {}
                    }
                }
                if caught_up_now {
                    steps_run.push("catch-up".to_string());
                    if !params.json {
                        let _ = writeln!(
                            out,
                            "move partition {}: step 2/7 catch-up complete (node {})",
                            params.partition, params.to
                        );
                    }
                    if params.stop_after == Some(MoveStopAfter::CatchUp) {
                        return Ok(MoveSummary {
                            partition: params.partition,
                            from: params.from,
                            to: params.to,
                            from_stint,
                            to_stint: move_step.to_stint(),
                            steps_run,
                            stopped_after: Some(MoveStopAfter::CatchUp.name().to_string()),
                            final_epoch: psnap.u32_field("epoch"),
                            forget_pending: false,
                        });
                    }
                } else if Instant::now() >= deadline {
                    return Err((EXIT_CONNECT, timeout_msg));
                } else {
                    last_timeout_msg = Some(timeout_msg);
                }
            }
            Step::ViewsAndSinks => {
                let Some(ta) = to_admin.as_deref() else {
                    return Err((
                        EXIT_USAGE,
                        "views rebuild requires --at <target-admin-addr>".to_string(),
                    ));
                };
                let views_timeout_msg = format!(
                    "timed out waiting for views and sinks on learner node {} for partition {} to \
                     become live",
                    params.to, params.partition
                );
                let mut to_rebuild: Vec<String> = params
                    .views
                    .iter()
                    .filter(|v| !rebuilt_views.contains(v.as_str()))
                    .cloned()
                    .collect();
                if let Some(lsnap) = lsnap_opt.as_ref() {
                    if let Some(arr) = lsnap.get("skipped_views").and_then(JsonVal::as_arr) {
                        for item in arr {
                            if let JsonVal::Str(v) = item
                                && !to_rebuild.contains(v)
                            {
                                to_rebuild.push(v.clone());
                            }
                        }
                    }
                    if to_rebuild.is_empty()
                        && let Err(why) =
                            learner_views_and_sinks_live(lsnap, params, &rebuilt_views)
                    {
                        return Err((EXIT_REFUSED, why));
                    }
                }
                let mut views_now_live = false;
                if to_rebuild.is_empty() {
                    if Instant::now() >= deadline {
                        return Err((EXIT_CONNECT, views_timeout_msg));
                    }
                    sleep_bounded(Duration::from_millis(25), deadline);
                    match client.get_members(ta, params.partition, deadline) {
                        Ok(lsnap) => {
                            views_now_live = match learner_views_and_sinks_live(
                                &lsnap,
                                params,
                                &rebuilt_views,
                            ) {
                                Ok(live) => live,
                                Err(why) => return Err((EXIT_REFUSED, why)),
                            };
                        }
                        Err(err) if is_deadline_timeout(&err, deadline) => {
                            return Err((EXIT_CONNECT, views_timeout_msg));
                        }
                        Err(_) => {}
                    }
                    if !views_now_live {
                        if Instant::now() >= deadline {
                            return Err((EXIT_CONNECT, views_timeout_msg));
                        }
                        last_timeout_msg = Some(views_timeout_msg);
                    }
                } else {
                    for view_name in to_rebuild {
                        let mut body = format!("{{\"partition\":{},\"view\":", params.partition);
                        write_json_str(&mut body, &view_name);
                        body.push('}');
                        let res = map_deadline(
                            post_admin_cmd(client, ta, "/admin/views/rebuild", &body, deadline),
                            deadline,
                            || (EXIT_CONNECT, views_timeout_msg.clone()),
                        )?;
                        if res.str_field("status") != Some("done") {
                            let reason = res.str_field("reason").unwrap_or("refused");
                            let detail = res.str_field("detail").unwrap_or("view rebuild refused");
                            return Err((
                                EXIT_REFUSED,
                                format!(
                                    "view rebuild '{view_name}' on {ta} refused ({reason}): {detail}"
                                ),
                            ));
                        }
                        rebuilt_views.insert(view_name);
                    }
                    views_now_live = match client.get_members(ta, params.partition, deadline) {
                        Ok(ls) => match learner_views_and_sinks_live(&ls, params, &rebuilt_views) {
                            Ok(live) => live,
                            Err(why) => return Err((EXIT_REFUSED, why)),
                        },
                        Err(err) if is_deadline_timeout(&err, deadline) => {
                            return Err((EXIT_CONNECT, views_timeout_msg));
                        }
                        Err(_) => {
                            last_timeout_msg = Some(views_timeout_msg);
                            false
                        }
                    };
                }
                if views_now_live {
                    steps_run.push("views".to_string());
                    if !params.json {
                        let _ = writeln!(
                            out,
                            "move partition {}: step 3/7 views and sinks live on node {}",
                            params.partition, params.to
                        );
                    }
                    if params.stop_after == Some(MoveStopAfter::Views) {
                        return Ok(MoveSummary {
                            partition: params.partition,
                            from: params.from,
                            to: params.to,
                            from_stint,
                            to_stint: move_step.to_stint(),
                            steps_run,
                            stopped_after: Some(MoveStopAfter::Views.name().to_string()),
                            final_epoch: psnap.u32_field("epoch"),
                            forget_pending: false,
                        });
                    }
                }
            }
            Step::Transfer => {
                let target = choose_transfer_target(
                    cluster_id,
                    params.partition,
                    params.from,
                    &members,
                    placement.as_ref(),
                )
                .ok_or_else(|| {
                    (
                        EXIT_REFUSED,
                        format!(
                            "cannot transfer leadership off node {} on partition {}: no staying \
                             member",
                            params.from, params.partition
                        ),
                    )
                })?;
                let (used_addr, _) = map_deadline(
                    post_transfer_following_leader(
                        client,
                        &primary_addr,
                        params.partition,
                        target,
                        deadline,
                    ),
                    deadline,
                    move_timed_out,
                )?;
                let poll_addr = members
                    .iter()
                    .find(|m| m.node == target)
                    .and_then(|m| m.addr("admin"))
                    .unwrap_or(used_addr.as_str());
                let new_leader = wait_leader_changed(
                    client,
                    poll_addr,
                    params.partition,
                    params.from,
                    deadline,
                )?;
                primary_addr = members
                    .iter()
                    .find(|m| m.node == new_leader)
                    .and_then(|m| m.addr("admin"))
                    .unwrap_or(poll_addr)
                    .to_string();
                steps_run.push("transfer".to_string());
                if !params.json {
                    let _ = writeln!(
                        out,
                        "move partition {}: step 4/7 leadership transferred from node {} to node \
                         {new_leader}",
                        params.partition, params.from
                    );
                }
                if params.stop_after == Some(MoveStopAfter::Transfer) {
                    return Ok(MoveSummary {
                        partition: params.partition,
                        from: params.from,
                        to: params.to,
                        from_stint,
                        to_stint: move_step.to_stint(),
                        steps_run,
                        stopped_after: Some(MoveStopAfter::Transfer.name().to_string()),
                        final_epoch: psnap.u32_field("epoch"),
                        forget_pending: false,
                    });
                }
            }
            Step::Register => {
                // Re-read leader immediately before registering replace.
                let (fresh_primary, fresh_snap) = map_deadline(
                    resolve_primary(client, &primary_addr, params.partition, deadline),
                    deadline,
                    move_timed_out,
                )?;
                primary_addr = fresh_primary;
                if fresh_snap.u16_field("leader") == Some(params.from) {
                    continue;
                }
                let new_stint = move_step
                    .to_stint()
                    .or_else(|| state.learner.map(|l| l.stint()))
                    .ok_or_else(|| {
                        (
                            EXIT_REFUSED,
                            "cannot register replace: learner stint unknown".to_string(),
                        )
                    })?;
                // Pull target addresses if not cached from join (e.g. resumed run).
                if target_addrs.is_empty()
                    && params.peer.is_none()
                    && let Some(ta) = to_admin.as_deref()
                    && let Some(rec) = fresh_snap.get("record")
                {
                    let join_body = format!(
                        "{{\"partition\":{},\"record\":{},\"replace\":{{\"node\":{},\"stint\":{from_stint}}}}}",
                        params.partition,
                        rec.to_json(),
                        params.from
                    );
                    if let Ok(jres) =
                        post_admin_cmd(client, ta, "/admin/members/join", &join_body, deadline)
                        && let Some(addrs) = jres.get("outcome").and_then(|o| o.get("addresses"))
                    {
                        target_addrs = parse_addresses_val(addrs);
                    }
                }
                let merged_addrs = merge_addresses(
                    target_addrs.clone(),
                    params.peer.as_deref(),
                    params.client_addr.as_deref(),
                    params.admin_addr.as_deref(),
                    to_admin.as_deref(),
                );
                if !merged_addrs.iter().any(|a| a.use_kind == "peer") {
                    return Err((
                        EXIT_USAGE,
                        format!(
                            "target node {} reported no peer address; pass --peer <host:port>",
                            params.to
                        ),
                    ));
                }
                let new_member = MemberEntry {
                    node: params.to,
                    stint: new_stint,
                    addresses: merged_addrs,
                };
                let change_body = format!(
                    "{{\"partition\":{},\"kind\":\"replace\",\"hold_ns\":{},\"old_node\":{},\"old_stint\":{from_stint},\"new\":{}}}",
                    params.partition,
                    params.hold_ns,
                    params.from,
                    new_member.to_json_val().to_json()
                );
                match submit_change_following_leader(
                    client,
                    &primary_addr,
                    params.partition,
                    &change_body,
                    deadline,
                ) {
                    Ok((used_addr, _)) => {
                        primary_addr = used_addr;
                        steps_run.push("register".to_string());
                        if !params.json {
                            let _ = writeln!(
                                out,
                                "move partition {}: step 5/7 registered replace ({} -> {})",
                                params.partition, params.from, params.to
                            );
                        }
                        if params.stop_after == Some(MoveStopAfter::Register) {
                            return Ok(MoveSummary {
                                partition: params.partition,
                                from: params.from,
                                to: params.to,
                                from_stint,
                                to_stint: Some(new_stint),
                                steps_run,
                                stopped_after: Some(MoveStopAfter::Register.name().to_string()),
                                final_epoch: fresh_snap.u32_field("epoch"),
                                forget_pending: false,
                            });
                        }
                    }
                    Err((code, msg))
                        if msg.starts_with("another_in_progress:")
                            || msg.starts_with("entry_open:")
                            || msg.starts_with("handed_out:") =>
                    {
                        sleep_bounded(Duration::from_millis(30), deadline);
                        if Instant::now() >= deadline {
                            return Err((code, msg));
                        }
                    }
                    Err(err)
                        if is_deadline_timeout(&err, deadline)
                            && !err.1.contains("outcome unknown") =>
                    {
                        return Err(move_timed_out());
                    }
                    Err(e) => return Err(e),
                }
            }
            Step::Commit => {
                let timeout_msg = format!(
                    "timed out waiting for partition {} replace ({} -> {}) to commit durably on a \
                     majority",
                    params.partition, params.from, params.to
                );
                if Instant::now() >= deadline {
                    return Err((EXIT_CONNECT, timeout_msg));
                }
                sleep_bounded(Duration::from_millis(25), deadline);
                let mut committed_now = false;
                match read_state(&mut primary_addr, &mut from_admin, &rebuilt_views) {
                    Ok(ObservedMove {
                        psnap: ps2,
                        members: ms2,
                        state: st2,
                        ..
                    }) => {
                        let committed = !st2.members.contains(&(params.from, from_stint))
                            && st2.members.iter().any(|&(n, _)| n == params.to);
                        let durable_ok = st2
                            .members
                            .iter()
                            .filter(|m| st2.durable.contains(&m.0))
                            .count()
                            >= quorum(ms2.len());
                        if committed && durable_ok {
                            committed_now = true;
                            steps_run.push("commit".to_string());
                            if !params.json {
                                let _ = writeln!(
                                    out,
                                    "move partition {}: step 6/7 committed durably (epoch={})",
                                    params.partition,
                                    ps2.u32_field("epoch").unwrap_or(0)
                                );
                            }
                            if params.stop_after == Some(MoveStopAfter::Commit) {
                                return Ok(MoveSummary {
                                    partition: params.partition,
                                    from: params.from,
                                    to: params.to,
                                    from_stint,
                                    to_stint: move_step.to_stint(),
                                    steps_run,
                                    stopped_after: Some(MoveStopAfter::Commit.name().to_string()),
                                    final_epoch: ps2.u32_field("epoch"),
                                    forget_pending: false,
                                });
                            }
                        }
                    }
                    Err(err) if is_deadline_timeout(&err, deadline) => {
                        return Err((EXIT_CONNECT, timeout_msg));
                    }
                    Err(_) => {}
                }
                if !committed_now {
                    if Instant::now() >= deadline {
                        return Err((EXIT_CONNECT, timeout_msg));
                    }
                    last_timeout_msg = Some(timeout_msg);
                }
            }
            Step::Forget => {
                let Some(fa) = from_admin.as_deref() else {
                    forget_pending = true;
                    if !params.json {
                        let _ = writeln!(
                            out,
                            "move partition {}: source node {} admin address unknown; run \
                             `zr-ctl forget --all-safe` on node {}",
                            params.partition, params.from, params.from
                        );
                    }
                    return Ok(MoveSummary {
                        partition: params.partition,
                        from: params.from,
                        to: params.to,
                        from_stint,
                        to_stint: move_step.to_stint(),
                        steps_run,
                        stopped_after: None,
                        final_epoch: psnap.u32_field("epoch"),
                        forget_pending,
                    });
                };
                // Immediately re-verify durable epoch majority before sending forget.
                let committed_epoch = psnap.u32_field("epoch").unwrap_or(0);
                let need = quorum(members.len());
                let durable = durable_members_for_epoch(
                    client,
                    params.partition,
                    Some(cluster_id).filter(|&c| c != 0),
                    committed_epoch,
                    &members,
                    &admin_map,
                    params.to,
                    to_admin.as_deref(),
                    &psnap,
                    deadline,
                );
                let have = durable.len();
                if have < need {
                    let forget_refuse_msg = format!(
                        "refusing forget on partition {}: only {have}/{need} members report \
                         durable_epoch >= {committed_epoch}",
                        params.partition
                    );
                    sleep_bounded(Duration::from_millis(25), deadline);
                    if Instant::now() >= deadline {
                        return Err((EXIT_CONNECT, forget_refuse_msg));
                    }
                    last_timeout_msg = Some(forget_refuse_msg);
                    continue;
                }
                let body = format!("{{\"partition\":{}}}", params.partition);
                match post_admin_cmd_inner(client, fa, "/admin/members/forget", &body, deadline) {
                    Ok(res) if res.str_field("status") == Some("done") => {
                        steps_run.push("forget".to_string());
                        if !params.json {
                            let _ = writeln!(
                                out,
                                "move partition {}: step 7/7 forgot removed replica on node {}",
                                params.partition, params.from
                            );
                        }
                        if params.stop_after == Some(MoveStopAfter::Forget) {
                            return Ok(MoveSummary {
                                partition: params.partition,
                                from: params.from,
                                to: params.to,
                                from_stint,
                                to_stint: move_step.to_stint(),
                                steps_run,
                                stopped_after: Some(MoveStopAfter::Forget.name().to_string()),
                                final_epoch: psnap.u32_field("epoch"),
                                forget_pending: false,
                            });
                        }
                    }
                    Ok(res) => {
                        let reason = res.str_field("reason").unwrap_or("refused");
                        let detail = res.str_field("detail").unwrap_or("forget refused");
                        if reason == "busy" {
                            sleep_bounded(Duration::from_millis(25), deadline);
                            if Instant::now() < deadline {
                                continue;
                            }
                        }
                        return Err((
                            EXIT_REFUSED,
                            format!("forget on {fa} refused ({reason}): {detail}"),
                        ));
                    }
                    Err(PostCmdErr::PostTransport(_)) => {
                        // Source node is unreachable after replacement committed: leave
                        // cleanup to `zr-ctl forget --all-safe` once it returns.
                        forget_pending = true;
                        if !params.json {
                            let _ = writeln!(
                                out,
                                "move partition {}: source node {} unreachable for forget; run \
                                 `zr-ctl forget --all-safe` on node {} when it returns",
                                params.partition, params.from, params.from
                            );
                        }
                        return Ok(MoveSummary {
                            partition: params.partition,
                            from: params.from,
                            to: params.to,
                            from_stint,
                            to_stint: move_step.to_stint(),
                            steps_run,
                            stopped_after: None,
                            final_epoch: psnap.u32_field("epoch"),
                            forget_pending,
                        });
                    }
                    Err(PostCmdErr::Other(e)) => return Err(e),
                }
            }
            Step::Wait(Wait::OtherChange(_)) | Step::Wait(Wait::Leader) => {
                // Only call `MoveStep::give_up` on the fresh `state` just read
                // above; if the deadline expires during the sleep below without
                // a fresh re-read, keep the learner and report TimedOut.
                if Instant::now() >= deadline {
                    if move_step.give_up(&state) == Step::DropLearner
                        && let Some(ta) = to_admin.as_deref()
                    {
                        let ts = move_step
                            .to_stint()
                            .or_else(|| state.learner.map(|l| l.stint()))
                            .unwrap_or(0);
                        let body = drop_learner_body(params.partition, ts, params.from, from_stint);
                        let _ = post_admin_cmd(
                            client,
                            ta,
                            "/admin/members/drop-partition",
                            &body,
                            Instant::now() + Duration::from_secs(5),
                        );
                    }
                    return Err(move_timed_out());
                }
                sleep_bounded(Duration::from_millis(30), deadline);
                if Instant::now() >= deadline {
                    return Err(move_timed_out());
                }
            }
            Step::DropLearner => {
                if let Some(ta) = to_admin.as_deref() {
                    let ts = move_step
                        .to_stint()
                        .or_else(|| state.learner.map(|l| l.stint()))
                        .unwrap_or(0);
                    let body = drop_learner_body(params.partition, ts, params.from, from_stint);
                    let _ = map_deadline(
                        post_admin_cmd(
                            client,
                            ta,
                            "/admin/members/drop-partition",
                            &body,
                            deadline,
                        ),
                        deadline,
                        move_timed_out,
                    )?;
                }
                return Err((
                    EXIT_REFUSED,
                    stop_reason_text(
                        &Stop::FromNotMember,
                        params.partition,
                        params.from,
                        params.to,
                    ),
                ));
            }
            other => {
                return Err((EXIT_REFUSED, format!("unexpected move step {other:?}")));
            }
        }
    }
}

fn cmd_move(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let from = parse_node_pos(&parsed.positionals, 1, "from")?;
    let to = parse_node_pos(&parsed.positionals, 2, "to")?;

    let params = MoveParams {
        seed_addr: addr.to_string(),
        partition,
        from,
        to,
        from_stint: parsed.from_stint,
        to_admin: parsed.at.clone(),
        from_admin: parsed.from_admin.clone(),
        peer: parsed.peer.clone(),
        client_addr: parsed.client_addr.clone(),
        admin_addr: parsed.admin_addr.clone(),
        hold_ns: parsed.hold_ns,
        max_moves: parsed.max_moves,
        views: parsed.views.clone(),
        keep: parsed.keep,
        keep_learner: parsed.keep_learner,
        yes: parsed.yes,
        cancel: parsed.cancel,
        stop_after: parsed.stop_after,
        json: parsed.json,
    };

    let summary = execute_move(client, &params, deadline, out)?;
    if parsed.json {
        let mut obj = BTreeMap::new();
        obj.insert(
            "partition".to_string(),
            JsonVal::Num(u64::from(summary.partition)),
        );
        obj.insert("from".to_string(), JsonVal::Num(u64::from(summary.from)));
        obj.insert("to".to_string(), JsonVal::Num(u64::from(summary.to)));
        obj.insert("from_stint".to_string(), JsonVal::Num(summary.from_stint));
        obj.insert(
            "to_stint".to_string(),
            summary.to_stint.map_or(JsonVal::Null, JsonVal::Num),
        );
        obj.insert(
            "steps".to_string(),
            JsonVal::Arr(summary.steps_run.into_iter().map(JsonVal::Str).collect()),
        );
        obj.insert(
            "stopped_after".to_string(),
            summary.stopped_after.map_or(JsonVal::Null, JsonVal::Str),
        );
        obj.insert(
            "epoch".to_string(),
            summary
                .final_epoch
                .map_or(JsonVal::Null, |e| JsonVal::Num(u64::from(e))),
        );
        obj.insert(
            "forget_pending".to_string(),
            JsonVal::Bool(summary.forget_pending),
        );
        let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
    } else if let Some(stopped) = summary.stopped_after {
        let _ = writeln!(
            out,
            "move partition {} ({} -> {}): paused after {stopped}; re-run the same command to \
             resume",
            summary.partition, summary.from, summary.to
        );
    } else if parsed.cancel {
        let _ = writeln!(
            out,
            "move partition {} ({} -> {}): cancelled",
            summary.partition, summary.from, summary.to
        );
    } else if summary.steps_run.is_empty() {
        if summary.forget_pending {
            let _ = writeln!(
                out,
                "move partition {} ({} -> {}): already complete, forget pending \
                 (run `zr-ctl forget --all-safe` on node {})",
                summary.partition, summary.from, summary.to, summary.from
            );
        } else {
            let _ = writeln!(
                out,
                "move partition {} ({} -> {}): already complete",
                summary.partition, summary.from, summary.to
            );
        }
    } else if summary.forget_pending {
        let _ = writeln!(
            out,
            "move partition {} ({} -> {}): complete, forget pending (steps: {}; \
             run `zr-ctl forget --all-safe` on node {})",
            summary.partition,
            summary.from,
            summary.to,
            summary.steps_run.join(" -> "),
            summary.from
        );
    } else {
        let _ = writeln!(
            out,
            "move partition {} ({} -> {}): complete (steps: {})",
            summary.partition,
            summary.from,
            summary.to,
            summary.steps_run.join(" -> ")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 5: `zr-ctl rebalance (--plan | --apply)`
// ---------------------------------------------------------------------------

fn count_replicas_and_primaries(
    lists: &Lists,
    fleet: &[NodeId],
    leaders_override: Option<&[Option<NodeId>]>,
) -> (BTreeMap<u16, u32>, BTreeMap<u16, u32>) {
    let mut reps: BTreeMap<u16, u32> = fleet.iter().map(|&n| (n, 0)).collect();
    let mut pris: BTreeMap<u16, u32> = fleet.iter().map(|&n| (n, 0)).collect();
    for p in 0..lists.partitions() {
        for &n in lists.members(p) {
            *reps.entry(n).or_insert(0) += 1;
        }
        let leader = match leaders_override {
            Some(ov) => ov.get(p as usize).copied().flatten(),
            None => lists.leader(p),
        };
        if let Some(l) = leader {
            *pris.entry(l).or_insert(0) += 1;
        }
    }
    (reps, pris)
}

fn planned_transfers_after_moves(plan: &Plan) -> Vec<(u32, Option<u16>, u16)> {
    let mut transfers = Vec::new();
    for p in 0..plan.lists().partitions() {
        let cur = plan.lists().leader(p);
        if let Some(target) = plan.leaders().get(p)
            && cur != Some(target)
        {
            transfers.push((p, cur, target));
        }
    }
    transfers
}

fn plan_stop_text(stop: &PlanStop) -> String {
    match stop {
        PlanStop::Without { partition, node } => format!(
            "cannot move partition {partition} off node {node} without disconnecting the sharing \
             graph"
        ),
        PlanStop::Uneven { node, held } => format!(
            "node {node} remains at {held} replicas because further moves would disconnect the \
             sharing graph"
        ),
        PlanStop::NoNodes => "no eligible nodes available to place replicas".to_string(),
        other => format!("{other:?}"),
    }
}

fn cmd_rebalance(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    if parsed.plan == parsed.apply {
        return Err((
            EXIT_USAGE,
            "rebalance requires exactly one of --plan or --apply".to_string(),
        ));
    }
    let addr = require_addr(parsed)?;
    let report = fetch_placement(client, addr, deadline)?;
    let mut admin_map = report.admin_map();
    let (lists, marks, mut fleet) = report.build_lists_and_marks()?;
    for (node, node_admin) in &parsed.node_addrs {
        admin_map.insert(*node, node_admin.clone());
        if !fleet.contains(node) {
            fleet.push(*node);
        }
    }
    fleet.sort_unstable();
    fleet.dedup();

    let mut without = parsed.without.clone();
    without.sort_unstable();
    without.dedup();

    let plan = plan_rebalance(report.cluster_id, &lists, &fleet, &without, &marks)
        .map_err(|e| (EXIT_REFUSED, format!("rebalance planning refused: {e}")))?;

    let transfers = planned_transfers_after_moves(&plan);
    let (before_reps, before_pris) = count_replicas_and_primaries(&lists, &fleet, None);
    let (after_reps, after_pris) =
        count_replicas_and_primaries(plan.lists(), &fleet, Some(plan.leaders().leaders()));

    let eligible_nodes: Vec<u16> = fleet
        .iter()
        .copied()
        .filter(|n| !without.contains(n))
        .collect();
    let total_replicas: u32 = after_reps.values().copied().sum();
    let k = eligible_nodes.len() as u32;
    let even_replicas = total_replicas.checked_div(k).unwrap_or(0);
    let cap_replicas = even_replicas + 1;
    let even_primaries = report.partitions.checked_div(k).unwrap_or(0);
    let cap_primaries = plan.leaders().cap();

    if parsed.plan {
        if parsed.json {
            let moves_json: Vec<JsonVal> = plan
                .moves()
                .iter()
                .map(|m: &Move| {
                    let mut o = BTreeMap::new();
                    o.insert(
                        "partition".to_string(),
                        JsonVal::Num(u64::from(m.partition)),
                    );
                    o.insert("from".to_string(), JsonVal::Num(u64::from(m.from)));
                    o.insert("to".to_string(), JsonVal::Num(u64::from(m.to)));
                    JsonVal::Obj(o)
                })
                .collect();
            let transfers_json: Vec<JsonVal> = transfers
                .iter()
                .map(|&(p, from, to)| {
                    let mut o = BTreeMap::new();
                    o.insert("partition".to_string(), JsonVal::Num(u64::from(p)));
                    o.insert(
                        "from".to_string(),
                        from.map_or(JsonVal::Null, |n| JsonVal::Num(u64::from(n))),
                    );
                    o.insert("to".to_string(), JsonVal::Num(u64::from(to)));
                    JsonVal::Obj(o)
                })
                .collect();
            let nodes_json: Vec<JsonVal> = fleet
                .iter()
                .map(|&n| {
                    let mut o = BTreeMap::new();
                    o.insert("node".to_string(), JsonVal::Num(u64::from(n)));
                    o.insert(
                        "replicas_before".to_string(),
                        JsonVal::Num(u64::from(before_reps.get(&n).copied().unwrap_or(0))),
                    );
                    o.insert(
                        "replicas_after".to_string(),
                        JsonVal::Num(u64::from(after_reps.get(&n).copied().unwrap_or(0))),
                    );
                    o.insert(
                        "primaries_before".to_string(),
                        JsonVal::Num(u64::from(before_pris.get(&n).copied().unwrap_or(0))),
                    );
                    o.insert(
                        "primaries_after".to_string(),
                        JsonVal::Num(u64::from(after_pris.get(&n).copied().unwrap_or(0))),
                    );
                    JsonVal::Obj(o)
                })
                .collect();
            let mut obj = BTreeMap::new();
            obj.insert("mode".to_string(), JsonVal::Str("plan".to_string()));
            obj.insert("cluster_id".to_string(), JsonVal::Num(report.cluster_id));
            obj.insert(
                "partitions".to_string(),
                JsonVal::Num(u64::from(report.partitions)),
            );
            obj.insert("moves".to_string(), JsonVal::Arr(moves_json));
            obj.insert("transfers".to_string(), JsonVal::Arr(transfers_json));
            obj.insert("nodes".to_string(), JsonVal::Arr(nodes_json));
            obj.insert(
                "replica_cap".to_string(),
                JsonVal::Num(u64::from(cap_replicas)),
            );
            obj.insert(
                "primary_cap".to_string(),
                JsonVal::Num(u64::from(cap_primaries)),
            );
            obj.insert(
                "stop".to_string(),
                plan.stop()
                    .map_or(JsonVal::Null, |s| JsonVal::Str(plan_stop_text(s))),
            );
            let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
        } else {
            let _ = writeln!(
                out,
                "rebalance plan (cluster={}, partitions={}, moves={}, transfers={}, \
                 bounds: replicas<={cap_replicas} [even={even_replicas}], \
                 primaries<={cap_primaries} [even={even_primaries}])",
                report.cluster_id,
                report.partitions,
                plan.moves().len(),
                transfers.len()
            );
            for (idx, m) in plan.moves().iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  move {}: partition {} node {} -> node {}",
                    idx + 1,
                    m.partition,
                    m.from,
                    m.to
                );
            }
            for &(p, from, to) in &transfers {
                let from_s = from.map_or_else(|| "none".to_string(), |n| format!("node {n}"));
                let _ = writeln!(out, "  transfer: partition {p} {from_s} -> node {to}");
            }
            let _ = writeln!(
                out,
                "  NODE  REPLICAS(before->after)  PRIMARIES(before->after)"
            );
            for &n in &fleet {
                let _ = writeln!(
                    out,
                    "  n{:<3}  {} -> {:<17}  {} -> {}",
                    n,
                    before_reps.get(&n).copied().unwrap_or(0),
                    after_reps.get(&n).copied().unwrap_or(0),
                    before_pris.get(&n).copied().unwrap_or(0),
                    after_pris.get(&n).copied().unwrap_or(0),
                );
            }
            if let Some(stop) = plan.stop() {
                let _ = writeln!(out, "  note: {}", plan_stop_text(stop));
            }
        }
        return Ok(());
    }

    // `--apply`: execute planned moves strictly one at a time, then planned
    // primary transfers.
    let mut cur_members: Vec<Vec<u16>> = (0..lists.partitions())
        .map(|p| lists.members(p).to_vec())
        .collect();
    let mut executed_moves: Vec<Move> = Vec::with_capacity(plan.moves().len());
    let mut pending_forgets: Vec<(u32, u16)> = Vec::new();
    for (idx, mv) in plan.moves().iter().enumerate() {
        let to_admin = admin_map.get(&mv.to).cloned();
        let from_admin = admin_map.get(&mv.from).cloned();
        // Seed `execute_move` with a staying member (excluding `mv.from`) so
        // `rebalance --apply --without <down_node>` still reaches a healthy peer.
        let seed = cur_members
            .get(mv.partition as usize)
            .and_then(|ms| {
                ms.iter()
                    .copied()
                    .filter(|&n| n != mv.from)
                    .find_map(|n| admin_map.get(&n).cloned())
            })
            .unwrap_or_else(|| addr.to_string());
        let move_params = MoveParams {
            seed_addr: seed,
            partition: mv.partition,
            from: mv.from,
            to: mv.to,
            from_stint: None,
            to_admin,
            from_admin,
            peer: None,
            client_addr: None,
            admin_addr: None,
            hold_ns: parsed.hold_ns,
            max_moves: parsed.max_moves,
            views: Vec::new(),
            keep: parsed.keep,
            keep_learner: parsed.keep_learner,
            yes: parsed.yes,
            cancel: false,
            stop_after: None,
            json: parsed.json,
        };
        let summary = match execute_move(client, &move_params, deadline, out) {
            Ok(summary) => summary,
            Err((code, msg)) => {
                return Err((
                    code,
                    format!(
                        "rebalance --apply stopped at move {}/{} (partition {} {} -> {}): {msg}",
                        idx + 1,
                        plan.moves().len(),
                        mv.partition,
                        mv.from,
                        mv.to
                    ),
                ));
            }
        };
        if summary.forget_pending {
            pending_forgets.push((summary.partition, summary.from));
        }
        if let Some(ms) = cur_members.get_mut(mv.partition as usize) {
            for n in ms.iter_mut() {
                if *n == mv.from {
                    *n = mv.to;
                }
            }
        }
        executed_moves.push(*mv);
    }

    // Execute planned leadership transfers to match `plan.leaders()`.
    let mut executed_transfers: Vec<(u32, u16)> = Vec::new();
    for p in 0..plan.lists().partitions() {
        let Some(target) = plan.leaders().get(p) else {
            continue;
        };
        let seed = admin_map.get(&target).map(String::as_str).unwrap_or(addr);
        let (p_addr, snap) = resolve_primary(client, seed, p, deadline)?;
        let cur_leader = snap.u16_field("leader");
        if cur_leader == Some(target) {
            continue;
        }
        let (used_addr, _) = post_transfer_following_leader(client, &p_addr, p, target, deadline)?;
        if let Some(prev) = cur_leader {
            let poll = admin_map
                .get(&target)
                .map(String::as_str)
                .unwrap_or(used_addr.as_str());
            let _ = wait_leader_changed(client, poll, p, prev, deadline)?;
        }
        executed_transfers.push((p, target));
    }

    if parsed.json {
        let moves_json: Vec<JsonVal> = executed_moves
            .iter()
            .map(|m| {
                let mut o = BTreeMap::new();
                o.insert(
                    "partition".to_string(),
                    JsonVal::Num(u64::from(m.partition)),
                );
                o.insert("from".to_string(), JsonVal::Num(u64::from(m.from)));
                o.insert("to".to_string(), JsonVal::Num(u64::from(m.to)));
                JsonVal::Obj(o)
            })
            .collect();
        let transfers_json: Vec<JsonVal> = executed_transfers
            .iter()
            .map(|&(p, to)| {
                let mut o = BTreeMap::new();
                o.insert("partition".to_string(), JsonVal::Num(u64::from(p)));
                o.insert("to".to_string(), JsonVal::Num(u64::from(to)));
                JsonVal::Obj(o)
            })
            .collect();
        let forget_pending_json: Vec<JsonVal> = pending_forgets
            .iter()
            .map(|&(p, from)| {
                let mut o = BTreeMap::new();
                o.insert("partition".to_string(), JsonVal::Num(u64::from(p)));
                o.insert("node".to_string(), JsonVal::Num(u64::from(from)));
                JsonVal::Obj(o)
            })
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert("mode".to_string(), JsonVal::Str("apply".to_string()));
        obj.insert("moves_applied".to_string(), JsonVal::Arr(moves_json));
        obj.insert(
            "transfers_applied".to_string(),
            JsonVal::Arr(transfers_json),
        );
        obj.insert(
            "forget_pending".to_string(),
            JsonVal::Arr(forget_pending_json),
        );
        let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
    } else if pending_forgets.is_empty() {
        let _ = writeln!(
            out,
            "rebalance --apply: complete ({} move(s), {} leadership transfer(s))",
            executed_moves.len(),
            executed_transfers.len()
        );
    } else {
        let _ = writeln!(
            out,
            "rebalance --apply: complete ({} move(s), {} leadership transfer(s), {} forget pending)",
            executed_moves.len(),
            executed_transfers.len(),
            pending_forgets.len()
        );
        for &(p, from) in &pending_forgets {
            let _ = writeln!(
                out,
                "  forget pending: partition {p} on node {from}; run `zr-ctl forget --all-safe` \
                 on node {from}"
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 6: `zr-ctl rebuild-view <partition> <view>`
// ---------------------------------------------------------------------------

fn cmd_rebuild_view(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let (partition, view_name) = match (parsed.partition_opt, parsed.view_opt.as_deref()) {
        (Some(p), Some(v)) => {
            if !parsed.positionals.is_empty() {
                return Err((
                    EXIT_USAGE,
                    "rebuild-view accepts no extra positional arguments when --partition and \
                     --view are specified"
                        .to_string(),
                ));
            }
            (p, v.to_string())
        }
        (Some(p), None) => {
            if parsed.positionals.len() > 1 {
                return Err((
                    EXIT_USAGE,
                    "rebuild-view accepts at most one positional argument (<view>) when \
                     --partition is specified"
                        .to_string(),
                ));
            }
            let v = parsed
                .positionals
                .first()
                .ok_or_else(|| (EXIT_USAGE, "rebuild-view requires <view>".to_string()))?;
            (p, v.clone())
        }
        (None, Some(v)) => {
            if parsed.positionals.len() > 1 {
                return Err((
                    EXIT_USAGE,
                    "rebuild-view accepts at most one positional argument (<partition>) when \
                     --view is specified"
                        .to_string(),
                ));
            }
            let p = parse_u32_pos(&parsed.positionals, 0, "partition")?;
            (p, v.to_string())
        }
        (None, None) => {
            if parsed.positionals.len() > 2 {
                return Err((
                    EXIT_USAGE,
                    "rebuild-view accepts at most two positional arguments: <partition> <view>"
                        .to_string(),
                ));
            }
            let p = parse_u32_pos(&parsed.positionals, 0, "partition")?;
            let v = parsed
                .positionals
                .get(1)
                .ok_or_else(|| (EXIT_USAGE, "rebuild-view requires <view>".to_string()))?;
            (p, v.clone())
        }
    };
    if view_name.is_empty() || view_name.bytes().any(|b| b.is_ascii_control()) {
        return Err((EXIT_USAGE, format!("invalid view name {view_name:?}")));
    }

    let mut body = format!("{{\"partition\":{partition},\"view\":");
    write_json_str(&mut body, &view_name);
    body.push('}');

    let res = post_admin_cmd(client, addr, "/admin/views/rebuild", &body, deadline)?;
    if res.str_field("status") != Some("done") {
        let reason = res.str_field("reason").unwrap_or("refused");
        let detail = res.str_field("detail").unwrap_or("view rebuild refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    }
    if parsed.json {
        let _ = writeln!(out, "{}", res.to_json());
    } else {
        let _ = writeln!(
            out,
            "rebuild-view: partition {partition} view '{view_name}' rebuilt"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Command 7: `zr-ctl accept-loss <partition>`
// ---------------------------------------------------------------------------

fn cmd_accept_loss(
    client: &HttpClient,
    parsed: &OpsArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = match parsed.partition_opt {
        Some(p) => {
            if !parsed.positionals.is_empty() {
                return Err((
                    EXIT_USAGE,
                    "accept-loss accepts no extra positional arguments when --partition is \
                     specified"
                        .to_string(),
                ));
            }
            p
        }
        None => {
            if parsed.positionals.len() > 1 {
                return Err((
                    EXIT_USAGE,
                    "accept-loss accepts at most one positional argument: <partition>".to_string(),
                ));
            }
            parse_u32_pos(&parsed.positionals, 0, "partition")?
        }
    };

    let mut targets = vec![addr.to_string()];
    for extra in &parsed.peer_admins {
        if !targets.iter().any(|a| a == extra) {
            targets.push(extra.clone());
        }
    }

    let body = format!("{{\"partition\":{partition}}}");
    let mut target_items = Vec::with_capacity(targets.len());
    let mut max_durable_head: u64 = 0;
    let mut max_incarnation: u64 = 0;
    let mut decided: Option<JsonVal> = None;

    for target_addr in &targets {
        let res = post_admin_cmd(client, target_addr, "/admin/accept-loss", &body, deadline)?;
        if res.str_field("status") != Some("done") {
            let reason = res.str_field("reason").unwrap_or("refused");
            let detail = res.str_field("detail").unwrap_or("accept-loss refused");
            return Err((EXIT_REFUSED, format!("{target_addr}: {reason}: {detail}")));
        }
        let result = res.get("result").cloned().unwrap_or(JsonVal::Null);
        let durable_head = result.u64_field("durable_head").unwrap_or(0);
        let commit = result.u64_field("commit").unwrap_or(0);
        let incarnation = result.u64_field("incarnation").unwrap_or(0);
        max_durable_head = max_durable_head.max(durable_head);
        max_incarnation = max_incarnation.max(incarnation);
        let node_decided = result.get("decided").cloned().unwrap_or(JsonVal::Null);
        if node_decided != JsonVal::Null && decided.is_none() {
            decided = Some(node_decided.clone());
        }
        let mut item = BTreeMap::new();
        item.insert("addr".to_string(), JsonVal::Str(target_addr.clone()));
        item.insert("durable_head".to_string(), JsonVal::Num(durable_head));
        item.insert("commit".to_string(), JsonVal::Num(commit));
        item.insert("incarnation".to_string(), JsonVal::Num(incarnation));
        item.insert("decided".to_string(), node_decided);
        target_items.push((target_addr.clone(), durable_head, commit, incarnation, item));
    }

    if parsed.json {
        let mut obj = BTreeMap::new();
        obj.insert("status".to_string(), JsonVal::Str("done".to_string()));
        obj.insert("partition".to_string(), JsonVal::Num(u64::from(partition)));
        obj.insert(
            "max_durable_head".to_string(),
            JsonVal::Num(max_durable_head),
        );
        obj.insert("incarnation".to_string(), JsonVal::Num(max_incarnation));
        obj.insert("decided".to_string(), decided.unwrap_or(JsonVal::Null));
        obj.insert(
            "targets".to_string(),
            JsonVal::Arr(
                target_items
                    .into_iter()
                    .map(|(_, _, _, _, m)| JsonVal::Obj(m))
                    .collect(),
            ),
        );
        let _ = writeln!(out, "{}", JsonVal::Obj(obj).to_json());
    } else {
        let _ = writeln!(
            out,
            "accept-loss: partition {partition} waived on {} node(s) \
             (highest local durable_head={max_durable_head}; memory-acknowledged positions above \
             boundary >= {max_durable_head} may be lost)",
            targets.len()
        );
        for (target_addr, durable_head, commit, incarnation, _) in &target_items {
            let _ = writeln!(
                out,
                "  {target_addr}: durable_head={durable_head} commit={commit} incarnation={incarnation}"
            );
        }
        if let Some(dec) = &decided {
            let view = dec.u64_field("view").unwrap_or(0);
            let inc = dec.u64_field("incarnation").unwrap_or(max_incarnation);
            let boundary = dec.u64_field("boundary").unwrap_or(max_durable_head);
            let cause = dec.str_field("cause").unwrap_or("operator");
            let _ = writeln!(
                out,
                "  decided: partition {partition} entered incarnation {inc} in view {view} at \
                 boundary {boundary} (positions above {boundary} may be lost; cause={cause})"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn crc32c_matches_rfc3720_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_append(crc32c(b"1234"), b"56789"), 0xE306_9283);
    }

    #[test]
    fn subcommand_matching_recognizes_all_six_ops_commands() {
        for cmd in [
            &["format", "--dir", "/tmp/d"][..],
            &["--addr", "127.0.0.1:8080", "drain", "0"][..],
            &["--json", "--addr=127.0.0.1:8080", "placement"][..],
            &["--addr", "127.0.0.1:8080", "move", "0", "0", "3"][..],
            &["--addr", "127.0.0.1:8080", "rebalance", "--plan"][..],
            &["--addr", "127.0.0.1:8080", "rebuild-view", "0", "balances"][..],
            &["--addr", "127.0.0.1:8080", "accept-loss", "0"][..],
        ] {
            assert!(matches(&os(cmd)), "must match {cmd:?}");
        }
        for other in [
            &["--help"][..],
            &["health"][..],
            &["members", "--addr", "127.0.0.1:8080"][..],
            &["--view", "format", "health"][..],
        ] {
            assert!(!matches(&os(other)), "must not match {other:?}");
        }
    }

    #[test]
    fn formation_group_area_encoding_checks_invariants() {
        let mut members = Vec::new();
        parse_members_arg(
            "0,peer=127.0.0.1:7000,admin=127.0.0.1:8000;1,peer=127.0.0.1:7001;2,peer=127.0.0.1:7002",
            &mut members,
        )
        .unwrap();
        let area = encode_formation_group_area(0, &members).unwrap();
        assert_eq!(area[0], GROUP_AREA_VERSION);
        assert_eq!(area[1], 0); // Member
        assert!(encode_formation_group_area(4, &members).is_err());
        assert!(encode_formation_group_area(0, &members[..2]).is_err());
    }

    #[test]
    fn rebalance_requires_plan_or_apply_exclusively() {
        let p = parse_ops_cli(&os(&["--addr", "127.0.0.1:8080", "rebalance"])).unwrap();
        assert!(!p.plan && !p.apply);
        let p2 = parse_ops_cli(&os(&[
            "--addr",
            "127.0.0.1:8080",
            "rebalance",
            "--plan",
            "--apply",
        ]))
        .unwrap();
        assert!(p2.plan && p2.apply);
    }

    #[test]
    fn format_rejects_zero_cluster_id() {
        let err = parse_ops_cli(&os(&["format", "--cluster-id", "0"])).unwrap_err();
        assert!(err.contains("non-zero"), "{err}");
    }

    #[test]
    fn parse_placement_report_supports_numeric_entries_leader_alias_and_bounds() {
        let raw = parse_json(
            br#"{"cluster":42,"partitions":2,"nodes":[0,1,2],"entries":[
                {"partition":0,"epoch":1,"leader":1,"members":[0,1,2]},
                {"partition":1,"epoch":0,"leader":65535,"members":[0,1,2]}
            ]}"#,
        )
        .unwrap();
        let rep = parse_placement_report(raw).unwrap();
        assert_eq!(rep.cluster_id, 42);
        assert_eq!(rep.partitions, 2);
        assert_eq!(rep.nodes.len(), 3);
        assert_eq!(rep.entries[0].leader, Some(1));
        assert_eq!(rep.entries[1].leader, None);
        assert_eq!(rep.entries[0].members.len(), 3);
        let (lists, _, fleet) = rep.build_lists_and_marks().unwrap();
        assert_eq!(lists.partitions(), 2);
        assert_eq!(lists.leader(0), Some(1));
        assert_eq!(lists.leader(1), None);
        assert_eq!(fleet, vec![0, 1, 2]);

        let huge =
            parse_json(br#"{"cluster_id":42,"partitions":4294967295,"nodes":[],"entries":[]}"#)
                .unwrap();
        assert!(parse_placement_report(huge).is_err());

        let zero =
            parse_json(br#"{"cluster_id":42,"partitions":0,"nodes":[],"entries":[]}"#).unwrap();
        assert!(parse_placement_report(zero).is_err());
    }

    #[test]
    fn move_step_ranks_are_strictly_ordered() {
        assert!(MoveStopAfter::Join.rank() < MoveStopAfter::CatchUp.rank());
        assert!(MoveStopAfter::CatchUp.rank() < MoveStopAfter::Views.rank());
        assert!(MoveStopAfter::Views.rank() < MoveStopAfter::Transfer.rank());
        assert!(MoveStopAfter::Transfer.rank() < MoveStopAfter::Register.rank());
        assert!(MoveStopAfter::Register.rank() < MoveStopAfter::Commit.rank());
        assert!(MoveStopAfter::Commit.rank() < MoveStopAfter::Forget.rank());
        assert_eq!(step_rank(&Step::Forget), Some(MoveStopAfter::Forget.rank()));
        assert_eq!(step_rank(&Step::Done), None);
    }

    #[test]
    fn durable_members_for_epoch_requires_active_member_matching_stint() {
        use std::io::Read;
        fn spawn_one_shot(body: String) -> (String, std::thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let handle = std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut req = [0u8; 1024];
                    let _ = s.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            });
            (addr, handle)
        }

        let cases = [
            (
                0u16,
                5u64,
                r#"{"partition":0,"cluster":77,"node":0,"state":"active","role":"member","stint":5,"durable_epoch":4}"#,
                vec![0u16],
            ),
            (
                1,
                5,
                r#"{"partition":0,"cluster":77,"node":1,"state":"retired","role":"retired","stint":5,"durable_epoch":4,"forgotten":false}"#,
                vec![],
            ),
            (
                2,
                5,
                r#"{"partition":0,"cluster":77,"node":2,"state":"retired","role":"retired","stint":5,"durable_epoch":4,"forgotten":true}"#,
                vec![],
            ),
            (
                3,
                5,
                r#"{"partition":0,"cluster":77,"node":3,"state":"active","role":"learner","stint":5,"durable_epoch":4}"#,
                vec![],
            ),
            (
                4,
                5,
                r#"{"partition":0,"cluster":77,"node":4,"state":"empty","role":"none","stint":5,"durable_epoch":4}"#,
                vec![],
            ),
            (
                5,
                5,
                r#"{"partition":0,"cluster":77,"node":5,"state":"active","role":"member","stint":6,"durable_epoch":4}"#,
                vec![],
            ),
            (
                6,
                5,
                r#"{"partition":0,"cluster":77,"node":6,"state":"active","role":"member","durable_epoch":4}"#,
                vec![],
            ),
        ];

        let client = HttpClient::build(&HttpOpts::default()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let empty_admins = BTreeMap::new();
        let dummy_psnap = parse_json(b"{}").unwrap();
        for (node, stint, payload, want) in cases {
            let (addr, handle) = spawn_one_shot(payload.to_string());
            let members = vec![MemberEntry {
                node,
                stint,
                addresses: vec![MemberAddr {
                    use_kind: "admin".to_string(),
                    address: addr,
                }],
            }];
            let got = durable_members_for_epoch(
                &client,
                0,
                Some(77),
                4,
                &members,
                &empty_admins,
                99,
                None,
                &dummy_psnap,
                deadline,
            );
            handle.join().unwrap();
            assert_eq!(got, want, "unexpected result for payload {payload}");
        }

        // Fallback to `psnap` when no admin address is available also enforces the predicate.
        let m = vec![MemberEntry {
            node: 0,
            stint: 5,
            addresses: Vec::new(),
        }];
        let bad_psnap = parse_json(
            br#"{"partition":0,"cluster":77,"node":0,"state":"retired","role":"retired","stint":5,"durable_epoch":4}"#,
        )
        .unwrap();
        assert!(
            durable_members_for_epoch(
                &client,
                0,
                Some(77),
                4,
                &m,
                &empty_admins,
                99,
                None,
                &bad_psnap,
                deadline,
            )
            .is_empty()
        );
        let good_psnap = parse_json(
            br#"{"partition":0,"cluster":77,"node":0,"state":"active","role":"member","stint":5,"durable_epoch":4}"#,
        )
        .unwrap();
        assert_eq!(
            durable_members_for_epoch(
                &client,
                0,
                Some(77),
                4,
                &m,
                &empty_admins,
                99,
                None,
                &good_psnap,
                deadline,
            ),
            vec![0]
        );
    }
}
