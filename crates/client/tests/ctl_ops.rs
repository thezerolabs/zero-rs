//! End-to-end tests for `zr-ctl` operational commands (`format`, `drain`,
//! `placement`, `move`, `rebalance`, and `rebuild-view`) against an in-process
//! mock HTTP admin fleet plus real `Runtime` boot verification for formatted
//! storage. Compiles and passes under both default features and
//! `--no-default-features`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zr_core::RoutingSeed;
use zr_runtime::{
    DirStorage, GroupConfig, LinkConfig, PartitionSlotState, PeerLinks, Runtime, TcpLinks,
};
use zr_testkit::ledger::Ledger;

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
const SEED: RoutingSeed = RoutingSeed::from_bytes([41; 16]);
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-ctl-ops-{label}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL).args(args).output().unwrap()
}

fn ok_ctl(args: &[&str]) -> (String, String) {
    let out = run_ctl(args);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "zr-ctl {args:?} failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    (stdout, stderr)
}

fn err_ctl(args: &[&str]) -> (i32, String, String) {
    let out = run_ctl(args);
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_ne!(
        code, 0,
        "expected zr-ctl {args:?} to fail, got exit 0:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    (code, stdout, stderr)
}

// ---------------------------------------------------------------------------
// Minimal in-process mock HTTP/1.1 admin fleet
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MockLearner {
    stint: u64,
    replace: Option<(u16, u64)>,
    catch_up_polls_left: usize,
    views_rebuilt: BTreeSet<String>,
    needs_views: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct MockRetired {
    stint: u64,
    epoch: u32,
    forgotten: bool,
    stale_epoch: Option<u32>,
    stale_members: Option<Vec<(u16, u64)>>,
}

#[derive(Clone, Debug)]
struct PromoteAction {
    skip: usize,
    old_node: u16,
    old_stint: u64,
    new_node: u16,
    new_stint: u64,
    new_leader: u16,
}

#[derive(Clone, Debug)]
struct MockOpenEntry {
    proposed: Vec<(u16, u64)>,
    old_member: Option<(u16, u64)>,
    new_member: Option<(u16, u64)>,
    polls_until_commit: Option<usize>,
}

#[derive(Clone, Debug)]
struct MockPartition {
    epoch: u32,
    view: u64,
    leader: u16,
    members: Vec<(u16, u64)>,
    durable_epoch: BTreeMap<u16, u32>,
    learners: BTreeMap<u16, MockLearner>,
    retired: BTreeMap<u16, MockRetired>,
    open_entry: Option<MockOpenEntry>,
    open_entry_polls_on_change: usize,
    leader_on_commit: Option<u16>,
    transient_change_refusals: Vec<&'static str>,
    settling_polls_left: usize,
    durable_view_polls_left: usize,
}

struct FleetState {
    cluster_id: u64,
    node_count: u16,
    admin_addrs: BTreeMap<u16, String>,
    peer_addrs: BTreeMap<u16, String>,
    partitions: BTreeMap<u32, MockPartition>,
    known_views: BTreeSet<String>,
    next_stint: u64,
    next_cmd: u64,
    commands: BTreeMap<u64, String>,
    post_log: Vec<(u16, String, String)>,
    max_concurrent_learners: usize,
    use_sync_transfer: bool,
    initial_catch_up_polls: usize,
    initial_needs_views: BTreeMap<u32, BTreeSet<String>>,
    members_reply_delay: BTreeMap<(u16, u32), (usize, Duration)>,
    members_drop_conn: BTreeMap<(u16, u32), usize>,
    promote_on_members_get: BTreeMap<(u16, u32), PromoteAction>,
    promote_on_join_post: BTreeMap<(u16, u32), PromoteAction>,
}

impl FleetState {
    fn new(cluster_id: u64, node_count: u16, admin_addrs: BTreeMap<u16, String>) -> Self {
        let peer_addrs = (0..node_count)
            .map(|n| (n, format!("127.0.0.1:{}", 17000 + n)))
            .collect();
        let mut known_views = BTreeSet::new();
        known_views.insert("balances".to_string());
        known_views.insert("totals".to_string());
        Self {
            cluster_id,
            node_count,
            admin_addrs,
            peer_addrs,
            partitions: BTreeMap::new(),
            known_views,
            next_stint: 100,
            next_cmd: 1,
            commands: BTreeMap::new(),
            post_log: Vec::new(),
            max_concurrent_learners: 0,
            use_sync_transfer: false,
            initial_catch_up_polls: 0,
            initial_needs_views: BTreeMap::new(),
            members_reply_delay: BTreeMap::new(),
            members_drop_conn: BTreeMap::new(),
            promote_on_members_get: BTreeMap::new(),
            promote_on_join_post: BTreeMap::new(),
        }
    }

    fn add_partition(&mut self, partition: u32, members: &[u16], leader: u16) {
        let ms: Vec<(u16, u64)> = members.iter().map(|&n| (n, 0)).collect();
        let durable = members.iter().map(|&n| (n, 0)).collect();
        self.partitions.insert(
            partition,
            MockPartition {
                epoch: 0,
                view: 0,
                leader,
                members: ms,
                durable_epoch: durable,
                learners: BTreeMap::new(),
                retired: BTreeMap::new(),
                open_entry: None,
                open_entry_polls_on_change: 0,
                leader_on_commit: None,
                transient_change_refusals: Vec::new(),
                settling_polls_left: 0,
                durable_view_polls_left: 0,
            },
        );
    }

    fn members_list_json(&self, members: &[(u16, u64)]) -> String {
        let mut ms = String::from("[");
        for (idx, &(node, stint)) in members.iter().enumerate() {
            if idx > 0 {
                ms.push(',');
            }
            let peer = self
                .peer_addrs
                .get(&node)
                .map_or("127.0.0.1:17000", String::as_str);
            let mut addrs = format!("{{\"use\":\"peer\",\"address\":\"{peer}\"}}");
            if let Some(admin) = self.admin_addrs.get(&node) {
                addrs.push_str(&format!(",{{\"use\":\"admin\",\"address\":\"{admin}\"}}"));
            }
            ms.push_str(&format!(
                "{{\"node\":{node},\"stint\":{stint},\"addresses\":[{addrs}]}}"
            ));
        }
        ms.push(']');
        ms
    }

    fn total_learners(&self) -> usize {
        self.partitions.values().map(|p| p.learners.len()).sum()
    }

    fn member_record_json(&self, p: &MockPartition) -> String {
        let mut ms = String::from("[");
        for (idx, &(node, stint)) in p.members.iter().enumerate() {
            if idx > 0 {
                ms.push(',');
            }
            let peer = self
                .peer_addrs
                .get(&node)
                .map_or("127.0.0.1:17000", String::as_str);
            let mut addrs = format!("{{\"use\":\"peer\",\"address\":\"{peer}\"}}");
            if let Some(admin) = self.admin_addrs.get(&node) {
                addrs.push_str(&format!(",{{\"use\":\"admin\",\"address\":\"{admin}\"}}"));
            }
            ms.push_str(&format!(
                "{{\"node\":{node},\"stint\":{stint},\"addresses\":[{addrs}]}}"
            ));
        }
        ms.push(']');
        format!(
            "{{\"epoch\":{},\"q\":0,\"hash\":0,\"first_view\":0,\"members\":{ms}}}",
            p.epoch
        )
    }

    fn render_node(&self, node: u16) -> String {
        let mut parts = Vec::new();
        for (&pid, p) in &self.partitions {
            if p.members.iter().any(|&(n, _)| n == node) {
                parts.push(format!("{{\"partition\":{pid},\"role\":\"member\"}}"));
            } else if p.learners.contains_key(&node) {
                parts.push(format!("{{\"partition\":{pid},\"role\":\"learner\"}}"));
            } else if p.retired.contains_key(&node) {
                parts.push(format!("{{\"partition\":{pid},\"role\":\"retired\"}}"));
            }
        }
        format!(
            "{{\"node\":{node},\"cluster\":{},\"partitions\":[{}]}}",
            self.cluster_id,
            parts.join(",")
        )
    }

    fn member_record_json_override(&self, epoch: u32, members: &[(u16, u64)]) -> String {
        let ms = self.members_list_json(members);
        format!("{{\"epoch\":{epoch},\"q\":0,\"hash\":0,\"first_view\":0,\"members\":{ms}}}")
    }

    fn apply_promote(&mut self, pid: u32, action: &PromoteAction) {
        let Some(p) = self.partitions.get_mut(&pid) else {
            return;
        };
        if let Some(pos) = p
            .members
            .iter()
            .position(|&(n, s)| n == action.old_node && s == action.old_stint)
        {
            p.members[pos] = (action.new_node, action.new_stint);
            p.epoch += 1;
            p.leader = action.new_leader;
            p.learners.remove(&action.new_node);
            p.retired.insert(
                action.old_node,
                MockRetired {
                    stint: action.old_stint,
                    epoch: p.epoch,
                    forgotten: false,
                    stale_epoch: None,
                    stale_members: None,
                },
            );
            let new_ep = p.epoch;
            for &(m, _) in &p.members {
                p.durable_epoch.insert(m, new_ep);
            }
        }
    }

    fn render_members(&mut self, node: u16, pid: u32) -> (u16, String) {
        let promote = if let Some(action) = self.promote_on_members_get.get_mut(&(node, pid)) {
            if action.skip > 0 {
                action.skip -= 1;
                None
            } else {
                self.promote_on_members_get.remove(&(node, pid))
            }
        } else {
            None
        };
        if let Some(action) = promote {
            self.apply_promote(pid, &action);
        }
        let Some(p) = self.partitions.get_mut(&pid) else {
            return (
                404,
                format!("{{\"error\":\"notfound\",\"detail\":\"partition {pid} not found\"}}"),
            );
        };
        if let Some(l) = p.learners.get_mut(&node)
            && l.catch_up_polls_left > 0
        {
            l.catch_up_polls_left -= 1;
        }
        let primary_settling = if p.leader == node && p.settling_polls_left > 0 {
            p.settling_polls_left -= 1;
            true
        } else {
            false
        };
        let backup_view_behind = if p.leader != node && p.durable_view_polls_left > 0 {
            if p.durable_view_polls_left != usize::MAX {
                p.durable_view_polls_left -= 1;
            }
            true
        } else {
            false
        };
        if p.leader == node
            && !primary_settling
            && let Some(oe) = p.open_entry.as_mut()
            && let Some(rem) = oe.polls_until_commit.as_mut()
        {
            if *rem == 0 {
                let committed = p.open_entry.take().unwrap();
                let old_members = p.members.clone();
                let old_epoch = p.epoch;
                p.members = committed.proposed;
                p.epoch += 1;
                if let Some(next_leader) = p.leader_on_commit.take() {
                    p.leader = next_leader;
                }
                if let Some((new_node, _)) = committed.new_member {
                    p.learners.remove(&new_node);
                }
                if let Some((old_node, old_stint)) = committed.old_member {
                    let stale = p.retired.get(&old_node).and_then(|r| r.stale_epoch);
                    let stale_members = p
                        .retired
                        .get(&old_node)
                        .and_then(|r| r.stale_members.clone())
                        .or_else(|| stale.map(|_| old_members));
                    p.retired.insert(
                        old_node,
                        MockRetired {
                            stint: old_stint,
                            epoch: p.epoch,
                            forgotten: false,
                            stale_epoch: stale.or(None),
                            stale_members,
                        },
                    );
                    let _ = old_epoch;
                }
                let new_ep = p.epoch;
                for &(m, _) in &p.members {
                    p.durable_epoch.insert(m, new_ep);
                }
            } else {
                *rem -= 1;
            }
        }
        let p_clone = p.clone();
        let rec_json = self.member_record_json(&p_clone);
        let open_entry_json = match &p_clone.open_entry {
            Some(oe) if p_clone.leader == node && !primary_settling => {
                let proposed_json = self.members_list_json(&oe.proposed);
                format!(
                    "{{\"position\":101,\"epoch\":{},\"batch_view\":{},\"proposed\":{proposed_json},\
                     \"waiting_old\":[],\"waiting_new\":[],\"old_have\":2,\"old_need\":2,\
                     \"new_have\":2,\"new_need\":2}}",
                    p_clone.epoch + 1,
                    p_clone.view
                )
            }
            _ => "null".to_string(),
        };
        let leader_admin = self
            .admin_addrs
            .get(&p_clone.leader)
            .map_or_else(|| "null".to_string(), |a| format!("\"{a}\""));
        let survives = p_clone
            .members
            .len()
            .saturating_sub(p_clone.members.len() / 2 + 1);

        if let Some(&(_, stint)) = p_clone.members.iter().find(|&&(n, _)| n == node) {
            let crole = if p_clone.leader == node {
                "primary"
            } else {
                "backup"
            };
            let durable = p_clone.durable_epoch.get(&node).copied().unwrap_or(0);
            let dlv_json = if primary_settling {
                "null".to_string()
            } else if backup_view_behind {
                p_clone.view.saturating_sub(1).to_string()
            } else {
                p_clone.view.to_string()
            };
            let peer = self
                .peer_addrs
                .get(&node)
                .map_or("127.0.0.1:17000", String::as_str);
            let admin = self
                .admin_addrs
                .get(&node)
                .map_or("127.0.0.1:18000", String::as_str);
            let body = format!(
                "{{\"partition\":{pid},\"cluster\":{},\"node\":{node},\"state\":\"active\",\
                 \"role\":\"member\",\"consensus_role\":\"{crole}\",\"stint\":{stint},\
                 \"epoch\":{},\"durable_epoch\":{durable},\"view\":{},\"durable_log_view\":{dlv_json},\
                 \"settling\":{primary_settling},\"leader\":{},\
                 \"leader_admin\":{leader_admin},\"mark\":\"none\",\"survives\":{survives},\
                 \"wait_reason\":null,\"commit\":100,\"readable\":100,\"held\":100,\
                 \"addresses\":[{{\"use\":\"peer\",\"address\":\"{peer}\"}},\
                 {{\"use\":\"admin\",\"address\":\"{admin}\"}}],\
                 \"views_live\":true,\"skipped_views\":[],\"sinks_live\":true,\
                 \"record\":{rec_json},\"learner_move\":null,\"pending\":null,\"open_entry\":{open_entry_json}}}",
                self.cluster_id, p_clone.epoch, p_clone.view, p_clone.leader
            );
            return (200, body);
        }
        if let Some(l) = p_clone.learners.get(&node) {
            let caught_up = l.catch_up_polls_left == 0;
            let skipped: Vec<String> = l
                .needs_views
                .iter()
                .filter(|v| !l.views_rebuilt.contains(*v))
                .map(|v| format!("\"{v}\""))
                .collect();
            let views_live = skipped.is_empty();
            let skipped_json = skipped.join(",");
            let replace_json = match l.replace {
                Some((rn, rs)) => format!("{{\"node\":{rn},\"stint\":{rs}}}"),
                None => "null".to_string(),
            };
            let peer = self
                .peer_addrs
                .get(&node)
                .map_or("127.0.0.1:17000", String::as_str);
            let admin = self
                .admin_addrs
                .get(&node)
                .map_or("127.0.0.1:18000", String::as_str);
            let body = format!(
                "{{\"partition\":{pid},\"cluster\":{},\"node\":{node},\"state\":\"active\",\
                 \"role\":\"learner\",\"consensus_role\":\"backup\",\"stint\":{},\
                 \"epoch\":{},\"durable_epoch\":{},\"view\":{},\"durable_log_view\":null,\
                 \"settling\":false,\"leader\":{},\
                 \"leader_admin\":{leader_admin},\"mark\":\"none\",\"survives\":{survives},\
                 \"wait_reason\":null,\"commit\":100,\"readable\":100,\"held\":{},\
                 \"addresses\":[{{\"use\":\"peer\",\"address\":\"{peer}\"}},\
                 {{\"use\":\"admin\",\"address\":\"{admin}\"}}],\
                 \"views_live\":{views_live},\"skipped_views\":[{skipped_json}],\"sinks_live\":true,\
                 \"record\":{rec_json},\
                 \"learner_move\":{{\"replace\":{replace_json},\"joined_at_ms\":1}},\
                 \"pending\":null,\"open_entry\":null}}",
                self.cluster_id,
                l.stint,
                p_clone.epoch,
                p_clone.epoch,
                p_clone.view,
                p_clone.leader,
                if caught_up { 100 } else { 0 }
            );
            return (200, body);
        }
        if let Some(ret) = p_clone.retired.get(&node) {
            let ret_epoch = ret.stale_epoch.unwrap_or(ret.epoch);
            let ret_rec = match &ret.stale_members {
                Some(members) => self.member_record_json_override(ret_epoch, members),
                None => rec_json,
            };
            let body = format!(
                "{{\"partition\":{pid},\"cluster\":{},\"node\":{node},\"state\":\"retired\",\
                 \"role\":\"retired\",\"stint\":{},\"epoch\":{ret_epoch},\"durable_epoch\":{ret_epoch},\
                 \"forgotten\":{},\"survives\":{survives},\"record\":{ret_rec}}}",
                self.cluster_id, ret.stint, ret.forgotten
            );
            return (200, body);
        }
        (
            200,
            format!(
                "{{\"partition\":{pid},\"cluster\":{},\"node\":{node},\"state\":\"empty\",\"role\":\"none\"}}",
                self.cluster_id
            ),
        )
    }

    fn render_placement(&self) -> String {
        let mut nodes_json = Vec::new();
        for n in 0..self.node_count {
            let admin_field = match self.admin_addrs.get(&n) {
                Some(admin) => format!("\"{admin}\""),
                None => "null".to_string(),
            };
            nodes_json.push(format!(
                "{{\"node\":{n},\"version\":1,\"counter\":1,\"draining\":false,\
                 \"caught_up\":true,\"unheard\":[],\"admin_addr\":{admin_field}}}"
            ));
        }
        let mut entries_json = Vec::new();
        for (&pid, p) in &self.partitions {
            let mut ms = Vec::new();
            for &(n, stint) in &p.members {
                let peer = self.peer_addrs.get(&n).map_or("", String::as_str);
                let admin_field = match self.admin_addrs.get(&n) {
                    Some(admin) => format!("\"{admin}\""),
                    None => "null".to_string(),
                };
                ms.push(format!(
                    "{{\"node\":{n},\"stint\":{stint},\"peer_addr\":\"{peer}\",\"admin_addr\":{admin_field}}}"
                ));
            }
            entries_json.push(format!(
                "{{\"partition\":{pid},\"epoch\":{},\"view\":{},\"primary\":{},\
                 \"source\":\"own\",\"members\":[{}]}}",
                p.epoch,
                p.view,
                p.leader,
                ms.join(",")
            ));
        }
        format!(
            "{{\"cluster_id\":{},\"partitions\":{},\"table_version\":1,\"nodes\":[{}],\"entries\":[{}]}}",
            self.cluster_id,
            self.partitions.len(),
            nodes_json.join(","),
            entries_json.join(",")
        )
    }

    fn record_async_cmd(&mut self, status_json: String) -> (u16, String) {
        let id = self.next_cmd;
        self.next_cmd += 1;
        let full = if let Some(rest) = status_json.strip_prefix('{') {
            format!("{{\"command\":{id},{rest}")
        } else {
            status_json
        };
        self.commands.insert(id, full);
        (202, format!("{{\"command\":{id}}}"))
    }

    fn handle_post(&mut self, node: u16, path: &str, body: &str) -> (u16, String) {
        self.post_log
            .push((node, path.to_string(), body.to_string()));
        match path {
            "/admin/members/transfer-leadership" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                let Some(target) = find_u64(body, "target").map(|v| v as u16) else {
                    return (400, "{\"detail\":\"missing target\"}".to_string());
                };
                let Some(p) = self.partitions.get_mut(&pid) else {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"not_found\",\"detail\":\"unknown partition\"}"
                            .to_string(),
                    );
                };
                if p.leader != node {
                    let la = self
                        .admin_addrs
                        .get(&p.leader)
                        .map_or_else(|| "null".to_string(), |a| format!("\"{a}\""));
                    let resp = format!(
                        "{{\"status\":\"refused\",\"reason\":\"not_primary\",\"leader\":{},\"leader_admin\":{la},\"detail\":\"not primary\"}}",
                        p.leader
                    );
                    return if self.use_sync_transfer {
                        (200, resp)
                    } else {
                        self.record_async_cmd(resp)
                    };
                }
                if !p.members.iter().any(|&(n, _)| n == target) {
                    let resp = "{\"status\":\"refused\",\"reason\":\"unknown_target\",\"detail\":\"target not member\"}".to_string();
                    return if self.use_sync_transfer {
                        (200, resp)
                    } else {
                        self.record_async_cmd(resp)
                    };
                }
                p.leader = target;
                p.view += 1;
                let resp = format!(
                    "{{\"status\":\"done\",\"outcome\":{{\"kind\":\"transferred\",\"partition\":{pid},\"target\":{target},\"view\":{}}}}}",
                    p.view
                );
                if self.use_sync_transfer {
                    (200, resp)
                } else {
                    self.record_async_cmd(resp)
                }
            }
            "/admin/members/join" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                if let Some(action) = self.promote_on_join_post.remove(&(node, pid)) {
                    self.apply_promote(pid, &action);
                }
                let replace = extract_replace_pair(body);
                let peer = self
                    .peer_addrs
                    .get(&node)
                    .cloned()
                    .unwrap_or_else(|| "127.0.0.1:17000".to_string());
                let admin = self
                    .admin_addrs
                    .get(&node)
                    .cloned()
                    .unwrap_or_else(|| "127.0.0.1:18000".to_string());
                let next_stint = self.next_stint;
                let Some(p) = self.partitions.get_mut(&pid) else {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"not_found\",\"detail\":\"unknown partition\"}"
                            .to_string(),
                    );
                };
                if p.members.iter().any(|&(n, _)| n == node) {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"already_member\",\"detail\":\"node is already a member\"}"
                            .to_string(),
                    );
                }
                let (stint, already) = if let Some(existing) = p.learners.get(&node) {
                    if existing.replace != replace {
                        return self.record_async_cmd(
                            "{\"status\":\"refused\",\"reason\":\"other_learner\",\"detail\":\"learner of another move\"}"
                                .to_string(),
                        );
                    }
                    (existing.stint, true)
                } else {
                    self.next_stint += 1;
                    let init_polls = self.initial_catch_up_polls;
                    let needs_views = self
                        .initial_needs_views
                        .get(&pid)
                        .cloned()
                        .unwrap_or_default();
                    p.learners.insert(
                        node,
                        MockLearner {
                            stint: next_stint,
                            replace,
                            catch_up_polls_left: init_polls,
                            views_rebuilt: BTreeSet::new(),
                            needs_views,
                        },
                    );
                    (next_stint, false)
                };
                let cur_learners = self.total_learners();
                if cur_learners > self.max_concurrent_learners {
                    self.max_concurrent_learners = cur_learners;
                }
                let resp = format!(
                    "{{\"status\":\"done\",\"outcome\":{{\"kind\":\"joined\",\"partition\":{pid},\
                     \"node\":{node},\"stint\":{stint},\"already_learner\":{already},\
                     \"addresses\":[{{\"use\":\"peer\",\"address\":\"{peer}\"}},\
                     {{\"use\":\"admin\",\"address\":\"{admin}\"}}]}}}}"
                );
                self.record_async_cmd(resp)
            }
            "/admin/members/change" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                let Some(old_node) = find_u64(body, "old_node").map(|v| v as u16) else {
                    return (400, "{\"detail\":\"missing old_node\"}".to_string());
                };
                let old_stint = find_u64(body, "old_stint").unwrap_or(0);
                let Some((new_node, new_stint)) = extract_new_member_pair(body) else {
                    return (400, "{\"detail\":\"missing new member\"}".to_string());
                };
                let Some(p) = self.partitions.get_mut(&pid) else {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"not_found\",\"detail\":\"unknown partition\"}"
                            .to_string(),
                    );
                };
                if p.leader != node {
                    let leader = p.leader;
                    let la = self
                        .admin_addrs
                        .get(&leader)
                        .map_or_else(|| "null".to_string(), |a| format!("\"{a}\""));
                    let msg = format!(
                        "{{\"status\":\"refused\",\"reason\":\"not_primary\",\"leader\":{leader},\"leader_admin\":{la},\"detail\":\"not primary\"}}"
                    );
                    return self.record_async_cmd(msg);
                }
                if !p.transient_change_refusals.is_empty() {
                    let reason = p.transient_change_refusals.remove(0);
                    return self.record_async_cmd(format!(
                        "{{\"status\":\"refused\",\"reason\":\"{reason}\",\"detail\":\"transient {reason}\"}}"
                    ));
                }
                if p.open_entry.is_some() {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"entry_open\",\"detail\":\"a membership entry is already open above commit\"}"
                            .to_string(),
                    );
                }
                let Some(pos) = p
                    .members
                    .iter()
                    .position(|&(n, s)| n == old_node && s == old_stint)
                else {
                    return self.record_async_cmd(
                        "{\"status\":\"refused\",\"reason\":\"not_member\",\"detail\":\"old member absent\"}"
                            .to_string(),
                    );
                };
                if p.open_entry_polls_on_change > 0 {
                    let mut proposed = p.members.clone();
                    proposed[pos] = (new_node, new_stint);
                    p.open_entry = Some(MockOpenEntry {
                        proposed,
                        old_member: Some((old_node, old_stint)),
                        new_member: Some((new_node, new_stint)),
                        polls_until_commit: Some(p.open_entry_polls_on_change),
                    });
                    return self.record_async_cmd(
                        "{\"status\":\"done\",\"outcome\":{\"kind\":\"changed\",\"state\":\"under_way\"}}"
                            .to_string(),
                    );
                }
                p.members[pos] = (new_node, new_stint);
                p.epoch += 1;
                p.learners.remove(&new_node);
                p.retired.insert(
                    old_node,
                    MockRetired {
                        stint: old_stint,
                        epoch: p.epoch,
                        forgotten: false,
                        stale_epoch: None,
                        stale_members: None,
                    },
                );
                let new_ep = p.epoch;
                for &(m, _) in &p.members {
                    p.durable_epoch.insert(m, new_ep);
                }
                self.record_async_cmd(
                    "{\"status\":\"done\",\"outcome\":{\"kind\":\"changed\",\"state\":\"under_way\"}}"
                        .to_string(),
                )
            }
            "/admin/members/forget" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                if let Some(p) = self.partitions.get_mut(&pid)
                    && let Some(ret) = p.retired.get_mut(&node)
                {
                    ret.forgotten = true;
                    let ep = ret.epoch;
                    let msg = format!(
                        "{{\"status\":\"done\",\"outcome\":{{\"kind\":\"forgotten\",\"partition\":{pid},\"deleted_data\":true,\"kept_tombstone\":true,\"epoch\":{ep}}}}}"
                    );
                    return self.record_async_cmd(msg);
                }
                self.record_async_cmd(
                    "{\"status\":\"refused\",\"reason\":\"not_retired\",\"detail\":\"partition not retired\"}"
                        .to_string(),
                )
            }
            "/admin/members/drop-change" => self.record_async_cmd(
                "{\"status\":\"done\",\"outcome\":{\"kind\":\"dropped_change\",\"dropped\":false}}"
                    .to_string(),
            ),
            "/admin/members/drop-partition" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                let dropped = self
                    .partitions
                    .get_mut(&pid)
                    .is_some_and(|p| p.learners.remove(&node).is_some());
                self.record_async_cmd(format!(
                    "{{\"status\":\"done\",\"outcome\":{{\"kind\":\"dropped_partition\",\"dropped\":{dropped}}}}}"
                ))
            }
            "/admin/views/rebuild" => {
                let Some(pid) = find_u64(body, "partition").map(|v| v as u32) else {
                    return (400, "{\"detail\":\"missing partition\"}".to_string());
                };
                let Some(view) = find_str(body, "view") else {
                    return (400, "{\"detail\":\"missing view\"}".to_string());
                };
                if !self.known_views.contains(&view) {
                    return self.record_async_cmd(format!(
                        "{{\"status\":\"refused\",\"reason\":\"not_found\",\"detail\":\"unknown view '{view}'\"}}"
                    ));
                }
                if let Some(p) = self.partitions.get_mut(&pid)
                    && let Some(l) = p.learners.get_mut(&node)
                {
                    l.views_rebuilt.insert(view.clone());
                }
                self.record_async_cmd(format!(
                    "{{\"status\":\"done\",\"outcome\":{{\"kind\":\"view_rebuilt\",\"partition\":{pid},\"view\":\"{view}\"}}}}"
                ))
            }
            _ => (404, "{\"detail\":\"unknown route\"}".to_string()),
        }
    }
}

fn find_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let pos = json.find(&needle)? + needle.len();
    let rest = json[pos..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn find_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let pos = json.find(&needle)? + needle.len();
    let rest = &json[pos..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_replace_pair(json: &str) -> Option<(u16, u64)> {
    let pos = json.find("\"replace\":")? + "\"replace\":".len();
    let rest = json[pos..].trim_start();
    if rest.starts_with("null") {
        return None;
    }
    let node = find_u64(rest, "node")? as u16;
    let stint = find_u64(rest, "stint")?;
    Some((node, stint))
}

fn extract_new_member_pair(json: &str) -> Option<(u16, u64)> {
    let pos = json.find("\"new\":")? + "\"new\":".len();
    let rest = &json[pos..];
    let node = find_u64(rest, "node")? as u16;
    let stint = find_u64(rest, "stint")?;
    Some((node, stint))
}

struct MockFleet {
    state: Arc<Mutex<FleetState>>,
    stop: Arc<AtomicBool>,
    addrs: BTreeMap<u16, String>,
    threads: Vec<JoinHandle<()>>,
}

impl MockFleet {
    fn start(cluster_id: u64, node_count: u16) -> Self {
        let mut listeners = Vec::new();
        let mut addrs = BTreeMap::new();
        for n in 0..node_count {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.set_nonblocking(true).unwrap();
            let addr = l.local_addr().unwrap().to_string();
            addrs.insert(n, addr);
            listeners.push((n, l));
        }
        let state = Arc::new(Mutex::new(FleetState::new(
            cluster_id,
            node_count,
            addrs.clone(),
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for (node, listener) in listeners {
            let st = state.clone();
            let flag = stop.clone();
            threads.push(thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            serve_conn(node, stream, &st, &flag);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            }));
        }
        Self {
            state,
            stop,
            addrs,
            threads,
        }
    }

    fn addr(&self, node: u16) -> &str {
        self.addrs.get(&node).unwrap().as_str()
    }
}

impl Drop for MockFleet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

fn serve_conn(node: u16, mut stream: TcpStream, state: &Arc<Mutex<FleetState>>, stop: &AtomicBool) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();

    let mut reply_delay: Option<Duration> = None;
    let (status, resp_body) = {
        let mut st = state.lock().unwrap();
        if method == "GET"
            && let Some(rest) = path.strip_prefix("/admin/members/")
            && let Ok(pid) = rest.parse::<u32>()
        {
            if let Some(skip) = st.members_drop_conn.get_mut(&(node, pid)) {
                if *skip > 0 {
                    *skip -= 1;
                } else {
                    return;
                }
            }
            if let Some((skip, dur)) = st.members_reply_delay.get_mut(&(node, pid)) {
                if *skip > 0 {
                    *skip -= 1;
                } else {
                    reply_delay = Some(*dur);
                }
            }
        }
        match method {
            "GET" => {
                if path == "/admin/node" {
                    (200, st.render_node(node))
                } else if path == "/admin/placement" {
                    (200, st.render_placement())
                } else if let Some(rest) = path.strip_prefix("/admin/members/") {
                    if let Ok(pid) = rest.parse::<u32>() {
                        st.render_members(node, pid)
                    } else {
                        (404, "{\"detail\":\"bad partition\"}".to_string())
                    }
                } else if let Some(rest) = path
                    .strip_prefix("/admin/commands/")
                    .or_else(|| path.strip_prefix("/admin/members/status/"))
                {
                    if let Ok(cid) = rest.parse::<u64>() {
                        match st.commands.get(&cid) {
                            Some(json) => (200, json.clone()),
                            None => (404, "{\"detail\":\"unknown command\"}".to_string()),
                        }
                    } else {
                        (404, "{\"detail\":\"bad command\"}".to_string())
                    }
                } else {
                    (404, "{\"detail\":\"not found\"}".to_string())
                }
            }
            "POST" => st.handle_post(node, path, &body),
            _ => (405, "{\"detail\":\"method not allowed\"}".to_string()),
        }
    };

    if let Some(dur) = reply_delay {
        let until = std::time::Instant::now() + dur;
        while std::time::Instant::now() < until && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(10));
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
    }

    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// Test 1: `zr-ctl format`
// ---------------------------------------------------------------------------

#[test]
fn format_checks_peers_refuses_existing_and_boots_in_runtime() {
    let fleet = MockFleet::start(701, 3);
    fleet.state.lock().unwrap().add_partition(0, &[0, 1, 2], 0);

    // Bind and immediately drop a TCP port so we have an unreachable address.
    let fresh_dead_addr = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let dead_addr = fresh_dead_addr();

    let tmp = TempDir::new("format");
    let members_spec = "0,peer=127.0.0.1:17100;1,peer=127.0.0.1:17101;2,peer=127.0.0.1:17102";

    // 0. Zero cluster_id is rejected at CLI usage time.
    let dir_zero = tmp.sub("zero-cluster-id");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_zero.to_str().unwrap(),
        "--cluster-id",
        "0",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
    ]);
    assert_eq!(code, 2, "expected EXIT_USAGE for --cluster-id 0: {stderr}");
    assert!(stderr.contains("non-zero"), "{stderr}");

    // 1. Active peer answers with matching cluster_id -> REFUSE (even with --confirm-unreachable!).
    let dir_active = tmp.sub("active-refused");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_active.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        fleet.addr(1),
        "--peer-admin",
        &dead_addr,
        "--confirm-unreachable",
    ]);
    assert_eq!(code, 1, "expected EXIT_REFUSED, got {code}: {stderr}");
    assert!(
        stderr.contains("active formed group"),
        "expected active-peer refusal: {stderr}"
    );
    assert!(
        !dir_active.join("p0000/replica/meta/superblock").exists(),
        "refused format must write nothing to disk"
    );

    // 1b. Blackholed peer 1 hangs past its probe timeout while peer 2 is live
    // and formed -> independent per-peer deadlines prevent starvation, so even
    // with --confirm-unreachable, format MUST refuse with "active formed group".
    let bh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    bh_listener.set_nonblocking(true).unwrap();
    let bh_addr = bh_listener.local_addr().unwrap().to_string();
    let bh_stop = Arc::new(AtomicBool::new(false));
    let bh_flag = bh_stop.clone();
    let bh_thread = thread::spawn(move || {
        let mut held = Vec::new();
        while !bh_flag.load(Ordering::Relaxed) {
            match bh_listener.accept() {
                Ok((s, _)) => held.push(s),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });
    let dir_bh = tmp.sub("blackhole-refused");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_bh.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &bh_addr,
        "--peer-admin",
        fleet.addr(1),
        "--timeout",
        "1s",
        "--confirm-unreachable",
    ]);
    bh_stop.store(true, Ordering::Relaxed);
    let _ = bh_thread.join();
    assert_eq!(code, 1, "expected EXIT_REFUSED, got {code}: {stderr}");
    assert!(
        stderr.contains("active formed group"),
        "blackholed peer 1 must not starve live formed peer 2: {stderr}"
    );
    assert!(
        !dir_bh.join("p0000/replica/meta/superblock").exists(),
        "refused format must write nothing to disk"
    );

    // 2. Unreachable peer WITHOUT --confirm-unreachable -> warns naming peer and refuses.
    let dead_addr = fresh_dead_addr();
    let dir_unreach = tmp.sub("unreachable-refused");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_unreach.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &dead_addr,
        "--timeout",
        "5s",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("warning: unreachable peer") && stderr.contains(&dead_addr),
        "must warn naming unreachable peer: {stderr}"
    );
    assert!(
        stderr.contains("--confirm-unreachable"),
        "must tell operator about --confirm-unreachable: {stderr}"
    );
    assert!(
        !dir_unreach.join("p0000/replica/meta/superblock").exists(),
        "unconfirmed unreachable peer must leave disk untouched"
    );

    // 3. Unreachable peer WITH --confirm-unreachable -> warns and cleanly formats.
    let dead_addr = fresh_dead_addr();
    let dir_clean = tmp.sub("clean-format");
    let (stdout, stderr) = ok_ctl(&[
        "format",
        "--dir",
        dir_clean.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &dead_addr,
        "--confirm-unreachable",
        "--json",
    ]);
    assert!(
        stderr.contains("warning: unreachable peer") && stderr.contains(&dead_addr),
        "{stderr}"
    );
    assert!(stdout.contains("\"formatted\":true"), "{stdout}");
    assert!(dir_clean.join("p0000/replica/meta/superblock").exists());
    assert!(dir_clean.join("p0000/replica/meta/superblock.1").exists());
    assert!(dir_clean.join("fleet.block").exists());
    assert!(dir_clean.join("fleet.block.1").exists());
    {
        let root_dir = zr_io::StdDir::open(&dir_clean, zr_io::StdOptions::default()).unwrap();
        match zr_runtime::fleet::open_fleet_block(&*root_dir).unwrap() {
            zr_runtime::fleet::FleetOpen::Formatted { block, repair } => {
                assert_eq!(repair, None);
                assert_eq!(block.cluster_id, 701);
                assert_eq!(block.node_id, 0);
                assert_eq!(block.partitions, 1);
            }
            other => panic!("expected formatted fleet.block, got {other:?}"),
        }
    }

    // 4. Re-formatting an already-formatted directory is refused!
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_clean.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--no-peer-check",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("already has a superblock"),
        "expected already-formatted refusal: {stderr}"
    );

    // 5. Non-empty batches or snapshots directory is refused!
    let dir_batches = tmp.sub("has-batches");
    std::fs::create_dir_all(dir_batches.join("p0000/replica/batches")).unwrap();
    std::fs::write(
        dir_batches.join("p0000/replica/batches/0000000000000001.batch"),
        b"x",
    )
    .unwrap();
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_batches.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--no-peer-check",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("log directory"), "{stderr}");

    let dir_snap = tmp.sub("has-snap");
    std::fs::create_dir_all(dir_snap.join("p0000/replica/snap")).unwrap();
    std::fs::write(dir_snap.join("p0000/replica/snap/snap-1.snap"), b"x").unwrap();
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_snap.to_str().unwrap(),
        "--cluster-id",
        "701",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--no-peer-check",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("snapshot directory"), "{stderr}");

    // 6. Boot a REAL `zr_runtime::Runtime` on `dir_clean` WITHOUT `new_group`!
    // Proves byte-for-byte superblock v4 + GroupArea v1 compatibility.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let links = Arc::new(TcpLinks::listen(0, listener, LinkConfig::default()).unwrap());
    let peer_addr: SocketAddr = links.local_addr();
    let cfg = GroupConfig::node(701, 0, SEED).with_peer_address(peer_addr.to_string());
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dir_clean).unwrap())
        .group(cfg, links as Arc<dyn PeerLinks>)
        .start()
        .expect("real Runtime must open zr-ctl formatted directory without new_group");
    let members = runtime
        .members(0)
        .expect("partition 0 must report membership");
    assert_eq!(members.cluster_id, 701);
    assert_eq!(members.node, 0);
    match members.state {
        PartitionSlotState::Active(active) => {
            assert_eq!(active.info.record.epoch, 0);
            assert_eq!(active.info.record.members.len(), 3);
            assert_eq!(active.durable_epoch, Some(0));
        }
        other => panic!("expected Active formatted member, got {other:?}"),
    }
    runtime.shutdown();

    // 7. Whole-node / empty-node `zr-ctl format --partitions 2 --replicas 3 --node 3 --routing-seed ...`
    //    writes `fleet.block` + `fleet.block.1` with zero superblocks and boots as an empty node
    //    serving formation `NotLeader` routes immediately.
    let dir_empty = tmp.sub("empty-node-format");
    let seed_hex: String = SEED.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let rich_members = "0,peer=127.0.0.1:17000,client=127.0.0.1:27000;\
                        1,peer=127.0.0.1:17001,client=127.0.0.1:27001;\
                        2,peer=127.0.0.1:17002,client=127.0.0.1:27002";
    let (empty_stdout, _) = ok_ctl(&[
        "format",
        "--dir",
        dir_empty.to_str().unwrap(),
        "--cluster-id",
        "702",
        "--partitions",
        "2",
        "--replicas",
        "3",
        "--node",
        "3",
        "--routing-seed",
        &seed_hex,
        "--members",
        rich_members,
        "--no-peer-check",
        "--json",
    ]);
    assert!(
        empty_stdout.contains("\"formatted\":true"),
        "{empty_stdout}"
    );
    assert!(
        empty_stdout.contains("\"held_partitions\":[]"),
        "{empty_stdout}"
    );
    assert!(dir_empty.join("fleet.block").exists());
    assert!(dir_empty.join("fleet.block.1").exists());
    assert!(!dir_empty.join("p0000").exists());
    assert!(!dir_empty.join("p0001").exists());

    let empty_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let empty_links = Arc::new(TcpLinks::listen(3, empty_listener, LinkConfig::default()).unwrap());
    let empty_peer_addr = empty_links.local_addr();
    let empty_cfg = GroupConfig::node(702, 3, SEED).with_peer_address(empty_peer_addr.to_string());
    let empty_rt = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&dir_empty).unwrap())
        .group(empty_cfg, empty_links as Arc<dyn PeerLinks>)
        .start()
        .expect("empty formatted node must boot and seed formation routes");
    let snap = empty_rt
        .placement_snapshot()
        .expect("empty formatted node exposes placement snapshot");
    assert_eq!(snap.cluster_id, 702);
    assert_eq!(snap.partitions, 2);
    assert_eq!(snap.entries.len(), 2);
    assert!(
        snap.entries
            .iter()
            .all(|e| !e.held_locally && e.members.len() == 3)
    );
    empty_rt.shutdown();
}

// ---------------------------------------------------------------------------
// Test 2: `zr-ctl drain <node>` across 16 partitions
// ---------------------------------------------------------------------------

#[test]
fn drain_transfers_all_sixteen_partitions_off_target_node_to_zero() {
    let fleet = MockFleet::start(702, 3);
    {
        let mut st = fleet.state.lock().unwrap();
        for p in 0..16u32 {
            st.add_partition(p, &[0, 1, 2], 0);
        }
    }

    // Connect to non-leader backup node 1 while node 0 leads all 16 partitions
    // to exercise leader discovery and redirect handling.
    let (stdout, _) = ok_ctl(&["--addr", fleet.addr(1), "--json", "drain", "0"]);
    assert!(stdout.contains("\"remaining_led\":0"), "{stdout}");
    assert!(stdout.contains("\"node\":0"), "{stdout}");

    {
        let st = fleet.state.lock().unwrap();
        let mut counts: BTreeMap<u16, u32> = BTreeMap::new();
        for p in st.partitions.values() {
            *counts.entry(p.leader).or_insert(0) += 1;
        }
        assert_eq!(
            counts.get(&0).copied().unwrap_or(0),
            0,
            "drained node 0 must lead 0 partitions: {counts:?}"
        );
        assert_eq!(
            counts.get(&1).copied().unwrap_or(0),
            8,
            "remaining nodes must split 16 partitions evenly: {counts:?}"
        );
        assert_eq!(
            counts.get(&2).copied().unwrap_or(0),
            8,
            "remaining nodes must split 16 partitions evenly: {counts:?}"
        );
    }

    // Idempotent second run does 0 additional transfers.
    let before_posts = fleet.state.lock().unwrap().post_log.len();
    let (stdout2, _) = ok_ctl(&["--addr", fleet.addr(1), "drain", "0"]);
    assert!(
        stdout2.contains("0 partition(s) transferred, 0 led"),
        "{stdout2}"
    );
    assert_eq!(fleet.state.lock().unwrap().post_log.len(), before_posts);
}

// ---------------------------------------------------------------------------
// Test 3: `zr-ctl placement`
// ---------------------------------------------------------------------------

#[test]
fn placement_renders_human_table_and_json() {
    let fleet = MockFleet::start(703, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        for p in 0..8u32 {
            let a = (p % 5) as u16;
            let b = ((p + 1) % 5) as u16;
            let c = ((p + 2) % 5) as u16;
            st.add_partition(p, &[a, b, c], a);
        }
    }

    let (table, _) = ok_ctl(&["--addr", fleet.addr(0), "placement"]);
    assert!(table.contains("cluster_id: 703"), "{table}");
    assert!(table.contains("partitions: 8"), "{table}");
    assert!(
        table.contains("PARTITION  EPOCH  VIEW  LEADER  MEMBERS"),
        "{table}"
    );
    assert!(
        table.contains("NODE  REPLICAS  PRIMARIES  DRAINING  CAUGHT_UP  UNHEARD"),
        "{table}"
    );
    assert!(table.contains("n0"), "{table}");

    let (json, _) = ok_ctl(&["--addr", fleet.addr(0), "--json", "placement"]);
    assert!(json.contains("\"cluster_id\":703"), "{json}");
    assert!(json.contains("\"partitions\":8"), "{json}");
    assert!(json.contains("\"entries\":["), "{json}");
    assert!(json.contains("\"nodes\":["), "{json}");
}

// ---------------------------------------------------------------------------
// Test 4: `zr-ctl move` (7-step, mid-step resume, `--max-moves`, `--cancel`)
// ---------------------------------------------------------------------------

#[test]
fn move_runs_seven_steps_resumes_after_interruption_enforces_max_moves_and_cancels() {
    let fleet = MockFleet::start(704, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        for p in 0..6u32 {
            st.add_partition(p, &[0, 1, 2], 0);
        }
        // Partition 6 is led by node 1 so moving node 0 exercises a non-leader source.
        st.add_partition(6, &[0, 1, 2], 1);
        // Exercise synchronous 200 transfer-leadership responses, catch-up polling,
        // and server-reported views_live gating on partition 0.
        st.use_sync_transfer = true;
        st.initial_catch_up_polls = 2;
        st.initial_needs_views
            .entry(0)
            .or_default()
            .insert("balances".to_string());
    }

    // 4a. Full 7-step move on partition 0 (0 -> 3) with catch-up polling,
    // explicit view rebuild (`balances`), synchronous leadership transfer off
    // leading node 0, atomic replace, durable commit, and forget.
    let (stdout, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "move",
        "0",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--views",
        "balances",
    ]);
    assert!(stdout.contains("\"join\""), "{stdout}");
    assert!(stdout.contains("\"catch-up\""), "{stdout}");
    assert!(stdout.contains("\"views\""), "{stdout}");
    assert!(stdout.contains("\"transfer\""), "{stdout}");
    assert!(stdout.contains("\"register\""), "{stdout}");
    assert!(stdout.contains("\"forget\""), "{stdout}");
    fleet.state.lock().unwrap().initial_catch_up_polls = 0;
    {
        let st = fleet.state.lock().unwrap();
        let p0 = &st.partitions[&0];
        assert_eq!(p0.epoch, 1);
        assert!(p0.members.iter().any(|&(n, _)| n == 3));
        assert!(!p0.members.iter().any(|&(n, _)| n == 0));
        assert_ne!(p0.leader, 0);
        assert!(p0.retired[&0].forgotten, "source node 0 must be forgotten");
    }

    // 4b. Interrupted mid-step resume on partition 1 (0 -> 3):
    // Stop after step 1 (join), then stop after step 4 (transfer), then finish, then idempotent re-run.
    let (s1, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--stop-after",
        "join",
    ]);
    assert!(s1.contains("\"stopped_after\":\"join\""), "{s1}");
    assert!(
        fleet.state.lock().unwrap().partitions[&1]
            .learners
            .contains_key(&3)
    );

    let (s2, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--stop-after",
        "transfer",
    ]);
    assert!(s2.contains("\"stopped_after\":\"transfer\""), "{s2}");
    assert!(
        !s2.contains("\"join\""),
        "resume must skip already-done join: {s2}"
    );
    assert!(s2.contains("\"transfer\""), "{s2}");
    assert_ne!(fleet.state.lock().unwrap().partitions[&1].leader, 0);

    let (s3, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
    ]);
    assert!(s3.contains("\"register\""), "{s3}");
    assert!(s3.contains("\"forget\""), "{s3}");
    assert!(s3.contains("\"stopped_after\":null"), "{s3}");

    // 4th run is strictly idempotent (zero POST mutations).
    let posts_before = fleet.state.lock().unwrap().post_log.len();
    let (s4, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--from-admin",
        fleet.addr(0),
    ]);
    assert!(s4.contains("already complete"), "{s4}");
    assert_eq!(fleet.state.lock().unwrap().post_log.len(), posts_before);

    // 4c. `--max-moves` enforcement (default 2 learners per node):
    // Start 2 paused learner joins on node 4 (partitions 2 & 3).
    for p in ["2", "3"] {
        ok_ctl(&[
            "--addr",
            fleet.addr(0),
            "move",
            p,
            "0",
            "4",
            "--at",
            fleet.addr(4),
            "--stop-after",
            "join",
        ]);
    }
    // 3rd concurrent learner on node 4 must be refused under default --max-moves=2!
    let posts_before = fleet.state.lock().unwrap().post_log.len();
    let (code, _, stderr) = err_ctl(&[
        "--addr",
        fleet.addr(0),
        "move",
        "4",
        "0",
        "4",
        "--at",
        fleet.addr(4),
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("--max-moves=2"),
        "expected --max-moves=2 refusal: {stderr}"
    );
    assert_eq!(
        fleet.state.lock().unwrap().post_log.len(),
        posts_before,
        "refused move must not POST join"
    );

    // Raising --max-moves=3 allows joining partition 4, and --cancel cleans it up.
    ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "move",
        "4",
        "0",
        "4",
        "--at",
        fleet.addr(4),
        "--max-moves",
        "3",
        "--stop-after",
        "join",
    ]);
    assert!(
        fleet.state.lock().unwrap().partitions[&4]
            .learners
            .contains_key(&4)
    );
    let (cancel_out, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "move",
        "4",
        "0",
        "4",
        "--at",
        fleet.addr(4),
        "--cancel",
    ]);
    assert!(cancel_out.contains("cancelled"), "{cancel_out}");
    assert!(
        !fleet.state.lock().unwrap().partitions[&4]
            .learners
            .contains_key(&4)
    );

    // 4d. `--stop-after commit` must stop BEFORE `Step::Forget` even when
    // replace commits immediately, leaving source node 0's data intact.
    let (sc, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "move",
        "5",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--stop-after",
        "commit",
    ]);
    assert!(sc.contains("\"stopped_after\":\"commit\""), "{sc}");
    assert!(!sc.contains("\"forget\""), "must not run forget: {sc}");
    {
        let st = fleet.state.lock().unwrap();
        let p5 = &st.partitions[&5];
        assert_eq!(p5.epoch, 1);
        assert!(p5.members.iter().any(|&(n, _)| n == 3));
        assert!(!p5.members.iter().any(|&(n, _)| n == 0));
        assert!(
            !p5.retired[&0].forgotten,
            "--stop-after commit must NOT forget source node 0"
        );
    }
    // Re-running with `--stop-after forget` placed BEFORE `move` must route
    // cleanly to `ops_cli` (not `members_cli::forget`) and finish Step 7.
    let (sf, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "--stop-after",
        "forget",
        "--json",
        "move",
        "5",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--from-admin",
        fleet.addr(0),
    ]);
    assert!(sf.contains("\"forget\""), "{sf}");
    assert!(fleet.state.lock().unwrap().partitions[&5].retired[&0].forgotten);

    // 4e. `--stop-after transfer` on a non-leader source (partition 6 led by
    // node 1) must stop BEFORE `Step::Register`, leaving node 3 as a learner.
    let (st_out, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "--json",
        "move",
        "6",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--stop-after",
        "transfer",
    ]);
    assert!(
        st_out.contains("\"stopped_after\":\"transfer\""),
        "{st_out}"
    );
    assert!(
        !st_out.contains("\"register\""),
        "must not advance past transfer into register: {st_out}"
    );
    {
        let st = fleet.state.lock().unwrap();
        let p6 = &st.partitions[&6];
        assert_eq!(p6.epoch, 0, "replace must not have registered");
        assert!(p6.members.iter().any(|&(n, _)| n == 0));
        assert!(!p6.members.iter().any(|&(n, _)| n == 3));
        assert!(p6.learners.contains_key(&3));
    }
}

// ---------------------------------------------------------------------------
// Test 5: `zr-ctl rebalance --plan` & `--apply` on uneven 5-node 8-partition fleet
// ---------------------------------------------------------------------------

#[test]
fn rebalance_plan_and_apply_balance_uneven_five_node_eight_partition_fleet() {
    let fleet = MockFleet::start(705, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        // Severely uneven: all 8 partitions on [0, 1, 2], all led by node 0; nodes 3 & 4 empty.
        for p in 0..8u32 {
            st.add_partition(p, &[0, 1, 2], 0);
        }
    }

    // Usage check: neither --plan nor --apply (or both) rejected with exit 2.
    let (c1, _, _) = err_ctl(&["--addr", fleet.addr(0), "rebalance"]);
    assert_eq!(c1, 2);
    let (c2, _, _) = err_ctl(&["--addr", fleet.addr(0), "rebalance", "--plan", "--apply"]);
    assert_eq!(c2, 2);

    // 5a. `--plan`: read-only (0 POSTs), plans moves & transfers bringing all 5 nodes
    // within `even_share + 1` for both replicas (<= 5) and primaries (<= 2).
    let (plan_text, _) = ok_ctl(&["--addr", fleet.addr(0), "rebalance", "--plan"]);
    assert!(plan_text.contains("rebalance plan"), "{plan_text}");
    assert!(plan_text.contains("replicas<=5"), "{plan_text}");
    assert!(plan_text.contains("primaries<=2"), "{plan_text}");

    let (plan_json, _) = ok_ctl(&["--addr", fleet.addr(0), "--json", "rebalance", "--plan"]);
    assert!(plan_json.contains("\"mode\":\"plan\""), "{plan_json}");
    assert!(plan_json.contains("\"replica_cap\":5"), "{plan_json}");
    assert!(plan_json.contains("\"primary_cap\":2"), "{plan_json}");
    assert!(plan_json.contains("\"stop\":null"), "{plan_json}");
    assert!(
        fleet.state.lock().unwrap().post_log.is_empty(),
        "rebalance --plan must never mutate state"
    );

    // 5b. `--apply`: executes moves strictly one at a time, then balances primaries.
    let (apply_out, _) = ok_ctl(&["--addr", fleet.addr(0), "rebalance", "--apply"]);
    assert!(
        apply_out.contains("rebalance --apply: complete"),
        "{apply_out}"
    );

    let st = fleet.state.lock().unwrap();
    assert!(
        st.max_concurrent_learners <= 1,
        "rebalance --apply must execute moves one at a time (saw {} concurrent learners)",
        st.max_concurrent_learners
    );

    let mut rep_counts: BTreeMap<u16, u32> = (0..5).map(|n| (n, 0)).collect();
    let mut pri_counts: BTreeMap<u16, u32> = (0..5).map(|n| (n, 0)).collect();
    for p in st.partitions.values() {
        assert_eq!(p.members.len(), 3);
        for &(n, _) in &p.members {
            *rep_counts.entry(n).or_insert(0) += 1;
        }
        *pri_counts.entry(p.leader).or_insert(0) += 1;
    }
    // 24 replicas / 5 nodes -> even_share = 4, bound <= 5 (4..=5).
    for (node, &count) in &rep_counts {
        assert!(
            (4..=5).contains(&count),
            "node {node} replica count {count} out of balanced range 4..=5: {rep_counts:?}"
        );
    }
    // 8 primaries / 5 nodes -> even_share = 1, bound <= 2 (1..=2).
    for (node, &count) in &pri_counts {
        assert!(
            (1..=2).contains(&count),
            "node {node} primary count {count} out of balanced range 1..=2: {pri_counts:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 6: `zr-ctl rebuild-view`
// ---------------------------------------------------------------------------

#[test]
fn rebuild_view_handles_success_refusal_and_named_flags() {
    let fleet = MockFleet::start(706, 3);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 0);
        st.add_partition(1, &[0, 1, 2], 1);
    }

    let (out1, _) = ok_ctl(&["--addr", fleet.addr(0), "rebuild-view", "0", "balances"]);
    assert!(
        out1.contains("partition 0 view 'balances' rebuilt"),
        "{out1}"
    );

    let (out2, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "--json",
        "rebuild-view",
        "--partition",
        "1",
        "--view",
        "totals",
    ]);
    assert!(out2.contains("\"status\":\"done\""), "{out2}");
    assert!(out2.contains("\"view\":\"totals\""), "{out2}");

    let (code, _, stderr) = err_ctl(&[
        "--addr",
        fleet.addr(0),
        "rebuild-view",
        "0",
        "nonexistent_view",
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("not_found") && stderr.contains("nonexistent_view"),
        "{stderr}"
    );

    // Extra positional arguments must be rejected with EXIT_USAGE (2).
    let (code, _, _) = err_ctl(&[
        "--addr",
        fleet.addr(0),
        "rebuild-view",
        "0",
        "balances",
        "extra_arg",
    ]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// Test 7: `zr-ctl move` across `pending -> open_entry` & foreign open entries
// ---------------------------------------------------------------------------

#[test]
fn move_handles_open_entry_matching_foreign_and_retry() {
    let fleet = MockFleet::start(707, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        // Partition 0: replace moves immediately from pending (null) into
        // open_entry for 3 polls before committing.
        st.add_partition(0, &[0, 1, 2], 1);
        st.partitions
            .get_mut(&0)
            .unwrap()
            .open_entry_polls_on_change = 3;

        // Partition 1: matching open_entry already open above commit; --cancel
        // must refuse as already handed out / committed.
        st.add_partition(1, &[0, 1, 2], 1);
        {
            let p1 = st.partitions.get_mut(&1).unwrap();
            p1.learners.insert(
                3,
                MockLearner {
                    stint: 200,
                    replace: Some((0, 0)),
                    catch_up_polls_left: 0,
                    views_rebuilt: BTreeSet::new(),
                    needs_views: BTreeSet::new(),
                },
            );
            p1.open_entry = Some(MockOpenEntry {
                proposed: vec![(3, 200), (1, 0), (2, 0)],
                old_member: Some((0, 0)),
                new_member: Some((3, 200)),
                polls_until_commit: None,
            });
        }

        // Partition 2: foreign open_entry (replace 2 -> 4) must NOT falsely
        // match our move (0 -> 3).
        st.add_partition(2, &[0, 1, 2], 1);
        st.partitions.get_mut(&2).unwrap().open_entry = Some(MockOpenEntry {
            proposed: vec![(0, 0), (1, 0), (4, 300)],
            old_member: Some((2, 0)),
            new_member: Some((4, 300)),
            polls_until_commit: None,
        });

        // Partition 3: transient entry_open and handed_out on POST /change
        // must retry cleanly before entering open_entry and committing.
        st.add_partition(3, &[0, 1, 2], 1);
        {
            let p3 = st.partitions.get_mut(&3).unwrap();
            p3.transient_change_refusals = vec!["entry_open", "handed_out"];
            p3.open_entry_polls_on_change = 2;
        }
    }

    // 7a. Matching open_entry with pending: null advances to Step::Commit
    // without issuing a second POST /admin/members/change.
    let (out0, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "0",
        "0",
        "3",
        "--at",
        fleet.addr(3),
    ]);
    assert!(out0.contains("step 6/7 committed durably"), "{out0}");
    {
        let st = fleet.state.lock().unwrap();
        let change_posts = st
            .post_log
            .iter()
            .filter(|(_, path, body)| {
                path == "/admin/members/change" && find_u64(body, "partition") == Some(0)
            })
            .count();
        assert_eq!(
            change_posts, 1,
            "move must not re-register while its own open_entry is active"
        );
        let p0 = &st.partitions[&0];
        assert!(p0.members.iter().any(|&(n, _)| n == 3));
        assert!(!p0.members.iter().any(|&(n, _)| n == 0));
        assert!(p0.retired[&0].forgotten);
    }

    // 7b. Matching open_entry is treated as handed_out: --cancel refuses cleanly.
    let (code1, _, stderr1) = err_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--cancel",
    ]);
    assert_eq!(code1, 1, "{stderr1}");
    assert!(
        stderr1.contains("already handed out or committed"),
        "{stderr1}"
    );

    // 7c. Foreign open_entry (replace 2 -> 4) must stop with OtherChange, never
    // matching move (0 -> 3); same for a foreign Add open_entry.
    let (code2, _, stderr2) = err_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "2",
        "0",
        "3",
        "--at",
        fleet.addr(3),
    ]);
    assert_eq!(code2, 1, "{stderr2}");
    assert!(
        stderr2.contains("another membership change is registered"),
        "{stderr2}"
    );
    {
        let mut st = fleet.state.lock().unwrap();
        st.partitions.get_mut(&2).unwrap().open_entry = Some(MockOpenEntry {
            proposed: vec![(0, 0), (1, 0), (2, 0), (4, 301)],
            old_member: None,
            new_member: Some((4, 301)),
            polls_until_commit: None,
        });
    }
    let (code2b, _, stderr2b) = err_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "2",
        "0",
        "3",
        "--at",
        fleet.addr(3),
    ]);
    assert_eq!(code2b, 1, "{stderr2b}");
    assert!(
        stderr2b.contains("another membership change is registered"),
        "{stderr2b}"
    );

    // 7d. Transient entry_open and handed_out during Step::Register retry
    // cleanly, then open_entry commits and forgets.
    let (out3, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "3",
        "0",
        "3",
        "--at",
        fleet.addr(3),
    ]);
    assert!(
        out3.contains("move partition 3 (0 -> 3): complete"),
        "{out3}"
    );
    {
        let st = fleet.state.lock().unwrap();
        let change_posts = st
            .post_log
            .iter()
            .filter(|(_, path, body)| {
                path == "/admin/members/change" && find_u64(body, "partition") == Some(3)
            })
            .count();
        assert_eq!(
            change_posts, 3,
            "expected 2 transient retries (entry_open, handed_out) + 1 accepted register"
        );
        let p3 = &st.partitions[&3];
        assert!(p3.members.iter().any(|&(n, _)| n == 3));
        assert!(!p3.members.iter().any(|&(n, _)| n == 0));
        assert!(p3.retired[&0].forgotten);
    }
}

#[test]
fn move_cancel_waits_for_settling_primary_and_durable_view_quorum() {
    let fleet = MockFleet::start(7_009, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        // Partition 0: primary is still settling (`loading_open_entry`) for 2
        // polls, after which `open_entry` for move (0 -> 3) appears -> cancel
        // MUST wait while settling and refuse with Committed, NEVER dropping 3!
        st.add_partition(0, &[0, 1, 2], 1);
        {
            let p0 = st.partitions.get_mut(&0).unwrap();
            p0.view = 2;
            p0.settling_polls_left = 3;
            p0.learners.insert(
                3,
                MockLearner {
                    stint: 401,
                    replace: Some((0, 0)),
                    catch_up_polls_left: 0,
                    needs_views: BTreeSet::new(),
                    views_rebuilt: BTreeSet::new(),
                },
            );
            p0.open_entry = Some(MockOpenEntry {
                proposed: vec![(1, 0), (2, 0), (3, 401)],
                old_member: Some((0, 0)),
                new_member: Some((3, 401)),
                polls_until_commit: None,
            });
        }
        // Partition 1: primary is settled in view 2 with NO open entry, but
        // backups still report durable_log_view == 1 (< 2) for 4 polls before
        // reaching durable_log_view == 2 -> cancel MUST wait until durable view
        // quorum is reached, then drop learner 3.
        st.add_partition(1, &[0, 1, 2], 1);
        {
            let p1 = st.partitions.get_mut(&1).unwrap();
            p1.view = 2;
            p1.durable_view_polls_left = 4;
            p1.learners.insert(
                3,
                MockLearner {
                    stint: 402,
                    replace: Some((0, 0)),
                    catch_up_polls_left: 0,
                    needs_views: BTreeSet::new(),
                    views_rebuilt: BTreeSet::new(),
                },
            );
        }
        // Partition 2: backups NEVER reach durable_log_view == 2 -> cancel with
        // short timeout MUST time out without ever calling drop-partition!
        st.add_partition(2, &[0, 1, 2], 1);
        {
            let p2 = st.partitions.get_mut(&2).unwrap();
            p2.view = 2;
            p2.durable_view_polls_left = usize::MAX;
            p2.learners.insert(
                3,
                MockLearner {
                    stint: 403,
                    replace: Some((0, 0)),
                    catch_up_polls_left: 0,
                    needs_views: BTreeSet::new(),
                    views_rebuilt: BTreeSet::new(),
                },
            );
        }
    }

    // 1. Settling primary hides open_entry for 2 polls, then reveals it ->
    // cancel stops with Committed and never drops learner 3.
    let (code0, _, stderr0) = err_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "0",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--cancel",
    ]);
    assert_eq!(code0, 1, "{stderr0}");
    assert!(
        stderr0.contains("already handed out or committed"),
        "{stderr0}"
    );
    {
        let st = fleet.state.lock().unwrap();
        assert_eq!(st.partitions[&0].settling_polls_left, 0);
        assert!(
            st.partitions[&0].learners.contains_key(&3),
            "learner 3 on p=0 must NOT have been dropped while primary was settling"
        );
        let drops_p0 = st
            .post_log
            .iter()
            .filter(|(_, path, body)| {
                path == "/admin/members/drop-partition" && find_u64(body, "partition") == Some(0)
            })
            .count();
        assert_eq!(drops_p0, 0);
    }

    // 2. Backups lag behind view 2 for 4 polls, then durably anchor view 2 ->
    // cancel waits until durable view quorum and then drops learner 3 cleanly.
    let (out1, _) = ok_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "1",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--cancel",
    ]);
    assert!(out1.contains("move partition 1"), "{out1}");
    {
        let st = fleet.state.lock().unwrap();
        assert_eq!(
            st.partitions[&1].durable_view_polls_left, 0,
            "cancel must have waited until backups durably anchored view 2"
        );
        assert!(!st.partitions[&1].learners.contains_key(&3));
        let drops_p1 = st
            .post_log
            .iter()
            .filter(|(_, path, body)| {
                path == "/admin/members/drop-partition" && find_u64(body, "partition") == Some(1)
            })
            .count();
        assert_eq!(drops_p1, 1);
    }

    // 3. Backups never durably anchor view 2 -> cancel times out without ever
    // calling drop-partition!
    let (code2, _, stderr2) = err_ctl(&[
        "--addr",
        fleet.addr(1),
        "move",
        "2",
        "0",
        "3",
        "--at",
        fleet.addr(3),
        "--cancel",
        "--timeout",
        "500ms",
    ]);
    assert_eq!(code2, 3, "{stderr2}");
    assert!(stderr2.contains("timed out"), "{stderr2}");
    {
        let st = fleet.state.lock().unwrap();
        assert!(
            st.partitions[&2].learners.contains_key(&3),
            "learner 3 on p=2 must remain intact without durable view quorum"
        );
        let drops_p2 = st
            .post_log
            .iter()
            .filter(|(_, path, body)| {
                path == "/admin/members/drop-partition" && find_u64(body, "partition") == Some(2)
            })
            .count();
        assert_eq!(drops_p2, 0);
    }
}

#[test]
fn move_and_cancel_report_refused_on_delayed_deadline_and_connect_on_transport_error() {
    let setup_learner_fleet = |cluster_id: u64, catch_up_polls: usize| {
        let fleet = MockFleet::start(cluster_id, 4);
        {
            let mut st = fleet.state.lock().unwrap();
            st.add_partition(0, &[0, 1, 2], 1);
            let p0 = st.partitions.get_mut(&0).unwrap();
            p0.view = 2;
            p0.durable_view_polls_left = 100;
            p0.learners.insert(
                3,
                MockLearner {
                    stint: 101,
                    replace: Some((0, 0)),
                    catch_up_polls_left: catch_up_polls,
                    needs_views: BTreeSet::new(),
                    views_rebuilt: BTreeSet::new(),
                },
            );
        }
        fleet
    };

    // 1. Cancel wait loop: overall deadline expires *inside* primary's
    // `GET /admin/members/0` reply (delayed 2s past a 500ms `--timeout`).
    {
        let fleet = setup_learner_fleet(7011, 0);
        fleet
            .state
            .lock()
            .unwrap()
            .members_reply_delay
            .insert((1, 0), (1, Duration::from_secs(2)));
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--at",
            fleet.addr(3),
            "--cancel",
            "--timeout",
            "500ms",
        ]);
        assert_eq!(
            code, 3,
            "deadline inside cancel primary poll must exit 3: {stderr}"
        );
        assert!(stderr.contains("timed out"), "{stderr}");
        let st = fleet.state.lock().unwrap();
        assert!(st.partitions[&0].learners.contains_key(&3));
        assert!(st.post_log.is_empty());
    }

    // 2. Cancel wait loop: overall deadline expires *inside* target learner's
    // `GET /admin/members/0` reply (must report timed-out exit 3, never false Done).
    {
        let fleet = setup_learner_fleet(7012, 0);
        fleet
            .state
            .lock()
            .unwrap()
            .members_reply_delay
            .insert((3, 0), (0, Duration::from_secs(2)));
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--at",
            fleet.addr(3),
            "--cancel",
            "--timeout",
            "500ms",
        ]);
        assert_eq!(
            code, 3,
            "deadline inside cancel learner poll must exit 3: {stderr}"
        );
        assert!(stderr.contains("timed out"), "{stderr}");
        let st = fleet.state.lock().unwrap();
        assert!(st.partitions[&0].learners.contains_key(&3));
        assert!(st.post_log.is_empty());
    }

    // 3a. Normal move wait loop: overall deadline expires *inside* primary's
    // `GET /admin/members/0` reply while waiting on learner catch-up.
    {
        let fleet = setup_learner_fleet(7013, 100);
        fleet
            .state
            .lock()
            .unwrap()
            .members_reply_delay
            .insert((1, 0), (2, Duration::from_secs(2)));
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--at",
            fleet.addr(3),
            "--timeout",
            "500ms",
        ]);
        assert_eq!(
            code, 3,
            "deadline inside move wait poll must exit 3: {stderr}"
        );
        assert!(stderr.contains("timed out"), "{stderr}");
    }

    // 3b. Stale-state safety: during `Step::Wait(Wait::OtherChange(_))` with a
    // full durable view quorum (where `MoveStep::give_up` would drop the learner
    // on fresh state), a timed-out re-read MUST keep the learner and NOT drop it
    // from stale cached state.
    {
        let fleet = setup_learner_fleet(7015, 0);
        {
            let mut st = fleet.state.lock().unwrap();
            let p0 = st.partitions.get_mut(&0).unwrap();
            p0.durable_view_polls_left = 0;
            p0.open_entry = Some(MockOpenEntry {
                proposed: vec![(0, 0), (1, 0), (2, 0), (4, 301)],
                old_member: None,
                new_member: Some((4, 301)),
                polls_until_commit: None,
            });
            st.members_reply_delay
                .insert((1, 0), (2, Duration::from_secs(2)));
        }
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--at",
            fleet.addr(3),
            "--timeout",
            "500ms",
        ]);
        assert_eq!(
            code, 3,
            "timed-out re-read in Step::Wait must exit 3: {stderr}"
        );
        assert!(stderr.contains("timed out"), "{stderr}");
        let st = fleet.state.lock().unwrap();
        assert!(
            st.partitions[&0].learners.contains_key(&3),
            "timed-out re-read must keep learner intact instead of dropping from stale state"
        );
        assert!(
            st.post_log.is_empty(),
            "expected zero drop-partition posts on timed-out re-read, got {:?}",
            st.post_log
        );
    }

    // 4a. Real transport error before deadline (closed port) must still exit 3.
    {
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap().to_string();
        drop(dead);
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            &dead_addr,
            "move",
            "0",
            "0",
            "3",
            "--at",
            &dead_addr,
            "--cancel",
            "--timeout",
            "5s",
        ]);
        assert_eq!(
            code, 3,
            "connection refused before deadline must exit 3: {stderr}"
        );
    }

    // 4b. Real mid-cancel transport error before deadline (EOF / dropped
    // connection from target learner) must still exit 3.
    {
        let fleet = setup_learner_fleet(7014, 0);
        fleet
            .state
            .lock()
            .unwrap()
            .members_drop_conn
            .insert((3, 0), 0);
        let (code, _, stderr) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--at",
            fleet.addr(3),
            "--cancel",
            "--timeout",
            "5s",
        ]);
        assert_eq!(
            code, 3,
            "mid-cancel dropped connection before deadline must exit 3: {stderr}"
        );
        let st = fleet.state.lock().unwrap();
        assert!(st.partitions[&0].learners.contains_key(&3));
        assert!(st.post_log.is_empty());
    }
}

fn spawn_canned_http_server(
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[test]
fn format_enforces_multi_member_peer_check_and_strict_404() {
    let tmp = TempDir::new("format-peer-check");
    let members_spec = "0,peer=127.0.0.1:17110;1,peer=127.0.0.1:17111;2,peer=127.0.0.1:17112";

    // 1. Multi-member format without --peer-admin, admin=, or --no-peer-check exits 1
    //    and leaves disk untouched.
    let dir_refused = tmp.sub("refused-no-peer-check");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_refused.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
    ]);
    assert_eq!(code, 1, "expected EXIT_REFUSED, got {code}: {stderr}");
    assert!(
        stderr.contains("refusing to format multi-member group without checking peers")
            && stderr.contains("--no-peer-check"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        std::fs::read_dir(&dir_refused).unwrap().next().is_none(),
        "refused format must not write anything to disk"
    );

    // 2. --no-peer-check on non-format subcommand is rejected at usage time.
    let (code, _, stderr) = err_ctl(&["--addr", "127.0.0.1:1", "--no-peer-check", "placement"]);
    assert_eq!(code, 2, "expected EXIT_USAGE, got {code}: {stderr}");
    assert!(stderr.contains("--no-peer-check"), "{stderr}");

    // 3. Explicit --no-peer-check permits offline multi-member initial bootstrap.
    let dir_offline = tmp.sub("offline-bootstrap");
    let (stdout, stderr) = ok_ctl(&[
        "format",
        "--dir",
        dir_offline.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--no-peer-check",
        "--json",
    ]);
    assert!(stdout.contains("\"formatted\":true"), "{stdout}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(dir_offline.join("p0000/replica/meta/superblock").exists());

    // 4. Plain-text 404 (e.g. non-admin listener or wrong path) is treated as unreachable.
    let (plain404_addr, plain404_stop, plain404_thread) =
        spawn_canned_http_server("404 Not Found", "text/plain", "not found");
    let dir_plain404_refuse = tmp.sub("plain404-refuse");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_plain404_refuse.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &plain404_addr,
    ]);
    assert_eq!(code, 1, "expected EXIT_REFUSED, got {code}: {stderr}");
    assert!(
        stderr.contains("warning: unreachable peer") && stderr.contains(&plain404_addr),
        "plain 404 must warn as unreachable: {stderr}"
    );
    assert!(
        std::fs::read_dir(&dir_plain404_refuse)
            .unwrap()
            .next()
            .is_none(),
        "unconfirmed plain 404 must not write anything to disk"
    );

    let dir_plain404_confirm = tmp.sub("plain404-confirm");
    let (stdout, stderr) = ok_ctl(&[
        "format",
        "--dir",
        dir_plain404_confirm.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &plain404_addr,
        "--confirm-unreachable",
        "--json",
    ]);
    plain404_stop.store(true, Ordering::Relaxed);
    let _ = plain404_thread.join();
    assert!(
        stderr.contains("warning: unreachable peer") && stderr.contains(&plain404_addr),
        "{stderr}"
    );
    assert!(
        stdout.contains(&format!("\"unreachable_peers\":[\"{plain404_addr}\"]")),
        "plain 404 must appear in unreachable_peers JSON: {stdout}"
    );

    // 5. JSON 404 with a wrong detail is also treated as unreachable.
    let (wrong_json_addr, wrong_json_stop, wrong_json_thread) = spawn_canned_http_server(
        "404 Not Found",
        "application/json",
        "{\"error\":\"notfound\",\"detail\":\"not found\"}",
    );
    let dir_wrong_json = tmp.sub("wrong-json404");
    let (code, _, stderr) = err_ctl(&[
        "format",
        "--dir",
        dir_wrong_json.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &wrong_json_addr,
    ]);
    wrong_json_stop.store(true, Ordering::Relaxed);
    let _ = wrong_json_thread.join();
    assert_eq!(code, 1, "expected EXIT_REFUSED, got {code}: {stderr}");
    assert!(
        stderr.contains("warning: unreachable peer") && stderr.contains(&wrong_json_addr),
        "wrong JSON 404 must be treated as unreachable: {stderr}"
    );

    // 6. Admin API's exact JSON 404 passes cleanly without warnings.
    let (admin404_addr, admin404_stop, admin404_thread) = spawn_canned_http_server(
        "404 Not Found",
        "application/json",
        "{\"error\":\"notfound\",\"detail\":\"no membership state for partition 0\"}",
    );
    let dir_admin404 = tmp.sub("admin404-ok");
    let (stdout, stderr) = ok_ctl(&[
        "format",
        "--dir",
        dir_admin404.to_str().unwrap(),
        "--cluster-id",
        "705",
        "--partition",
        "0",
        "--node",
        "0",
        "--members",
        members_spec,
        "--peer-admin",
        &admin404_addr,
        "--json",
    ]);
    admin404_stop.store(true, Ordering::Relaxed);
    let _ = admin404_thread.join();
    assert!(stderr.is_empty(), "valid admin 404 must not warn: {stderr}");
    assert!(
        stdout.contains("\"formatted\":true") && stdout.contains("\"unreachable_peers\":[]"),
        "{stdout}"
    );
}

#[test]
fn placement_filters_by_partition_and_node_in_text_and_json() {
    let fleet = MockFleet::start(709, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        for p in 0..8u32 {
            let a = (p % 5) as u16;
            let b = ((p + 1) % 5) as u16;
            let c = ((p + 2) % 5) as u16;
            st.add_partition(p, &[a, b, c], a);
        }
    }

    // Filter by --partition 3 (text).
    let (p_text, _) = ok_ctl(&["--addr", fleet.addr(0), "placement", "--partition", "3"]);
    assert!(
        p_text.contains("PARTITION  EPOCH  VIEW  LEADER  MEMBERS"),
        "{p_text}"
    );
    assert!(p_text.contains("\n3 "), "{p_text}");
    for other in [0, 1, 2, 4, 5, 6, 7] {
        assert!(!p_text.contains(&format!("\n{other} ")), "{p_text}");
    }

    // Filter by --partition 3 (json).
    let (p_json, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "placement",
        "--partition",
        "3",
    ]);
    assert!(p_json.contains("\"partition\":3"), "{p_json}");
    for other in [0, 1, 2, 4, 5, 6, 7] {
        assert!(
            !p_json.contains(&format!("\"partition\":{other}")),
            "{p_json}"
        );
    }

    // Filter by --node 2 (memberships: partitions 0, 1, 2, 5, 6, 7; not 3 or 4).
    let (n_text, _) = ok_ctl(&["--addr", fleet.addr(0), "placement", "--node", "2"]);
    assert!(
        n_text.contains("NODE  REPLICAS  PRIMARIES  DRAINING  CAUGHT_UP  UNHEARD"),
        "{n_text}"
    );
    for held in [0, 1, 2, 5, 6, 7] {
        assert!(n_text.contains(&format!("\n{held} ")), "{n_text}");
    }
    for absent in [3, 4] {
        assert!(!n_text.contains(&format!("\n{absent} ")), "{n_text}");
    }
    let node_section = n_text
        .split("NODE  REPLICAS  PRIMARIES  DRAINING  CAUGHT_UP  UNHEARD")
        .nth(1)
        .expect("node summary table");
    assert!(node_section.contains("\nn2 "), "{node_section}");
    for other in [0, 1, 3, 4] {
        assert!(
            !node_section.contains(&format!("\nn{other} ")),
            "{node_section}"
        );
    }

    // Filter by --node 2 (json).
    let (n_json, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "placement",
        "--node",
        "2",
    ]);
    for held in [0, 1, 2, 5, 6, 7] {
        assert!(
            n_json.contains(&format!("\"partition\":{held}")),
            "{n_json}"
        );
    }
    for absent in [3, 4] {
        assert!(
            !n_json.contains(&format!("\"partition\":{absent}")),
            "{n_json}"
        );
    }
    let nodes_part = n_json.split("\"nodes\":[").nth(1).expect("nodes array");
    assert!(nodes_part.contains("\"node\":2"), "{nodes_part}");
    for other in [0, 1, 3, 4] {
        assert!(
            !nodes_part.contains(&format!("\"node\":{other}")),
            "{nodes_part}"
        );
    }

    // Combined --partition 2 --node 2.
    let (both_json, _) = ok_ctl(&[
        "--addr",
        fleet.addr(0),
        "--json",
        "placement",
        "--partition",
        "2",
        "--node",
        "2",
    ]);
    assert!(both_json.contains("\"partition\":2"), "{both_json}");
    assert!(!both_json.contains("\"partition\":0"), "{both_json}");

    // Reject id=addr syntax on placement --node.
    let (code, _, err) = err_ctl(&[
        "--addr",
        fleet.addr(0),
        "placement",
        "--node",
        "2=127.0.0.1:9000",
    ]);
    assert_eq!(code, 2, "{err}");
}

#[test]
fn now_flag_only_accepted_on_rebalance_and_help_and_scheme_checks() {
    let fleet = MockFleet::start(710, 5);
    {
        let mut st = fleet.state.lock().unwrap();
        for p in 0..8u32 {
            let a = (p % 5) as u16;
            let b = ((p + 1) % 5) as u16;
            let c = ((p + 2) % 5) as u16;
            st.add_partition(p, &[a, b, c], a);
        }
    }

    // --now is rejected on non-rebalance ops subcommands.
    for args in [
        &["--addr", fleet.addr(0), "--now", "placement"][..],
        &["--addr", fleet.addr(0), "--now", "drain", "0"][..],
        &["--addr", fleet.addr(0), "--now", "move", "0", "0", "4"][..],
        &["--now", "format"][..],
        &["--addr", fleet.addr(0), "--now", "rebuild-view", "0", "v"][..],
        &["--addr", fleet.addr(0), "--now", "accept-loss", "0"][..],
    ] {
        let (code, _, err) = err_ctl(args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(
            err.contains("--now is only valid for rebalance"),
            "{args:?}: {err}"
        );
    }

    // --now is accepted on rebalance.
    let (reb_out, _) = ok_ctl(&["--addr", fleet.addr(0), "rebalance", "--plan", "--now"]);
    assert!(reb_out.contains("rebalance plan"), "{reb_out}");

    // Top-level help lists archive, membership commands, and fleet commands.
    let (top_help, _) = ok_ctl(&["--help"]);
    for token in [
        "archive",
        "members",
        "add",
        "remove",
        "replace",
        "address",
        "drop-change",
        "forget",
        "new-group",
        "format",
        "drain",
        "placement",
        "move",
        "rebalance",
        "rebuild-view",
        "accept-loss",
    ] {
        assert!(top_help.contains(token), "missing {token} in:\n{top_help}");
    }

    // `zr-ctl --help <subcommand>` and `zr-ctl -h <subcommand>` match `<subcommand> --help`.
    for sub in [
        "members",
        "add",
        "remove",
        "replace",
        "address",
        "drop-change",
        "forget",
        "new-group",
        "format",
        "drain",
        "placement",
        "move",
        "rebalance",
        "rebuild-view",
        "accept-loss",
    ] {
        let (suffix, _) = ok_ctl(&[sub, "--help"]);
        let (prefix_long, _) = ok_ctl(&["--help", sub]);
        let (prefix_short, _) = ok_ctl(&["-h", sub]);
        assert_eq!(prefix_long, suffix, "subcommand {sub} --help mismatch");
        assert_eq!(prefix_short, suffix, "subcommand {sub} -h mismatch");
        assert!(
            suffix.contains("--timeout"),
            "missing --timeout in {sub} help: {suffix}"
        );
        assert!(
            suffix.contains("--token-file"),
            "missing --token-file in {sub} help: {suffix}"
        );
        assert!(
            suffix.contains("--tls"),
            "missing --tls in {sub} help: {suffix}"
        );
        assert!(
            suffix.contains("--json"),
            "missing --json in {sub} help: {suffix}"
        );
    }

    let (placement_help, _) = ok_ctl(&["placement", "--help"]);
    assert!(
        placement_help.contains("--partition <p>"),
        "{placement_help}"
    );
    assert!(placement_help.contains("--node <id>"), "{placement_help}");
    let (rebalance_help, _) = ok_ctl(&["rebalance", "--help"]);
    assert!(rebalance_help.contains("--now"), "{rebalance_help}");

    // Scheme validation: reject http:// + --tls, mixed schemes, and unsupported schemes.
    let http_addr = format!("http://{}", fleet.addr(0));
    let (code, _, err) = err_ctl(&["--addr", &http_addr, "--tls", "placement"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("http://"), "{err}");

    let (code, _, err) = err_ctl(&["--addr", &http_addr, "--tls", "members"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("http://"), "{err}");

    let (code, _, err) = err_ctl(&[
        "--addr",
        &http_addr,
        "--at",
        "https://127.0.0.1:9999",
        "members",
    ]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("http://"), "{err}");

    let (code, _, err) = err_ctl(&["--addr", "ftp://127.0.0.1:9999", "placement"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("unsupported URL scheme"), "{err}");

    // Plain http:// with trailing slash succeeds on both placement and members.
    let http_slash = format!("{http_addr}/");
    let (p_http, _) = ok_ctl(&["--addr", &http_slash, "placement"]);
    assert!(p_http.contains("cluster_id: 710"), "{p_http}");
    let (m_http, _) = ok_ctl(&["--addr", &http_slash, "members"]);
    assert!(m_http.contains("partition 0"), "{m_http}");
}

#[cfg(all(feature = "dir", feature = "archive"))]
#[test]
fn zr_ctl_help_covers_documented_commands_and_flags() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let ops = std::fs::read_to_string(root.join("docs/OPERATIONS.md")).unwrap();
    let placement = std::fs::read_to_string(root.join("docs/PLACEMENT.md")).unwrap();
    let (top_help, _) = ok_ctl(&["--help"]);

    let mut help_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut help_for = |sub: &str| -> String {
        if let Some(h) = help_cache.get(sub) {
            return h.clone();
        }
        let text = match sub {
            "view" => {
                let mut combined = ok_ctl(&["view", "--help"]).0;
                for nested in ["status", "check", "backup", "restore", "put-run", "rebuild"] {
                    combined.push('\n');
                    combined.push_str(&ok_ctl(&["view", nested, "--help"]).0);
                }
                combined
            }
            "archive" => {
                let mut combined = ok_ctl(&["archive", "--help"]).0;
                for nested in ["verify", "head", "compare", "restore", "rebuild"] {
                    combined.push('\n');
                    combined.push_str(&ok_ctl(&["archive", nested, "--help"]).0);
                }
                combined
            }
            _ => ok_ctl(&[sub, "--help"]).0,
        };
        help_cache.insert(sub.to_string(), text.clone());
        text
    };

    let extract_flags = |s: &str| -> Vec<String> {
        let mut flags = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 2 < bytes.len() {
            if bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2].is_ascii_lowercase() {
                let start = i;
                i += 2;
                while i < bytes.len() && (bytes[i].is_ascii_lowercase() || bytes[i] == b'-') {
                    i += 1;
                }
                flags.push(s[start..i].to_string());
            } else {
                i += 1;
            }
        }
        flags
    };

    // 1. Check every row in `docs/OPERATIONS.md`'s `### `zr-ctl` subcommands` table.
    let table = ops
        .split("### `zr-ctl` subcommands")
        .nth(1)
        .and_then(|s| s.split("**`zr-ctl` exit statuses:**").next())
        .expect("zr-ctl subcommands table");
    let mut table_rows = 0usize;
    let mut known_subs: BTreeSet<String> = BTreeSet::new();
    for line in table.lines() {
        if !line.starts_with("| `") {
            continue;
        }
        let cols: Vec<&str> = line.trim().trim_matches('|').split('|').collect();
        let sub = cols[0].trim().trim_matches('`');
        assert!(
            top_help.contains(sub),
            "top-level zr-ctl --help missing documented subcommand `{sub}`"
        );
        let help = help_for(sub);
        // Only column 1 (skipping escaped pipe splitting by joining cols[1..cols.len()-1]).
        let flag_col = cols[1..cols.len() - 1].join(" ").replace('`', "");
        for flag in extract_flags(&flag_col) {
            assert!(
                help.contains(&flag),
                "`zr-ctl {sub} --help` missing documented flag `{flag}`:\n{help}"
            );
        }
        known_subs.insert(sub.to_string());
        table_rows += 1;
    }
    assert!(table_rows >= 25, "parsed too few table rows: {table_rows}");

    // 2. Check every backticked `zr-ctl ...` span and fenced `zr-ctl ...` command
    //    in both `docs/OPERATIONS.md` and `docs/PLACEMENT.md`.
    let check_cmd = |doc_name: &str, cmd: &str, help_for: &mut dyn FnMut(&str) -> String| {
        let cleaned = cmd.replace(['(', ')', '[', ']', ',', '`', ';'], " ");
        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        let Some(pos) = tokens.iter().position(|t| *t == "zr-ctl") else {
            return;
        };
        let mut sub: Option<&str> = None;
        let mut i = pos + 1;
        let mut flags = Vec::new();
        while i < tokens.len() {
            let t = tokens[i];
            if t.starts_with("--") {
                flags.extend(extract_flags(t));
                if sub.is_none()
                    && i + 1 < tokens.len()
                    && !tokens[i + 1].starts_with("--")
                    && !known_subs.contains(tokens[i + 1])
                {
                    i += 1;
                }
            } else if sub.is_none() && t.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                sub = Some(t);
            }
            i += 1;
        }
        if let Some(sub) = sub {
            assert!(
                known_subs.contains(sub),
                "{doc_name} references unknown zr-ctl subcommand `{sub}` in `{cmd}`"
            );
            let help = help_for(sub);
            for flag in flags {
                assert!(
                    help.contains(&flag),
                    "{doc_name}: `zr-ctl {sub} --help` missing flag `{flag}` from `{cmd}`:\n{help}"
                );
            }
        }
    };

    for (doc_name, text) in [
        ("docs/OPERATIONS.md", ops.as_str()),
        ("docs/PLACEMENT.md", placement.as_str()),
    ] {
        // Backticked spans
        let mut rest = text;
        while let Some(start) = rest.find("`zr-ctl ") {
            let after = &rest[start + 1..];
            if let Some(end) = after.find('`') {
                check_cmd(doc_name, &after[..end], &mut help_for);
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
        // Fenced shell blocks
        let mut in_fence = false;
        let mut buf = String::new();
        for line in text.lines() {
            if line.starts_with("```") {
                in_fence = !in_fence;
                buf.clear();
                continue;
            }
            if !in_fence {
                continue;
            }
            let trimmed = line.trim();
            if let Some(cont) = trimmed.strip_suffix('\\') {
                buf.push_str(cont.trim());
                buf.push(' ');
            } else {
                buf.push_str(trimmed);
                if buf.starts_with("zr-ctl ") {
                    check_cmd(doc_name, &buf, &mut help_for);
                }
                buf.clear();
            }
        }
    }
}

fn spawn_simple_http(
    handler: impl Fn(&str) -> (&'static str, String) + Send + Sync + 'static,
) -> (String, Arc<AtomicBool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handler = Arc::new(handler);
    let handle = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if content_len > 0 {
                        let mut body_buf = vec![0u8; content_len.min(64 * 1024)];
                        let _ = std::io::Read::read_exact(&mut reader, &mut body_buf);
                    }
                    let (status, body) = handler(&req_line);
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[test]
fn pending_202_timeout_and_http_404_503_exit_3_with_outcome_unknown() {
    // 1. Accepted 202 command that stays pending past --timeout exits 3 and names
    //    the command ID, poll path, and "outcome unknown".
    let (pending_addr, p_stop, p_handle) = spawn_simple_http(|req| {
        if req.starts_with("GET /admin/node ") {
            (
                "200 OK",
                r#"{"node":0,"cluster":801,"partitions":[]}"#.to_string(),
            )
        } else if req.starts_with("GET /admin/members/0 ") {
            (
                "200 OK",
                r#"{"partition":0,"cluster":801,"node":0,"state":"active","role":"member","consensus_role":"primary","stint":1,"epoch":1,"durable_epoch":1,"leader":0,"pending":{"change":{"kind":"add","member":{"node":3,"stint":7}}},"record":{"epoch":1,"q":1,"hash":1,"first_view":0,"members":[{"node":0,"stint":1,"addresses":[]}]}}"#.to_string(),
            )
        } else if req.starts_with("POST /admin/members/drop-change ") {
            ("202 Accepted", r#"{"command":4242}"#.to_string())
        } else if req.starts_with("GET /admin/commands/4242 ") {
            (
                "200 OK",
                r#"{"command":4242,"status":"pending"}"#.to_string(),
            )
        } else {
            ("404 Not Found", r#"{"detail":"not found"}"#.to_string())
        }
    });
    let (code, _, stderr) = err_ctl(&[
        "--addr",
        &pending_addr,
        "--timeout",
        "350ms",
        "drop-change",
        "0",
        "--node",
        "3",
        "--stint",
        "7",
    ]);
    assert_eq!(code, 3, "pending 202 timeout must exit 3: {stderr}");
    assert!(stderr.contains("outcome unknown"), "{stderr}");
    assert!(stderr.contains("4242"), "{stderr}");
    assert!(stderr.contains("/admin/commands/4242"), "{stderr}");
    p_stop.store(true, Ordering::Relaxed);
    let _ = p_handle.join();

    // 2. Listener returning HTTP 404 or 503 exits 3 (not 1).
    for (status, expected_text) in [("404 Not Found", "404"), ("503 Service Unavailable", "503")] {
        let (addr, stop, handle) = spawn_simple_http(move |req| {
            if req.starts_with("GET /admin/node ") {
                (
                    "200 OK",
                    r#"{"node":0,"cluster":802,"partitions":[{"partition":0,"role":"member"}]}"#
                        .to_string(),
                )
            } else {
                (status, r#"{"detail":"simulated failure"}"#.to_string())
            }
        });
        let (c, _, e) = err_ctl(&["--addr", &addr, "members", "0"]);
        assert_eq!(c, 3, "HTTP {status} must exit 3: {e}");
        assert!(e.contains(expected_text), "{e}");
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    // 3. Step::Forget must NOT swallow HTTP 404 or 503 from a reachable source.
    for status in ["404 Not Found", "503 Service Unavailable"] {
        let (bad_src, bs_stop, bs_handle) = spawn_simple_http(move |_req| {
            (status, r#"{"detail":"source listener error"}"#.to_string())
        });
        let bad_src_arg = bad_src.clone();
        let fleet = MockFleet::start(803, 4);
        {
            let mut st = fleet.state.lock().unwrap();
            st.add_partition(0, &[1, 2, 3], 1);
            let p0 = st.partitions.get_mut(&0).unwrap();
            p0.epoch = 2;
            for &(m, _) in &p0.members {
                p0.durable_epoch.insert(m, 2);
            }
            p0.retired.insert(
                0,
                MockRetired {
                    stint: 0,
                    epoch: 2,
                    forgotten: false,
                    stale_epoch: None,
                    stale_members: None,
                },
            );
            st.admin_addrs.insert(0, bad_src);
        }
        let (c, _, e) = err_ctl(&[
            "--addr",
            fleet.addr(1),
            "move",
            "0",
            "0",
            "3",
            "--from-admin",
            &bad_src_arg,
        ]);
        assert_eq!(
            c, 3,
            "Step::Forget HTTP {status} from reachable source must exit 3 (not swallowed): {e}"
        );
        bs_stop.store(true, Ordering::Relaxed);
        let _ = bs_handle.join();
    }
}

#[test]
fn move_and_rebalance_report_forget_pending_for_missing_or_unreachable_source() {
    // 1. `move` with no source admin address exits 0 and reports forget pending.
    let fleet = MockFleet::start(804, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 1);
        st.admin_addrs.remove(&0);
    }
    let addr1 = fleet.addr(1).to_string();
    let addr3 = fleet.addr(3).to_string();

    let (move_text, _) = ok_ctl(&["--addr", &addr1, "move", "0", "0", "3", "--at", &addr3]);
    assert!(
        move_text.contains("complete, forget pending"),
        "{move_text}"
    );
    assert!(
        move_text.contains("zr-ctl forget --all-safe"),
        "{move_text}"
    );

    // Re-run when already committed and source admin address is still unknown.
    let (rerun_text, _) = ok_ctl(&["--addr", &addr1, "move", "0", "0", "3", "--at", &addr3]);
    assert!(
        rerun_text.contains("already complete, forget pending"),
        "{rerun_text}"
    );

    let (rerun_json, _) = ok_ctl(&[
        "--addr", &addr1, "--json", "move", "0", "0", "3", "--at", &addr3,
    ]);
    assert!(
        rerun_json.contains("\"forget_pending\":true"),
        "{rerun_json}"
    );

    // 2. `rebalance --apply --without 0` when retired source 0's admin address is unknown.
    let reb_unknown = MockFleet::start(805, 5);
    {
        let mut st = reb_unknown.state.lock().unwrap();
        for p in 0..8u32 {
            st.add_partition(p, &[0, 1, 2], 1);
        }
        st.admin_addrs.remove(&0);
    }
    let (reb_text, _) = ok_ctl(&[
        "--addr",
        reb_unknown.addr(1),
        "rebalance",
        "--apply",
        "--without",
        "0",
    ]);
    assert!(
        reb_text.contains("rebalance --apply: complete"),
        "{reb_text}"
    );
    assert!(reb_text.contains("forget pending"), "{reb_text}");
    assert!(reb_text.contains("node 0"), "{reb_text}");
    assert!(reb_text.contains("zr-ctl forget --all-safe"), "{reb_text}");

    // 3. `rebalance --apply --now --without 0` JSON when retired source 0 is unreachable.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let reb_unreach = MockFleet::start(806, 5);
    {
        let mut st = reb_unreach.state.lock().unwrap();
        for p in 0..8u32 {
            st.add_partition(p, &[0, 1, 2], 1);
        }
        st.admin_addrs.insert(0, dead_addr);
    }
    let (reb_json, _) = ok_ctl(&[
        "--addr",
        reb_unreach.addr(1),
        "--json",
        "rebalance",
        "--apply",
        "--now",
        "--without",
        "0",
    ]);
    assert!(reb_json.contains("\"forget_pending\":[{"), "{reb_json}");
    assert!(reb_json.contains("\"node\":0"), "{reb_json}");
    assert!(reb_json.contains("\"partition\":"), "{reb_json}");
}

#[test]
fn ctl_replace_rotates_past_retired_and_stalled_nodes_within_per_poll_timeout() {
    let fleet = MockFleet::start(811, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 0);
        let p0 = st.partitions.get_mut(&0).unwrap();
        p0.open_entry_polls_on_change = 1;
        p0.leader_on_commit = Some(1);
        // Pre-seed node 0's retired record so once committed it reports stale epoch 0.
        p0.retired.insert(
            0,
            MockRetired {
                stint: 0,
                epoch: 0,
                forgotten: false,
                stale_epoch: Some(0),
                stale_members: Some(vec![(0, 0), (1, 0), (2, 0)]),
            },
        );
        // cmd_replace starts wait polling at node 1: let poll 1 discover
        // [1, 0, 2] and leave open_entry at 0 polls remaining, then hang 12 s
        // on node 1 (past the 5 s per-poll and 9 s overall timeouts). Rotation
        // visits node 0 (commits and reports retired at stale epoch 0), then
        // node 2 succeeds.
        st.members_reply_delay
            .insert((1, 0), (1, Duration::from_secs(12)));
    }
    let addr0 = fleet.addr(0).to_string();
    let addr3 = fleet.addr(3).to_string();
    let started = std::time::Instant::now();
    let (stdout, stderr) = ok_ctl(&[
        "--addr",
        &addr0,
        "--timeout",
        "9s",
        "replace",
        "0",
        "0",
        "3",
        "--at",
        &addr3,
    ]);
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "replace took {:?}: stdout={stdout} stderr={stderr}",
        started.elapsed()
    );
}

#[test]
fn ctl_replace_timeout_preserves_last_snapshot_alongside_subsequent_poll_error() {
    let fleet = MockFleet::start(812, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 0);
        let p0 = st.partitions.get_mut(&0).unwrap();
        p0.open_entry_polls_on_change = 1000;
        // cmd_replace reads node 0 once during resolve_primary and starts wait
        // polling at node 1: let node 1 return one snapshot, then drop all
        // subsequent GET /admin/members/0 connections across nodes 0, 1, and 2.
        st.members_drop_conn.insert((0, 0), 1);
        st.members_drop_conn.insert((1, 0), 1);
        st.members_drop_conn.insert((2, 0), 0);
    }
    let addr0 = fleet.addr(0).to_string();
    let addr3 = fleet.addr(3).to_string();
    let (code, _stdout, stderr) = err_ctl(&[
        "--addr",
        &addr0,
        "--timeout",
        "900ms",
        "replace",
        "0",
        "0",
        "3",
        "--at",
        &addr3,
    ]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains("last snapshot from"),
        "timeout diagnostic lost last snapshot: {stderr}"
    );
    assert!(
        stderr.contains("last error from"),
        "timeout diagnostic lost subsequent poll error: {stderr}"
    );
}

#[test]
fn ctl_move_advances_to_newer_target_epoch_on_concurrent_promotion_without_rejoining() {
    let fleet = MockFleet::start(813, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 0);
        st.promote_on_members_get.insert(
            (3, 0),
            PromoteAction {
                skip: 0,
                old_node: 0,
                old_stint: 0,
                new_node: 3,
                new_stint: 150,
                new_leader: 1,
            },
        );
    }
    let addr0 = fleet.addr(0).to_string();
    let addr3 = fleet.addr(3).to_string();
    let (stdout, stderr) = ok_ctl(&["--addr", &addr0, "move", "0", "0", "3", "--at", &addr3]);
    assert!(
        stdout.contains("complete"),
        "expected move completion: stdout={stdout} stderr={stderr}"
    );
    let st = fleet.state.lock().unwrap();
    let joins = st
        .post_log
        .iter()
        .filter(|(_, path, _)| path == "/admin/members/join")
        .count();
    let changes = st
        .post_log
        .iter()
        .filter(|(_, path, _)| path == "/admin/members/change")
        .count();
    assert_eq!(joins, 0, "unexpected join POSTs: {:?}", st.post_log);
    assert_eq!(changes, 0, "unexpected change POSTs: {:?}", st.post_log);
}

#[test]
fn ctl_move_retries_cleanly_when_join_races_concurrent_promotion_with_already_member() {
    let fleet = MockFleet::start(814, 4);
    {
        let mut st = fleet.state.lock().unwrap();
        st.add_partition(0, &[0, 1, 2], 0);
        st.promote_on_join_post.insert(
            (3, 0),
            PromoteAction {
                skip: 0,
                old_node: 0,
                old_stint: 0,
                new_node: 3,
                new_stint: 151,
                new_leader: 1,
            },
        );
    }
    let addr0 = fleet.addr(0).to_string();
    let addr3 = fleet.addr(3).to_string();
    let (stdout, stderr) = ok_ctl(&["--addr", &addr0, "move", "0", "0", "3", "--at", &addr3]);
    assert!(
        stdout.contains("complete"),
        "expected move completion: stdout={stdout} stderr={stderr}"
    );
    let st = fleet.state.lock().unwrap();
    let joins = st
        .post_log
        .iter()
        .filter(|(_, path, _)| path == "/admin/members/join")
        .count();
    let changes = st
        .post_log
        .iter()
        .filter(|(_, path, _)| path == "/admin/members/change")
        .count();
    assert_eq!(joins, 1, "expected exactly 1 join POST: {:?}", st.post_log);
    assert_eq!(changes, 0, "unexpected change POSTs: {:?}", st.post_log);
}
