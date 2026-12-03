//! A group whose replicas are separate processes: `zr-bench node` started
//! three times on the loopback interface forms a group that commits a
//! command, over plain links and over TLS, a node waits for the others
//! before it starts its replicas, and a node stops after its set time.
//! `zr-bench drive` runs the cases of `cluster` against such a group, with
//! its logs in memory and on disk, and with `--callers on` the node that is
//! the primary runs them with callers of its own. `zr-bench link` times a
//! message that goes round between two such processes with no runtime
//! behind their links.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use zero_rs_bench::Load;
use zero_rs_bench::drive::{RemoteGroup, drive_loop};
use zr_client::{Client, GroupClient, RefusalCode, Reply};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

/// How many seconds a node of these tests runs if its test does not end it
/// sooner, so that a test that fails leaves no process behind for long.
const BACKSTOP: &str = "120";

/// The names of the replicas of the group whose links go over TLS, in the
/// order of their numbers.
const NAMES: [&str; 3] = [
    "replica-0.group.test",
    "replica-1.group.test",
    "replica-2.group.test",
];

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

/// One `zr-bench node` process. It is killed when this is dropped.
struct NodeProcess {
    child: Child,
    began: Instant,
    /// Each line it prints, with when it came from its start.
    lines: Receiver<(Duration, String)>,
    /// The lines it has printed that were waited through, and once it has
    /// been ended, all it printed.
    said: Vec<String>,
    /// When each line of `said` came, from its start.
    when: Vec<Duration>,
    errors: Option<JoinHandle<Vec<(Duration, String)>>>,
    /// What [`NodeProcess::end`] found, once it has run.
    story: Option<String>,
}

impl NodeProcess {
    fn start(args: &[String]) -> NodeProcess {
        let began = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the node started");
        let stdout = child.stdout.take().expect("a pipe");
        let stderr = child.stderr.take().expect("a pipe");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send((began.elapsed(), line)).is_err() {
                    break;
                }
            }
        });
        let errors = std::thread::spawn(move || {
            BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
                .map(|line| (began.elapsed(), line))
                .collect()
        });
        NodeProcess {
            child,
            began,
            lines,
            said: Vec::new(),
            when: Vec::new(),
            errors: Some(errors),
            story: None,
        }
    }

    /// Waits for the node to print a line that holds `what`, and returns
    /// the line. If the node ends first, or prints no such line in time,
    /// the node is ended and the error says what it printed and what it
    /// wrote to its standard error, which holds the reason.
    fn line_with(&mut self, what: &str) -> Result<String, String> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.next_line(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) if line.contains(what) => return Ok(line),
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => {
                    let story = self.end();
                    return Err(format!("no line with {what:?} in {PATIENCE:?}; {story}"));
                }
                Err(RecvTimeoutError::Disconnected) => return Err(self.end()),
            }
        }
    }

    /// The next line the node prints, if it comes within `wait`; the error
    /// is that it did not, or that the node has ended.
    fn next_line(&mut self, wait: Duration) -> Result<String, RecvTimeoutError> {
        let (at, line) = self.lines.recv_timeout(wait)?;
        self.said.push(line.clone());
        self.when.push(at);
        Ok(line)
    }

    /// Waits for the node to end by itself, and says whether it ended
    /// well. A node that does not end in time did not.
    fn ended_well(&mut self) -> bool {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return false,
            }
        }
    }

    /// Ends the node if it has not ended, and says how it ended, what it
    /// printed and what it wrote to its standard error, each line with when
    /// it came from the node's start.
    fn end(&mut self) -> String {
        if let Some(story) = &self.story {
            return story.clone();
        }
        let looked = self.began.elapsed();
        let by = match self.child.try_wait() {
            Ok(Some(_)) => "had ended by itself",
            _ => {
                let _ = self.child.kill();
                "was ended by the test"
            }
        };
        let status = match self.child.wait() {
            Ok(status) => status.to_string(),
            Err(e) => e.to_string(),
        };
        let mut story = format!("{by} at {looked:.3?} ({status})");
        // What it printed and was not yet waited through.
        while let Ok((at, line)) = self.lines.recv_timeout(Duration::from_secs(1)) {
            self.said.push(line);
            self.when.push(at);
        }
        for (at, line) in self.when.iter().zip(&self.said) {
            let _ = write!(story, "\n  printed at {at:.3?}: {line}");
        }
        let errors = self
            .errors
            .take()
            .and_then(|errors| errors.join().ok())
            .unwrap_or_default();
        if errors.is_empty() {
            story.push_str("\n  wrote nothing to its standard error");
        }
        for (at, line) in errors {
            let _ = write!(story, "\n  wrote at {at:.3?}: {line}");
        }
        self.story = Some(story.clone());
        story
    }
}

/// Waits until every node of `nodes` has printed a line that holds `what`,
/// and returns those lines, by node.
///
/// A node that waits for its peers to listen prints nothing while one of
/// them is missing, for as long as it was given to run. So the nodes are
/// watched all at once, and a node that ends is seen at once, whichever it
/// is. If one ends first, or the lines do not all come in time, every node
/// is ended, and the error says what each printed and wrote to its
/// standard error.
fn lines_with(nodes: &mut [NodeProcess], what: &str) -> Result<Vec<String>, String> {
    let deadline = Instant::now() + PATIENCE;
    let mut found: Vec<Option<String>> = vec![None; nodes.len()];
    let mut why = loop {
        if found.iter().all(Option::is_some) {
            return Ok(found.into_iter().flatten().collect());
        }
        if Instant::now() >= deadline {
            break format!("not every node printed a line with {what:?} in {PATIENCE:?}");
        }
        let mut ended = None;
        for (number, (node, found)) in nodes.iter_mut().zip(&mut found).enumerate() {
            if found.is_some() {
                continue;
            }
            match node.next_line(Duration::from_millis(5)) {
                Ok(line) if line.contains(what) => *found = Some(line),
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    ended = Some(number);
                    break;
                }
            }
        }
        if let Some(number) = ended {
            break format!("node {number} ended before it printed a line with {what:?}");
        }
    };
    for (number, node) in nodes.iter_mut().enumerate() {
        let _ = write!(why, "\nnode {number} {}", node.end());
    }
    Err(why)
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        self.end();
    }
}

/// Addresses on the loopback interface that were free a moment ago.
fn free_addresses(count: usize) -> Vec<SocketAddr> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("a free port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("an address"))
        .collect()
}

/// Addresses on the loopback interface at which nothing listens: ports
/// below 1024, which a user other than the system's own may not listen at
/// where the system keeps those ports for itself. A port that was free a
/// moment ago may since have been taken by another process that listens,
/// and a node counts whatever listens at a peer's address as that peer.
const NOWHERE: [&str; 2] = ["127.0.0.1:1", "127.0.0.1:2"];

/// A port below 1024 that a node is told to listen at when it is to fail
/// to: not one of [`NOWHERE`], so that on a system that lets any user
/// listen there, that node does not listen where another test counts on
/// nothing listening.
const NOT_MINE: &str = "127.0.0.1:3";

/// An identity for a new group that no other group of this run has: this
/// process's number and a count. A node that reaches the port of another
/// group's node, as one may when a port found free is taken by another
/// test's node, is then not taken for one of that group: its messages are
/// dropped as another group's.
fn new_cluster_id() -> String {
    static GROUPS: AtomicU32 = AtomicU32::new(0);
    let group = GROUPS.fetch_add(1, Ordering::Relaxed) + 1;
    ((u64::from(std::process::id()) << 32) | u64::from(group)).to_string()
}

/// Whether a node ended because the port it was to listen at for its peers
/// had been taken since it was found free.
fn lost_its_port(why: &str) -> bool {
    why.contains("could not listen for its peers")
}

/// Three node processes that are the replicas of one group, and the
/// addresses at which they take the native protocol, by node.
struct Group {
    nodes: Vec<NodeProcess>,
    clients: Vec<SocketAddr>,
    /// How many times the group was started, this last time included.
    tries: usize,
}

impl Group {
    /// Starts a group of three nodes on the loopback interface. Each node
    /// is given its number, the peers, a port of its own for the native
    /// protocol, and what `more` gives for its number.
    fn start(more: impl Fn(usize) -> Vec<String>) -> Group {
        Group::start_at(|_| free_addresses(3), more)
    }

    /// Starts a group as [`Group::start`] does, with the addresses at which
    /// the nodes listen for each other that `peers` gives for each try,
    /// counted from 0.
    fn start_at(
        peers: impl Fn(usize) -> Vec<SocketAddr>,
        more: impl Fn(usize) -> Vec<String>,
    ) -> Group {
        let mut clash = String::new();
        // One identity for every start of this group: a start that is tried
        // again is the same group, whose nodes may have storage that a node
        // of the try before left.
        let cluster = new_cluster_id();
        // Another process may take a port between the moment it is found
        // free and the moment a node listens at it: then the whole group is
        // started again, at other ports. The node that lost its port ends,
        // and the others wait for it to listen.
        for tries in 1..=5 {
            let peers: Vec<String> = peers(tries - 1).iter().map(SocketAddr::to_string).collect();
            let mut nodes: Vec<NodeProcess> = (0..3)
                .map(|node| {
                    let mut args = strings(&["node", "--id", &node.to_string()]);
                    args.extend(strings(&["--peers", &peers.join(",")]));
                    args.extend(strings(&["--cluster-id", &cluster]));
                    args.extend(strings(&["--listen", "127.0.0.1:0"]));
                    args.extend(strings(&["--stop-after", BACKSTOP]));
                    args.extend(more(node));
                    NodeProcess::start(&args)
                })
                .collect();
            match lines_with(&mut nodes, "takes the native protocol at ") {
                Ok(lines) => {
                    let clients = lines
                        .iter()
                        .map(|line| last_word(line).parse().expect("an address"))
                        .collect();
                    return Group {
                        nodes,
                        clients,
                        tries,
                    };
                }
                Err(why) if lost_its_port(&why) => clash = why,
                Err(why) => panic!("a node did not start: {why}"),
            }
        }
        panic!("no group could be started in five tries: {clash}");
    }

    /// A client of the group that gives up on a node that says nothing.
    fn client(&self) -> GroupClient {
        let mut client = GroupClient::new(self.clients.clone());
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a timeout");
        client
    }
}

fn last_word(line: &str) -> &str {
    line.rsplit(' ').next().unwrap_or_default()
}

/// Sends `request` to the group until `done` takes its reply, going on to
/// the next node after a reply it does not take: while a group forms, a
/// node may not be reachable yet, or may not know the primary.
fn until<T>(
    client: &mut GroupClient,
    what: &str,
    mut request: impl FnMut(&mut GroupClient) -> std::io::Result<Reply>,
    done: impl Fn(&Reply) -> Option<T>,
) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let reply = request(client);
        if let Ok(reply) = &reply
            && let Some(taken) = done(reply)
        {
            return taken;
        }
        assert!(Instant::now() < deadline, "{what}: {reply:?}");
        client.set_node((client.node() + 1) % 3);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Deposits 1 into `account`, once however often the command is sent.
fn deposit(client: &mut GroupClient, account: &str) {
    let once = client.new_key();
    until(
        client,
        "the group did not commit the deposit",
        |client| client.command_idem("deposit", account.to_owned(), "1", once),
        |reply| matches!(reply, Reply::Accepted { .. }).then_some(()),
    );
}

/// The balance of `account`, as the primary of its partition answers it.
fn balance(client: &mut GroupClient, account: &str) -> u64 {
    until(
        client,
        "no primary answered for the balance",
        |client| client.query("balance", account.to_owned(), ""),
        |reply| match reply {
            Reply::Answer { body, .. } => std::str::from_utf8(body).ok()?.parse().ok(),
            _ => None,
        },
    )
}

#[test]
fn three_node_processes_form_a_group_and_commit_a_command() {
    let group = Group::start(|_| strings(&["--partitions", "2"]));
    for node in &group.nodes {
        assert!(
            node.said.iter().any(|line| line
                .contains("of a group of 3 in separate processes, 2 partitions")
                && line.contains("storage memory, plain links at 127.0.0.1:")),
            "{:?}",
            node.said
        );
    }
    let mut client = group.client();
    deposit(&mut client, "alice");
    assert_eq!(balance(&mut client, "alice"), 1);

    // The three processes are one group: a node that is not the primary of
    // the account's partition refuses, and names the node that is.
    let deadline = Instant::now() + PATIENCE;
    loop {
        balance(&mut client, "alice");
        let primary = client.node();
        let other = (primary + 1) % 3;
        let reply = Client::connect(group.clients[other]).and_then(|mut direct| {
            direct.set_read_timeout(Some(Duration::from_secs(5)))?;
            direct.query("balance", "alice", "")
        });
        match reply {
            Ok(Reply::Refused(refusal))
                if refusal.code == RefusalCode::NotLeader
                    && refusal.leader.map(usize::from) == Some(primary) =>
            {
                break;
            }
            // The primary may have moved between the two requests.
            reply => assert!(
                Instant::now() < deadline,
                "node {other} did not name node {primary}: {reply:?}"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(balance(&mut client, "alice"), 1);
}

#[test]
fn a_group_is_started_again_when_a_node_after_the_first_cannot_listen_for_its_peers() {
    // On the first try node 1 is to listen where it may not, as when
    // another process took its port: it ends at once, while the other two
    // wait for it to listen and print nothing more.
    let refused = TcpListener::bind(NOT_MINE).is_err();
    let group = Group::start_at(
        |tried| {
            let mut peers = free_addresses(3);
            if tried == 0 {
                peers[1] = NOT_MINE.parse().expect("an address");
            }
            peers
        },
        |_| strings(&["--partitions", "1"]),
    );
    // Where this user may listen at that port, node 1 did, and the group
    // formed at once.
    if refused {
        assert_eq!(group.tries, 2);
    }
    let mut client = group.client();
    deposit(&mut client, "alice");
    assert_eq!(balance(&mut client, "alice"), 1);
}

/// A directory of this test run's own, empty.
fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("zr-bench-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("a directory");
    root
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a path in UTF-8")
}

/// Runs the node of a group of one for a third of a second, with its
/// storage under `dir` and `cluster` for the identity of its group, as a
/// config file at `config` gives them. Gives whether it ended well, what it
/// printed, and what it wrote to its standard error.
fn alone_over(config: &Path, dir: &Path, cluster: &str) -> (bool, String, String) {
    for _ in 0..5 {
        // What every node of the group is given comes from the file, and
        // the command line says which node this is.
        let file = format!(
            "# A group of one.\npeers {}\npartitions 1\ncluster-id {cluster}\n\ndir {}\n--sync os\nid 7\n",
            free_addresses(1)[0],
            text(dir)
        );
        std::fs::write(config, file).expect("the config file");
        let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(["node", "--config", text(config), "--id", "0"])
            .args(["--listen", "127.0.0.1:0", "--stop-after", "0.3"])
            .output()
            .expect("the node ran");
        let errors = String::from_utf8_lossy(&output.stderr).into_owned();
        if lost_its_port(&errors) {
            continue;
        }
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        return (output.status.success(), said, errors);
    }
    panic!("no free port in five tries");
}

#[test]
fn a_node_stops_after_its_set_time_and_says_what_its_storage_and_its_links_did() {
    let root = scratch("node");
    let cluster = new_cluster_id();
    for round in ["a new group", "the same group again"] {
        let (well, said, errors) = alone_over(&root.join("node.conf"), &root.join("log"), &cluster);
        assert!(well, "{round}: {said}{errors}");
        for what in [
            "node 0 of a group of 1 in separate processes, 1 partitions, storage ",
            "sync Os",
            "plain links at 127.0.0.1:",
            "node 0: takes the native protocol at 127.0.0.1:",
            "storage of node 0: ",
            "links of node 0: 0 messages sent, 0 received",
        ] {
            assert!(said.contains(what), "{round}: no {what:?} in {said}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_node_is_refused_the_storage_that_a_node_of_another_group_left() {
    let root = scratch("other-group");
    let (config, dir) = (root.join("node.conf"), root.join("log"));
    let (well, said, errors) = alone_over(&config, &dir, &new_cluster_id());
    assert!(well, "{said}{errors}");
    // The same storage, given to a node of another group.
    let (well, said, errors) = alone_over(&config, &dir, &new_cluster_id());
    assert!(!well, "{said}{errors}");
    assert!(
        errors.contains("the superblock is for another cluster"),
        "{errors}"
    );
    assert!(!said.contains("takes the native protocol"), "{said}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_option_that_a_node_has_none_of_is_refused() {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["node", "--id", "0", "--peers", "127.0.0.1:1"])
        .args(["--stop-after", "0", "--threds", "4"])
        .output()
        .expect("the node ran");
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("--threds: no such option"), "{errors}");
}

/// Runs node 0 of a group of three whose other two nodes are never started,
/// for a third of a second, with `more` on its line. Gives whether it ended
/// well, what it printed, and what it wrote to its standard error.
fn a_node_alone(more: &[&str]) -> (bool, String, String) {
    let cluster = new_cluster_id();
    for _ in 0..5 {
        // The two nodes that never start are where nothing listens, which a
        // port found free for them would not be sure to stay.
        let mut peers = vec![free_addresses(1)[0].to_string()];
        peers.extend(NOWHERE.map(str::to_string));
        let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(["node", "--id", "0", "--peers", &peers.join(",")])
            .args(["--cluster-id", &cluster])
            .args(["--listen", "127.0.0.1:0", "--stop-after", "0.3"])
            .args(more)
            .output()
            .expect("the node ran");
        let errors = String::from_utf8_lossy(&output.stderr).into_owned();
        if lost_its_port(&errors) {
            continue;
        }
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        return (output.status.success(), said, errors);
    }
    panic!("no free port in five tries");
}

#[test]
fn a_node_starts_its_replicas_only_when_the_other_nodes_listen() {
    let (well, said, errors) = a_node_alone(&[]);
    assert!(!well, "{said}{errors}");
    assert!(
        errors.contains("node 0: nodes [1, 2] did not listen for their peers"),
        "{errors}"
    );
    assert!(said.contains("plain links at 127.0.0.1:"), "{said}");
    assert!(!said.contains("takes the native protocol"), "{said}");

    // Told not to wait, it starts alone.
    let (well, said, errors) = a_node_alone(&["--wait-for-peers", "off"]);
    assert!(well, "{said}{errors}");
    assert!(
        said.contains("node 0: takes the native protocol at 127.0.0.1:"),
        "{said}"
    );
    assert!(said.contains("links of node 0: 0 messages sent"), "{said}");
}

#[test]
fn callers_over_the_native_protocol_have_their_commands_committed_by_three_node_processes() {
    let group = Group::start(|_| strings(&["--partitions", "2"]));
    let remote = RemoteGroup::new(group.clients.clone(), 2);
    let primaries = remote.wait_ready(PATIENCE).expect("a primary for each");
    assert_eq!(primaries.len(), 2);
    assert!(primaries.iter().all(|&node| node < 3), "{primaries:?}");

    let report = drive_loop(
        &remote,
        2,
        4,
        &Load::deposits(5),
        Duration::from_millis(200),
    );
    assert!(report.ops > 0, "{report}");
    assert_eq!(report.latency.count(), report.ops);
    assert_eq!(report.at_most, Some(8));

    // Every command that was answered as accepted is in the ledger, and
    // nothing is there that the callers did not send: a command that was
    // refused, or not answered, may have been carried out all the same.
    let unanswered = report.refused.get("unanswered").copied().unwrap_or(0);
    let accepted = report.ops - (report.failed - unanswered);
    assert!(accepted > 0, "{report}");
    let mut client = group.client();
    let deposited: u64 = (0..5)
        .map(|key| balance(&mut client, &format!("k{key}")))
        .sum();
    assert!(
        accepted <= deposited && deposited <= accepted + report.failed,
        "{deposited} deposited: {report}"
    );
}

/// The commands of the loop that `name` names in what a run printed, and
/// how many of them failed: the two numbers of the line after the line
/// with `name`.
fn counts_of(said: &str, name: &str) -> (u64, u64) {
    let mut lines = said.lines().skip_while(|line| !line.contains(name));
    assert!(lines.next().is_some(), "no {name:?} in {said}");
    let line = lines.next().unwrap_or_default();
    assert!(line.contains(" commands in "), "{line:?} in {said}");
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |at: usize| {
        words
            .get(at)
            .and_then(|word| word.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("no number at word {at} of {line:?}"))
    };
    assert_eq!(words.get(7), Some(&"failed"), "{line:?}");
    (number(0), number(6))
}

/// The commands of the loop that `name` names in what a run printed.
fn commands_of(said: &str, name: &str) -> u64 {
    counts_of(said, name).0
}

#[test]
fn the_node_that_is_the_primary_runs_the_cases_with_callers_of_its_own_and_stops() {
    // One partition has one primary, so one node runs the cases.
    let mut group = Group::start(|_| {
        strings(&[
            "--partitions",
            "1",
            "--callers",
            "on",
            "--threads",
            "2",
            "--depth",
            "4",
            "--keys",
            "5",
            "--idem",
            "on",
            "--seconds",
            "0.2",
        ])
    });
    let decided = "primaries of the partitions, by node: ";
    let lines: Vec<String> = group
        .nodes
        .iter_mut()
        .enumerate()
        .map(|(number, node)| {
            node.line_with(decided)
                .unwrap_or_else(|why| panic!("node {number} did not decide: {why}"))
        })
        .collect();
    let runs: Vec<usize> = (0..3)
        .filter(|&node| lines[node].starts_with(decided))
        .collect();
    assert_eq!(runs.len(), 1, "{lines:?}");
    let primary = runs[0];
    for (node, line) in lines.iter().enumerate() {
        // Every node found the same primary, from its own replicas.
        assert!(line.ends_with(&format!("{decided}[{primary}]")), "{line}");
        if node != primary {
            let why = format!("node {node}: its callers do not run, since it is not the primary");
            assert!(line.starts_with(&why), "{line}");
        }
    }

    // The node that ran the cases says what its links did, and stops.
    let runner = &mut group.nodes[primary];
    if let Err(why) = runner.line_with(&format!("links of node {primary}: ")) {
        panic!("node {primary} did not say what its links did: {why}");
    }
    if !runner.ended_well() {
        panic!("node {primary} did not end well: {}", runner.end());
    }
    let said = runner.said.join("\n");
    let cases = "cluster: a group of 3 in separate processes, callers in the primary's process";
    let mut accepted = 0;
    for (callers, at_most) in [("2 threads x 4", 8), ("1 threads x 1", 1)] {
        let name = format!("{cases}, {callers} on their way, 5 keys, an idempotency key each");
        let (commands, failed) = counts_of(&said, &name);
        assert!(commands > 0, "{said}");
        accepted += commands - failed;
        let most = format!("commands on their way at a time, of at most {at_most}");
        assert!(said.contains(&most), "{said}");
    }
    assert_eq!(said.matches(cases).count(), 2, "{said}");
    assert_eq!(said.matches("  load in this loop: ").count(), 2, "{said}");

    // What its callers were answered was committed by the group: the two
    // nodes that are left hold it, and one of them answers for it.
    let mut client = group.client();
    let deposited: u64 = (0..5)
        .map(|key| balance(&mut client, &format!("k{key}")))
        .sum();
    assert!(deposited >= accepted, "{deposited} deposited: {said}");
}

#[test]
fn a_node_without_callers_is_refused_the_options_of_their_load() {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["node", "--id", "0", "--peers", "127.0.0.1:1"])
        .args(["--stop-after", "0", "--threads", "4"])
        .output()
        .expect("the node ran");
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        errors.contains("--threads: says what the callers of a node do"),
        "{errors}"
    );
}

#[test]
fn the_driver_runs_the_cases_of_the_cluster_run_against_three_node_processes_and_prints_them() {
    let root = scratch("drive");
    for durable in [false, true] {
        let group = Group::start(|node| {
            let mut more = strings(&["--partitions", "2"]);
            if durable {
                let dir = root.join(format!("node{node}"));
                more.extend(strings(&["--dir", text(&dir), "--sync", "os"]));
            }
            more
        });
        let storage = if durable { "sync Os" } else { "storage memory" };
        for node in &group.nodes {
            assert!(
                node.said.iter().any(|line| line.contains(storage)),
                "{:?}",
                node.said
            );
        }
        let nodes: Vec<String> = group.clients.iter().map(SocketAddr::to_string).collect();
        let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(["drive", "--nodes", &nodes.join(","), "--partitions", "2"])
            .args(["--threads", "2", "--depth", "4", "--keys", "5"])
            .args(["--seconds", "0.2"])
            .output()
            .expect("the driver ran");
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{said}{errors}");
        for what in [
            "a group of 3 in separate processes, 2 partitions, callers in this process over the native protocol to 127.0.0.1:",
            "primaries of the partitions, by node: [",
            "  latency µs: min ",
            "commands on their way at a time, of at most 8",
            "commands on their way at a time, of at most 1",
        ] {
            assert!(said.contains(what), "no {what:?} in {said}");
        }
        let cases = "cluster: a group of 3 in separate processes, callers over the native protocol";
        for callers in ["2 threads x 4", "1 threads x 1"] {
            let name = format!("{cases}, {callers} on their way, 5 keys");
            assert!(commands_of(&said, &name) > 0, "{said}");
        }
        // The warm-up is not printed.
        assert_eq!(said.matches(cases).count(), 2, "{said}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_driver_has_no_subscribers_to_start() {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["drive", "--nodes", "127.0.0.1:1", "--subscribers", "1"])
        .output()
        .expect("the driver ran");
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("--subscribers: no such option"), "{errors}");
}

/// Writes what the links of a group of three need to go over TLS into
/// `dir`: the certificate of an authority of the group's own, and for each
/// node a certificate from it that names the node's replica, for server
/// and client authentication both, with its key.
fn write_certificates(dir: &Path) {
    let authority_key = rcgen::KeyPair::generate().expect("a key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("parameters");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "the group's authority");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let authority = params.self_signed(&authority_key).expect("a certificate");
    std::fs::write(dir.join("ca.pem"), authority.pem()).expect("the file");
    for (node, name) in NAMES.iter().enumerate() {
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).expect("parameters");
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params
            .signed_by(&key, &authority, &authority_key)
            .expect("a certificate");
        std::fs::write(dir.join(format!("node{node}.pem")), certificate.pem()).expect("the file");
        std::fs::write(dir.join(format!("node{node}-key.pem")), key.serialize_pem())
            .expect("the file");
    }
}

#[test]
fn three_node_processes_whose_links_go_over_tls_commit_a_command() {
    let root = scratch("node-tls");
    write_certificates(&root);
    let group = Group::start(|node| {
        strings(&[
            "--partitions",
            "1",
            "--tls-names",
            &NAMES.join(","),
            "--tls-ca",
            text(&root.join("ca.pem")),
            "--tls-cert",
            text(&root.join(format!("node{node}.pem"))),
            "--tls-key",
            text(&root.join(format!("node{node}-key.pem"))),
        ])
    });
    for node in &group.nodes {
        assert!(
            node.said
                .iter()
                .any(|line| line.contains("storage memory, TLS links at 127.0.0.1:")),
            "{:?}",
            node.said
        );
    }
    let mut client = group.client();
    deposit(&mut client, "alice");
    deposit(&mut client, "alice");
    assert_eq!(balance(&mut client, "alice"), 2);
    drop(group);
    let _ = std::fs::remove_dir_all(&root);
}

/// Runs two `zr-bench link` processes on the loopback interface, one that
/// sends back and one that times its round trips to it for a fifth of a
/// second, and returns what the second printed.
fn round_trips_between_two_processes(tls: Option<&Path>) -> String {
    for _ in 0..5 {
        let peers: Vec<String> = free_addresses(2)
            .iter()
            .map(SocketAddr::to_string)
            .collect();
        let end = |node: usize, more: &[&str]| {
            let mut args = strings(&["link", "--id", &node.to_string()]);
            args.extend(strings(&["--peers", &peers.join(",")]));
            if let Some(dir) = tls {
                args.extend(strings(&[
                    "--tls-names",
                    &NAMES[..2].join(","),
                    "--tls-ca",
                    text(&dir.join("ca.pem")),
                    "--tls-cert",
                    text(&dir.join(format!("node{node}.pem"))),
                    "--tls-key",
                    text(&dir.join(format!("node{node}-key.pem"))),
                ]));
            }
            args.extend(strings(more));
            args
        };
        let mut other = NodeProcess::start(&end(1, &["--stop-after", BACKSTOP]));
        match other.line_with("sends back the messages of 15 bytes") {
            Ok(_) => {}
            Err(why) if lost_its_port(&why) => continue,
            Err(why) => panic!("the end that sends back did not start: {why}"),
        }
        let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(end(0, &["--seconds", "0.2"]))
            .output()
            .expect("the end that measures ran");
        let errors = String::from_utf8_lossy(&output.stderr).into_owned();
        if lost_its_port(&errors) {
            continue;
        }
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{said}{errors}");
        return said;
    }
    panic!("no two free ports in five tries");
}

#[test]
fn a_message_goes_round_between_two_link_processes_over_plain_links_and_over_tls() {
    let root = scratch("link");
    write_certificates(&root);
    for (links, tls) in [("plain", None), ("TLS", Some(root.as_path()))] {
        let said = round_trips_between_two_processes(tls);
        for what in [
            format!("node 0 of 2 at the ends of {links} links, at 127.0.0.1:").as_str(),
            "link: a message of 15 bytes from node 0 to node 1 and back, one at a time",
            "  round trip µs: min ",
            "links of node 0: ",
        ] {
            assert!(said.contains(what), "{links}: no {what:?} in {said}");
        }
        let trips: u64 = said
            .lines()
            .find(|line| line.contains(" round trips in "))
            .and_then(|line| line.split_whitespace().next())
            .and_then(|trips| trips.parse().ok())
            .unwrap_or_else(|| panic!("{links}: no count of round trips in {said}"));
        assert!(trips > 0, "{links}: {said}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
