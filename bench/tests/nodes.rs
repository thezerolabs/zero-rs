//! A group whose replicas are separate processes: `zr-bench node` started
//! three times on the loopback interface forms a group that commits a
//! command, over plain links and over TLS, a node waits for the others
//! before it starts its replicas, and a node stops after its set time.

use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
    lines: Receiver<String>,
    /// The lines it has printed that were waited through.
    said: Vec<String>,
    errors: Option<JoinHandle<String>>,
}

impl NodeProcess {
    fn start(args: &[String]) -> NodeProcess {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the node started");
        let stdout = child.stdout.take().expect("a pipe");
        let mut stderr = child.stderr.take().expect("a pipe");
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let errors = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        NodeProcess {
            child,
            lines,
            said: Vec::new(),
            errors: Some(errors),
        }
    }

    /// Waits for the node to print a line that holds `what`, and returns
    /// the line. If the node ends first, or prints no such line in time,
    /// the error is what it wrote of the reason.
    fn line_with(&mut self, what: &str) -> Result<String, String> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.said.push(line.clone());
                    if line.contains(what) {
                        return Ok(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("no line with {what:?} in {PATIENCE:?}"));
                }
                Err(RecvTimeoutError::Disconnected) => return Err(self.end()),
            }
        }
    }

    /// Ends the node, and returns what it wrote to its standard error.
    fn end(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.errors
            .take()
            .and_then(|errors| errors.join().ok())
            .unwrap_or_default()
    }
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
}

impl Group {
    /// Starts a group of three nodes on the loopback interface. Each node
    /// is given its number, the peers, a port of its own for the native
    /// protocol, and what `more` gives for its number.
    fn start(more: impl Fn(usize) -> Vec<String>) -> Group {
        let mut clash = String::new();
        // Another process may take a port between the moment it is found
        // free and the moment a node listens at it: then the whole group is
        // started again, at other ports.
        for _ in 0..5 {
            let peers: Vec<String> = free_addresses(3)
                .iter()
                .map(SocketAddr::to_string)
                .collect();
            let mut nodes: Vec<NodeProcess> = (0..3)
                .map(|node| {
                    let mut args = strings(&["node", "--id", &node.to_string()]);
                    args.extend(strings(&["--peers", &peers.join(",")]));
                    args.extend(strings(&["--listen", "127.0.0.1:0"]));
                    args.extend(strings(&["--stop-after", BACKSTOP]));
                    args.extend(more(node));
                    NodeProcess::start(&args)
                })
                .collect();
            let mut clients = Vec::new();
            let mut failed = None;
            for node in &mut nodes {
                match node.line_with("takes the native protocol at ") {
                    Ok(line) => clients.push(last_word(&line).parse().expect("an address")),
                    Err(why) => {
                        failed = Some(why);
                        break;
                    }
                }
            }
            match failed {
                None => return Group { nodes, clients },
                Some(why) if lost_its_port(&why) => clash = why,
                Some(why) => panic!("a node did not start: {why}"),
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

#[test]
fn a_node_stops_after_its_set_time_and_says_what_its_storage_and_its_links_did() {
    let root = scratch("node");
    let config = root.join("node.conf");
    let run = |round: &str| {
        for _ in 0..5 {
            // What every node of the group is given comes from the file,
            // and the command line says which node this is.
            let file = format!(
                "# A group of one.\npeers {}\npartitions 1\n\ndir {}\n--sync os\nid 7\n",
                free_addresses(1)[0],
                text(&root.join("log"))
            );
            std::fs::write(&config, file).expect("the config file");
            let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
                .args(["node", "--config", text(&config), "--id", "0"])
                .args(["--listen", "127.0.0.1:0", "--stop-after", "0.3"])
                .output()
                .expect("the node ran");
            let errors = String::from_utf8_lossy(&output.stderr).into_owned();
            if lost_its_port(&errors) {
                continue;
            }
            let said = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(output.status.success(), "{round}: {said}{errors}");
            return said;
        }
        panic!("{round}: no free port in five tries");
    };
    for round in ["a new group", "the same group again"] {
        let said = run(round);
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
    for _ in 0..5 {
        let peers: Vec<String> = free_addresses(3)
            .iter()
            .map(SocketAddr::to_string)
            .collect();
        let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
            .args(["node", "--id", "0", "--peers", &peers.join(",")])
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
