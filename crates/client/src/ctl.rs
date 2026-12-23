//! What the `zr-ctl` binary does: it asks a running server how it is, and
//! has it read its certificates again.
//!
//! ```text
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] health
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] stats
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] [--token-file FILE]
//!        [--expect-node N] node
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] --token-file FILE
//!        [--client-crls FILE] [--peer-crls FILE] [--admin-crls FILE] reload-tls
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] --token-file FILE
//!        rotate-token-keys
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] --token-file FILE
//!        retire-token-keys <KEY_ID>...
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] --token-file FILE
//!        revoke-token <TOKEN_ID_HEX> --until-ns <NANOS>
//! zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] --token-file FILE
//!        unrevoke-token <TOKEN_ID_HEX>
//! zr-ctl --tls --roots FILE [--server-name NAME] [...] health
//! zr-ctl --tls --roots FILE [--server-name NAME] [...] stats
//! zr-ctl --tls --roots|--ca FILE [--server-name NAME] [--cert FILE --key FILE] [...] node
//! zr-ctl --tls --roots|--ca FILE [--server-name NAME] [--cert FILE --key FILE] [...] reload-tls
//! ```
//!
//! * `health` asks for `GET /healthz`, which every HTTP listener of a
//!   server answers, and says whether every partition is serving, which
//!   have stopped and why, which are stalled and how long their write has
//!   waited, which followers are failing, which blob workers are out of
//!   service, and how many threads a shutdown left running still hold the
//!   storage.
//! * `stats` asks for `GET /metrics`, which a server answers only on the
//!   listeners named in its `metrics_listeners`, and shows the counters it
//!   finds there: those of each partition, those of each edge thread, and
//!   the memory the connections hold. The server reads them without asking
//!   its partitions anything, so they come at once even while a partition's
//!   queue is full.
//! * `reload-tls` asks for `POST /admin/reload-tls`, which a server answers
//!   only on the listeners named in its `admin_listeners`: the server reads
//!   again the files its certificates were read from, on a thread of its
//!   own, and the handshakes that begin after that get what they hold. The
//!   `POST` carries nothing. The server answers at once with the reload's
//!   number, and `zr-ctl` asks `GET /admin/reload-tls` until that reload is
//!   done, then says how it went: the certificates were reloaded, nothing
//!   changed because the files hold those in use, or the reload was refused
//!   because a file did not read or check, and then the server keeps those
//!   in use and the message says which file and why. `--client-crls`,
//!   `--peer-crls`, and `--admin-crls` name files of revocation lists, on the
//!   server's machine, that the server reads from then on for the client
//!   roots, for the links to its group, and for the admin roots: so a server
//!   started without lists can be given some.
//!
//! The operator's path asks for a credential on every request, and
//! `zr-ctl` gives it there and nowhere else: the operator's header, and
//! either the token in the file `--token-file` names, sent as a bearer
//! token, or, over TLS, the client certificate and key that `--cert` and
//! `--key` name, which the server checks against its admin roots.
//!
//! `--addr` names the listener: `127.0.0.1:8080` unless given, with or
//! without `http://` in front. `--timeout` bounds the whole exchange: 5
//! seconds unless given; for `reload-tls` it bounds the asking and the
//! waiting together. With `--json` the answer is one line of JSON: for
//! `health`, the report as the server sent it; for `stats`, the counters by
//! partition, by edge, and for the server as a whole; for `reload-tls`, the
//! server's report of the reload, as it sent it.
//!
//! `zr-ctl` speaks HTTP/1.1, one request per connection, written here by
//! hand so that the client needs nothing more for it.
//!
//! With `--tls` it speaks it over TLS, to an HTTPS listener (DX11413).
//! `--roots` names a file of certificates in PEM, and has to be given: the
//! server's certificate must chain to one of them, and must be valid for
//! the host in `--addr`, or for `--server-name` where the listener is named
//! by an address its certificate does not hold. There is no way to ask over
//! TLS without those checks (DX11404). The listener also has to choose
//! HTTP/1.1 by ALPN, as every HTTPS listener of a server does (DX11414). An
//! address that starts with `https://` asks for TLS as `--tls` does, and
//! `--roots` or `--server-name` without either is a wrong command line, so
//! that nobody takes a plain exchange for a checked one. An answer without
//! a length ends where the connection does, and over TLS that counts only
//! if the server ended it with a TLS close (DX11415).
//!
//! All of that needs the crate's feature `tls`, which is on unless turned
//! off. Without it `zr-ctl` asks plain listeners only and says so when
//! asked for more. A listener that speaks only HTTP/3 is out of its reach
//! either way.
//!
//! The exit status says how it went:
//!
//! | Status | Meaning |
//! |---|---|
//! | 0 | The server answered. For `health`: the server says it is well: every partition is serving, none is stalled, no follower is failing, and no thread a shutdown left is running. |
//! | 1 | The server answered `health` and says it is not well: a partition has stopped or is stalled, a follower is failing, a blob worker is out of service, or a thread a shutdown left is running. For `reload-tls`: the reload was refused, and the server keeps the certificates it had. |
//! | 2 | The command line is wrong, or the file of roots it names cannot be used. |
//! | 3 | No answer: the server could not be reached, did not answer in time, did not pass the checks of TLS, answered something other than what was asked for, or does not serve `/metrics` or `/admin/reload-tls` on that listener. |
//! | 4 | The operator's path refused the credential, or was given none. |
//!
//! [`run`] is the whole program, so that it can be run against a live
//! server without starting a process.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "tls")]
use rustls::pki_types::ServerName;

#[cfg(feature = "dir")]
mod view;

use crate::stream::Stream;

/// The exit status when the server answered and all is well.
const OK: i32 = 0;
/// The exit status when the server's health report says something is
/// wrong.
const UNWELL: i32 = 1;
/// The exit status when the server refused to reload its certificates.
const REFUSED: i32 = 1;
/// The exit status for a command line that is wrong.
const USAGE: i32 = 2;
/// The exit status when no answer could be had.
const NO_ANSWER: i32 = 3;
/// The exit status when the operator's path refused the credential.
const CREDENTIAL: i32 = 4;

/// The listener asked unless `--addr` says otherwise.
const DEFAULT_ADDR: &str = "127.0.0.1:8080";
/// How long the whole exchange may take unless `--timeout` says otherwise.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest answer read, head and body together.
const MAX_RESPONSE: usize = 64 << 20;
/// The largest head of an answer.
const MAX_HEAD: usize = 64 << 10;
/// How deep the health report's JSON may nest.
const MAX_DEPTH: usize = 32;

/// The node number reserved to mean no node (65,535).
pub const NO_NODE: u16 = u16::MAX;

/// The operator's path that reports the node's number, cluster identity, and
/// held partitions with their roles.
const NODE: &str = "/admin/node";
/// The operator's path that has a server read its certificates again.
const RELOAD_TLS: &str = "/admin/reload-tls";
/// The operator's path that has a server read its token signing keys again.
const ROTATE_TOKEN_KEYS: &str = "/admin/rotate-token-keys";
/// The operator's path that permanently retires token signing key ids.
const RETIRE_TOKEN_KEYS: &str = "/admin/retire-token-keys";
/// The operator's path that revokes a token id until a timestamp.
const REVOKE_TOKEN: &str = "/admin/revoke-token";
/// The operator's path that clears a token id revocation.
const UNREVOKE_TOKEN: &str = "/admin/unrevoke-token";
/// Most key ids sent in one `retire-token-keys` request.
const MAX_RETIRE_KEYS: usize = 256;
/// The header every request on the operator's path carries, which a page
/// in a browser cannot send to another site without asking it first.
const OPERATOR_HEADER: &str = "x-zr-admin: 1\r\n";
/// The longest pause between two looks at whether a reload is done.
const MAX_PAUSE: Duration = Duration::from_millis(100);

/// The protocol asked for by ALPN when the listener speaks TLS.
#[cfg(feature = "tls")]
const HTTP_1_1: &[u8] = b"http/1.1";

#[cfg(feature = "tls")]
const USAGE_LINE: &str = "usage: zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] \
                          [--tls --roots|--ca FILE [--server-name NAME] [--cert FILE --key FILE]] \
                          [--token-file FILE] [--client-crls FILE] [--peer-crls FILE] [--admin-crls FILE] \
                          <health|stats|node|reload-tls|rotate-token-keys>\n\
                          \x20      zr-ctl [HTTP/TLS OPTIONS] [--token-file FILE] \
                          [--expect-node N] node\n\
                          \x20      zr-ctl [HTTP/TLS OPTIONS] [--token-file FILE] \
                          retire-token-keys <KEY_ID>...\n\
                          \x20      zr-ctl [HTTP/TLS OPTIONS] [--token-file FILE] \
                          revoke-token <TOKEN_ID_HEX> --until-ns <NANOS>\n\
                          \x20      zr-ctl [HTTP/TLS OPTIONS] [--token-file FILE] \
                          unrevoke-token <TOKEN_ID_HEX>\n\
                          \x20      zr-ctl [--json] [--blobs DIR] [--view DIR]... [--keyed-blobs] \
                          verify <DIR>\n\
                          \x20      zr-ctl [--json] [--blobs DIR] [--view DIR]... [--keyed-blobs] \
                          [--live] backup <SRC> <DST>\n\
                          \x20      zr-ctl [--json] restore <BACKUP> <DST>\n\
                          \x20      zr-ctl [--json] [--partition N] drop-prepared-above-gap <DIR>\n\
                          \x20      zr-ctl [--json] view <status|check|backup|restore|put-run|rebuild> ...";
#[cfg(not(feature = "tls"))]
const USAGE_LINE: &str = "usage: zr-ctl [--addr HOST:PORT] [--timeout SECONDS] [--json] \
                          [--token-file FILE] [--client-crls FILE] [--peer-crls FILE] [--admin-crls FILE] \
                          <health|stats|node|reload-tls|rotate-token-keys>\n\
                          \x20      zr-ctl [HTTP OPTIONS] [--token-file FILE] \
                          [--expect-node N] node\n\
                          \x20      zr-ctl [HTTP OPTIONS] [--token-file FILE] \
                          retire-token-keys <KEY_ID>...\n\
                          \x20      zr-ctl [HTTP OPTIONS] [--token-file FILE] \
                          revoke-token <TOKEN_ID_HEX> --until-ns <NANOS>\n\
                          \x20      zr-ctl [HTTP OPTIONS] [--token-file FILE] \
                          unrevoke-token <TOKEN_ID_HEX>\n\
                          \x20      zr-ctl [--json] [--blobs DIR] [--view DIR]... [--keyed-blobs] \
                          verify <DIR>\n\
                          \x20      zr-ctl [--json] [--blobs DIR] [--view DIR]... [--keyed-blobs] \
                          [--live] backup <SRC> <DST>\n\
                          \x20      zr-ctl [--json] restore <BACKUP> <DST>\n\
                          \x20      zr-ctl [--json] [--partition N] drop-prepared-above-gap <DIR>\n\
                          \x20      zr-ctl [--json] view <status|check|backup|restore|put-run|rebuild> ...";

/// What help says before the usage line.
const HELP_HEAD: &str = "zr-ctl: inspects a running zero-rs server over HTTP, or verifies, backs \
                         up, restores, and maintains a data directory at rest.\n";

/// What help says of the commands and of the options every build has.
const HELP_OPTIONS: &str = "
  health         whether every partition is serving (GET /healthz)
  stats          the counters of every partition and every edge (GET /metrics,
                 served only on the listeners named in metrics_listeners)
  node           this node's number, cluster identity, and held partitions with
                 their roles (GET /admin/node, on admin_listeners)
  reload-tls     has the server read its certificates' files again, and waits
                 until it has (POST /admin/reload-tls, served only on the
                 listeners named in admin_listeners)
  rotate-token-keys
                 has the server read its token signing keys again through its
                 configured loader, with no key material sent over HTTP
                 (POST /admin/rotate-token-keys, on admin_listeners)
  retire-token-keys
                 permanently retire one or more numeric token key ids
                 (POST /admin/retire-token-keys, on admin_listeners)
  revoke-token   revoke a 32-hex-character token id until --until-ns
                 (POST /admin/revoke-token, on admin_listeners)
  unrevoke-token clear an active revocation for a 32-hex-character token id
                 (POST /admin/unrevoke-token, on admin_listeners)
  verify         verify a stopped data directory strictly read-only (never writes)
  backup         copy a snapshot and log range per partition with a checksummed manifest
  restore        restore a fresh directory from a backup (marks replicas recovering)
  drop-prepared-above-gap
                 remove blank prepared segment(s) left above a gap by an earlier build
  view           inspect, check, back up, restore, put-run, or rebuild a stopped
                 disk-backed view (see `zr-ctl view --help`)
  archive        verify, head, compare, restore, or rebuild a partition archive
                 directory (see `zr-ctl archive --help`)

  membership commands (see `zr-ctl --help <command>`):
  members        show membership and learner state for one or all partitions
  add            join a node as a learner and add it to a partition
  remove         remove a member from a partition
  replace        atomically replace one partition member with another
  address        update a member's advertised peer, client, or admin addresses
  drop-change    cancel an open membership change or drop a learner
  forget         remove retired partition data after durable quorum verification
  new-group      form a new partition group across specified nodes

  fleet commands (see `zr-ctl --help <command>`):
  format         format fleet.block and formation superblocks offline
  drain          transfer leadership off a node
  placement      show cluster placement entries and node summary (GET /admin/placement)
  move           move a partition replica from one node to another
  rebalance      plan or apply replica and leader rebalancing across a fleet
  rebuild-view   trigger an online view rebuild on a node
  accept-loss    authorize recovery after loss of replicated memory

  --addr         the listener: 127.0.0.1:8080 unless given
  --timeout      how long to wait for the answer, in seconds: 5 unless given
  --json         write the answer as JSON
  --token-file   a file that holds the operator's token, sent only to admin
                 paths as a bearer credential
  --expect-node  for node: verify the reported node number equals N (0..=65534),
                 exiting 1 otherwise
  --until-ns     for revoke-token: token expiry time in nanoseconds since the
                 Unix epoch
  --client-crls  for reload-tls: a file of revocation lists, on the server's
                 machine, for the client roots, read from then on
  --peer-crls    for reload-tls: the same for the links to the server's group
  --admin-crls   for reload-tls: the same for the admin roots
  --blobs        for verify/backup: explicit blob store directory
  --view         for verify/backup: additional view directory (repeatable)
  --keyed-blobs  for verify/backup: skip shared content-hash filename match for
                 tenant-keyed blob stores
  --live         for backup: allow copying a directory locked by a running node
                 (hold a release hold while copying)
  --partition    for drop-prepared-above-gap: partition index inside a data directory
";

/// What help says of TLS.
#[cfg(feature = "tls")]
const HELP_TLS: &str = "\
  --tls          ask an HTTPS listener, over TLS; --roots or --ca has to be given
  --roots, --ca  a PEM file of the certificates the server's own must chain to
  --server-name  the name the server's certificate must be valid for: the host
                 in --addr unless given
  --cert --key   PEM files of a client certificate and its key, presented to
                 a server that asks for one: on an HTTPS admin listener, an
                 authorized node or operator certificate chaining to admin roots
";
#[cfg(not(feature = "tls"))]
const HELP_TLS: &str = "
This zr-ctl was built without TLS: it asks plain HTTP listeners only.
";

/// What help says last.
const HELP_EXIT: &str = "
exit status: 0 ok / clean; 1 unwell, admin operation refused, directory damage
found, or backup/restore/cleanup refused; 2 wrong command line or unusable
input; 3 no answer or I/O error; 4 credential refused
";

/// Runs `zr-ctl` with `args`, the command line without the program's name.
/// The answer goes to `out`, and what went wrong to `err`. Returns the exit
/// status.
pub fn run<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator,
    I::Item: Into<String>,
{
    let options = match Options::parse(args.into_iter().map(Into::into)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            let _ = write!(
                out,
                "{HELP_HEAD}\n{USAGE_LINE}\n{HELP_OPTIONS}{HELP_TLS}{HELP_EXIT}"
            );
            return OK;
        }
        Err(why) => {
            let _ = writeln!(err, "zr-ctl: {why}\n{USAGE_LINE}");
            return USAGE;
        }
    };
    if options.command.is_dir() {
        return run_dir(&options, out, err);
    }
    // What the command line names has to be usable before the server is
    // asked anything, so that a file that cannot be read is not taken for a
    // server that does not answer.
    let link = match options.link() {
        Ok(link) => link,
        Err(why) => {
            let _ = writeln!(err, "zr-ctl: {why}");
            return USAGE;
        }
    };
    let token = match options.token() {
        Ok(token) => token,
        Err(why) => {
            let _ = writeln!(err, "zr-ctl: {why}");
            return USAGE;
        }
    };
    let answered = match options.command {
        Command::Health => health(&options, &link),
        Command::Stats => stats(&options, &link),
        Command::Node => match node(&options, &link, token.as_deref()) {
            Err(Refused(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return CREDENTIAL;
            }
            Err(Rejected(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return REFUSED;
            }
            Err(Failed(why)) => Err(why),
            Ok(answer) => Ok(answer),
        },
        Command::ReloadTls => match reload_tls(&options, &link, token.as_deref()) {
            Err(Refused(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return CREDENTIAL;
            }
            Err(Rejected(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return REFUSED;
            }
            Err(Failed(why)) => Err(why),
            Ok(answer) => Ok(answer),
        },
        Command::RotateTokenKeys
        | Command::RetireTokenKeys
        | Command::RevokeToken
        | Command::UnrevokeToken => match token_admin(&options, &link, token.as_deref()) {
            Err(Refused(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return CREDENTIAL;
            }
            Err(Rejected(why)) => {
                let _ = writeln!(err, "zr-ctl: {why}");
                return REFUSED;
            }
            Err(Failed(why)) => Err(why),
            Ok(answer) => Ok(answer),
        },
        Command::Verify
        | Command::Backup
        | Command::Restore
        | Command::DropPreparedAboveGap
        | Command::View => {
            unreachable!("handled above")
        }
    };
    match answered {
        Ok((text, status)) => match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            Ok(()) => status,
            Err(e) => {
                let _ = writeln!(err, "zr-ctl: could not write the answer: {e}");
                NO_ANSWER
            }
        },
        Err(why) => {
            let _ = writeln!(err, "zr-ctl: {why}");
            NO_ANSWER
        }
    }
}

/// What to ask, and of whom.
#[derive(Debug)]
struct Options {
    /// The listener, as `host:port`.
    addr: String,
    timeout: Duration,
    json: bool,
    command: Command,
    /// The file that holds the operator's token, if one was named.
    token_file: Option<String>,
    /// The files of revocation lists `reload-tls` names, for the client
    /// roots, for the links to the group, and for the admin roots.
    client_crls: Option<String>,
    peer_crls: Option<String>,
    admin_crls: Option<String>,
    /// What asking over TLS takes, if the listener is to be asked so.
    #[cfg(feature = "tls")]
    tls: Option<TlsOptions>,
    /// Positional directory arguments for directory commands.
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    paths: Vec<String>,
    /// Explicit blob store directory for `verify` and `backup`.
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    blobs: Option<String>,
    /// Additional view store directories for `verify` and `backup`.
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    views: Vec<String>,
    /// Tenant-keyed blob verification mode (skips content-hash filename match).
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    keyed_blobs: bool,
    /// Allow `backup` against a directory locked by a running node.
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    live: bool,
    /// Explicit partition index for `drop-prepared-above-gap`.
    #[cfg_attr(not(feature = "dir"), allow(dead_code))]
    partition: Option<u32>,
    /// Key ids for `retire-token-keys`.
    retire_keys: Vec<u32>,
    /// Normalized 32-char lowercase hex token id for `revoke-token` and `unrevoke-token`.
    token_id: Option<String>,
    /// Expiry timestamp in nanoseconds since the Unix epoch for `revoke-token`.
    until_ns: Option<u64>,
    /// Expected node number for `node --expect-node`.
    expect_node: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Health,
    Stats,
    Node,
    ReloadTls,
    RotateTokenKeys,
    RetireTokenKeys,
    RevokeToken,
    UnrevokeToken,
    Verify,
    Backup,
    Restore,
    DropPreparedAboveGap,
    View,
}

impl Command {
    fn is_dir(self) -> bool {
        matches!(
            self,
            Command::Verify
                | Command::Backup
                | Command::Restore
                | Command::DropPreparedAboveGap
                | Command::View
        )
    }

    fn takes_token_args(self) -> bool {
        matches!(
            self,
            Command::RetireTokenKeys | Command::RevokeToken | Command::UnrevokeToken
        )
    }
}

/// What an address says of its listener by how it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

/// What asking a listener over TLS takes.
#[cfg(feature = "tls")]
#[derive(Debug)]
struct TlsOptions {
    /// The file of the certificates the server's own must chain to.
    roots: String,
    /// Which option name (`--roots` or `--ca`) supplied `roots`.
    roots_flag: &'static str,
    /// The name the server's certificate is checked against.
    name: ServerName<'static>,
    /// The files of the client certificate and of its key to present, if
    /// any were named.
    identity: Option<(String, String)>,
}

/// How a listener is asked: as it is, or over TLS with settings made ready.
enum Link {
    Plain,
    #[cfg(feature = "tls")]
    Tls {
        settings: Arc<crate::tls::Settings>,
        name: ServerName<'static>,
    },
}

impl Options {
    /// Reads the command line. `None` means help was asked for.
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Options>, String> {
        let mut addr = DEFAULT_ADDR.to_string();
        let mut addr_given = false;
        let mut timeout = DEFAULT_TIMEOUT;
        let mut timeout_given = false;
        let mut json = false;
        let mut tls = false;
        let mut roots = None;
        let mut roots_flag: Option<&'static str> = None;
        let mut both_roots_flags = false;
        let mut server_name = None;
        let mut token_file = None;
        let mut cert = None;
        let mut key = None;
        let mut client_crls = None;
        let mut peer_crls = None;
        let mut admin_crls = None;
        let mut blobs = None;
        let mut views = Vec::new();
        let mut keyed_blobs = false;
        let mut live = false;
        let mut partition = None;
        let mut until_ns = None;
        let mut expect_node = None;
        let mut paths = Vec::new();
        let mut token_args = Vec::new();
        let mut after_double_dash = false;
        let mut command = None;
        while let Some(arg) = args.next() {
            if after_double_dash {
                if command.is_some_and(Command::is_dir) {
                    paths.push(arg);
                    continue;
                }
                if command.is_some_and(Command::takes_token_args) {
                    token_args.push(arg);
                    continue;
                }
                return Err(format!("{arg}: not understood"));
            }
            if arg == "--" {
                after_double_dash = true;
                continue;
            }
            // `--name=value` is taken as well as `--name value`.
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (arg.as_str(), None),
            };
            match name {
                "-h" | "--help" | "help" if inline.is_none() => return Ok(None),
                "--json" if inline.is_none() => json = true,
                "--tls" if inline.is_none() => tls = true,
                "--addr" => {
                    addr = value(name, inline, &mut args)?;
                    addr_given = true;
                }
                "--timeout" => {
                    timeout = seconds(&value(name, inline, &mut args)?)?;
                    timeout_given = true;
                }
                "--roots" => {
                    if roots_flag == Some("--ca") {
                        both_roots_flags = true;
                    }
                    roots = Some(value(name, inline, &mut args)?);
                    roots_flag = Some("--roots");
                }
                "--ca" => {
                    if roots_flag == Some("--roots") {
                        both_roots_flags = true;
                    }
                    roots = Some(value(name, inline, &mut args)?);
                    roots_flag = Some("--ca");
                }
                "--server-name" => server_name = Some(value(name, inline, &mut args)?),
                "--token-file" => token_file = Some(value(name, inline, &mut args)?),
                "--cert" => cert = Some(value(name, inline, &mut args)?),
                "--key" => key = Some(value(name, inline, &mut args)?),
                "--client-crls" => client_crls = Some(value(name, inline, &mut args)?),
                "--peer-crls" => peer_crls = Some(value(name, inline, &mut args)?),
                "--admin-crls" => admin_crls = Some(value(name, inline, &mut args)?),
                "--expect-node" => {
                    let raw = value(name, inline, &mut args)?;
                    let parsed = parse_node_number(&raw).ok_or_else(|| {
                        format!(
                            "--expect-node {raw}: give a canonical node number from 0 to {}",
                            NO_NODE - 1
                        )
                    })?;
                    expect_node = Some(parsed);
                }
                "--until-ns" => {
                    let raw = value(name, inline, &mut args)?;
                    let parsed = parse_strict_u64(&raw).ok_or_else(|| {
                        format!(
                            "--until-ns {raw}: give a non-negative integer timestamp in nanoseconds"
                        )
                    })?;
                    until_ns = Some(parsed);
                }
                "--blobs" => blobs = Some(value(name, inline, &mut args)?),
                "--view" => views.push(value(name, inline, &mut args)?),
                "--keyed-blobs" if inline.is_none() => keyed_blobs = true,
                "--live" if inline.is_none() => live = true,
                "--partition" => {
                    let raw = value(name, inline, &mut args)?;
                    let parsed: u32 = raw.parse().map_err(|_| {
                        format!("--partition {raw}: give a non-negative integer partition index")
                    })?;
                    partition = Some(parsed);
                }
                "health" if command.is_none() => command = Some(Command::Health),
                "stats" if command.is_none() => command = Some(Command::Stats),
                "node" if command.is_none() => command = Some(Command::Node),
                "reload-tls" if command.is_none() => command = Some(Command::ReloadTls),
                "rotate-token-keys" if command.is_none() => {
                    command = Some(Command::RotateTokenKeys)
                }
                "retire-token-keys" if command.is_none() => {
                    command = Some(Command::RetireTokenKeys)
                }
                "revoke-token" if command.is_none() => command = Some(Command::RevokeToken),
                "unrevoke-token" if command.is_none() => command = Some(Command::UnrevokeToken),
                "verify" if command.is_none() => command = Some(Command::Verify),
                "backup" if command.is_none() => command = Some(Command::Backup),
                "restore" if command.is_none() => command = Some(Command::Restore),
                "drop-prepared-above-gap" if command.is_none() => {
                    command = Some(Command::DropPreparedAboveGap);
                }
                "view" if command.is_none() => {
                    command = Some(Command::View);
                    paths.extend(args);
                    break;
                }
                _ if command.is_some_and(Command::is_dir) && !arg.starts_with('-') => {
                    paths.push(arg);
                }
                _ if command.is_some_and(Command::takes_token_args) && !arg.starts_with('-') => {
                    token_args.push(arg);
                }
                _ => return Err(format!("{arg}: not understood")),
            }
        }
        let command = command.ok_or(
            "say what to do: health, stats, node, reload-tls, rotate-token-keys, \
             retire-token-keys, revoke-token, unrevoke-token, verify, backup, restore, \
             drop-prepared-above-gap, or view",
        )?;
        if command.is_dir() {
            if addr_given
                || timeout_given
                || tls
                || roots.is_some()
                || server_name.is_some()
                || token_file.is_some()
                || cert.is_some()
                || key.is_some()
                || client_crls.is_some()
                || peer_crls.is_some()
                || admin_crls.is_some()
                || until_ns.is_some()
                || expect_node.is_some()
            {
                return Err(
                    "HTTP/TLS options cannot be used with local directory commands".to_string(),
                );
            }
            #[cfg(not(feature = "dir"))]
            return Err(
                "this zr-ctl was built without the `dir` feature, so local directory commands \
                 are unavailable"
                    .to_string(),
            );
            #[cfg(feature = "dir")]
            {
                if live && command != Command::Backup {
                    return Err("--live is only for backup".to_string());
                }
                if partition.is_some() && command != Command::DropPreparedAboveGap {
                    return Err("--partition is only for drop-prepared-above-gap".to_string());
                }
                if (blobs.is_some() || !views.is_empty() || keyed_blobs)
                    && !matches!(command, Command::Verify | Command::Backup)
                {
                    return Err(
                        "--blobs, --view, and --keyed-blobs are only for verify and backup"
                            .to_string(),
                    );
                }
                if command == Command::View {
                    return Ok(Some(Options {
                        addr,
                        timeout,
                        json,
                        command,
                        token_file: None,
                        client_crls: None,
                        peer_crls: None,
                        admin_crls: None,
                        #[cfg(feature = "tls")]
                        tls: None,
                        paths,
                        blobs: None,
                        views: Vec::new(),
                        keyed_blobs: false,
                        live: false,
                        partition: None,
                        retire_keys: Vec::new(),
                        token_id: None,
                        until_ns: None,
                        expect_node: None,
                    }));
                }
                let expected = match command {
                    Command::Verify | Command::DropPreparedAboveGap => 1,
                    Command::Backup | Command::Restore => 2,
                    _ => unreachable!(),
                };
                if paths.len() != expected {
                    return Err(match command {
                        Command::Verify => "verify requires <DIR>".to_string(),
                        Command::Backup => "backup requires <SRC> <DST>".to_string(),
                        Command::Restore => "restore requires <BACKUP> <DST>".to_string(),
                        Command::DropPreparedAboveGap => {
                            "drop-prepared-above-gap requires <DIR>".to_string()
                        }
                        _ => unreachable!(),
                    });
                }
                return Ok(Some(Options {
                    addr,
                    timeout,
                    json,
                    command,
                    token_file: None,
                    client_crls: None,
                    peer_crls: None,
                    admin_crls: None,
                    #[cfg(feature = "tls")]
                    tls: None,
                    paths,
                    blobs,
                    views,
                    keyed_blobs,
                    live,
                    partition,
                    retire_keys: Vec::new(),
                    token_id: None,
                    until_ns: None,
                    expect_node: None,
                }));
            }
        }
        if blobs.is_some() || !views.is_empty() || keyed_blobs || live || partition.is_some() {
            return Err(
                "--blobs, --view, --keyed-blobs, --live, and --partition are for local directory \
                 commands"
                    .to_string(),
            );
        }
        let (addr, scheme) = listener(&addr)?;
        if command != Command::ReloadTls
            && (client_crls.is_some() || peer_crls.is_some() || admin_crls.is_some())
        {
            return Err(
                "--client-crls, --peer-crls, and --admin-crls are for reload-tls".to_string(),
            );
        }
        if command != Command::RevokeToken && until_ns.is_some() {
            return Err("--until-ns is only for revoke-token".to_string());
        }
        if command != Command::Node && expect_node.is_some() {
            return Err("--expect-node is only for node".to_string());
        }
        let mut retire_keys = Vec::new();
        let mut token_id = None;
        match command {
            Command::RetireTokenKeys => {
                if token_args.is_empty() {
                    return Err("retire-token-keys requires at least one <KEY_ID>".to_string());
                }
                if token_args.len() > MAX_RETIRE_KEYS {
                    return Err(format!(
                        "retire-token-keys accepts at most {MAX_RETIRE_KEYS} key ids per request"
                    ));
                }
                for raw in token_args {
                    let key_id = parse_strict_u64(&raw)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| {
                            format!("retire-token-keys: {raw}: give a non-negative 32-bit integer key id")
                        })?;
                    retire_keys.push(key_id);
                }
            }
            Command::RevokeToken => {
                if token_args.len() != 1 {
                    return Err(
                        "revoke-token requires <TOKEN_ID_HEX> and --until-ns <NANOS>".to_string(),
                    );
                }
                if until_ns.is_none() {
                    return Err("revoke-token requires --until-ns <NANOS>".to_string());
                }
                token_id = Some(normalize_hex_id(&token_args[0])?);
            }
            Command::UnrevokeToken => {
                if token_args.len() != 1 {
                    return Err("unrevoke-token requires <TOKEN_ID_HEX>".to_string());
                }
                token_id = Some(normalize_hex_id(&token_args[0])?);
            }
            _ => {}
        }
        // A build without TLS says so to anything that asks for it, before
        // it finds fault with how it was asked.
        #[cfg(not(feature = "tls"))]
        if tls
            || scheme == Some(Scheme::Https)
            || roots.is_some()
            || server_name.is_some()
            || cert.is_some()
            || key.is_some()
        {
            return Err(
                "this zr-ctl was built without TLS, so it cannot ask a listener that speaks it"
                    .to_string(),
            );
        }
        if both_roots_flags {
            return Err("give either --roots or --ca, not both".to_string());
        }
        if tls && scheme == Some(Scheme::Http) {
            return Err(format!(
                "--tls with http://{addr}: an address that starts with http:// names a listener \
                 without TLS"
            ));
        }
        let tls = tls || scheme == Some(Scheme::Https);
        // Roots that are named and then not used would let a plain exchange
        // pass for a checked one, and a certificate would not be presented.
        if !tls && (roots.is_some() || server_name.is_some() || cert.is_some() || key.is_some()) {
            let option = if roots.is_some() {
                roots_flag.unwrap_or("--roots")
            } else if server_name.is_some() {
                "--server-name"
            } else if cert.is_some() {
                "--cert"
            } else {
                "--key"
            };
            return Err(format!(
                "{option} is for a listener that speaks TLS: say --tls as well"
            ));
        }
        #[cfg(feature = "tls")]
        let tls = if tls {
            let roots = roots.ok_or(
                "a listener that speaks TLS is asked with --roots FILE (or --ca FILE), the \
                 certificates its own must chain to",
            )?;
            let name = server_name.unwrap_or_else(|| host_of(&addr).to_string());
            let name = crate::tls::server_name(&name).map_err(|_| {
                format!(
                    "{name:?} is not a name a certificate can be checked against: give one with \
                     --server-name"
                )
            })?;
            let identity = match (cert, key) {
                (Some(cert), Some(key)) => Some((cert, key)),
                (None, None) => None,
                _ => {
                    return Err("--cert and --key are given together, or not at all".to_string());
                }
            };
            Some(TlsOptions {
                roots,
                roots_flag: roots_flag.unwrap_or("--roots"),
                name,
                identity,
            })
        } else {
            None
        };
        Ok(Some(Options {
            addr,
            timeout,
            json,
            command,
            token_file,
            client_crls,
            peer_crls,
            admin_crls,
            #[cfg(feature = "tls")]
            tls,
            paths,
            blobs,
            views,
            keyed_blobs,
            live,
            partition,
            retire_keys,
            token_id,
            until_ns,
            expect_node,
        }))
    }

    /// The operator's token, read from the file `--token-file` names, with
    /// the line break that ends it, if one does, taken off; `None` when no
    /// file was named.
    fn token(&self) -> Result<Option<String>, String> {
        let Some(file) = &self.token_file else {
            return Ok(None);
        };
        let text =
            std::fs::read_to_string(file).map_err(|e| format!("--token-file {file}: {e}"))?;
        let token = text.strip_suffix('\n').unwrap_or(&text);
        let token = token.strip_suffix('\r').unwrap_or(token);
        // It goes into a header: anything but visible characters could end
        // the header and begin another.
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "--token-file {file}: the token must be one line of visible ASCII characters, \
                 with no space"
            ));
        }
        Ok(Some(token.to_string()))
    }

    /// Makes ready what asking the listener takes. For one that speaks TLS
    /// that is reading the roots.
    fn link(&self) -> Result<Link, String> {
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            let identity = match &tls.identity {
                Some((cert, key)) => Some(read_identity(cert, key)?),
                None => None,
            };
            let settings = crate::tls::settings_as(
                read_roots(&tls.roots, tls.roots_flag)?,
                HTTP_1_1,
                identity,
            )
            .map_err(|e| format!("TLS could not be set up: {e}"))?;
            return Ok(Link::Tls {
                settings,
                name: tls.name.clone(),
            });
        }
        Ok(Link::Plain)
    }
}

/// The certificates in the PEM file `file`, as the roots a server's own
/// certificate must chain to. A certificate that cannot serve as a root is
/// passed over, as the bundles that systems keep hold some; a file with none
/// that can is an error.
#[cfg(feature = "tls")]
fn read_roots(file: &str, flag: &str) -> Result<rustls::RootCertStore, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let certs = CertificateDer::pem_file_iter(file)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("{flag} {file}: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    let (usable, _) = roots.add_parsable_certificates(certs);
    if usable == 0 {
        return Err(format!(
            "{flag} {file}: no certificate in it that can be a root"
        ));
    }
    Ok(roots)
}

/// The client certificate chain in the PEM file `cert`, and its key in the
/// PEM file `key`.
#[cfg(feature = "tls")]
fn read_identity(cert: &str, key: &str) -> Result<crate::tls::Identity, String> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("--cert {cert}: {e}"))?;
    if chain.is_empty() {
        return Err(format!("--cert {cert}: no certificate in it"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("--key {key}: {e}"))?;
    Ok((chain, key))
}

/// The host of a listener given as `host:port`, without the brackets an
/// IPv6 address is written in.
#[cfg(feature = "tls")]
fn host_of(addr: &str) -> &str {
    let host = addr.rsplit_once(':').map_or(addr, |(host, _)| host);
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// The value of an option: what follows its `=`, or else the next argument.
fn value(
    name: &str,
    inline: Option<String>,
    args: &mut impl Iterator<Item = String>,
) -> Result<String, String> {
    inline
        .or_else(|| args.next())
        .ok_or_else(|| format!("{name} needs a value"))
}

fn seconds(text: &str) -> Result<Duration, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds > 0.0 && seconds <= 86_400.0 => Ok(Duration::from_secs_f64(seconds)),
        _ => Err(format!(
            "--timeout {text}: give a number of seconds, more than none and at most a day"
        )),
    }
}

/// The `host:port` of a listener, and what its address said of it by
/// starting with `http://` or `https://`, if it did.
fn listener(addr: &str) -> Result<(String, Option<Scheme>), String> {
    let (bare, scheme) = if let Some(bare) = addr.strip_prefix("https://") {
        (bare, Some(Scheme::Https))
    } else if let Some(bare) = addr.strip_prefix("http://") {
        (bare, Some(Scheme::Http))
    } else {
        (addr, None)
    };
    let bare = bare.strip_suffix('/').unwrap_or(bare);
    if bare.is_empty() || bare.contains('/') {
        return Err(format!("{addr}: give the listener as HOST:PORT"));
    }
    Ok((bare.to_string(), scheme))
}

/// Runs a local directory command (`verify`, `backup`, `restore`, or
/// `drop-prepared-above-gap`).
#[cfg(feature = "dir")]
fn run_dir(options: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    use std::path::{Path, PathBuf};
    use zr_runtime::dir_tools::{
        BackupOptions, DropPreparedOptions, VerifyOptions, backup_dir, drop_prepared_above_gap,
        restore_dir, verify_dir,
    };

    if options.command == Command::View {
        return view::run_view(&options.paths, options.json, out, err);
    }

    let map_err = |e: io::Error| -> (String, i32) {
        let code = match e.kind() {
            io::ErrorKind::InvalidData
            | io::ErrorKind::AlreadyExists
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::InvalidInput => UNWELL,
            _ => NO_ANSWER,
        };
        (e.to_string(), code)
    };

    let outcome: Result<(String, i32), (String, i32)> = match options.command {
        Command::Verify => {
            let opts = VerifyOptions {
                blobs: options.blobs.as_ref().map(PathBuf::from),
                views: options.views.iter().map(PathBuf::from).collect(),
                keyed_blobs: options.keyed_blobs,
            };
            verify_dir(Path::new(&options.paths[0]), &opts)
                .map(|report| {
                    let code = if report.is_clean() { OK } else { UNWELL };
                    let text = if options.json {
                        report.render_json()
                    } else {
                        report.render_text()
                    };
                    (text, code)
                })
                .map_err(map_err)
        }
        Command::Backup => {
            let opts = BackupOptions {
                blobs: options.blobs.as_ref().map(PathBuf::from),
                views: options.views.iter().map(PathBuf::from).collect(),
                allow_live: options.live,
                keyed_blobs: options.keyed_blobs,
            };
            backup_dir(
                Path::new(&options.paths[0]),
                Path::new(&options.paths[1]),
                &opts,
            )
            .map(|manifest| {
                let text = if options.json {
                    manifest.render_json()
                } else {
                    manifest.render_text()
                };
                (text, OK)
            })
            .map_err(map_err)
        }
        Command::Restore => restore_dir(Path::new(&options.paths[0]), Path::new(&options.paths[1]))
            .map(|report| {
                let text = if options.json {
                    report.render_json()
                } else {
                    report.render_text()
                };
                (text, OK)
            })
            .map_err(map_err),
        Command::DropPreparedAboveGap => {
            let opts = DropPreparedOptions {
                partition: options.partition,
            };
            drop_prepared_above_gap(Path::new(&options.paths[0]), &opts)
                .map(|report| {
                    let text = if options.json {
                        report.render_json()
                    } else {
                        report.render_text()
                    };
                    (text, OK)
                })
                .map_err(map_err)
        }
        _ => unreachable!(),
    };

    match outcome {
        Ok((text, code)) => match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            Ok(()) => code,
            Err(e) => {
                let _ = writeln!(err, "zr-ctl: could not write the answer: {e}");
                NO_ANSWER
            }
        },
        Err((why, code)) => {
            let _ = writeln!(err, "zr-ctl: {why}");
            code
        }
    }
}

#[cfg(not(feature = "dir"))]
fn run_dir(_options: &Options, _out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let _ = writeln!(
        err,
        "zr-ctl: this binary was built without the `dir` feature"
    );
    USAGE
}

/// Asks for the health report and says what it holds.
fn health(options: &Options, link: &Link) -> Result<(String, i32), String> {
    let response = get(&options.addr, "/healthz", options.timeout, link)?;
    // 503 is an answer too: it is how a server says a partition has
    // stopped.
    if response.status != 200 && response.status != 503 {
        return Err(unexpected("GET", &options.addr, "/healthz", &response));
    }
    let text = std::str::from_utf8(&response.body)
        .map_err(|_| "the health report is not UTF-8 text".to_string())?;
    let report =
        Json::parse(text).map_err(|why| format!("the health report is not JSON: {why}"))?;
    let status = report
        .get("status")
        .and_then(Json::as_str)
        .ok_or("the health report has no status")?;
    let code = if response.status == 200 && status == "ok" {
        OK
    } else {
        UNWELL
    };
    let mut out = String::new();
    if options.json {
        out.push_str(text.trim_end());
        out.push('\n');
        return Ok((out, code));
    }
    describe(&report, status, &mut out);
    Ok((out, code))
}

/// Says what a health report holds: one line for the whole, one for each
/// partition stopped or stalled, each follower failing and each blob worker
/// out of service, one for the watch of stalls if it is not running, one
/// for the threads a shutdown left running, if any are, and one for a
/// storage allowed where its locks may not keep out another machine.
/// A blob worker is given by number only, as the report gives it: whether
/// its store panicked or a shutdown left it, the runtime's own health says.
fn describe(report: &Json, status: &str, out: &mut String) {
    let partitions = number_at(report, "partitions");
    let noun = if partitions == "1" {
        "partition"
    } else {
        "partitions"
    };
    let _ = writeln!(out, "{}: {partitions} {noun}", one_line(status));
    for stopped in report
        .get("stopped")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let partition = number_at(stopped, "partition");
        match opt_text_at(stopped, "reason") {
            Some(reason) => {
                let _ = writeln!(out, "  partition {partition} has stopped: {reason}");
            }
            None => {
                let _ = writeln!(out, "  partition {partition} has stopped");
            }
        }
    }
    for stalled in report
        .get("stalled")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let _ = writeln!(
            out,
            "  partition {} is stalled: its write has waited {} ms",
            number_at(stalled, "partition"),
            number_at(stalled, "waited_ms")
        );
    }
    for missing in report
        .get("without_primary")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let _ = writeln!(
            out,
            "  partition {} has been without a primary for {} ms",
            number_at(missing, "partition"),
            number_at(missing, "without_primary_ms")
        );
    }
    for entry in report
        .get("log_retention_warnings")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let partition = number_at(entry, "partition");
        match opt_text_at(entry, "warning") {
            Some(warning) => {
                let _ = writeln!(
                    out,
                    "  partition {partition} log retention warning: {warning}"
                );
            }
            None => {
                let _ = writeln!(out, "  partition {partition} log retention warning");
            }
        }
    }
    for failing in report
        .get("followers")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let partition = number_at(failing, "partition");
        match (
            opt_text_at(failing, "follower"),
            opt_text_at(failing, "error"),
        ) {
            (Some(follower), Some(error)) => {
                let _ = writeln!(
                    out,
                    "  partition {partition}, follower {follower} is failing: {error}"
                );
            }
            (Some(follower), None) => {
                let _ = writeln!(
                    out,
                    "  partition {partition}, follower {follower} is failing"
                );
            }
            (None, Some(error)) => {
                let _ = writeln!(out, "  partition {partition} follower is failing: {error}");
            }
            (None, None) => {
                let _ = writeln!(out, "  partition {partition} follower is failing");
            }
        }
    }
    for worker in report
        .get("blob_workers")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let number = worker.as_number().unwrap_or("?");
        let _ = writeln!(out, "  blob worker {number} is out of service");
    }
    if let Some(why) = report.get("watch_error").and_then(Json::as_str) {
        let _ = writeln!(
            out,
            "  the watch of stalls is not running: {}",
            one_line(why)
        );
    }
    let left = number_at(report, "left_running");
    if left != "?" && left != "0" {
        let (threads, hold) = if left == "1" {
            ("thread", "holds")
        } else {
            ("threads", "hold")
        };
        let _ = writeln!(
            out,
            "  {left} {threads} left running at shutdown still {hold} the storage"
        );
    }
    if let Some(kind) = report.get("storage_not_local").and_then(Json::as_str) {
        let _ = writeln!(
            out,
            "  the storage is on {}, whose locks may not keep out a runtime on another machine",
            one_line(kind)
        );
    }
    let inc_total = number_at(report, "incarnation_changes");
    if inc_total != "?" && inc_total != "0" {
        let inc_auto = number_at(report, "incarnation_changes_auto");
        let inc_op = number_at(report, "incarnation_changes_operator");
        let _ = writeln!(
            out,
            "  incarnation changes decided: {inc_total} (automatic: {inc_auto}, operator: {inc_op})"
        );
    }
    for change in report
        .get("last_incarnation_changes")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let _ = writeln!(
            out,
            "  partition {} entered incarnation {} in view {} at boundary {} \
             (positions above {} may be lost; cause: {}, decided_at_ms: {})",
            number_at(change, "partition"),
            number_at(change, "incarnation"),
            number_at(change, "view"),
            number_at(change, "boundary"),
            number_at(change, "boundary"),
            text_at(change, "cause"),
            number_at(change, "decided_at"),
        );
    }
}

/// The number in field `key` of a report's item, as written, or `?`.
fn number_at<'a>(item: &'a Json, key: &str) -> &'a str {
    item.get(key).and_then(Json::as_number).unwrap_or("?")
}

/// The text in field `key` of a report's item, on one line.
fn text_at(item: &Json, key: &str) -> String {
    one_line(item.get(key).and_then(Json::as_str).unwrap_or(""))
}

/// The non-empty text in field `key` of a report's item, on one line, if present.
fn opt_text_at(item: &Json, key: &str) -> Option<String> {
    item.get(key)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(one_line)
}

/// Asks for the counters and writes them out by partition and by edge.
fn stats(options: &Options, link: &Link) -> Result<(String, i32), String> {
    let response = get(&options.addr, "/metrics", options.timeout, link)?;
    match response.status {
        200 => {}
        404 => {
            return Err(format!(
                "{} does not serve /metrics: a server serves it only on the listeners named in \
                 its metrics_listeners",
                options.addr
            ));
        }
        _ => return Err(unexpected("GET", &options.addr, "/metrics", &response)),
    }
    let text = std::str::from_utf8(&response.body)
        .map_err(|_| "the metrics are not UTF-8 text".to_string())?;
    let groups = gather(parse_metrics(text)?);
    let out = if options.json {
        groups_json(&groups)
    } else {
        groups_text(&groups)
    };
    Ok((out, OK))
}

/// One partition held by a node and its reported membership role, parsed from
/// `GET /admin/node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodePartition {
    /// Partition index.
    pub partition: u32,
    /// Role label reported by the node (for example `"member"`, `"learner"`,
    /// `"retired"`, `"primary"`, `"backup"`, or `"standalone"`).
    pub role: String,
}

/// Identity and held partitions reported by a server on `GET /admin/node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Operator-assigned node number (`0..=65,534`), or `None` when the server
    /// is not running as a numbered cluster node.
    pub node: Option<u16>,
    /// Cluster identity, or `None` when the server is running standalone.
    pub cluster: Option<u64>,
    /// Partitions held by the node and their roles.
    pub partitions: Vec<NodePartition>,
}

/// Parses the JSON payload of a `GET /admin/node` response strictly, rejecting
/// missing fields, duplicate keys, duplicate partition entries, leading zeros,
/// and the reserved node number `65,535`.
pub fn parse_node_info(body: &[u8]) -> Result<NodeInfo, String> {
    let text =
        std::str::from_utf8(body).map_err(|_| "the node report is not UTF-8 text".to_string())?;
    let parsed = Json::parse(text).map_err(|why| format!("the node report is not JSON: {why}"))?;
    let Json::Object(fields) = parsed else {
        return Err("the node report must be a JSON object".to_string());
    };
    let mut node: Option<Option<u16>> = None;
    let mut cluster: Option<Option<u64>> = None;
    let mut partitions: Option<Vec<NodePartition>> = None;
    for (key, value) in fields {
        match key.as_str() {
            "node" => {
                if node.is_some() {
                    return Err("the node report contains duplicate field 'node'".to_string());
                }
                node = Some(match value {
                    Json::Null => None,
                    Json::Number(raw) => Some(parse_node_number(&raw).ok_or_else(|| {
                        format!("the node report has an invalid node number {raw:?}")
                    })?),
                    _ => {
                        return Err("the node report field 'node' must be a number or null".into());
                    }
                });
            }
            "cluster" => {
                if cluster.is_some() {
                    return Err("the node report contains duplicate field 'cluster'".to_string());
                }
                cluster = Some(match value {
                    Json::Null => None,
                    Json::Number(raw) => Some(parse_canonical_u64(&raw).ok_or_else(|| {
                        format!("the node report has an invalid cluster id {raw:?}")
                    })?),
                    _ => {
                        return Err(
                            "the node report field 'cluster' must be a number or null".into()
                        );
                    }
                });
            }
            "partitions" => {
                if partitions.is_some() {
                    return Err("the node report contains duplicate field 'partitions'".to_string());
                }
                let Json::Array(items) = value else {
                    return Err("the node report field 'partitions' must be an array".to_string());
                };
                let mut seen = BTreeSet::new();
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Json::Object(entry) = item else {
                        return Err("each entry in 'partitions' must be a JSON object".to_string());
                    };
                    let mut part_id: Option<u32> = None;
                    let mut role: Option<String> = None;
                    for (ek, ev) in entry {
                        match ek.as_str() {
                            "partition" => {
                                if part_id.is_some() {
                                    return Err(
                                        "partition entry contains duplicate field 'partition'"
                                            .to_string(),
                                    );
                                }
                                let Json::Number(raw) = ev else {
                                    return Err(
                                        "partition entry field 'partition' must be a number"
                                            .to_string(),
                                    );
                                };
                                let id = parse_canonical_u64(&raw)
                                    .and_then(|v| u32::try_from(v).ok())
                                    .ok_or_else(|| {
                                        format!("invalid partition index {raw:?} in node report")
                                    })?;
                                part_id = Some(id);
                            }
                            "role" => {
                                if role.is_some() {
                                    return Err("partition entry contains duplicate field 'role'"
                                        .to_string());
                                }
                                let Json::String(text) = ev else {
                                    return Err(
                                        "partition entry field 'role' must be a string".to_string()
                                    );
                                };
                                if text.trim().is_empty() {
                                    return Err(
                                        "partition entry field 'role' must not be empty or blank"
                                            .to_string(),
                                    );
                                }
                                role = Some(text);
                            }
                            _ => {}
                        }
                    }
                    let partition = part_id.ok_or_else(|| {
                        "partition entry is missing field 'partition'".to_string()
                    })?;
                    let role =
                        role.ok_or_else(|| "partition entry is missing field 'role'".to_string())?;
                    if !seen.insert(partition) {
                        return Err(format!(
                            "the node report lists partition {partition} more than once"
                        ));
                    }
                    out.push(NodePartition { partition, role });
                }
                partitions = Some(out);
            }
            _ => {}
        }
    }
    Ok(NodeInfo {
        node: node.ok_or_else(|| "the node report has no field 'node'".to_string())?,
        cluster: cluster.ok_or_else(|| "the node report has no field 'cluster'".to_string())?,
        partitions: partitions
            .ok_or_else(|| "the node report has no field 'partitions'".to_string())?,
    })
}

/// Verifies before a join that `info` (returned by `GET /admin/node` on
/// `addr`) reports node number `expected`.
///
/// Refuses when `expected` is [`NO_NODE`] (`65,535`), when the node reported
/// no node number, or when its reported number differs from `expected`.
pub fn verify_node_number(addr: &str, info: &NodeInfo, expected: u16) -> Result<(), String> {
    if expected == NO_NODE {
        return Err(format!(
            "expected node number {NO_NODE} is reserved for no node"
        ));
    }
    match info.node {
        Some(actual) if actual == expected => Ok(()),
        Some(actual) => Err(format!(
            "refusing to proceed against {addr}: expected node {expected}, \
             but GET {NODE} reported node {actual}"
        )),
        None => Err(format!(
            "refusing to proceed against {addr}: expected node {expected}, \
             but GET {NODE} reported no node number"
        )),
    }
}

/// Why the operator's path was not answered as asked.
enum NotDone {
    /// It refused the credential, or was given none.
    Refused(String),
    /// The server answered, but validation refused to proceed (exit status 1).
    Rejected(String),
    /// Anything else: no answer, or not the one asked for.
    Failed(String),
}

use NotDone::{Failed, Refused, Rejected};

impl From<String> for NotDone {
    fn from(why: String) -> NotDone {
        Failed(why)
    }
}

impl From<&str> for NotDone {
    fn from(why: &str) -> NotDone {
        Failed(why.to_string())
    }
}

/// Parses a strict non-negative ASCII decimal `u64` (no leading `+` or whitespace).
fn parse_strict_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Parses a canonical non-negative ASCII decimal `u64` with no leading zeros
/// (except `"0"` itself), sign, fraction, exponent, or whitespace.
fn parse_canonical_u64(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Parses a canonical node number in `0..=65,534` (`65,535` is reserved for no node).
fn parse_node_number(raw: &str) -> Option<u16> {
    let value = parse_canonical_u64(raw)?;
    let node = u16::try_from(value).ok()?;
    (node != NO_NODE).then_some(node)
}

/// Fetches and parses `GET /admin/node` from `addr`, returning the parsed
/// [`NodeInfo`] alongside the raw trimmed JSON text.
fn fetch_node(
    addr: &str,
    timeout: Duration,
    deadline: Instant,
    link: &Link,
    token: Option<&str>,
) -> Result<(NodeInfo, String), NotDone> {
    let mut headers = String::new();
    if let Some(token) = token {
        let _ = write!(headers, "authorization: Bearer {token}\r\n");
    }
    let response = exchange(addr, "GET", NODE, &headers, timeout, deadline, link)?;
    match response.status {
        200 => {}
        404 => {
            return Err(Failed(format!(
                "{addr} does not serve {NODE}: a server serves it only on the listeners named in \
                 its admin_listeners"
            )));
        }
        _ => {
            return Err(refused("GET", addr, NODE, &response)
                .unwrap_or_else(|| Failed(unexpected("GET", addr, NODE, &response))));
        }
    }
    let info = parse_node_info(&response.body).map_err(Failed)?;
    let raw = String::from_utf8(response.body)
        .map_err(|_| Failed("the node report is not UTF-8 text".to_string()))?;
    Ok((info, raw.trim_end().to_string()))
}

/// Reusable pre-join verification step: asks `GET /admin/node` on `addr` and
/// refuses with [`NotDone::Rejected`] when the reported node number does not
/// match `expected`.
fn fetch_and_verify_node(
    addr: &str,
    expected: u16,
    timeout: Duration,
    deadline: Instant,
    link: &Link,
    token: Option<&str>,
) -> Result<(NodeInfo, String), NotDone> {
    let (info, raw) = fetch_node(addr, timeout, deadline, link, token)?;
    verify_node_number(addr, &info, expected).map_err(Rejected)?;
    Ok((info, raw))
}

/// Formats a [`NodeInfo`] as plain human-readable lines.
fn format_node_text(info: &NodeInfo) -> String {
    let mut out = String::new();
    match info.node {
        Some(n) => {
            let _ = writeln!(out, "node: {n}");
        }
        None => out.push_str("node: none\n"),
    }
    match info.cluster {
        Some(c) => {
            let _ = writeln!(out, "cluster: {c}");
        }
        None => out.push_str("cluster: none\n"),
    }
    let _ = writeln!(out, "partitions: {}", info.partitions.len());
    for part in &info.partitions {
        let _ = writeln!(
            out,
            "  partition {}: {}",
            part.partition,
            one_line(&part.role)
        );
    }
    out
}

/// Runs the `node` command (`GET /admin/node`), verifying `--expect-node` when
/// supplied.
fn node(options: &Options, link: &Link, token: Option<&str>) -> Result<(String, i32), NotDone> {
    let deadline = Instant::now() + options.timeout;
    let (info, raw) = match options.expect_node {
        Some(expected) => fetch_and_verify_node(
            &options.addr,
            expected,
            options.timeout,
            deadline,
            link,
            token,
        )?,
        None => fetch_node(&options.addr, options.timeout, deadline, link, token)?,
    };
    let out = if options.json {
        format!("{raw}\n")
    } else {
        format_node_text(&info)
    };
    Ok((out, OK))
}

/// Validates and lowercases a 32-hex-character 16-byte token id.
fn normalize_hex_id(raw: &str) -> Result<String, String> {
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{raw}: token id must be exactly 32 hexadecimal characters"
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

/// Says that the operator's path refused what it was asked with, if it
/// did: 401 for a credential it did not take, 403 for a request it does
/// not take from anyone.
fn refused(method: &str, addr: &str, path: &str, response: &Response) -> Option<NotDone> {
    if !matches!(response.status, 401 | 403) {
        return None;
    }
    Some(Refused(format!(
        "{} refused the credential: give the operator's token with --token-file, or over TLS \
         its client certificate with --cert and --key",
        unexpected(method, addr, path, response)
    )))
}

/// `value` percent-encoded for a query, so that the server reads it back
/// as it is.
fn query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Has the server read its certificates' files again, and waits until it
/// has, or until the time given is up. `token` is the operator's, sent as
/// its credential where there is one.
fn reload_tls(
    options: &Options,
    link: &Link,
    token: Option<&str>,
) -> Result<(String, i32), NotDone> {
    let addr = &options.addr;
    let timeout = options.timeout;
    let deadline = Instant::now() + timeout;
    let mut headers = OPERATOR_HEADER.to_string();
    if let Some(token) = token {
        let _ = write!(headers, "authorization: Bearer {token}\r\n");
    }
    let mut post = RELOAD_TLS.to_string();
    let files = [
        ("client-crls", &options.client_crls),
        ("peer-crls", &options.peer_crls),
        ("admin-crls", &options.admin_crls),
    ];
    for (name, file) in files {
        let Some(file) = file else {
            continue;
        };
        let mark = if post.contains('?') { '&' } else { '?' };
        let _ = write!(post, "{mark}{name}={}", query_value(file));
    }
    let asked = exchange(addr, "POST", &post, &headers, timeout, deadline, link)?;
    match asked.status {
        202 => {}
        404 => {
            return Err(Failed(format!(
                "{addr} does not serve {RELOAD_TLS}: a server serves it only on the listeners \
                 named in its admin_listeners"
            )));
        }
        _ => {
            return Err(refused("POST", addr, RELOAD_TLS, &asked)
                .unwrap_or_else(|| Failed(unexpected("POST", addr, RELOAD_TLS, &asked))));
        }
    }
    let number = report_of(&asked)
        .ok()
        .and_then(|report| count_at(&report, "reload"))
        .ok_or_else(|| format!("{addr} did not say which reload it took the request for"))?;
    let mut pause = Duration::from_millis(5);
    loop {
        let seen = exchange(addr, "GET", RELOAD_TLS, &headers, timeout, deadline, link)?;
        if seen.status != 200 {
            return Err(refused("GET", addr, RELOAD_TLS, &seen)
                .unwrap_or_else(|| Failed(unexpected("GET", addr, RELOAD_TLS, &seen))));
        }
        let report = report_of(&seen)?;
        let done = count_at(&report, "done").ok_or("the reload's report has no number done")?;
        // A reload with a later number began after this one was asked
        // for, so it read the files after it too.
        if done >= number {
            let result = report.get("result").and_then(Json::as_str).unwrap_or("");
            let (line, code) = match result {
                "reloaded" => (
                    format!(
                        "reload {done}: the certificates were read again, and new connections \
                         get them"
                    ),
                    OK,
                ),
                "unchanged" => (
                    format!(
                        "reload {done}: nothing changed: the files hold the certificates in use"
                    ),
                    OK,
                ),
                "refused" => (
                    format!(
                        "reload {done} was refused, and the server keeps the certificates in \
                         use: {}",
                        text_at(&report, "detail")
                    ),
                    REFUSED,
                ),
                other => {
                    return Err(Failed(format!(
                        "the reload's report says {:?}, which is not understood",
                        one_line(other)
                    )));
                }
            };
            let mut out = if options.json {
                String::from_utf8_lossy(&seen.body).trim_end().to_string()
            } else {
                line
            };
            out.push('\n');
            return Ok((out, code));
        }
        let wait = left(deadline).ok_or_else(|| {
            Failed(format!(
                "{addr} did not finish reload {number} within {timeout:?}"
            ))
        })?;
        std::thread::sleep(pause.min(wait));
        pause = (pause * 2).min(MAX_PAUSE);
    }
}

/// Submits a token admin job (`rotate-token-keys`, `retire-token-keys`,
/// `revoke-token`, or `unrevoke-token`) on `admin_listeners` and polls
/// `GET <path>?id=N` until it completes or `--timeout` expires.
fn token_admin(
    options: &Options,
    link: &Link,
    token: Option<&str>,
) -> Result<(String, i32), NotDone> {
    let addr = &options.addr;
    let timeout = options.timeout;
    let deadline = Instant::now() + timeout;
    let (path, body, verb) = match options.command {
        Command::RotateTokenKeys => (ROTATE_TOKEN_KEYS, String::new(), "rotated token keys"),
        Command::RetireTokenKeys => {
            let mut body = String::from("{\"keys\":[");
            for (i, key_id) in options.retire_keys.iter().enumerate() {
                if i > 0 {
                    body.push(',');
                }
                let _ = write!(body, "{key_id}");
            }
            body.push_str("]}");
            (RETIRE_TOKEN_KEYS, body, "retired token key(s)")
        }
        Command::RevokeToken => {
            let id = options.token_id.as_deref().unwrap_or_default();
            let until = options.until_ns.unwrap_or(0);
            (
                REVOKE_TOKEN,
                format!("{{\"id\":\"{id}\",\"until_ns\":{until}}}"),
                "revoked token",
            )
        }
        Command::UnrevokeToken => {
            let id = options.token_id.as_deref().unwrap_or_default();
            (
                UNREVOKE_TOKEN,
                format!("{{\"id\":\"{id}\"}}"),
                "unrevoked token",
            )
        }
        _ => unreachable!("non-token command routed to token_admin"),
    };
    let mut poll_headers = OPERATOR_HEADER.to_string();
    if let Some(token) = token {
        let _ = write!(poll_headers, "authorization: Bearer {token}\r\n");
    }
    let mut post_headers = poll_headers.clone();
    if !body.is_empty() {
        post_headers.push_str("content-type: application/json\r\n");
    }
    let asked = exchange_body(
        addr,
        "POST",
        path,
        &post_headers,
        body.as_bytes(),
        timeout,
        deadline,
        link,
    )?;
    match asked.status {
        202 => {}
        404 => {
            return Err(Failed(format!(
                "{addr} does not serve {path}: a server serves it only on the listeners named in \
                 its admin_listeners"
            )));
        }
        _ => {
            return Err(refused("POST", addr, path, &asked)
                .unwrap_or_else(|| Failed(unexpected("POST", addr, path, &asked))));
        }
    }
    let number = report_of(&asked)
        .ok()
        .and_then(|report| count_at(&report, "job"))
        .ok_or_else(|| format!("{addr} did not say which job it took the request for"))?;
    let poll = format!("{path}?id={number}");
    let mut pause = Duration::from_millis(5);
    loop {
        let seen = exchange(addr, "GET", &poll, &poll_headers, timeout, deadline, link)?;
        if seen.status != 200 {
            return Err(refused("GET", addr, path, &seen)
                .unwrap_or_else(|| Failed(unexpected("GET", addr, &poll, &seen))));
        }
        let report = report_of(&seen)?;
        if count_at(&report, "job") != Some(number) {
            return Err(Failed(format!(
                "{addr} returned a report for another job when polling {poll}"
            )));
        }
        let result = report.get("result").and_then(Json::as_str).unwrap_or("");
        match result {
            "pending" => {
                let wait = left(deadline).ok_or_else(|| {
                    Failed(format!(
                        "{addr} did not finish job {number} within {timeout:?}"
                    ))
                })?;
                std::thread::sleep(pause.min(wait));
                pause = (pause * 2).min(MAX_PAUSE);
            }
            "applied" => {
                let edges = number_at(&report, "edges");
                let checks = number_at(&report, "checks");
                let dead = number_at(&report, "dead");
                let mut line =
                    format!("job {number}: {verb} on {edges} edge(s) ({checks} check(s))");
                if dead != "?" && dead != "0" {
                    let _ = write!(line, ", {dead} dead edge(s)");
                }
                let mut out = if options.json {
                    String::from_utf8_lossy(&seen.body).trim_end().to_string()
                } else {
                    line
                };
                out.push('\n');
                return Ok((out, OK));
            }
            "refused" => {
                let reason = text_at(&report, "reason");
                let detail = text_at(&report, "detail");
                let line = format!("job {number} was refused ({reason}): {detail}");
                let mut out = if options.json {
                    String::from_utf8_lossy(&seen.body).trim_end().to_string()
                } else {
                    line
                };
                out.push('\n');
                return Ok((out, REFUSED));
            }
            other => {
                return Err(Failed(format!(
                    "the job's report says {:?}, which is not understood",
                    one_line(other)
                )));
            }
        }
    }
}

/// The JSON of an answer from the operator's path.
fn report_of(response: &Response) -> Result<Json, String> {
    let text = std::str::from_utf8(&response.body)
        .map_err(|_| "the reload's report is not UTF-8 text".to_string())?;
    Json::parse(text).map_err(|why| format!("the reload's report is not JSON: {why}"))
}

/// The whole number in field `key` of a report, if there is one.
fn count_at(report: &Json, key: &str) -> Option<u64> {
    report.get(key)?.as_number()?.parse().ok()
}

/// Says that `path` was answered with something other than what was asked
/// for.
fn unexpected(method: &str, addr: &str, path: &str, response: &Response) -> String {
    let mut why = format!("{method} {path} on {addr} answered {}", response.status);
    let body = String::from_utf8_lossy(&response.body);
    if let Some(first) = body.lines().next().filter(|line| !line.is_empty()) {
        let first: String = first.chars().take(200).collect();
        let _ = write!(why, ": {}", one_line(&first));
    }
    why
}

/// `text` with its line breaks and other control characters made spaces,
/// so that one item takes one line.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// An answer, as much of it as `zr-ctl` reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Response {
    status: u16,
    body: Vec<u8>,
}

/// Asks `addr` for `path` with one `GET`, on a connection of its own, and
/// reads the answer. The whole exchange takes at most `timeout`, the TLS
/// handshake included where there is one.
fn get(addr: &str, path: &str, timeout: Duration, link: &Link) -> Result<Response, String> {
    exchange(
        addr,
        "GET",
        path,
        "",
        timeout,
        Instant::now() + timeout,
        link,
    )
}

/// Sends `addr` one request, `method` `path` without a body, with the
/// header lines `headers` too, on a connection of its own, and reads the
/// answer, by `deadline`, the TLS handshake included where there is one.
/// `timeout` is the time the command was given, for what it says when the
/// deadline passes.
fn exchange(
    addr: &str,
    method: &str,
    path: &str,
    headers: &str,
    timeout: Duration,
    deadline: Instant,
    link: &Link,
) -> Result<Response, String> {
    exchange_body(addr, method, path, headers, &[], timeout, deadline, link)
}

/// Sends `addr` one HTTP/1.1 request with an optional request `body` and reads
/// the full response before `deadline`.
#[allow(clippy::too_many_arguments)]
fn exchange_body(
    addr: &str,
    method: &str,
    path: &str,
    headers: &str,
    body: &[u8],
    timeout: Duration,
    deadline: Instant,
    link: &Link,
) -> Result<Response, String> {
    let late = || format!("{addr} did not answer {method} {path} within {timeout:?}");
    if left(deadline).is_none() {
        return Err(late());
    }
    let socket = connect(addr, deadline)?;
    let _ = socket.set_nodelay(true);
    let mut stream = match link {
        Link::Plain => Stream::Plain(socket),
        #[cfg(feature = "tls")]
        Link::Tls { settings, name } => {
            let (name, settings) = (name.clone(), settings.clone());
            match crate::tls::TlsStream::connect(socket, name, settings, Some(deadline)) {
                Ok(tls) => Stream::Tls(Box::new(tls)),
                Err(e) if again(&e) => return Err(late()),
                Err(e) => return Err(format!("the TLS handshake with {addr} failed: {e}")),
            }
        }
    };
    // A request without a body says so where it is one that could have
    // one, as a POST is.
    let length = if method == "GET" && body.is_empty() {
        String::new()
    } else {
        format!("content-length: {}\r\n", body.len())
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\nuser-agent: zr-ctl/{}\r\naccept: */*\r\n\
         {headers}{length}connection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let mut request = Vec::with_capacity(head.len() + body.len());
    request.extend_from_slice(head.as_bytes());
    request.extend_from_slice(body);
    let mut unsent = request.as_slice();
    while !unsent.is_empty() {
        let wait = left(deadline).ok_or_else(late)?;
        stream
            .socket()
            .set_write_timeout(Some(wait))
            .map_err(|e| format!("{addr}: {e}"))?;
        match stream.write(unsent) {
            Ok(0) => {
                return Err(format!(
                    "sending the request to {addr}: the connection takes no more"
                ));
            }
            Ok(n) => unsent = &unsent[n..],
            // Whether there is time left is looked into at the top of the
            // loop, and the same bytes are offered again.
            Err(e) if again(&e) => {}
            Err(e) => return Err(format!("sending the request to {addr}: {e}")),
        }
    }
    let mut answer = Answer::default();
    let mut taken = 0usize;
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        let wait = left(deadline).ok_or_else(late)?;
        stream
            .socket()
            .set_read_timeout(Some(wait))
            .map_err(|e| format!("{addr}: {e}"))?;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            // Whether there is time left is looked into at the top of the
            // loop. Under TLS this also means that what has come so far
            // holds nothing to hand out yet.
            Err(e) if again(&e) => continue,
            Err(e) => return Err(format!("reading the answer from {addr}: {e}")),
        };
        if n == 0 {
            // At the end of the connection an answer is whole or wrong.
            return match answer.end() {
                // Only an answer without a length is made whole by the end
                // of the connection, so the end has to be the server's own:
                // someone on the way who ends the socket early must not be
                // able to pass off the first part of an answer as all of it
                // (DX11415).
                Ok(_) if !stream.server_ended() => Err(format!(
                    "{addr}: the connection ended without a TLS close, so the answer may have \
                     been cut short"
                )),
                Ok(response) => Ok(response),
                Err(why) => Err(format!("{addr}: {why}")),
            };
        }
        taken += n;
        if taken > MAX_RESPONSE {
            return Err(format!(
                "the answer from {addr} is longer than {MAX_RESPONSE} bytes"
            ));
        }
        // Each byte read is looked at once, as it comes.
        if let Some(response) = answer
            .feed(&chunk[..n])
            .map_err(|why| format!("{addr}: {why}"))?
        {
            return Ok(response);
        }
    }
}

/// Connects to `addr`, trying each address it resolves to in turn.
fn connect(addr: &str, deadline: Instant) -> Result<TcpStream, String> {
    let resolved = addr.to_socket_addrs().map_err(|e| format!("{addr}: {e}"))?;
    let mut last = None;
    for to in resolved {
        let Some(wait) = left(deadline) else {
            return Err(format!("could not connect to {addr} in time"));
        };
        match TcpStream::connect_timeout(&to, wait) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => format!("could not connect to {addr}: {e}"),
        None => format!("{addr} names no address"),
    })
}

/// Whether a call on the connection should be made again if there is time
/// left: it was interrupted, or the socket's timeout passed.
fn again(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// The time left before `deadline`, if any is.
fn left(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}

/// Where an [`Answer`] is in what it reads.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum Part {
    /// The status line.
    #[default]
    Status,
    /// The header fields, up to the empty line that ends the head.
    Fields,
    /// A body of a known length, with this many bytes still to come.
    Length(usize),
    /// A body without a length, which runs to the end of the connection.
    ToEnd,
    /// The line that gives the size of the next chunk.
    Size,
    /// The data of a chunk, with this many bytes still to come.
    Data(usize),
    /// The line break after a chunk's data, with this many of its two bytes
    /// already read.
    DataEnd(u8),
    /// Trailer fields after the last chunk, up to an empty line.
    Trailer,
    /// The answer is whole.
    Done,
}

/// An answer read a piece at a time, as it comes off the connection. Each
/// byte is looked at once: what has been read is never gone through again,
/// so reading an answer costs no more than its length, however small the
/// pieces it comes in.
#[derive(Debug, Default)]
struct Answer {
    part: Part,
    /// Whether anything at all has come.
    begun: bool,
    /// The line being read, up to its line break.
    line: Vec<u8>,
    /// How many bytes of the head have been read.
    head: usize,
    status: u16,
    length: Option<usize>,
    chunked: bool,
    body: Vec<u8>,
}

impl Answer {
    /// Takes the next bytes of the answer. Returns the answer once it is
    /// whole: what comes after it is not looked at.
    fn feed(&mut self, mut input: &[u8]) -> Result<Option<Response>, String> {
        self.begun |= !input.is_empty();
        while !input.is_empty() && self.part != Part::Done {
            match self.part {
                Part::Status | Part::Fields | Part::Size | Part::Trailer => {
                    // A line that is not whole yet, or that only had a lone
                    // line feed so far: what follows is read on.
                    let Some(line) = self.take_line(&mut input)? else {
                        continue;
                    };
                    self.read_line(&line)?;
                }
                Part::Length(left) => {
                    let n = left.min(input.len());
                    self.take_body(&mut input, n);
                    self.part = if n == left {
                        Part::Done
                    } else {
                        Part::Length(left - n)
                    };
                }
                Part::ToEnd => {
                    let n = input.len();
                    self.take_body(&mut input, n);
                }
                Part::Data(left) => {
                    let n = left.min(input.len());
                    self.take_body(&mut input, n);
                    self.part = if n == left {
                        Part::DataEnd(0)
                    } else {
                        Part::Data(left - n)
                    };
                }
                Part::DataEnd(seen) => {
                    parsed(1);
                    let wanted = if seen == 0 { b'\r' } else { b'\n' };
                    if input[0] != wanted {
                        return Err("a chunk does not end where its size says".to_string());
                    }
                    input = &input[1..];
                    self.part = if seen == 0 {
                        Part::DataEnd(1)
                    } else {
                        Part::Size
                    };
                }
                Part::Done => {}
            }
        }
        if self.part == Part::Done {
            return Ok(Some(self.response()));
        }
        Ok(None)
    }

    /// Says that the connection has ended, so that nothing more will come:
    /// the answer is then whole or wrong.
    fn end(&mut self) -> Result<Response, String> {
        match self.part {
            _ if !self.begun => Err("the connection was closed without an answer".to_string()),
            Part::Status | Part::Fields => {
                Err("the connection ended inside the head of the answer".to_string())
            }
            Part::ToEnd | Part::Done => Ok(self.response()),
            Part::Length(_) | Part::Size | Part::Data(_) | Part::DataEnd(_) | Part::Trailer => {
                Err("the connection ended inside the body of the answer".to_string())
            }
        }
    }

    fn response(&mut self) -> Response {
        Response {
            status: self.status,
            body: std::mem::take(&mut self.body),
        }
    }

    /// Moves the first `n` bytes of `input` to the body.
    fn take_body(&mut self, input: &mut &[u8], n: usize) {
        parsed(n);
        self.body.extend_from_slice(&input[..n]);
        *input = &input[n..];
    }

    /// Reads from `input` up to the end of a line, and returns the line
    /// without its line break once it is whole. A line ends with CR LF; a
    /// lone LF is part of it.
    fn take_line(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, String> {
        let at = input.iter().position(|&b| b == b'\n');
        let n = at.map_or(input.len(), |at| at + 1);
        parsed(n);
        self.line.extend_from_slice(&input[..n]);
        *input = &input[n..];
        let in_head = matches!(self.part, Part::Status | Part::Fields);
        if in_head {
            self.head += n;
            if self.head > MAX_HEAD {
                return Err("the head of the answer is too long".to_string());
            }
        } else if self.line.len() > MAX_HEAD {
            return Err("a line of the chunked body is too long".to_string());
        }
        if at.is_none() || !self.line.ends_with(b"\r\n") {
            return Ok(None);
        }
        let mut line = std::mem::take(&mut self.line);
        line.truncate(line.len() - 2);
        Ok(Some(line))
    }

    /// Takes a whole line of the head, a chunk size or a trailer field.
    fn read_line(&mut self, line: &[u8]) -> Result<(), String> {
        match self.part {
            Part::Status => {
                let line = head_text(line)?;
                self.status = status_of(line)
                    .ok_or_else(|| format!("not an HTTP/1 answer: {:?}", one_line(line)))?;
                self.part = Part::Fields;
            }
            Part::Fields if line.is_empty() => self.part = self.after_head(),
            Part::Fields => {
                let line = head_text(line)?;
                let (name, value) = line.split_once(':').ok_or_else(|| {
                    format!("a header field without a colon: {:?}", one_line(line))
                })?;
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    let parsed = value.parse::<usize>();
                    self.length = Some(parsed.map_err(|_| format!("content-length {value:?}"))?);
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    self.chunked = value
                        .rsplit(',')
                        .next()
                        .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"));
                }
            }
            Part::Size => {
                let line = std::str::from_utf8(line)
                    .map_err(|_| "a chunk size that is not text".to_string())?;
                let size = line.split(';').next().unwrap_or_default().trim();
                if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "a chunk size that is not a number: {:?}",
                        one_line(line)
                    ));
                }
                let size = usize::from_str_radix(size, 16)
                    .ok()
                    .filter(|&size| size <= MAX_RESPONSE)
                    .ok_or_else(|| "a chunk larger than an answer may be".to_string())?;
                self.part = if size == 0 {
                    Part::Trailer
                } else {
                    Part::Data(size)
                };
            }
            // Trailer fields, if there are any, end with an empty line.
            Part::Trailer if line.is_empty() => self.part = Part::Done,
            _ => {}
        }
        Ok(())
    }

    /// What comes after the head that has just ended.
    fn after_head(&mut self) -> Part {
        // An interim answer, such as 100 Continue, comes before the real
        // one.
        if (100..200).contains(&self.status) {
            self.head = 0;
            self.length = None;
            self.chunked = false;
            return Part::Status;
        }
        match (self.chunked, self.length) {
            (true, _) => Part::Size,
            (false, Some(0)) => Part::Done,
            (false, Some(length)) => Part::Length(length),
            (false, None) => Part::ToEnd,
        }
    }
}

/// A line of the head as text.
fn head_text(line: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(line).map_err(|_| "the head of the answer is not text".to_string())
}

/// Reads a whole answer from `buf`, or says that it is not all there yet.
/// `eof` says the connection has ended, so that nothing more will come:
/// the answer is then whole or wrong.
#[cfg(test)]
fn parse_response(buf: &[u8], eof: bool) -> Result<Option<Response>, String> {
    let mut answer = Answer::default();
    if let Some(response) = answer.feed(buf)? {
        return Ok(Some(response));
    }
    if eof {
        return answer.end().map(Some);
    }
    Ok(None)
}

/// The status code of an HTTP/1 status line.
fn status_of(line: &str) -> Option<u16> {
    let mut parts = line.splitn(3, ' ');
    let version = parts.next()?;
    let code = parts.next()?;
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return None;
    }
    code.parse().ok().filter(|code| (100..600).contains(code))
}

#[cfg(test)]
thread_local! {
    /// How many bytes of answers have been looked at on this thread.
    static PARSED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts `n` bytes of an answer as looked at, for the tests that check
/// that each byte is looked at once.
#[cfg(test)]
fn parsed(n: usize) {
    PARSED.with(|count| count.set(count.get() + n as u64));
}

/// Counts nothing outside the tests.
#[cfg(not(test))]
fn parsed(_: usize) {}

/// The content of a chunked body, if all of it is there.
#[cfg(test)]
fn dechunk(body: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut answer = Answer {
        part: Part::Size,
        ..Answer::default()
    };
    Ok(answer.feed(body)?.map(|response| response.body))
}

/// One sample of the Prometheus text format: a name, its labels, and its
/// value as written.
#[derive(Debug, PartialEq, Eq)]
struct Sample {
    name: String,
    labels: Vec<(String, String)>,
    value: String,
}

/// Reads every sample of a scrape. Comments and blank lines are passed
/// over; a line that is not a sample is an error.
fn parse_metrics(text: &str) -> Result<Vec<Sample>, String> {
    let mut samples = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = n + 1;
        let sample = parse_sample(line)
            .map_err(|why| format!("line {number} of the metrics: {why}: {line:?}"))?;
        samples.push(sample);
    }
    Ok(samples)
}

/// Reads one sample line: `name{label="value",...} value [timestamp]`.
fn parse_sample(line: &str) -> Result<Sample, &'static str> {
    let name_end = line
        .find(|c: char| c == '{' || c.is_whitespace())
        .ok_or("no value")?;
    let name = &line[..name_end];
    if !is_name(name, true) {
        return Err("not a metric name");
    }
    let mut rest = &line[name_end..];
    let mut labels = Vec::new();
    if let Some(after) = rest.strip_prefix('{') {
        rest = after;
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix('}') {
                rest = after;
                break;
            }
            let equals = rest.find('=').ok_or("a label without a value")?;
            let label = rest[..equals].trim();
            if !is_name(label, false) {
                return Err("not a label name");
            }
            rest = rest[equals + 1..].trim_start();
            rest = rest
                .strip_prefix('"')
                .ok_or("a label value without quotes")?;
            let mut value = String::new();
            let mut chars = rest.char_indices();
            let end = loop {
                match chars.next() {
                    None => return Err("a label value without its closing quote"),
                    Some((at, '"')) => break at,
                    Some((_, '\\')) => match chars.next() {
                        Some((_, 'n')) => value.push('\n'),
                        Some((_, '\\')) => value.push('\\'),
                        Some((_, '"')) => value.push('"'),
                        _ => return Err("an unknown escape in a label value"),
                    },
                    Some((_, c)) => value.push(c),
                }
            };
            labels.push((label.to_string(), value));
            rest = rest[end + 1..].trim_start();
            if let Some(after) = rest.strip_prefix(',') {
                rest = after;
            } else if !rest.starts_with('}') {
                return Err("labels not parted by commas");
            }
        }
    }
    let mut fields = rest.split_whitespace();
    let value = fields.next().ok_or("no value")?;
    if value.parse::<f64>().is_err() {
        return Err("a value that is not a number");
    }
    if let Some(timestamp) = fields.next()
        && timestamp.parse::<i64>().is_err()
    {
        return Err("something after the value that is not a timestamp");
    }
    if fields.next().is_some() {
        return Err("more after the timestamp");
    }
    Ok(Sample {
        name: name.to_string(),
        labels,
        value: value.to_string(),
    })
}

/// Whether `name` is a metric name, or with `metric` false a label name.
fn is_name(name: &str, metric: bool) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '_' || (metric && c == ':');
    name.chars().next().is_some_and(|c| !c.is_ascii_digit()) && name.chars().all(allowed)
}

/// What a group of samples is about, in the order they are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum About {
    Partition,
    Edge,
    Server,
}

impl About {
    /// The label that says which partition or which edge.
    fn label(self) -> Option<&'static str> {
        match self {
            About::Partition => Some("partition"),
            About::Edge => Some("edge"),
            About::Server => None,
        }
    }
}

/// The samples about one partition, one edge, or the server as a whole.
#[derive(Debug)]
struct Group {
    about: About,
    /// The partition's or the edge's number, as labelled. Empty for the
    /// server.
    id: String,
    /// By short name, in the order the server wrote them.
    figures: Vec<(String, Figure)>,
}

/// A figure: one value, or values by their other labels.
#[derive(Debug, PartialEq, Eq)]
enum Figure {
    One(String),
    By(Vec<(String, String)>),
}

/// Puts samples together by partition, by edge, and for the server. A
/// sample's short name is its name less `zr_partition_`, `zr_edge_` or
/// `zr_` and less `_total`: `zr_partition_queue_refused_total` is
/// `queue_refused` of its partition. Labels other than the partition or
/// the edge tell apart the values of one figure.
fn gather(samples: Vec<Sample>) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for sample in samples {
        let found = |key: &str| {
            sample
                .labels
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        let (about, id, prefix) = match (found("partition"), found("edge")) {
            (Some(id), _) => (About::Partition, id, "zr_partition_"),
            (None, Some(id)) => (About::Edge, id, "zr_edge_"),
            (None, None) => (About::Server, String::new(), "zr_"),
        };
        let name = sample
            .name
            .strip_prefix(prefix)
            .or_else(|| sample.name.strip_prefix("zr_"))
            .unwrap_or(&sample.name);
        let name = name.strip_suffix("_total").unwrap_or(name).to_string();
        let by: Vec<&str> = sample
            .labels
            .iter()
            .filter(|(k, _)| Some(k.as_str()) != about.label())
            .map(|(_, v)| v.as_str())
            .collect();
        let by = (!by.is_empty()).then(|| by.join(","));
        let at = match groups.iter().position(|g| g.about == about && g.id == id) {
            Some(at) => at,
            None => {
                groups.push(Group {
                    about,
                    id,
                    figures: Vec::new(),
                });
                groups.len() - 1
            }
        };
        let figures = &mut groups[at].figures;
        let value = sample.value;
        match (figures.iter().position(|(n, _)| *n == name), by) {
            (Some(at), Some(by)) => match &mut figures[at].1 {
                Figure::By(values) => values.push((by, value)),
                figure => *figure = Figure::By(vec![(by, value)]),
            },
            (Some(at), None) => figures[at].1 = Figure::One(value),
            (None, Some(by)) => figures.push((name, Figure::By(vec![(by, value)]))),
            (None, None) => figures.push((name, Figure::One(value))),
        }
    }
    let number = |id: &str| id.parse::<u64>().unwrap_or(u64::MAX);
    groups.sort_by(|a, b| (a.about, number(&a.id), &a.id).cmp(&(b.about, number(&b.id), &b.id)));
    groups
}

/// The groups as text, one figure to a line.
fn groups_text(groups: &[Group]) -> String {
    let width = groups
        .iter()
        .flat_map(|g| &g.figures)
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for group in groups {
        let _ = match group.about {
            About::Partition => writeln!(out, "partition {}", one_line(&group.id)),
            About::Edge => writeln!(out, "edge {}", one_line(&group.id)),
            About::Server => writeln!(out, "server"),
        };
        for (name, figure) in &group.figures {
            let _ = write!(out, "  {name:<width$}  ");
            match figure {
                Figure::One(value) => out.push_str(value),
                Figure::By(values) => {
                    for (i, (by, value)) in values.iter().enumerate() {
                        if i > 0 {
                            out.push_str("  ");
                        }
                        let _ = write!(out, "{} {value}", one_line(by));
                    }
                }
            }
            out.push('\n');
        }
    }
    out
}

/// The groups as one line of JSON:
/// `{"partitions":[{"partition":0,...}],"edges":[{"edge":0,...}],"server":{...}}`.
fn groups_json(groups: &[Group]) -> String {
    let mut out = String::from("{\"partitions\":[");
    groups_of(&mut out, groups, About::Partition);
    out.push_str("],\"edges\":[");
    groups_of(&mut out, groups, About::Edge);
    out.push_str("],\"server\":");
    match groups.iter().find(|g| g.about == About::Server) {
        Some(group) => group_json(&mut out, group),
        None => out.push_str("{}"),
    }
    out.push_str("}\n");
    out
}

fn groups_of(out: &mut String, groups: &[Group], about: About) {
    for (i, group) in groups.iter().filter(|g| g.about == about).enumerate() {
        if i > 0 {
            out.push(',');
        }
        group_json(out, group);
    }
}

fn group_json(out: &mut String, group: &Group) {
    out.push('{');
    let mut first = true;
    if let Some(label) = group.about.label() {
        json_string(out, label);
        out.push(':');
        json_number(out, &group.id);
        first = false;
    }
    for (name, figure) in &group.figures {
        if !first {
            out.push(',');
        }
        first = false;
        json_string(out, name);
        out.push(':');
        match figure {
            Figure::One(value) => json_number(out, value),
            Figure::By(values) => {
                out.push('{');
                for (i, (by, value)) in values.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    json_string(out, by);
                    out.push(':');
                    json_number(out, value);
                }
                out.push('}');
            }
        }
    }
    out.push('}');
}

/// Writes a value as a JSON number, or as a string where JSON has no
/// number for it, as for NaN and the infinities.
fn json_number(out: &mut String, value: &str) {
    if let Ok(n) = value.parse::<u64>() {
        let _ = write!(out, "{n}");
    } else if let Ok(n) = value.parse::<i64>() {
        let _ = write!(out, "{n}");
    } else if let Ok(n) = value.parse::<f64>()
        && n.is_finite()
    {
        let _ = write!(out, "{n}");
    } else {
        json_string(out, value);
    }
}

fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON value, as much as reading a health report needs. A number is
/// kept as it was written.
#[derive(Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Result<Json, String> {
        let mut reader = JsonReader {
            bytes: text.as_bytes(),
            at: 0,
        };
        let value = reader.value(0)?;
        reader.space();
        if reader.at != reader.bytes.len() {
            return Err(format!("something follows the value at byte {}", reader.at));
        }
        Ok(value)
    }

    /// The field `key` of an object.
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_number(&self) -> Option<&str> {
        match self {
            Json::Number(text) => Some(text),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonReader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl JsonReader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Takes `byte` if it comes next, after any space.
    fn eat(&mut self, byte: u8) -> bool {
        self.space();
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.at))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err("nested too deeply".to_string());
        }
        self.space();
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut fields = Vec::new();
                if self.eat(b'}') {
                    return Ok(Json::Object(fields));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.expect(b':')?;
                    fields.push((key, self.value(depth + 1)?));
                    if !self.eat(b',') {
                        self.expect(b'}')?;
                        return Ok(Json::Object(fields));
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if !self.eat(b',') {
                        self.expect(b']')?;
                        return Ok(Json::Array(items));
                    }
                }
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(format!("no value at byte {}", self.at)),
            None => Err("the text ends before its value does".to_string()),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(format!("no value at byte {}", self.at))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        let digits = |reader: &mut Self| {
            let from = reader.at;
            while matches!(reader.peek(), Some(b'0'..=b'9')) {
                reader.at += 1;
            }
            reader.at > from
        };
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let mut whole = digits(self);
        if whole && self.peek() == Some(b'.') {
            self.at += 1;
            whole = digits(self);
        }
        if whole && matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            whole = digits(self);
        }
        if !whole {
            return Err(format!("a number cut short at byte {}", self.at));
        }
        // Only ASCII was taken, so the slice is text.
        let text = String::from_utf8_lossy(&self.bytes[start..self.at]).into_owned();
        Ok(Json::Number(text))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected a string at byte {}", self.at));
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.at += 1;
            }
            // The run stops only at ASCII, so it ends on a character
            // boundary of the text.
            out.push_str(&String::from_utf8_lossy(&self.bytes[start..self.at]));
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    let escaped = self.peek();
                    self.at += 1;
                    let c = match escaped {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => self.unicode()?,
                        _ => return Err(format!("an unknown escape at byte {}", self.at - 1)),
                    };
                    out.push(c);
                }
                Some(_) => {
                    return Err(format!(
                        "a control character in a string at byte {}",
                        self.at
                    ));
                }
                None => return Err("a string without its closing quote".to_string()),
            }
        }
    }

    /// The character of a `\u` escape, whose `\u` has been read. A
    /// surrogate pair makes one character; a lone surrogate becomes U+FFFD.
    fn unicode(&mut self) -> Result<char, String> {
        let first = self.hex4()?;
        if (0xd800..0xdc00).contains(&first) && self.bytes[self.at..].starts_with(b"\\u") {
            let mark = self.at;
            self.at += 2;
            let second = self.hex4()?;
            if (0xdc00..0xe000).contains(&second) {
                let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                return Ok(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            self.at = mark;
        }
        Ok(char::from_u32(first).unwrap_or('\u{fffd}'))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .ok_or_else(|| format!("a \\u escape without four hex digits at byte {}", self.at))?;
        let mut code = 0;
        for &digit in digits {
            code = code * 16 + (digit as char).to_digit(16).unwrap_or(0);
        }
        self.at += 4;
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(args: &[&str]) -> Result<Option<Options>, String> {
        Options::parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn the_command_line_is_read_in_either_form() {
        let read = options(&[
            "--addr",
            "http://10.0.0.1:9090/",
            "--timeout=0.5",
            "--json",
            "stats",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(read.addr, "10.0.0.1:9090");
        assert_eq!(read.timeout, Duration::from_millis(500));
        assert!(read.json);
        assert_eq!(read.command, Command::Stats);

        let read = options(&["health"]).unwrap().unwrap();
        assert_eq!(read.addr, DEFAULT_ADDR);
        assert_eq!(read.timeout, DEFAULT_TIMEOUT);
        assert!(!read.json);
        assert_eq!(read.command, Command::Health);

        assert!(options(&["--help"]).unwrap().is_none());
        for wrong in [
            &[][..],
            &["health", "stats"],
            &["status"],
            &["--addr"],
            &["--timeout", "0", "health"],
            &["--timeout", "soon", "health"],
            &["--addr", "https://127.0.0.1:8443", "health"],
            &["--addr", "127.0.0.1:8080/metrics", "stats"],
            &["--json=yes", "stats"],
        ] {
            assert!(options(wrong).is_err(), "{wrong:?}");
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn the_options_for_tls_are_read_and_checked() {
        let read = options(&[
            "--tls",
            "--roots",
            "ca.pem",
            "--addr",
            "ledger.example:8443",
            "health",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(read.addr, "ledger.example:8443");
        let tls = read.tls.unwrap();
        assert_eq!(tls.roots, "ca.pem");
        assert_eq!(tls.name.to_str(), "ledger.example");

        // An address that starts with `https://` asks for TLS as `--tls`
        // does, and an IPv6 address is a name without its brackets.
        let read = options(&["--addr", "https://[::1]:8443/", "--roots=ca.pem", "stats"])
            .unwrap()
            .unwrap();
        assert_eq!(read.addr, "[::1]:8443");
        assert_eq!(read.tls.unwrap().name.to_str(), "::1");

        // The name can be given apart from the address.
        let read = options(&[
            "--tls",
            "--roots",
            "ca.pem",
            "--server-name=ledger.example",
            "--addr",
            "10.0.0.1:8443",
            "health",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(read.addr, "10.0.0.1:8443");
        assert_eq!(read.tls.unwrap().name.to_str(), "ledger.example");

        // Without any of it the listener is asked as it is.
        for plain in [
            &["health"][..],
            &["--addr", "http://127.0.0.1:8080", "health"],
        ] {
            assert!(options(plain).unwrap().unwrap().tls.is_none(), "{plain:?}");
        }

        for wrong in [
            // TLS without roots to check the certificate against.
            &["--tls", "health"][..],
            &["--addr", "https://127.0.0.1:8443", "health"],
            // TLS asked of a listener that the address says has none.
            &[
                "--tls",
                "--roots",
                "ca.pem",
                "--addr",
                "http://127.0.0.1:8080",
                "health",
            ],
            // Roots or a name that nothing would be checked against.
            &["--roots", "ca.pem", "health"],
            &["--server-name", "ledger.example", "health"],
            &[
                "--addr",
                "http://127.0.0.1:8080",
                "--roots",
                "ca.pem",
                "health",
            ],
            // A name no certificate can hold.
            &[
                "--tls",
                "--roots",
                "ca.pem",
                "--server-name",
                "not a name",
                "health",
            ],
            &["--tls=yes", "--roots", "ca.pem", "health"],
            &["--tls", "--roots"],
        ] {
            assert!(options(wrong).is_err(), "{wrong:?}");
        }
    }

    #[cfg(not(feature = "tls"))]
    #[test]
    fn a_build_without_tls_says_so_when_it_is_asked_for_tls() {
        for asked in [
            &["--tls", "--roots", "ca.pem", "health"][..],
            &[
                "--addr",
                "https://127.0.0.1:8443",
                "--roots",
                "ca.pem",
                "health",
            ],
            &["--tls", "health"],
            &["--addr", "https://127.0.0.1:8443", "health"],
            &["--roots", "ca.pem", "health"],
            &["--server-name", "ledger.example", "health"],
            &["--tls", "--addr", "http://127.0.0.1:8080", "health"],
        ] {
            let why = options(asked).unwrap_err();
            assert!(why.contains("built without TLS"), "{asked:?}: {why}");
        }
    }

    #[test]
    fn an_answer_is_read_once_it_is_whole() {
        let whole = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
        for cut in 0..whole.len() {
            assert_eq!(parse_response(&whole[..cut], false), Ok(None), "{cut}");
            assert!(parse_response(&whole[..cut], true).is_err(), "{cut}");
        }
        let answer = Response {
            status: 200,
            body: b"hello".to_vec(),
        };
        assert_eq!(parse_response(whole, false), Ok(Some(answer)));

        // Without a length, the body runs to the end of the connection,
        // and an interim answer comes before the real one.
        let open = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 503 Service Unavailable\r\n\r\ndown";
        assert_eq!(parse_response(open, false), Ok(None));
        let answer = Response {
            status: 503,
            body: b"down".to_vec(),
        };
        assert_eq!(parse_response(open, true), Ok(Some(answer)));

        for wrong in [
            &b"SSH-2.0-OpenSSH\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: x\r\n\r\n",
        ] {
            assert!(parse_response(wrong, true).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_chunked_body_is_put_together() {
        let whole = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
                      5;name=value\r\nhello\r\n7\r\n, world\r\n0\r\ntrailer: yes\r\n\r\n";
        let answer = Response {
            status: 200,
            body: b"hello, world".to_vec(),
        };
        assert_eq!(parse_response(whole, false), Ok(Some(answer)));
        for cut in 0..whole.len() {
            assert_eq!(parse_response(&whole[..cut], false), Ok(None), "{cut}");
        }
        assert!(dechunk(b"5\r\nhello!\r\n0\r\n\r\n").is_err());
        assert!(dechunk(b"x\r\n").is_err());
        assert!(dechunk(b"ffffffffffffffffff\r\n").is_err());
    }

    /// What an answer read in two pieces, cut at `at`, comes to.
    fn fed_in_two(whole: &[u8], at: usize) -> Result<Option<Response>, String> {
        let mut answer = Answer::default();
        if let Some(response) = answer.feed(&whole[..at])? {
            return Ok(Some(response));
        }
        answer.feed(&whole[at..])
    }

    #[test]
    fn an_answer_fed_in_two_pieces_is_read_alike_wherever_it_is_split() {
        let answers: [(&[u8], Response); 3] = [
            (
                b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello",
                Response {
                    status: 200,
                    body: b"hello".to_vec(),
                },
            ),
            (
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
                  5;name=value\r\nhello\r\n7\r\n, world\r\n0\r\ntrailer: yes\r\n\r\n",
                Response {
                    status: 200,
                    body: b"hello, world".to_vec(),
                },
            ),
            (
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n",
                Response {
                    status: 204,
                    body: Vec::new(),
                },
            ),
        ];
        for (whole, answer) in answers {
            for at in 0..=whole.len() {
                assert_eq!(
                    fed_in_two(whole, at),
                    Ok(Some(answer.clone())),
                    "{at}: {:?}",
                    String::from_utf8_lossy(whole)
                );
            }
        }
    }

    #[test]
    fn a_lone_line_feed_inside_a_line_is_part_of_the_line_and_the_rest_is_read() {
        let ok = Response {
            status: 200,
            body: b"ok".to_vec(),
        };
        for whole in [
            // In a header field.
            &b"HTTP/1.1 200 OK\r\nX: a\nb\r\ncontent-length: 2\r\n\r\nok"[..],
            // In the extension of a chunk size.
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2;x\ny\r\nok\r\n0\r\n\r\n",
            // In a trailer field.
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nT: a\nb\r\n\r\n",
        ] {
            assert_eq!(
                parse_response(whole, false),
                Ok(Some(ok.clone())),
                "{:?}",
                String::from_utf8_lossy(whole)
            );
            for at in 0..=whole.len() {
                assert_eq!(
                    fed_in_two(whole, at),
                    Ok(Some(ok.clone())),
                    "{at}: {:?}",
                    String::from_utf8_lossy(whole)
                );
            }
        }
    }

    #[test]
    fn the_longest_answer_is_read_with_each_byte_looked_at_once() {
        use std::cell::Cell;
        use std::io::Read as _;
        use std::net::TcpListener;
        use std::thread;

        // A chunked answer as long as an answer may be, head and all, in
        // chunks of a mebibyte whose data ends in a line break of its own.
        // Each chunk takes 12 bytes besides its data: a size of eight
        // digits and two line breaks.
        const CHUNK: usize = 1 << 20;
        let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        let end = b"0\r\n\r\n";
        let mut answer = Vec::with_capacity(MAX_RESPONSE);
        answer.extend_from_slice(head);
        let mut data_len = 0;
        let mut left = MAX_RESPONSE - head.len() - end.len();
        while left > 0 {
            let data = if left >= 12 + CHUNK + 14 {
                CHUNK
            } else {
                left - 12
            };
            answer.extend_from_slice(format!("{data:08x}\r\n").as_bytes());
            answer.resize(answer.len() + data - 2, b'z');
            answer.extend_from_slice(b"\r\n\r\n");
            data_len += data;
            left -= 12 + data;
        }
        answer.extend_from_slice(end);
        assert_eq!(answer.len(), MAX_RESPONSE);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // The request ends with an empty line.
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream.write_all(&answer).unwrap();
        });
        let before = PARSED.with(Cell::get);
        let response = get(&addr, "/metrics", Duration::from_secs(60), &Link::Plain).unwrap();
        let looked_at = PARSED.with(Cell::get) - before;
        server.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.len(), data_len);
        assert!(response.body.ends_with(b"zz\r\n"));
        assert_eq!(looked_at, MAX_RESPONSE as u64);
    }

    #[test]
    fn samples_are_read_with_their_labels() {
        let text = "# HELP zr_up Whether it is up.\n# TYPE zr_up gauge\n\nzr_up 1\n\
                    zr_odd{path=\"a\\\"b\\\\c\\nd\", kind = \"x\",} -2.5 1700000000000\n";
        let samples = parse_metrics(text).unwrap();
        assert_eq!(
            samples,
            [
                Sample {
                    name: "zr_up".into(),
                    labels: vec![],
                    value: "1".into(),
                },
                Sample {
                    name: "zr_odd".into(),
                    labels: vec![
                        ("path".into(), "a\"b\\c\nd".into()),
                        ("kind".into(), "x".into())
                    ],
                    value: "-2.5".into(),
                },
            ]
        );
        for wrong in [
            "zr_up",
            "zr_up one",
            "1zr 1",
            "zr_up{a=\"b\" 1",
            "zr_up{a=b} 1",
            "zr_up{a=\"b\"c=\"d\"} 1",
            "zr_up{a=\"\\x\"} 1",
            "zr_up 1 soon",
            "zr_up 1 2 3",
        ] {
            assert!(parse_metrics(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn samples_are_gathered_by_partition_and_by_edge() {
        let text = "zr_partition_queued{partition=\"1\"} 3\n\
                    zr_partition_queued{partition=\"0\"} 8\n\
                    zr_partition_queue_refused_total{partition=\"0\"} 5\n\
                    zr_edge_open{edge=\"0\",protocol=\"h1\"} 2\n\
                    zr_edge_open{edge=\"0\",protocol=\"ws\"} 1\n\
                    zr_gateway_refused_total{edge=\"0\",reason=\"backend\"} 4\n\
                    zr_memory_held_bytes 4096\n\
                    zr_odd NaN\n";
        let groups = gather(parse_metrics(text).unwrap());
        assert_eq!(
            groups_json(&groups),
            "{\"partitions\":[{\"partition\":0,\"queued\":8,\"queue_refused\":5},\
             {\"partition\":1,\"queued\":3}],\
             \"edges\":[{\"edge\":0,\"open\":{\"h1\":2,\"ws\":1},\"gateway_refused\":{\"backend\":4}}],\
             \"server\":{\"memory_held_bytes\":4096,\"odd\":\"NaN\"}}\n"
        );
        assert_eq!(
            groups_text(&groups),
            "partition 0\n  queued             8\n  queue_refused      5\n\
             partition 1\n  queued             3\n\
             edge 0\n  open               h1 2  ws 1\n  gateway_refused    backend 4\n\
             server\n  memory_held_bytes  4096\n  odd                NaN\n"
        );
    }

    #[test]
    fn a_health_report_is_read_as_json() {
        let text = r#" {"status":"stopped","partitions":4,"stopped":[{"partition":2,
            "reason":"the log \"failed\"\n\u00e9\ud83d\ude00\/"}],"followers":[],"x":[true,false,null,-1.5e3]} "#;
        let report = Json::parse(text).unwrap();
        assert_eq!(report.get("status").and_then(Json::as_str), Some("stopped"));
        assert_eq!(
            report.get("partitions").and_then(Json::as_number),
            Some("4")
        );
        let stopped = report.get("stopped").and_then(Json::as_array).unwrap();
        assert_eq!(
            stopped[0].get("reason").and_then(Json::as_str),
            Some("the log \"failed\"\n\u{e9}\u{1f600}/")
        );
        assert_eq!(
            report.get("x"),
            Some(&Json::Array(vec![
                Json::Bool(true),
                Json::Bool(false),
                Json::Null,
                Json::Number("-1.5e3".into())
            ]))
        );
        for wrong in [
            "",
            "{",
            "{\"a\":}",
            "{\"a\":1,}",
            "[1 2]",
            "\"\\q\"",
            "\"\\u12\"",
            "\"a\nb\"",
            "-",
            "1.",
            "{} {}",
        ] {
            assert!(Json::parse(wrong).is_err(), "{wrong:?}");
        }
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(Json::parse(&deep).is_err());
    }

    #[test]
    fn a_health_report_names_each_stalled_partition_and_how_long_its_write_has_waited() {
        let text = r#"{"status":"degraded","partitions":3,"stopped":[],
            "stalled":[{"partition":1,"waited_ms":2345},{"partition":2,"waited_ms":7}],
            "followers":[]}"#;
        let report = Json::parse(text).unwrap();
        let mut out = String::new();
        describe(&report, "degraded", &mut out);
        assert_eq!(
            out,
            "degraded: 3 partitions\n\
             \x20 partition 1 is stalled: its write has waited 2345 ms\n\
             \x20 partition 2 is stalled: its write has waited 7 ms\n"
        );
    }

    #[test]
    fn a_health_report_describes_without_primary_and_log_retention_warnings() {
        let text = r#"{"status":"degraded","partitions":2,"stopped":[],"stalled":[],
            "without_primary":[{"partition":0,"without_primary_ms":950}],
            "log_retention_warnings":[{"partition":1,"warning":"log retention is tight"}],
            "followers":[]}"#;
        let report = Json::parse(text).unwrap();
        let mut out = String::new();
        describe(&report, "degraded", &mut out);
        assert_eq!(
            out,
            "degraded: 2 partitions\n\
             \x20 partition 0 has been without a primary for 950 ms\n\
             \x20 partition 1 log retention warning: log retention is tight\n"
        );
    }

    #[test]
    fn node_command_and_ca_alias_options_are_validated() {
        let read = options(&["node"]).unwrap().unwrap();
        assert_eq!(read.command, Command::Node);
        assert_eq!(read.expect_node, None);

        let read = options(&["--expect-node", "0", "node"]).unwrap().unwrap();
        assert_eq!(read.command, Command::Node);
        assert_eq!(read.expect_node, Some(0));

        let read = options(&["node", "--expect-node=65534"]).unwrap().unwrap();
        assert_eq!(read.expect_node, Some(65534));

        for wrong in [
            &["node", "--expect-node", "65535"][..],
            &["node", "--expect-node", "65536"],
            &["node", "--expect-node", "01"],
            &["node", "--expect-node", "-1"],
            &["node", "--expect-node", "abc"],
            &["node", "extra"],
            &["health", "--expect-node", "1"],
            &["verify", "--expect-node", "1", "data"],
        ] {
            assert!(options(wrong).is_err(), "{wrong:?}");
        }

        #[cfg(feature = "tls")]
        {
            let read = options(&[
                "--tls",
                "--ca",
                "ca.pem",
                "--cert",
                "n7.pem",
                "--key",
                "n7.key",
                "--addr",
                "127.0.0.1:8443",
                "node",
            ])
            .unwrap()
            .unwrap();
            let tls = read.tls.unwrap();
            assert_eq!(tls.roots, "ca.pem");
            assert_eq!(tls.roots_flag, "--ca");
            assert_eq!(
                tls.identity,
                Some(("n7.pem".to_string(), "n7.key".to_string()))
            );

            for wrong in [
                &["--ca", "ca.pem", "node"][..],
                &["--tls", "--roots", "a.pem", "--ca", "b.pem", "node"],
                &["--tls", "--ca", "a.pem", "--roots", "b.pem", "node"],
                &["--tls", "--ca", "a.pem", "--cert", "c.pem", "node"],
                &["--tls", "--ca", "a.pem", "--key", "k.pem", "node"],
            ] {
                assert!(options(wrong).is_err(), "{wrong:?}");
            }
        }

        #[cfg(not(feature = "tls"))]
        {
            let why = options(&["--ca", "ca.pem", "node"]).unwrap_err();
            assert!(why.contains("built without TLS"), "{why}");
            let why = options(&["--roots", "a.pem", "--ca", "b.pem", "node"]).unwrap_err();
            assert!(why.contains("built without TLS"), "{why}");
        }
    }

    #[test]
    fn parse_node_info_and_verify_node_number_are_strict() {
        let grouped = br#"{"node":7,"cluster":42,"partitions":[{"partition":0,"role":"primary"},{"partition":1,"role":"learner"}]}"#;
        let info = parse_node_info(grouped).unwrap();
        assert_eq!(
            info,
            NodeInfo {
                node: Some(7),
                cluster: Some(42),
                partitions: vec![
                    NodePartition {
                        partition: 0,
                        role: "primary".to_string(),
                    },
                    NodePartition {
                        partition: 1,
                        role: "learner".to_string(),
                    },
                ],
            }
        );
        assert!(verify_node_number("127.0.0.1:8443", &info, 7).is_ok());
        let mismatch = verify_node_number("127.0.0.1:8443", &info, 8).unwrap_err();
        assert!(
            mismatch.contains("expected node 8")
                && mismatch.contains("reported node 7")
                && mismatch.contains("127.0.0.1:8443"),
            "{mismatch}"
        );
        assert!(verify_node_number("127.0.0.1:8443", &info, NO_NODE).is_err());

        let standalone =
            parse_node_info(br#"{"node":null,"cluster":null,"partitions":[]}"#).unwrap();
        assert_eq!(standalone.node, None);
        assert_eq!(standalone.cluster, None);
        assert!(standalone.partitions.is_empty());
        let no_num = verify_node_number("127.0.0.1:8443", &standalone, 0).unwrap_err();
        assert!(no_num.contains("no node number"), "{no_num}");

        for bad in [
            &b""[..],
            b"[]",
            b"{}",
            br#"{"cluster":1,"partitions":[]}"#,
            br#"{"node":1,"partitions":[]}"#,
            br#"{"node":1,"cluster":1}"#,
            br#"{"node":1,"node":2,"cluster":1,"partitions":[]}"#,
            br#"{"node":1,"cluster":1,"cluster":2,"partitions":[]}"#,
            br#"{"node":1,"cluster":1,"partitions":[],"partitions":[]}"#,
            br#"{"node":65535,"cluster":1,"partitions":[]}"#,
            br#"{"node":01,"cluster":1,"partitions":[]}"#,
            br#"{"node":-1,"cluster":1,"partitions":[]}"#,
            br#"{"node":1.5,"cluster":1,"partitions":[]}"#,
            br#"{"node":"1","cluster":1,"partitions":[]}"#,
            br#"{"node":1,"cluster":01,"partitions":[]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"role":""}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"role":"   "}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"role":"\t\n"}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"role":"member","role":"backup"}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":4294967296,"role":"member"}]}"#,
            br#"{"node":1,"cluster":18446744073709551616,"partitions":[]}"#,
            br#"{"node":1,"cluster":1,"partitions":[]} trailing"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"role":"member"},{"partition":0,"role":"backup"}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"role":"member"}]}"#,
            br#"{"node":1,"cluster":1,"partitions":[{"partition":0,"partition":1,"role":"member"}]}"#,
        ] {
            assert!(
                parse_node_info(bad).is_err(),
                "expected refusal for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn fetch_and_verify_node_checks_live_http_response() {
        use std::io::Read as _;
        use std::net::TcpListener;
        use std::thread;

        let serve = |status: &str, body: &str| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let reply = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut b).unwrap();
                    req.push(b[0]);
                }
                stream.write_all(reply.as_bytes()).unwrap();
                String::from_utf8(req).unwrap()
            });
            (addr, handle)
        };

        let body = r#"{"node":3,"cluster":99,"partitions":[{"partition":0,"role":"primary"},{"partition":1,"role":"backup"}]}"#;
        let (addr, server) = serve("200 OK", body);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            ["--addr", &addr, "node", "--expect-node", "3"],
            &mut out,
            &mut err,
        );
        let req = server.join().unwrap();
        assert!(req.starts_with("GET /admin/node HTTP/1.1\r\n"), "{req}");
        assert_eq!(code, OK, "{}", String::from_utf8_lossy(&err));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "node: 3\ncluster: 99\npartitions: 2\n  partition 0: primary\n  partition 1: backup\n"
        );

        // Wrong expected node number refuses with exit status 1 and writes no stdout.
        let (addr, server) = serve("200 OK", body);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(
            ["--addr", &addr, "node", "--expect-node", "4"],
            &mut out,
            &mut err,
        );
        server.join().unwrap();
        assert_eq!(code, REFUSED);
        assert!(out.is_empty());
        let err = String::from_utf8(err).unwrap();
        assert!(
            err.contains("expected node 4") && err.contains("reported node 3"),
            "{err}"
        );

        // 404 reports admin_listeners with exit status 3.
        let (addr, server) = serve("404 Not Found", r#"{"error":"notfound","detail":""}"#);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(["--addr", &addr, "node"], &mut out, &mut err);
        server.join().unwrap();
        assert_eq!(code, NO_ANSWER);
        assert!(String::from_utf8(err).unwrap().contains("admin_listeners"));

        // 401 returns credential exit status 4.
        let (addr, server) = serve(
            "401 Unauthorized",
            r#"{"error":"unauthorized","detail":""}"#,
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(["--addr", &addr, "node"], &mut out, &mut err);
        server.join().unwrap();
        assert_eq!(code, CREDENTIAL);
    }
}
