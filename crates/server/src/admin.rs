//! What an operator can change in a running server: its certificates, its
//! token keys and revocations, and runtime cluster state, by calls on
//! [`Server`](crate::Server) or through the operator's paths served only on
//! the listeners named in
//! [`ServerConfig::admin_listeners`](crate::ServerConfig::admin_listeners):
//!
//! Read-only:
//! * `/admin/node`: report this node's number, cluster identity, and held
//!   partitions with their roles from last-published runtime state (never
//!   blocks an edge thread).
//! * `/admin/placement`: report cluster placement metadata and entries.
//! * `/admin/members/<partition>`: report per-partition membership state.
//! * `/admin/commands/<id>`: poll asynchronous membership, view, fencing, and
//!   loss-waiver command outcomes.
//!
//! TLS and token administration:
//! * `/admin/reload-tls`: re-read TLS certificates, roots, and revocation lists
//!   from their configured files (with optional `?client-crls=<path>`,
//!   `?peer-crls=<path>`, and `?admin-crls=<path>`).
//! * `/admin/rotate-token-keys`: re-read token signing keys through the loader
//!   configured with [`ServerBuilder::token_keys_loader`](crate::ServerBuilder::token_keys_loader)
//!   (carries no body, so raw key material never crosses HTTP).
//! * `/admin/retire-token-keys`: permanently retire one or more numeric key ids.
//! * `/admin/revoke-token`: revoke a 16-byte token id until a Unix timestamp in
//!   nanoseconds.
//! * `/admin/unrevoke-token`: clear an active token revocation.
//!
//! Membership, view-rebuild, fencing, and loss-waiver mutations (destructive
//! and cluster-state-changing operations):
//! * `/admin/members/join`: join a partition group.
//! * `/admin/members/change`: add, remove, replace, or re-address a member.
//! * `/admin/members/drop-change`: abandon a pending membership change.
//! * `/admin/members/drop-partition`: drop a held partition copy.
//! * `/admin/members/forget`: delete retired partition data and leave a
//!   tombstone.
//! * `/admin/members/new-group`: initialize a new replication group.
//! * `/admin/members/transfer-leadership`: transfer leadership to another node.
//! * `/admin/views/rebuild`: trigger a materialized view rebuild.
//! * `/admin/fence`: inspect (`GET`/`HEAD`) or raise (`POST`) a read-only
//!   fencing epoch.
//! * `/admin/unfence`: lift fencing at a strictly higher epoch.
//! * `/admin/accept-loss`: arm an operator loss waiver under `MemoryAcks::On`.
//!
//! File reading, parsing, key loading, and log writes run on the calling thread
//! or on the server's admin thread, `zr-admin`, never on an edge thread. The
//! binding validates input on the edge thread, queues the job to `zr-admin` or
//! the runtime admin queue, and answers `202 Accepted` at once with the reload,
//! job, or command number; a `GET` of the same path reports its outcome (with
//! `?id=N` for an individual token job, or via `/admin/commands/<id>` for
//! runtime commands). Every `/admin/*` request (`GET`, `HEAD`, and `POST`)
//! requires a credential: the operator's token (accepted only on loopback
//! admin listeners), or a client certificate chaining to the admin roots.
//!
//! A reload that replaces what client certificates are checked against
//! raises a count every edge reads once a turn, and wakes the edges: each
//! then checks again the certificates of the connections it holds on the
//! listeners that asked for one, and closes those no longer trusted.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use mio::Waker;
use zr_core::Timestamp;
use zr_core::placement::Source as PlacementSource;
use zr_gateway::{ChangeRefusal, ConnInfo, Message, Reply, VerifiedName};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::{
    ActiveMembers, AddressUse, AdminCommand, AdminCommandStatus, AdminHandle, AdminOutcome,
    AdminQueueError, AreaMark, ChangeAccepted, DEFAULT_CHANGE_HOLD, EventKind, EventLevel,
    EventSink, ExpectedChange, GroupRecord, IncarnationCause, LearnerMove, MAX_CHANGE_HOLD, Member,
    MemberAddress, MemberChange, MemberRole, Members, OperationalEvent, PartitionMembers,
    PartitionSlotState, PlacementSnapshot, ReadOnlyFence, Role, TransferStatus,
};
use zr_transport::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use zr_transport::rustls;
use zr_transport::rustls::client::danger::HandshakeSignatureValid;
use zr_transport::rustls::client::verify_server_name;
use zr_transport::rustls::server::ParsedCertificate;
use zr_transport::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use zr_transport::rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use zr_transport::{CertTable, ClientCerts, ServerCerts, certificate_dns_names};
use zr_web::error::{error_response, json_string, refusal_name};

use crate::config::{AdminToken, TlsSettings};
use crate::error::ServerError;
use crate::peer::{LAST_UNTRUSTED, PeerState, PeerTls};
use crate::server::{Applied, ChangeError, ReloadKeysError, TokenOps};

/// The operator's path that reports this node's number, cluster identity, and
/// held partitions with their roles.
pub(crate) const NODE: &str = "/admin/node";
/// The operator's path that reloads the certificates from their files.
pub(crate) const RELOAD_TLS: &str = "/admin/reload-tls";
/// The operator's path that reloads token signing keys via the configured loader.
pub(crate) const ROTATE_TOKEN_KEYS: &str = "/admin/rotate-token-keys";
/// The operator's path that permanently retires token signing key ids.
pub(crate) const RETIRE_TOKEN_KEYS: &str = "/admin/retire-token-keys";
/// The operator's path that revokes a token id until a timestamp.
pub(crate) const REVOKE_TOKEN: &str = "/admin/revoke-token";
/// The operator's path that clears a token id revocation.
pub(crate) const UNREVOKE_TOKEN: &str = "/admin/unrevoke-token";

/// Common path prefix for administration routes.
const ADMIN_PREFIX: &str = "/admin/";
/// Prefix for read-only per-partition membership snapshots (`GET /admin/members/<partition>`).
const MEMBERS_PREFIX: &str = "/admin/members/";
/// Prefix for polling asynchronous runtime membership commands (`GET /admin/commands/<id>`).
const COMMANDS_PREFIX: &str = "/admin/commands/";
/// Multi-segment POST routes for runtime membership and view operations.
const MEMBER_JOIN: &str = "/admin/members/join";
const MEMBER_CHANGE: &str = "/admin/members/change";
const MEMBER_DROP_CHANGE: &str = "/admin/members/drop-change";
const MEMBER_DROP_PARTITION: &str = "/admin/members/drop-partition";
const MEMBER_FORGET: &str = "/admin/members/forget";
const MEMBER_NEW_GROUP: &str = "/admin/members/new-group";
const MEMBER_TRANSFER_LEADERSHIP: &str = "/admin/members/transfer-leadership";
const VIEW_REBUILD: &str = "/admin/views/rebuild";
const FENCE: &str = "/admin/fence";
const UNFENCE: &str = "/admin/unfence";
const ACCEPT_LOSS: &str = "/admin/accept-loss";

/// Maximum request body size accepted by membership administration POST routes.
const MAX_MEMBER_BODY: usize = 16_384;
/// Maximum members accepted in a membership request JSON array.
const MAX_JSON_MEMBERS: usize = 32;
/// Maximum addresses accepted per member in a membership request JSON array.
const MAX_JSON_ADDRESSES: usize = 3;

/// Node number reserved to mean no node (65,535).
pub(crate) const NO_NODE: u16 = u16::MAX;

/// The header a request that changes something must carry: a form or a
/// link on a page in a browser cannot send it.
const OPERATOR_HEADER: &str = "x-zr-admin";

/// The query parameters of a `POST /admin/reload-tls` that name new files for
/// the lists.
const CLIENT_CRLS: &str = "client-crls";
const PEER_CRLS: &str = "peer-crls";
const ADMIN_CRLS: &str = "admin-crls";

/// The most reloads that may wait for the admin thread with files of their
/// own; past it a request is answered `503`. Requests for the same files
/// as the last one waiting share it, so only an operator who names new
/// files again and again gets here.
const MOST_WAITING: usize = 16;

/// The most token admin jobs that may wait for `zr-admin` at once across all
/// token admin routes; past it a request is answered `503`.
const MOST_WAITING_TOKEN: usize = 64;

/// How many completed job outcomes are kept per token admin route for `?id=N`.
const KEPT_OUTCOMES: usize = 64;

/// Maximum key ids accepted in one `POST /admin/retire-token-keys` body.
const MAX_RETIRE_KEYS: usize = 256;

/// Body limits for token admin `POST` requests.
const MAX_RETIRE_BODY: usize = 4096;
const MAX_REVOKE_BODY: usize = 512;
const MAX_UNREVOKE_BODY: usize = 256;

/// Which token admin route a request targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenOpKind {
    Rotate = 0,
    Retire = 1,
    Revoke = 2,
    Unrevoke = 3,
}

impl TokenOpKind {
    fn index(self) -> usize {
        self as usize
    }
}

/// One partition held by this node and its current membership role, as
/// answered by `GET /admin/node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartitionRole {
    /// Partition index.
    pub(crate) partition: u32,
    /// Role label (for example `"member"`, `"learner"`, `"retired"`,
    /// `"primary"`, `"backup"`, or `"standalone"`).
    pub(crate) role: String,
}

/// Non-blocking snapshot of this node's identity and held partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeSnapshot {
    /// Operator-assigned node number (`0..=65,534`), or `None` when not
    /// configured as a numbered cluster node.
    pub(crate) node: Option<u16>,
    /// Cluster identity, or `None` when running standalone.
    pub(crate) cluster: Option<u64>,
    /// Partitions held by this node and their roles.
    pub(crate) partitions: Vec<PartitionRole>,
}

/// Binding seam through which [`AdminBinding`] reads last-published runtime
/// state and queues non-blocking membership commands without blocking an edge
/// thread.
pub(crate) trait AdminRuntime: Send + Sync {
    /// Returns the latest published node identity and held partitions without
    /// waiting on any partition thread or performing I/O.
    fn node_snapshot(&self) -> NodeSnapshot;

    /// Returns the latest published membership snapshot for `partition`, or
    /// `None` if this runtime is standalone or `partition` is out of range.
    fn members(&self, _partition: u32) -> Option<PartitionMembers> {
        None
    }

    /// Returns the latest published placement gossip snapshot, or `None` on a
    /// standalone runtime.
    fn placement(&self) -> Option<PlacementSnapshot> {
        None
    }

    /// Returns the latest published per-partition [`ReadOnlyFence`] snapshots
    /// without blocking an edge thread.
    fn fence_snapshot(&self) -> Vec<(u32, ReadOnlyFence)> {
        Vec::new()
    }

    /// Submits a membership command to the runtime's administration worker
    /// without blocking, or returns `None` on a standalone runtime.
    fn submit_command(&self, _command: AdminCommand) -> Option<Result<u64, AdminQueueError>> {
        None
    }

    /// Polls the status of a previously submitted runtime membership command
    /// without blocking, or returns `None` on a standalone runtime.
    fn command_status(&self, _id: u64) -> Option<AdminCommandStatus> {
        None
    }
}

/// [`AdminRuntime`] backed directly by a replication group runtime's
/// non-blocking [`AdminHandle`].
pub(crate) struct RuntimeAdminBridge {
    handle: AdminHandle,
}

impl RuntimeAdminBridge {
    pub(crate) fn new(handle: AdminHandle) -> Self {
        Self { handle }
    }
}

impl AdminRuntime for RuntimeAdminBridge {
    fn node_snapshot(&self) -> NodeSnapshot {
        let snap = self.handle.node_snapshot();
        NodeSnapshot {
            node: (snap.node != NO_NODE).then_some(snap.node),
            cluster: Some(snap.cluster_id),
            partitions: snap
                .partitions
                .into_iter()
                .map(|p| PartitionRole {
                    partition: p.partition,
                    role: p.role.to_string(),
                })
                .collect(),
        }
    }

    fn members(&self, partition: u32) -> Option<PartitionMembers> {
        self.handle.members(partition)
    }

    fn placement(&self) -> Option<PlacementSnapshot> {
        self.handle.placement()
    }

    fn fence_snapshot(&self) -> Vec<(u32, ReadOnlyFence)> {
        let count = self.handle.partitions();
        let mut out = Vec::with_capacity(count as usize);
        for p in 0..count {
            if let Some(f) = self.handle.read_only_fence(p) {
                out.push((p, f));
            }
        }
        out
    }

    fn submit_command(&self, command: AdminCommand) -> Option<Result<u64, AdminQueueError>> {
        Some(self.handle.submit(command))
    }

    fn command_status(&self, id: u64) -> Option<AdminCommandStatus> {
        Some(self.handle.command_status(id))
    }
}

type FenceStateFn = Box<dyn Fn() -> Vec<(u32, ReadOnlyFence)> + Send + Sync>;

/// [`AdminRuntime`] backed by a non-blocking snapshot closure.
pub(crate) struct FnAdminRuntime<F> {
    snapshot: F,
    fence: Option<FenceStateFn>,
}

impl<F> FnAdminRuntime<F>
where
    F: Fn() -> NodeSnapshot + Send + Sync,
{
    #[allow(dead_code)]
    pub(crate) fn new(snapshot: F) -> Self {
        Self {
            snapshot,
            fence: None,
        }
    }

    pub(crate) fn with_fence(
        snapshot: F,
        fence: impl Fn() -> Vec<(u32, ReadOnlyFence)> + Send + Sync + 'static,
    ) -> Self {
        Self {
            snapshot,
            fence: Some(Box::new(fence)),
        }
    }
}

impl<F> AdminRuntime for FnAdminRuntime<F>
where
    F: Fn() -> NodeSnapshot + Send + Sync,
{
    fn node_snapshot(&self) -> NodeSnapshot {
        (self.snapshot)()
    }

    fn fence_snapshot(&self) -> Vec<(u32, ReadOnlyFence)> {
        match &self.fence {
            Some(f) => f(),
            None => Vec::new(),
        }
    }
}

/// Authorization policy checked against the leaf client certificate presented
/// on an HTTPS administration listener.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AdminCertPolicy {
    /// Lowercased cluster DNS suffix authorizing `n<number>.<suffix>` nodes.
    cluster_suffix: Option<String>,
    /// Lowercased explicit operator DNS names (non-wildcard, distinct).
    operators: Vec<DnsName<'static>>,
}

impl AdminCertPolicy {
    /// Validates and builds the administration client-certificate policy from
    /// configuration fields.
    pub(crate) fn from_config(
        cluster_suffix: Option<&str>,
        operators: &[String],
    ) -> Result<AdminCertPolicy, ServerError> {
        let cluster_suffix = match cluster_suffix {
            Some(suffix) => Some(validate_cluster_suffix(suffix)?),
            None => None,
        };
        let mut parsed_ops: Vec<DnsName<'static>> = Vec::with_capacity(operators.len());
        for raw in operators {
            let name = validate_operator_name(raw)?;
            if parsed_ops
                .iter()
                .any(|existing| existing.as_ref().eq_ignore_ascii_case(name.as_ref()))
            {
                return Err(ServerError::Config(format!(
                    "admin_operators lists {raw:?} more than once"
                )));
            }
            if let Some(suffix) = &cluster_suffix
                && label_under_suffix(name.as_ref(), suffix)
                    .and_then(parse_node_label)
                    .is_some()
            {
                return Err(ServerError::Config(format!(
                    "admin_operators entry {raw:?} overlaps the node name namespace under \
                     admin_cluster_suffix {suffix:?}"
                )));
            }
            parsed_ops.push(name);
        }
        Ok(AdminCertPolicy {
            cluster_suffix,
            operators: parsed_ops,
        })
    }

    /// Whether `cert` names an authorized node or operator identity using
    /// strict canonical DER subject alternative name parsing and `rustls`
    /// name verification.
    pub(crate) fn allows(&self, cert: &CertificateDer<'_>) -> bool {
        let Ok(parsed) = ParsedCertificate::try_from(cert) else {
            return false;
        };
        let Some(dns_names) = certificate_dns_names(cert) else {
            return false;
        };
        let has_any_wildcard = dns_names.iter().any(|dns| dns.contains('*'));

        if self.cluster_suffix.is_none() && self.operators.is_empty() {
            if dns_names.len() != 1 || has_any_wildcard {
                return false;
            }
            let dns = &dns_names[0];
            if dns.ends_with('.') {
                return false;
            }
            let Ok(name) = DnsName::try_from(dns.as_str()) else {
                return false;
            };
            let lower = name.to_lowercase_owned();
            return verify_server_name(&parsed, &ServerName::DnsName(lower)).is_ok();
        }

        let mut node_found: Option<u16> = None;
        if let Some(suffix) = &self.cluster_suffix {
            for dns in &dns_names {
                let Some(label) = label_under_suffix(dns, suffix) else {
                    continue;
                };
                if label.contains('*') {
                    return false;
                }
                if let Some(node) = parse_node_label(label) {
                    if node_found.is_some() {
                        return false;
                    }
                    node_found = Some(node);
                }
            }
        }

        let mut op_found: Option<&DnsName<'static>> = None;
        if !self.operators.is_empty() {
            for dns in &dns_names {
                let trimmed = dns.strip_suffix('.').unwrap_or(dns);
                if let Some(op) = self
                    .operators
                    .iter()
                    .find(|op| trimmed.eq_ignore_ascii_case(op.as_ref()))
                {
                    if op_found.is_some() {
                        return false;
                    }
                    op_found = Some(op);
                }
                if dns.contains('*')
                    && self.operators.iter().any(|op| {
                        op.as_ref().split_once('.').is_some_and(|(_, parent)| {
                            label_under_suffix(dns, parent).is_some_and(|label| label.contains('*'))
                        })
                    })
                {
                    return false;
                }
            }
        }

        match (node_found, op_found) {
            (Some(node), None) => {
                let Some(suffix) = self.cluster_suffix.as_deref() else {
                    return false;
                };
                let Ok(expected) = DnsName::try_from(format!("n{node}.{suffix}")) else {
                    return false;
                };
                verify_server_name(&parsed, &ServerName::DnsName(expected)).is_ok()
            }
            (None, Some(op)) => {
                !has_any_wildcard
                    && verify_server_name(&parsed, &ServerName::DnsName(op.clone())).is_ok()
            }
            (Some(_), Some(_)) | (None, None) => false,
        }
    }
}

/// Wraps a reloadable [`ClientCertVerifier`] for HTTPS administration
/// listeners so any presented client certificate must both chain to the admin
/// roots and satisfy [`AdminCertPolicy`] during the TLS handshake before any
/// request bytes are read.
#[derive(Debug)]
pub(crate) struct AdminCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    policy: Arc<AdminCertPolicy>,
}

impl AdminCertVerifier {
    pub(crate) fn wrap(
        inner: Arc<dyn ClientCertVerifier>,
        policy: Arc<AdminCertPolicy>,
    ) -> Arc<dyn ClientCertVerifier> {
        Arc::new(Self { inner, policy })
    }
}

impl ClientCertVerifier for AdminCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        if !self.policy.allows(end_entity) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Validates a cluster DNS suffix and returns its lowercased form.
fn validate_cluster_suffix(suffix: &str) -> Result<String, ServerError> {
    if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') || suffix.ends_with('.')
    {
        return Err(ServerError::Config(format!(
            "{suffix:?} is not a valid cluster DNS suffix"
        )));
    }
    let dns = DnsName::try_from(suffix)
        .map_err(|_| ServerError::Config(format!("{suffix:?} is not a DNS name")))?
        .to_lowercase_owned();
    let lower = dns.as_ref();
    if DnsName::try_from(format!("n{}.{lower}", NO_NODE - 1)).is_err() {
        return Err(ServerError::Config(format!(
            "cluster DNS suffix {suffix:?} is too long for node names"
        )));
    }
    Ok(lower.to_string())
}

/// Validates an explicit operator DNS name and returns its lowercased form.
fn validate_operator_name(name: &str) -> Result<DnsName<'static>, ServerError> {
    if name.is_empty() || name.contains('*') || name.starts_with('.') || name.ends_with('.') {
        return Err(ServerError::Config(format!(
            "{name:?} is not a valid operator DNS name"
        )));
    }
    DnsName::try_from(name)
        .map(|dns| dns.to_lowercase_owned())
        .map_err(|_| ServerError::Config(format!("{name:?} is not a DNS name")))
}

/// The single leftmost label of `dns` when `dns` lies directly under `suffix`
/// (case-insensitive ASCII, ignoring one optional trailing dot).
fn label_under_suffix<'a>(dns: &'a str, suffix: &str) -> Option<&'a str> {
    let dns = dns.strip_suffix('.').unwrap_or(dns);
    let (label, rest) = dns.split_once('.')?;
    (!label.is_empty() && rest.eq_ignore_ascii_case(suffix)).then_some(label)
}

/// Parses a canonical node label `n<number>` (case-insensitive `n`, decimal
/// digits without leading zeros, `0..=65,534`).
fn parse_node_label(label: &str) -> Option<u16> {
    let digits = label.strip_prefix(['n', 'N'])?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let node: u16 = digits.parse().ok()?;
    (node != NO_NODE).then_some(node)
}

/// Formats `partitions` as the JSON payload returned by `GET /admin/fence`.
fn format_fence_report(partitions: &[(u32, ReadOnlyFence)]) -> String {
    let any_fenced = partitions.iter().any(|(_, f)| f.is_fenced());
    let mut out = String::with_capacity(64 + partitions.len().saturating_mul(160));
    let _ = write!(out, "{{\"fenced\":{any_fenced},\"partitions\":[");
    for (i, (partition, fence)) in partitions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let stats = fence.stats();
        let _ = write!(
            out,
            "{{\"partition\":{},\"fenced\":{},\"current_epoch\":{},\"fenced_epoch\":",
            partition,
            fence.is_fenced(),
            fence.current_epoch(),
        );
        match fence.fenced_epoch() {
            Some(ep) => {
                let _ = write!(out, "{ep}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"blocked_client_commands\":{},\"blocked_namespace_mutations\":{},\"blocked_timer_commits\":{}}}",
            stats.blocked_client_commands,
            stats.blocked_namespace_mutations,
            stats.blocked_timer_commits,
        );
    }
    out.push_str("]}");
    out
}

/// Formats `snapshot` as the JSON payload returned by `GET /admin/node`.
fn format_node_report(mut snapshot: NodeSnapshot) -> String {
    snapshot.partitions.sort_by_key(|p| p.partition);
    let mut out = String::with_capacity(64 + snapshot.partitions.len().saturating_mul(32));
    out.push_str("{\"node\":");
    match snapshot.node.filter(|&n| n != NO_NODE) {
        Some(node) => {
            let _ = write!(out, "{node}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"cluster\":");
    match snapshot.cluster {
        Some(cluster) => {
            let _ = write!(out, "{cluster}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"partitions\":[");
    for (i, part) in snapshot.partitions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"partition\":{},\"role\":", part.partition);
        json_string(&mut out, &part.role);
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Which operator route an HTTP request matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Node,
    Placement,
    ReloadTls,
    Token(TokenOpKind),
    Members(u32),
    CommandStatus(u64),
    MemberJoin,
    MemberChange,
    MemberDropChange,
    MemberDropPartition,
    MemberForget,
    MemberNewGroup,
    MemberTransferLeadership,
    ViewRebuild,
    Fence,
    Unfence,
    AcceptLoss,
}

fn parse_strict_u32(text: &str) -> Option<u32> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

fn parse_strict_positive_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok().filter(|&n| n > 0)
}

impl Route {
    fn from_path(path: &str) -> Option<Route> {
        match path {
            NODE => Some(Route::Node),
            RELOAD_TLS => Some(Route::ReloadTls),
            ROTATE_TOKEN_KEYS => Some(Route::Token(TokenOpKind::Rotate)),
            RETIRE_TOKEN_KEYS => Some(Route::Token(TokenOpKind::Retire)),
            REVOKE_TOKEN => Some(Route::Token(TokenOpKind::Revoke)),
            UNREVOKE_TOKEN => Some(Route::Token(TokenOpKind::Unrevoke)),
            MEMBER_JOIN => Some(Route::MemberJoin),
            MEMBER_CHANGE => Some(Route::MemberChange),
            MEMBER_DROP_CHANGE => Some(Route::MemberDropChange),
            MEMBER_DROP_PARTITION => Some(Route::MemberDropPartition),
            MEMBER_FORGET => Some(Route::MemberForget),
            MEMBER_NEW_GROUP => Some(Route::MemberNewGroup),
            MEMBER_TRANSFER_LEADERSHIP => Some(Route::MemberTransferLeadership),
            VIEW_REBUILD => Some(Route::ViewRebuild),
            FENCE => Some(Route::Fence),
            UNFENCE => Some(Route::Unfence),
            ACCEPT_LOSS => Some(Route::AcceptLoss),
            _ => {
                if let Some(rest) = path.strip_prefix(MEMBERS_PREFIX) {
                    parse_strict_u32(rest).map(Route::Members)
                } else if let Some(rest) = path.strip_prefix(COMMANDS_PREFIX) {
                    parse_strict_positive_u64(rest).map(Route::CommandStatus)
                } else if path.strip_prefix(ADMIN_PREFIX) == Some("placement") {
                    Some(Route::Placement)
                } else {
                    None
                }
            }
        }
    }

    fn is_read_only(self) -> bool {
        matches!(
            self,
            Route::Node | Route::Placement | Route::Members(_) | Route::CommandStatus(_)
        )
    }

    fn is_member_post(self) -> bool {
        matches!(
            self,
            Route::MemberJoin
                | Route::MemberChange
                | Route::MemberDropChange
                | Route::MemberDropPartition
                | Route::MemberForget
                | Route::MemberNewGroup
                | Route::MemberTransferLeadership
                | Route::ViewRebuild
                | Route::Unfence
                | Route::AcceptLoss
        )
    }
}

/// What the operator's TLS reload path asks the admin thread for: a reload of
/// the files, with new files for the revocation lists if the request names
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Job {
    client_crls: Option<PathBuf>,
    peer_crls: Option<PathBuf>,
    admin_crls: Option<PathBuf>,
}

/// What a token admin route asks `zr-admin` to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenJob {
    Rotate,
    Retire(Vec<u32>),
    Revoke { id: [u8; 16], until: Timestamp },
    Unrevoke { id: [u8; 16] },
}

/// One queued unit of work for `zr-admin`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Tls(u64, Job),
    Token(TokenOpKind, u64, TokenJob),
}

/// The certificates of a running server that can be reloaded, and what is
/// in use now.
pub(crate) struct Certificates {
    /// What the handshakes of HTTPS, HTTP/3, SMTPS and STARTTLS choose
    /// their certificate from; `None` when the server has no certificate.
    public: Option<Arc<ServerCerts>>,
    /// What the listeners that ask for a client certificate check it
    /// against; `None` when none asks.
    clients: Option<Arc<ClientCerts>>,
    /// What the HTTPS listeners of the operator's path check a client
    /// certificate against; `None` without admin roots.
    admin: Option<Arc<ClientCerts>>,
    /// What the links to the group set up connections with, shared with
    /// them; `None` when the server was given none.
    peer: Option<PeerTls>,
    /// How many times what client certificates are checked against has
    /// been replaced. Raised with `Release` once the new roots are in
    /// place; each edge reads it once a turn.
    trusted: AtomicU64,
    /// The wakers of the edges, to wake them once it is raised. Set once
    /// the edges' polls are made.
    wakers: OnceLock<Arc<[Arc<Waker>]>>,
    /// Serializes file-based reloads outside `now` so in-memory reloads do
    /// not block behind disk reads.
    file_reload: Mutex<()>,
    /// What is in use now. Held only for validation, snapshotting, and
    /// swapping; never held across disk I/O. The edges never take it.
    now: Mutex<Now>,
    /// What was noted of the last connections closed because their
    /// client's certificate was no longer trusted, oldest first.
    untrusted: Mutex<VecDeque<String>>,
}

/// The settings in use now, as last given or read.
struct Now {
    tls: Option<TlsSettings>,
    generation: u64,
}

/// What a reload built and checked, to be swapped in together once every
/// part is.
#[derive(Default)]
struct Built {
    /// The new settings, which are in use from then on whether or not what
    /// they hold differs: the files they name are those read next.
    tls: Option<TlsSettings>,
    /// Whether they hold other certificates or roots than those in use.
    changed: bool,
    /// Their table, when their certificates differ.
    table: Option<CertTable>,
    /// Their client roots, when they differ and a listener asks for a
    /// client certificate.
    clients: Option<ClientCerts>,
    /// Their admin roots, when they differ and the server checks them.
    admin: Option<ClientCerts>,
    /// The links' new TLS, with whether it differs in what it holds.
    peer: Option<(Arc<PeerState>, bool)>,
}

impl Certificates {
    pub(crate) fn new(
        public: Option<Arc<ServerCerts>>,
        clients: Option<Arc<ClientCerts>>,
        admin: Option<Arc<ClientCerts>>,
        tls: Option<TlsSettings>,
        peer: Option<PeerTls>,
    ) -> Certificates {
        Certificates {
            public,
            clients,
            admin,
            peer,
            trusted: AtomicU64::new(0),
            wakers: OnceLock::new(),
            file_reload: Mutex::new(()),
            now: Mutex::new(Now { tls, generation: 0 }),
            untrusted: Mutex::new(VecDeque::new()),
        }
    }

    /// Notes why an edge closed a connection after a reload: its client's
    /// certificate is no longer trusted. Only the last few are kept. An
    /// edge notes it only when it closes one, never for each request.
    pub(crate) fn note_untrusted(&self, line: String) {
        let mut last = self
            .untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.len() == LAST_UNTRUSTED {
            last.pop_front();
        }
        last.push_back(line);
    }

    /// What was noted of the last connections closed because their
    /// client's certificate was no longer trusted, oldest first.
    pub(crate) fn last_untrusted(&self) -> Vec<String> {
        let last = self
            .untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        last.iter().cloned().collect()
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the wakers of the edges, to wake once what client
    /// certificates are checked against is replaced.
    pub(crate) fn wake_edges(&self, wakers: Arc<[Arc<Waker>]>) {
        let _ = self.wakers.set(wakers);
    }

    /// How many times what client certificates are checked against has
    /// been replaced: one load, made by each edge once a turn.
    pub(crate) fn trusted(&self) -> u64 {
        self.trusted.load(Ordering::Acquire)
    }

    /// What the server's own certificate and the client lists say of when
    /// they end, for `/metrics`.
    pub(crate) fn public(&self) -> Option<&Arc<ServerCerts>> {
        self.public.as_ref()
    }

    pub(crate) fn clients(&self) -> Option<&Arc<ClientCerts>> {
        self.clients.as_ref()
    }

    pub(crate) fn peer(&self) -> Option<&PeerTls> {
        self.peer.as_ref()
    }

    /// Swaps in the certificates and client roots of `tls`, and takes the
    /// files it names as those to read again. Says whether what it holds
    /// differs from what was in use. See
    /// [`Server::reload_tls`](crate::Server::reload_tls).
    pub(crate) fn reload_tls(&self, tls: TlsSettings) -> Result<bool, ServerError> {
        let mut now = self.now();
        let built = self.build_public(now.tls.as_ref(), tls)?;
        Ok(self.swap(&mut now, built))
    }

    /// Swaps in what the peer settings `peer` set up connections with. See
    /// [`Server::reload_peer_tls`](crate::Server::reload_peer_tls).
    pub(crate) fn reload_peer(&self, peer: PeerTls) -> Result<bool, ServerError> {
        let mut now = self.now();
        let current = self.linked_peer()?;
        let built = Built {
            peer: Some(current.taken_from(&peer)?),
            ..Built::default()
        };
        Ok(self.swap(&mut now, built))
    }

    /// The links' TLS the server was given, if links were made with it or
    /// a clone of it: a reload through any other would change nothing the
    /// links do.
    fn linked_peer(&self) -> Result<&PeerTls, ServerError> {
        let Some(peer) = &self.peer else {
            return Err(ServerError::Config(
                "the server was started without the links' TLS, so it has none to reload: \
                 give it with peer_tls()"
                    .into(),
            ));
        };
        if !peer.is_linked() {
            return Err(ServerError::Config(
                "no links were made with the links' TLS given to peer_tls(), so a reload \
                 through it would change nothing: give the server the PeerTls the links \
                 were made with, or a clone of it"
                    .into(),
            ));
        }
        Ok(peer)
    }

    /// Reads again every file the settings in use were read from, with the
    /// client lists read from `client_crls`, the links' lists from
    /// `peer_crls`, and the admin lists from `admin_crls` instead where they
    /// are given, and swaps in what they hold: all of it, or nothing if one
    /// part fails. See
    /// [`Server::reload_tls_files`](crate::Server::reload_tls_files).
    pub(crate) fn reload_files(
        &self,
        client_crls: Option<&Path>,
        peer_crls: Option<&Path>,
        admin_crls: Option<&Path>,
    ) -> Result<bool, ServerError> {
        let _file_guard = self
            .file_reload
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            let (snap_gen, snap_tls, snap_peer) = {
                let now = self.now();
                match (&now.tls, client_crls, admin_crls) {
                    (Some(tls), _, Some(_)) if self.admin.is_none() || !tls.has_admin_roots() => {
                        return Err(ServerError::Config(
                            "the server has no admin roots, so it has no admin revocation lists \
                             to read: give them with_admin_roots()"
                                .into(),
                        ));
                    }
                    (None, Some(_), _) => {
                        return Err(ServerError::Config(
                            "the server was started without a certificate, so it has no client \
                             revocation lists to read"
                                .into(),
                        ));
                    }
                    (None, None, Some(_)) => {
                        return Err(ServerError::Config(
                            "the server was started without a certificate, so it has no admin \
                             revocation lists to read"
                                .into(),
                        ));
                    }
                    _ => {}
                }
                let snap_peer = match (&self.peer, peer_crls) {
                    (Some(_), _) => Some(self.linked_peer()?.snapshot()),
                    (None, Some(_)) => {
                        return Err(ServerError::Config(
                            "the server was started without the links' TLS, so it has no revocation \
                             lists of theirs to read: give it with peer_tls()"
                                .into(),
                        ));
                    }
                    (None, None) => None,
                };
                (now.generation, now.tls.clone(), snap_peer)
            };

            let mut built = if let Some(ref current) = snap_tls {
                let mut tls = current.clone();
                if let Some(crls) = client_crls {
                    tls.set_client_crls_file(crls)?;
                }
                if let Some(crls) = admin_crls {
                    tls.set_admin_crls_file(crls)?;
                }
                if tls.has_files() {
                    let again = tls.read_again()?;
                    self.build_public(Some(current), again)?
                } else {
                    Built::default()
                }
            } else {
                Built::default()
            };
            if let Some(ref peer_snap) = snap_peer {
                built.peer = self.linked_peer()?.read_again_from(peer_snap, peer_crls)?;
            }

            let mut now = self.now();
            let peer_unchanged = match (&self.peer, &snap_peer) {
                (Some(peer), Some(snap)) => Arc::ptr_eq(&peer.snapshot(), snap),
                (None, None) => true,
                _ => false,
            };
            if now.generation == snap_gen && peer_unchanged {
                return Ok(self.swap(&mut now, built));
            }
        }
    }

    /// The table and roots of `tls`, built and checked where they differ
    /// from those in use, with `tls` itself.
    fn build_public(
        &self,
        current: Option<&TlsSettings>,
        tls: TlsSettings,
    ) -> Result<Built, ServerError> {
        let Some(current) = current else {
            return Err(ServerError::Config(
                "the server was started without a certificate, so it has none to reload: \
                 give it one with tls()"
                    .into(),
            ));
        };
        let same_certificates = current.same_certificates(&tls);
        let same_clients = current.same_client_roots(&tls);
        let same_admin = current.same_admin_roots(&tls);
        let table = match same_certificates {
            true => None,
            false => Some(tls.table()?),
        };
        let clients = match (same_clients, &self.clients) {
            (false, Some(_)) => Some(tls.client_certs()?),
            _ => None,
        };
        let admin = match (same_admin, &self.admin) {
            (false, Some(_)) => Some(tls.admin_certs()?.ok_or_else(|| {
                ServerError::Config(
                    "the operator's listeners check client certificates against the admin \
                     roots, and the new settings have none: give them with_admin_roots()"
                        .into(),
                )
            })?),
            _ => None,
        };
        Ok(Built {
            changed: !(same_certificates && same_clients && same_admin),
            tls: Some(tls),
            table,
            clients,
            admin,
            peer: None,
        })
    }

    /// Swaps in what was built, and says whether anything in it differs
    /// from what was in use.
    fn swap(&self, now: &mut Now, built: Built) -> bool {
        let mut changed = built.changed;
        let mut trust = false;
        if let (Some(table), Some(certs)) = (built.table, &self.public) {
            certs.replace(table);
        }
        if let (Some(clients), Some(in_use)) = (built.clients, &self.clients) {
            in_use.replace(clients);
            trust = true;
        }
        if let (Some(admin), Some(in_use)) = (built.admin, &self.admin) {
            in_use.replace(admin);
            trust = true;
        }
        if let Some(tls) = built.tls {
            now.tls = Some(tls);
        }
        if let (Some((state, differs)), Some(peer)) = (built.peer, &self.peer) {
            peer.install(state);
            changed |= differs;
        }
        now.generation = now.generation.wrapping_add(1);
        if trust {
            // Once the new roots are in place: an edge that sees the new
            // count checks against them.
            self.trusted.fetch_add(1, Ordering::Release);
            for waker in self.wakers.get().into_iter().flat_map(|all| all.iter()) {
                let _ = waker.wake();
            }
        }
        changed
    }
}

/// The operator's jobs, between the path's binding, which asks, and the
/// admin thread, which does them.
pub(crate) struct Admin {
    certificates: Arc<Certificates>,
    queue: Mutex<Queue>,
    /// Woken when a job is asked for, or the server stops.
    wake: Condvar,
    /// Woken when the admin thread ends.
    gone: Condvar,
}

/// The TLS reloads asked for and done.
#[derive(Debug, Default)]
struct TlsState {
    /// The number of the last reload asked for; the first is 1.
    asked: u64,
    /// The number of the last reload the admin thread began.
    begun: u64,
    /// The number of the last reload done.
    done: u64,
    /// How many TLS reloads wait in `work`.
    waiting: usize,
    /// How the last reload done went.
    last: Option<Outcome>,
}

/// The token jobs asked for and done for one [`TokenOpKind`].
#[derive(Debug, Default)]
struct TokenState {
    asked: u64,
    begun: u64,
    done: u64,
    last: Option<(u64, TokenOutcome)>,
    outcomes: VecDeque<(u64, TokenOutcome)>,
}

/// The queued work and per-route state shared with `zr-admin`.
#[derive(Debug, Default)]
struct Queue {
    tls: TlsState,
    tokens: [TokenState; 4],
    token_waiting: usize,
    work: VecDeque<Work>,
    /// Set when the server stops.
    stop: bool,
    /// Set when the admin thread has ended.
    exited: bool,
}

/// How a TLS reload went.
#[derive(Clone, Debug)]
enum Outcome {
    Reloaded,
    Unchanged,
    Refused(String),
}

/// How a token admin job went. Never carries raw secret bytes.
#[derive(Clone, Debug)]
enum TokenOutcome {
    Applied(Applied),
    Refused {
        reason: &'static str,
        refusal_code: Option<&'static str>,
        leader: Option<u16>,
        unwritten_keys: Vec<u32>,
        detail: String,
    },
}

const MAX_REFUSAL_DETAIL: usize = 2048;

fn cap_detail(mut detail: String) -> String {
    if detail.len() > MAX_REFUSAL_DETAIL {
        detail.truncate(detail.floor_char_boundary(MAX_REFUSAL_DETAIL));
    }
    detail
}

fn outcome_of_change(result: Result<Applied, ChangeError>) -> TokenOutcome {
    match result {
        Ok(applied) => TokenOutcome::Applied(applied),
        Err(err) => {
            let detail = cap_detail(err.to_string());
            let (reason, refusal_code, leader, unwritten_keys) = match err {
                ChangeError::Refused {
                    reason: ChangeRefusal::Full,
                    ..
                } => ("full", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Passed,
                    ..
                } => ("passed", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Rebound { .. },
                    ..
                } => ("rebound", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Retired { .. },
                    ..
                } => ("retired", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Other(_),
                    ..
                } => ("other", None, None, Vec::new()),
                ChangeError::Refused { .. } => ("refused", None, None, Vec::new()),
                ChangeError::NotApplied { .. } => ("not_applied", None, None, Vec::new()),
                ChangeError::NotEverywhere { .. } => ("not_everywhere", None, None, Vec::new()),
                ChangeError::NoEdge => ("no_edge", None, None, Vec::new()),
                ChangeError::NotWritten { refusal, keys } => (
                    "not_written",
                    Some(refusal_name(refusal.code)),
                    refusal.leader,
                    keys,
                ),
            };
            TokenOutcome::Refused {
                reason,
                refusal_code,
                leader,
                unwritten_keys,
                detail,
            }
        }
    }
}

fn outcome_of_reload(result: Result<Applied, ReloadKeysError>) -> TokenOutcome {
    match result {
        Ok(applied) => TokenOutcome::Applied(applied),
        Err(ReloadKeysError::Unconfigured) => TokenOutcome::Refused {
            reason: "unconfigured",
            refusal_code: None,
            leader: None,
            unwritten_keys: Vec::new(),
            detail: ReloadKeysError::Unconfigured.to_string(),
        },
        Err(ReloadKeysError::Load(why)) => TokenOutcome::Refused {
            reason: "load_failed",
            refusal_code: None,
            leader: None,
            unwritten_keys: Vec::new(),
            detail: cap_detail(why),
        },
        Err(ReloadKeysError::Change(err)) => outcome_of_change(Err(err)),
    }
}

/// Marks the admin thread ended when it is dropped, however the thread
/// ends.
struct Exit<'a>(&'a Admin);

impl Drop for Exit<'_> {
    fn drop(&mut self) {
        self.0.queue().exited = true;
        self.0.gone.notify_all();
    }
}

impl Admin {
    pub(crate) fn new(certificates: Arc<Certificates>) -> Admin {
        Admin {
            certificates,
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            gone: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for a TLS reload and returns its number; `None` if too many wait.
    /// A request for the same files as the last TLS reload waiting shares it:
    /// that reload reads the files after the request came.
    fn ask_tls(&self, job: Job) -> Option<u64> {
        let mut queue = self.queue();
        if queue.stop || queue.exited {
            return None;
        }
        if let Some(Work::Tls(number, waiting)) = queue.work.back()
            && *waiting == job
        {
            return Some(*number);
        }
        if queue.tls.waiting >= MOST_WAITING {
            return None;
        }
        queue.tls.asked += 1;
        queue.tls.waiting += 1;
        let number = queue.tls.asked;
        queue.work.push_back(Work::Tls(number, job));
        drop(queue);
        self.wake.notify_all();
        Some(number)
    }

    /// Asks for a token admin job and returns its per-route job number, or
    /// `None` if too many token jobs are already queued.
    fn ask_token(&self, kind: TokenOpKind, job: TokenJob) -> Option<u64> {
        let mut queue = self.queue();
        if queue.stop || queue.exited {
            return None;
        }
        if kind == TokenOpKind::Rotate
            && let Some(Work::Token(TokenOpKind::Rotate, number, TokenJob::Rotate)) =
                queue.work.back()
        {
            return Some(*number);
        }
        if queue.token_waiting >= MOST_WAITING_TOKEN {
            return None;
        }
        let state = &mut queue.tokens[kind.index()];
        state.asked += 1;
        let number = state.asked;
        queue.token_waiting += 1;
        queue.work.push_back(Work::Token(kind, number, job));
        drop(queue);
        self.wake.notify_all();
        Some(number)
    }

    /// The admin thread's work: each queued job, one at a time, until the
    /// server stops. `tokens` is owned by this thread rather than stored in
    /// [`Admin`], avoiding any `Arc` cycle through `Shared`'s router.
    pub(crate) fn run(&self, tokens: Arc<TokenOps>) {
        let _exit = Exit(self);
        loop {
            let work = {
                let mut queue = self.queue();
                while !queue.stop && queue.work.is_empty() {
                    queue = self
                        .wake
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                let Some(work) = queue.work.pop_front().filter(|_| !queue.stop) else {
                    return;
                };
                match &work {
                    Work::Tls(number, _) => {
                        queue.tls.waiting -= 1;
                        queue.tls.begun = *number;
                    }
                    Work::Token(kind, number, _) => {
                        queue.token_waiting -= 1;
                        queue.tokens[kind.index()].begun = *number;
                    }
                }
                work
            };
            match work {
                Work::Tls(number, job) => {
                    let outcome = match self.certificates.reload_files(
                        job.client_crls.as_deref(),
                        job.peer_crls.as_deref(),
                        job.admin_crls.as_deref(),
                    ) {
                        Ok(true) => Outcome::Reloaded,
                        Ok(false) => Outcome::Unchanged,
                        Err(e) => Outcome::Refused(e.to_string()),
                    };
                    let mut queue = self.queue();
                    queue.tls.done = number;
                    queue.tls.last = Some(outcome);
                }
                Work::Token(kind, number, job) => {
                    let outcome = match job {
                        TokenJob::Rotate => {
                            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                tokens.reload_token_keys()
                            })) {
                                Ok(res) => outcome_of_reload(res),
                                Err(_) => TokenOutcome::Refused {
                                    reason: "load_failed",
                                    refusal_code: None,
                                    leader: None,
                                    unwritten_keys: Vec::new(),
                                    detail: "token key loader panicked".to_string(),
                                },
                            }
                        }
                        TokenJob::Retire(keys) => {
                            outcome_of_change(tokens.retire_token_keys(&keys))
                        }
                        TokenJob::Revoke { id, until } => {
                            outcome_of_change(tokens.revoke_token(id, until))
                        }
                        TokenJob::Unrevoke { id } => outcome_of_change(tokens.unrevoke_token(id)),
                    };
                    let mut queue = self.queue();
                    let state = &mut queue.tokens[kind.index()];
                    state.done = number;
                    if state.outcomes.len() == KEPT_OUTCOMES {
                        state.outcomes.pop_front();
                    }
                    state.outcomes.push_back((number, outcome.clone()));
                    state.last = Some((number, outcome));
                }
            }
        }
    }

    /// Tells the admin thread to stop once the job it is doing, if any,
    /// is done.
    pub(crate) fn stop(&self) {
        self.queue().stop = true;
        self.wake.notify_all();
    }

    /// Waits until the admin thread has ended, or until `until`, where
    /// there is one: a grace too long for the clock to count to has none.
    /// Says whether it has ended: a reload stuck on a file that never comes
    /// is not waited on past then.
    pub(crate) fn wait_gone(&self, until: Option<Instant>) -> bool {
        let mut queue = self.queue();
        while !queue.exited {
            let Some(until) = until else {
                queue = self
                    .gone
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return false;
            };
            queue = self
                .gone
                .wait_timeout(queue, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// What `GET /admin/reload-tls` says.
    fn report_tls(&self) -> String {
        let queue = self.queue();
        let tls = &queue.tls;
        let (result, detail) = match &tls.last {
            None => ("none", ""),
            Some(Outcome::Reloaded) => ("reloaded", ""),
            Some(Outcome::Unchanged) => ("unchanged", ""),
            Some(Outcome::Refused(why)) => ("refused", why.as_str()),
        };
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"{result}\",\"detail\":",
            tls.asked, tls.begun, tls.done
        );
        json_string(&mut out, detail);
        out.push('}');
        out
    }

    /// What `GET` on a token admin route says, either for `?id=N` or the latest
    /// completed job of that kind.
    fn report_token(&self, kind: TokenOpKind, requested_id: Option<u64>) -> HttpResponse {
        let queue = self.queue();
        let state = &queue.tokens[kind.index()];
        match requested_id {
            Some(id) => {
                if id > state.asked {
                    return error_response(404, "notfound", &format!("unknown job id {id}"));
                }
                if let Some((_, outcome)) = state.outcomes.iter().find(|(n, _)| *n == id) {
                    return HttpResponse::json(200, format_token_report(state, Some(id), outcome));
                }
                if id > state.done {
                    if queue.exited {
                        let exited = TokenOutcome::Refused {
                            reason: "exited",
                            refusal_code: None,
                            leader: None,
                            unwritten_keys: Vec::new(),
                            detail: "the admin worker stopped before finishing this job"
                                .to_string(),
                        };
                        return HttpResponse::json(
                            200,
                            format_token_report(state, Some(id), &exited),
                        );
                    }
                    return HttpResponse::json(
                        200,
                        format!(
                            "{{\"job\":{id},\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"pending\",\"detail\":\"\"}}",
                            state.asked, state.begun, state.done
                        ),
                    );
                }
                error_response(
                    410,
                    "gone",
                    &format!("job {id} completed earlier and is no longer retained"),
                )
            }
            None => match &state.last {
                Some((id, outcome)) => {
                    HttpResponse::json(200, format_token_report(state, Some(*id), outcome))
                }
                None => HttpResponse::json(
                    200,
                    format!(
                        "{{\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"none\",\"detail\":\"\"}}",
                        state.asked, state.begun, state.done
                    ),
                ),
            },
        }
    }
}

fn format_token_report(state: &TokenState, job: Option<u64>, outcome: &TokenOutcome) -> String {
    let mut out = String::from("{");
    if let Some(id) = job {
        let _ = write!(out, "\"job\":{id},");
    }
    let _ = write!(
        out,
        "\"asked\":{},\"begun\":{},\"done\":{},",
        state.asked, state.begun, state.done
    );
    match outcome {
        TokenOutcome::Applied(applied) => {
            let _ = write!(
                out,
                "\"result\":\"applied\",\"edges\":{},\"checks\":{},\"dead\":{},\"detail\":\"\"}}",
                applied.edges, applied.checks, applied.dead
            );
        }
        TokenOutcome::Refused {
            reason,
            refusal_code,
            leader,
            unwritten_keys,
            detail,
        } => {
            let _ = write!(out, "\"result\":\"refused\",\"reason\":\"{reason}\",");
            if let Some(code) = refusal_code {
                let _ = write!(out, "\"refusal_code\":\"{code}\",");
            }
            if let Some(leader) = leader {
                let _ = write!(out, "\"leader\":{leader},");
            }
            if !unwritten_keys.is_empty() {
                out.push_str("\"unwritten_keys\":[");
                for (i, key) in unwritten_keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{key}");
                }
                out.push_str("],");
            }
            out.push_str("\"detail\":");
            json_string(&mut out, detail);
            out.push('}');
        }
    }
    out
}

/// The operator's administration binding mounted on `admin_listeners`.
pub(crate) struct AdminBinding {
    admin: Arc<Admin>,
    runtime: Arc<dyn AdminRuntime>,
    /// The token a request may prove itself with on loopback listeners.
    token: Option<AdminToken>,
    /// Whether this listener is bound to a non-loopback address and therefore
    /// requires an authorized client certificate rather than a bearer token.
    require_cert: bool,
    /// Optional local node ID for structured operational events.
    node_id: Option<u64>,
    /// Optional structured operational event sink.
    event_sink: Option<Arc<dyn EventSink>>,
}

impl AdminBinding {
    pub(crate) fn new(
        admin: Arc<Admin>,
        runtime: Arc<dyn AdminRuntime>,
        token: Option<AdminToken>,
        require_cert: bool,
        node_id: Option<u64>,
        event_sink: Option<Arc<dyn EventSink>>,
    ) -> AdminBinding {
        AdminBinding {
            admin,
            runtime,
            token,
            require_cert,
            node_id,
            event_sink,
        }
    }

    fn emit_action(
        &self,
        request: &HttpRequest,
        conn: &ConnInfo,
        action: &'static str,
        accepted: bool,
        status: u16,
        detail: &'static str,
    ) {
        let Some(sink) = &self.event_sink else {
            return;
        };
        let principal = if conn.client_certificate {
            match conn.verified_name.as_deref() {
                Some(VerifiedName::Dns(s))
                | Some(VerifiedName::Email(s))
                | Some(VerifiedName::Uri(s))
                | Some(VerifiedName::CommonName(s)) => s.as_str(),
                _ => "mtls",
            }
        } else if request.headers.get("authorization").is_some() {
            // D440: never log raw bearer token or Authorization header bytes.
            "bearer"
        } else {
            "anonymous"
        };
        sink.emit(&OperationalEvent::now(
            if accepted {
                EventLevel::Info
            } else {
                EventLevel::Warn
            },
            self.node_id,
            None,
            EventKind::AdminAction {
                principal,
                peer: Some(conn.peer),
                action,
                accepted,
                status,
                detail,
            },
        ));
    }

    /// Whether the request carries a credential: an authorized client
    /// certificate checked against the admin roots and [`AdminCertPolicy`], or
    /// (on loopback listeners only) `authorization: Bearer <token>`.
    fn proved(&self, request: &HttpRequest, conn: &ConnInfo) -> bool {
        if conn.client_certificate {
            return true;
        }
        if self.require_cert {
            return false;
        }
        let (Some(token), Some(given)) = (&self.token, request.headers.get("authorization")) else {
            return false;
        };
        let given: &[u8] = given;
        let scheme = b"bearer ";
        if given.len() < scheme.len() || !given[..scheme.len()].eq_ignore_ascii_case(scheme) {
            return false;
        }
        token.matches(given[scheme.len()..].trim_ascii())
    }
}

/// The job a request asks for, from its query: new files for the lists, if
/// it names them.
fn job_of(request: &HttpRequest) -> Result<Job, HttpResponse> {
    let path = |name: &str| -> Result<Option<PathBuf>, HttpResponse> {
        let Some(value) = request.query_param(name) else {
            return Ok(None);
        };
        match std::str::from_utf8(&value) {
            Ok(text) if !text.is_empty() => Ok(Some(PathBuf::from(text))),
            _ => Err(error_response(
                400,
                "badrequest",
                &format!("{name} must name a file on the server, as UTF-8 text"),
            )),
        }
    };
    Ok(Job {
        client_crls: path(CLIENT_CRLS)?,
        peer_crls: path(PEER_CRLS)?,
        admin_crls: path(ADMIN_CRLS)?,
    })
}

/// Ensures a `POST` carrying a JSON payload declares `content-type: application/json`.
fn require_json_content_type(request: &HttpRequest) -> Result<(), HttpResponse> {
    let mut all = request.headers.get_all("content-type");
    let (Some(raw), None) = (all.next(), all.next()) else {
        return Err(error_response(
            415,
            "unsupportedmediatype",
            "content-type must be application/json",
        ));
    };
    let media = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| text.split(';').next())
        .map(str::trim);
    if media.is_some_and(|m| m.eq_ignore_ascii_case("application/json")) {
        Ok(())
    } else {
        Err(error_response(
            415,
            "unsupportedmediatype",
            "content-type must be application/json",
        ))
    }
}

/// Parses the optional `?id=N` query on a token admin `GET` request.
fn query_job_id(request: &HttpRequest) -> Result<Option<u64>, HttpResponse> {
    if request.query.is_empty() {
        return Ok(None);
    }
    let query = std::str::from_utf8(&request.query)
        .map_err(|_| error_response(400, "badrequest", "query string must be valid UTF-8"))?;
    let Some(raw_id) = query.strip_prefix("id=") else {
        return Err(error_response(
            400,
            "badrequest",
            "only the query parameter id=<positive integer> is accepted",
        ));
    };
    if raw_id.is_empty()
        || !raw_id.bytes().all(|b| b.is_ascii_digit())
        || (raw_id.len() > 1 && raw_id.starts_with('0'))
    {
        return Err(error_response(
            400,
            "badrequest",
            "id must be a positive decimal integer",
        ));
    }
    let id: u64 = raw_id.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
        error_response(400, "badrequest", "id must be a positive decimal integer")
    })?;
    Ok(Some(id))
}

/// Minimal strict RFC 8259 cursor for bounded admin JSON bodies.
struct JsonCursor<'a> {
    rest: &'a [u8],
}

impl<'a> JsonCursor<'a> {
    fn new(body: &'a [u8]) -> Result<JsonCursor<'a>, &'static str> {
        std::str::from_utf8(body).map_err(|_| "request body must be valid UTF-8")?;
        Ok(JsonCursor { rest: body })
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.rest.first() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.rest = &self.rest[1..];
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), &'static str> {
        match self.rest.first() {
            Some(&b) if b == expected => {
                self.rest = &self.rest[1..];
                Ok(())
            }
            _ => Err("malformed JSON body"),
        }
    }

    fn parse_plain_string(&mut self) -> Result<&'a str, &'static str> {
        self.expect(b'"')?;
        let mut end = 0;
        while end < self.rest.len() {
            let b = self.rest[end];
            if b == b'"' {
                let text =
                    std::str::from_utf8(&self.rest[..end]).map_err(|_| "invalid UTF-8 string")?;
                self.rest = &self.rest[end + 1..];
                return Ok(text);
            }
            if b < 0x20 || b == b'\\' {
                return Err("string must contain plain unescaped characters");
            }
            end += 1;
        }
        Err("unterminated JSON string")
    }

    fn parse_u64(&mut self) -> Result<u64, &'static str> {
        let mut end = 0;
        while end < self.rest.len() && self.rest[end].is_ascii_digit() {
            end += 1;
        }
        if end == 0 {
            return Err("expected unsigned integer");
        }
        if end > 1 && self.rest[0] == b'0' {
            return Err("integer must not have leading zeros");
        }
        let text = std::str::from_utf8(&self.rest[..end]).map_err(|_| "invalid integer")?;
        let value = text.parse::<u64>().map_err(|_| "integer out of range")?;
        self.rest = &self.rest[end..];
        Ok(value)
    }

    fn parse_u32(&mut self) -> Result<u32, &'static str> {
        let value = self.parse_u64()?;
        u32::try_from(value).map_err(|_| "integer exceeds u32::MAX")
    }

    fn parse_u16(&mut self) -> Result<u16, &'static str> {
        let value = self.parse_u64()?;
        u16::try_from(value).map_err(|_| "integer exceeds u16::MAX")
    }

    fn try_parse_null(&mut self) -> bool {
        if self.rest.starts_with(b"null") {
            self.rest = &self.rest[4..];
            true
        } else {
            false
        }
    }

    fn parse_bool(&mut self) -> Result<bool, &'static str> {
        if self.rest.starts_with(b"true") {
            self.rest = &self.rest[4..];
            Ok(true)
        } else if self.rest.starts_with(b"false") {
            self.rest = &self.rest[5..];
            Ok(false)
        } else {
            Err("expected boolean")
        }
    }

    fn parse_array(
        &mut self,
        max: usize,
        mut on_item: impl FnMut(&mut JsonCursor<'a>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.expect(b'[')?;
        self.skip_ws();
        if self.rest.first() == Some(&b']') {
            self.rest = &self.rest[1..];
            return Ok(());
        }
        let mut count = 0usize;
        loop {
            if count >= max {
                return Err("array exceeds maximum count");
            }
            on_item(self)?;
            count += 1;
            self.skip_ws();
            match self.rest.first() {
                Some(&b',') => {
                    self.rest = &self.rest[1..];
                    self.skip_ws();
                }
                Some(&b']') => {
                    self.rest = &self.rest[1..];
                    return Ok(());
                }
                _ => return Err("malformed JSON array"),
            }
        }
    }

    fn parse_nested_object(
        &mut self,
        mut on_field: impl FnMut(&str, &mut JsonCursor<'a>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.skip_ws();
        self.expect(b'{')?;
        self.skip_ws();
        if self.rest.first() == Some(&b'}') {
            self.rest = &self.rest[1..];
            return Ok(());
        }
        loop {
            let key = self.parse_plain_string()?;
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            on_field(key, self)?;
            self.skip_ws();
            match self.rest.first() {
                Some(&b',') => {
                    self.rest = &self.rest[1..];
                    self.skip_ws();
                }
                Some(&b'}') => {
                    self.rest = &self.rest[1..];
                    return Ok(());
                }
                _ => return Err("malformed JSON object"),
            }
        }
    }

    fn parse_u32_array(&mut self, max: usize) -> Result<Vec<u32>, &'static str> {
        self.expect(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.rest.first() == Some(&b']') {
            self.rest = &self.rest[1..];
            return Ok(out);
        }
        loop {
            if out.len() >= max {
                return Err("keys exceeds maximum count per request");
            }
            out.push(self.parse_u32()?);
            self.skip_ws();
            match self.rest.first() {
                Some(&b',') => {
                    self.rest = &self.rest[1..];
                    self.skip_ws();
                }
                Some(&b']') => {
                    self.rest = &self.rest[1..];
                    return Ok(out);
                }
                _ => return Err("malformed keys array"),
            }
        }
    }

    fn parse_object(
        &mut self,
        mut on_field: impl FnMut(&str, &mut JsonCursor<'a>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.skip_ws();
        self.expect(b'{')?;
        self.skip_ws();
        if self.rest.first() == Some(&b'}') {
            self.rest = &self.rest[1..];
        } else {
            loop {
                let key = self.parse_plain_string()?;
                self.skip_ws();
                self.expect(b':')?;
                self.skip_ws();
                on_field(key, self)?;
                self.skip_ws();
                match self.rest.first() {
                    Some(&b',') => {
                        self.rest = &self.rest[1..];
                        self.skip_ws();
                    }
                    Some(&b'}') => {
                        self.rest = &self.rest[1..];
                        break;
                    }
                    _ => return Err("malformed JSON object"),
                }
            }
        }
        self.skip_ws();
        if !self.rest.is_empty() {
            return Err("trailing bytes after JSON object");
        }
        Ok(())
    }
}

fn decode_hex_16(text: &str) -> Result<[u8; 16], &'static str> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err("id must be exactly 32 hexadecimal characters");
    }
    let nibble = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("id must contain only hexadecimal characters"),
        }
    };
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

fn bad_json(why: &str) -> HttpResponse {
    error_response(400, "badrequest", why)
}

fn address_use_name(use_kind: AddressUse) -> &'static str {
    match use_kind {
        AddressUse::Peer => "peer",
        AddressUse::Client => "client",
        AddressUse::Admin => "admin",
    }
}

fn parse_address_use(text: &str) -> Result<AddressUse, &'static str> {
    match text {
        "peer" => Ok(AddressUse::Peer),
        "client" => Ok(AddressUse::Client),
        "admin" => Ok(AddressUse::Admin),
        _ => Err("address use must be 'peer', 'client', or 'admin'"),
    }
}

fn parse_member_address(c: &mut JsonCursor<'_>) -> Result<MemberAddress, &'static str> {
    let mut use_kind: Option<AddressUse> = None;
    let mut address: Option<String> = None;
    c.parse_nested_object(|field, cur| match field {
        "use" => {
            if use_kind.is_some() {
                return Err("duplicate field 'use'");
            }
            use_kind = Some(parse_address_use(cur.parse_plain_string()?)?);
            Ok(())
        }
        "address" => {
            if address.is_some() {
                return Err("duplicate field 'address'");
            }
            address = Some(cur.parse_plain_string()?.to_string());
            Ok(())
        }
        _ => Err("unknown field in address object"),
    })?;
    let use_kind = use_kind.ok_or("missing required field 'use'")?;
    let address = address.ok_or("missing required field 'address'")?;
    MemberAddress::new(use_kind, address)
}

fn parse_member_addresses(c: &mut JsonCursor<'_>) -> Result<Vec<MemberAddress>, &'static str> {
    let mut out = Vec::new();
    c.parse_array(MAX_JSON_ADDRESSES, |cur| {
        out.push(parse_member_address(cur)?);
        Ok(())
    })?;
    Ok(out)
}

fn parse_member(c: &mut JsonCursor<'_>) -> Result<Member, &'static str> {
    let mut node: Option<u16> = None;
    let mut stint: Option<u64> = None;
    let mut addresses: Option<Vec<MemberAddress>> = None;
    c.parse_nested_object(|field, cur| match field {
        "node" => {
            if node.is_some() {
                return Err("duplicate field 'node'");
            }
            node = Some(cur.parse_u16()?);
            Ok(())
        }
        "stint" => {
            if stint.is_some() {
                return Err("duplicate field 'stint'");
            }
            stint = Some(cur.parse_u64()?);
            Ok(())
        }
        "addresses" => {
            if addresses.is_some() {
                return Err("duplicate field 'addresses'");
            }
            addresses = Some(parse_member_addresses(cur)?);
            Ok(())
        }
        _ => Err("unknown field in member object"),
    })?;
    let node = node.ok_or("missing required field 'node'")?;
    let stint = stint.ok_or("missing required field 'stint'")?;
    let addresses = addresses.unwrap_or_default();
    Member::new(node, stint, addresses)
}

fn parse_members(c: &mut JsonCursor<'_>) -> Result<Members, &'static str> {
    let mut list = Vec::new();
    c.parse_array(MAX_JSON_MEMBERS, |cur| {
        list.push(parse_member(cur)?);
        Ok(())
    })?;
    Members::from_vec(list)
}

fn parse_group_record(c: &mut JsonCursor<'_>) -> Result<GroupRecord, &'static str> {
    let mut epoch: Option<u32> = None;
    let mut q: Option<u64> = None;
    let mut hash: Option<u64> = None;
    let mut first_view: Option<u64> = None;
    let mut members: Option<Members> = None;
    c.parse_nested_object(|field, cur| match field {
        "epoch" => {
            if epoch.is_some() {
                return Err("duplicate field 'epoch'");
            }
            epoch = Some(cur.parse_u32()?);
            Ok(())
        }
        "q" => {
            if q.is_some() {
                return Err("duplicate field 'q'");
            }
            q = Some(cur.parse_u64()?);
            Ok(())
        }
        "hash" => {
            if hash.is_some() {
                return Err("duplicate field 'hash'");
            }
            hash = Some(cur.parse_u64()?);
            Ok(())
        }
        "first_view" => {
            if first_view.is_some() {
                return Err("duplicate field 'first_view'");
            }
            first_view = Some(cur.parse_u64()?);
            Ok(())
        }
        "members" => {
            if members.is_some() {
                return Err("duplicate field 'members'");
            }
            members = Some(parse_members(cur)?);
            Ok(())
        }
        _ => Err("unknown field in group record"),
    })?;
    let record = GroupRecord {
        epoch: epoch.ok_or("missing required field 'epoch'")?,
        q: q.ok_or("missing required field 'q'")?,
        hash: hash.ok_or("missing required field 'hash'")?,
        first_view: first_view.ok_or("missing required field 'first_view'")?,
        members: members.ok_or("missing required field 'members'")?,
    };
    record.check(MAX_JSON_ADDRESSES)?;
    Ok(record)
}

fn parse_replace_pair(c: &mut JsonCursor<'_>) -> Result<Option<(u16, u64)>, &'static str> {
    if c.try_parse_null() {
        return Ok(None);
    }
    let mut node: Option<u16> = None;
    let mut stint: Option<u64> = None;
    c.parse_nested_object(|field, cur| match field {
        "node" => {
            if node.is_some() {
                return Err("duplicate field 'node'");
            }
            node = Some(cur.parse_u16()?);
            Ok(())
        }
        "stint" => {
            if stint.is_some() {
                return Err("duplicate field 'stint'");
            }
            stint = Some(cur.parse_u64()?);
            Ok(())
        }
        _ => Err("unknown field in replace descriptor"),
    })?;
    let node = node.ok_or("missing required field 'node'")?;
    let stint = stint.ok_or("missing required field 'stint'")?;
    Ok(Some((node, stint)))
}

fn parse_expected_change(c: &mut JsonCursor<'_>) -> Result<Option<ExpectedChange>, &'static str> {
    if c.try_parse_null() {
        return Ok(None);
    }
    let mut kind: Option<String> = None;
    let mut node: Option<u16> = None;
    let mut stint: Option<u64> = None;
    let mut old_node: Option<u16> = None;
    let mut old_stint: Option<u64> = None;
    let mut new_node: Option<u16> = None;
    let mut new_stint: Option<u64> = None;
    c.parse_nested_object(|field, cur| match field {
        "kind" => {
            if kind.is_some() {
                return Err("duplicate field 'kind'");
            }
            kind = Some(cur.parse_plain_string()?.to_string());
            Ok(())
        }
        "node" => {
            if node.is_some() {
                return Err("duplicate field 'node'");
            }
            node = Some(cur.parse_u16()?);
            Ok(())
        }
        "stint" => {
            if stint.is_some() {
                return Err("duplicate field 'stint'");
            }
            stint = Some(cur.parse_u64()?);
            Ok(())
        }
        "old_node" => {
            if old_node.is_some() {
                return Err("duplicate field 'old_node'");
            }
            old_node = Some(cur.parse_u16()?);
            Ok(())
        }
        "old_stint" => {
            if old_stint.is_some() {
                return Err("duplicate field 'old_stint'");
            }
            old_stint = Some(cur.parse_u64()?);
            Ok(())
        }
        "new_node" => {
            if new_node.is_some() {
                return Err("duplicate field 'new_node'");
            }
            new_node = Some(cur.parse_u16()?);
            Ok(())
        }
        "new_stint" => {
            if new_stint.is_some() {
                return Err("duplicate field 'new_stint'");
            }
            new_stint = Some(cur.parse_u64()?);
            Ok(())
        }
        _ => Err("unknown field in expected change object"),
    })?;
    let kind = kind.ok_or("missing required field 'kind'")?;
    let expected = match kind.as_str() {
        "add" => ExpectedChange::Add {
            node: node.ok_or("missing required field 'node'")?,
            stint: stint.ok_or("missing required field 'stint'")?,
        },
        "remove" => ExpectedChange::Remove {
            node: node.ok_or("missing required field 'node'")?,
            stint: stint.ok_or("missing required field 'stint'")?,
        },
        "new_address" => ExpectedChange::NewAddress {
            node: node.ok_or("missing required field 'node'")?,
            stint: stint.ok_or("missing required field 'stint'")?,
        },
        "learner" => ExpectedChange::Learner {
            node: node.ok_or("missing required field 'node'")?,
            stint: stint.ok_or("missing required field 'stint'")?,
        },
        "replace" => ExpectedChange::Replace {
            old_node: old_node.ok_or("missing required field 'old_node'")?,
            old_stint: old_stint.ok_or("missing required field 'old_stint'")?,
            new_node: new_node.ok_or("missing required field 'new_node'")?,
            new_stint: new_stint.ok_or("missing required field 'new_stint'")?,
        },
        _ => return Err("unknown expected change kind"),
    };
    Ok(Some(expected))
}

fn parse_expected_move(c: &mut JsonCursor<'_>) -> Result<Option<LearnerMove>, &'static str> {
    if c.try_parse_null() {
        return Ok(None);
    }
    let mut replace: Option<Option<(u16, u64)>> = None;
    c.parse_nested_object(|field, cur| match field {
        "replace" => {
            if replace.is_some() {
                return Err("duplicate field 'replace'");
            }
            replace = Some(parse_replace_pair(cur)?);
            Ok(())
        }
        _ => Err("unknown field in expected_move object"),
    })?;
    Ok(Some(LearnerMove {
        replace: replace.unwrap_or(None),
    }))
}

fn parse_member_command(route: Route, body: &[u8]) -> Result<AdminCommand, HttpResponse> {
    let mut cursor = JsonCursor::new(body).map_err(bad_json)?;
    match route {
        Route::MemberJoin => {
            let mut partition: Option<u32> = None;
            let mut record: Option<GroupRecord> = None;
            let mut replace: Option<Option<(u16, u64)>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "record" => {
                        if record.is_some() {
                            return Err("duplicate field 'record'");
                        }
                        record = Some(parse_group_record(c)?);
                        Ok(())
                    }
                    "replace" => {
                        if replace.is_some() {
                            return Err("duplicate field 'replace'");
                        }
                        replace = Some(parse_replace_pair(c)?);
                        Ok(())
                    }
                    _ => Err("unknown field in join request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::Join {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                record: record.ok_or_else(|| bad_json("missing required field 'record'"))?,
                move_for: LearnerMove {
                    replace: replace.unwrap_or(None),
                },
            })
        }
        Route::MemberChange => {
            let mut partition: Option<u32> = None;
            let mut kind: Option<String> = None;
            let mut hold_ns: Option<u64> = None;
            let mut member: Option<Member> = None;
            let mut node: Option<u16> = None;
            let mut stint: Option<u64> = None;
            let mut old_node: Option<u16> = None;
            let mut old_stint: Option<u64> = None;
            let mut new_member: Option<Member> = None;
            let mut addresses: Option<Vec<MemberAddress>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "kind" => {
                        if kind.is_some() {
                            return Err("duplicate field 'kind'");
                        }
                        kind = Some(c.parse_plain_string()?.to_string());
                        Ok(())
                    }
                    "hold_ns" => {
                        if hold_ns.is_some() {
                            return Err("duplicate field 'hold_ns'");
                        }
                        hold_ns = Some(c.parse_u64()?);
                        Ok(())
                    }
                    "member" => {
                        if member.is_some() {
                            return Err("duplicate field 'member'");
                        }
                        member = Some(parse_member(c)?);
                        Ok(())
                    }
                    "node" => {
                        if node.is_some() {
                            return Err("duplicate field 'node'");
                        }
                        node = Some(c.parse_u16()?);
                        Ok(())
                    }
                    "stint" => {
                        if stint.is_some() {
                            return Err("duplicate field 'stint'");
                        }
                        stint = Some(c.parse_u64()?);
                        Ok(())
                    }
                    "old_node" => {
                        if old_node.is_some() {
                            return Err("duplicate field 'old_node'");
                        }
                        old_node = Some(c.parse_u16()?);
                        Ok(())
                    }
                    "old_stint" => {
                        if old_stint.is_some() {
                            return Err("duplicate field 'old_stint'");
                        }
                        old_stint = Some(c.parse_u64()?);
                        Ok(())
                    }
                    "new" => {
                        if new_member.is_some() {
                            return Err("duplicate field 'new'");
                        }
                        new_member = Some(parse_member(c)?);
                        Ok(())
                    }
                    "addresses" => {
                        if addresses.is_some() {
                            return Err("duplicate field 'addresses'");
                        }
                        addresses = Some(parse_member_addresses(c)?);
                        Ok(())
                    }
                    _ => Err("unknown field in change request"),
                })
                .map_err(bad_json)?;
            let partition =
                partition.ok_or_else(|| bad_json("missing required field 'partition'"))?;
            let hold = hold_ns.unwrap_or(DEFAULT_CHANGE_HOLD);
            if hold > MAX_CHANGE_HOLD {
                return Err(bad_json("hold_ns exceeds maximum 60 seconds"));
            }
            let kind = kind.ok_or_else(|| bad_json("missing required field 'kind'"))?;
            let change = match kind.as_str() {
                "add" => {
                    if node.is_some()
                        || stint.is_some()
                        || old_node.is_some()
                        || old_stint.is_some()
                        || new_member.is_some()
                        || addresses.is_some()
                    {
                        return Err(bad_json("unexpected field for change kind 'add'"));
                    }
                    MemberChange::Add(
                        member.ok_or_else(|| bad_json("missing required field 'member'"))?,
                    )
                }
                "remove" => {
                    if member.is_some()
                        || old_node.is_some()
                        || old_stint.is_some()
                        || new_member.is_some()
                        || addresses.is_some()
                    {
                        return Err(bad_json("unexpected field for change kind 'remove'"));
                    }
                    MemberChange::Remove {
                        node: node.ok_or_else(|| bad_json("missing required field 'node'"))?,
                        stint: stint.ok_or_else(|| bad_json("missing required field 'stint'"))?,
                    }
                }
                "replace" => {
                    if member.is_some() || node.is_some() || stint.is_some() || addresses.is_some()
                    {
                        return Err(bad_json("unexpected field for change kind 'replace'"));
                    }
                    MemberChange::Replace {
                        old_node: old_node
                            .ok_or_else(|| bad_json("missing required field 'old_node'"))?,
                        old_stint: old_stint
                            .ok_or_else(|| bad_json("missing required field 'old_stint'"))?,
                        new: new_member.ok_or_else(|| bad_json("missing required field 'new'"))?,
                    }
                }
                "new_address" => {
                    if member.is_some()
                        || old_node.is_some()
                        || old_stint.is_some()
                        || new_member.is_some()
                    {
                        return Err(bad_json("unexpected field for change kind 'new_address'"));
                    }
                    MemberChange::NewAddress {
                        node: node.ok_or_else(|| bad_json("missing required field 'node'"))?,
                        stint: stint.ok_or_else(|| bad_json("missing required field 'stint'"))?,
                        addresses: addresses
                            .ok_or_else(|| bad_json("missing required field 'addresses'"))?,
                    }
                }
                _ => return Err(bad_json("unknown change kind")),
            };
            Ok(AdminCommand::Change {
                partition,
                change,
                hold,
            })
        }
        Route::MemberDropChange => {
            let mut partition: Option<u32> = None;
            let mut expected: Option<Option<ExpectedChange>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "expected" => {
                        if expected.is_some() {
                            return Err("duplicate field 'expected'");
                        }
                        expected = Some(parse_expected_change(c)?);
                        Ok(())
                    }
                    _ => Err("unknown field in drop-change request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::DropChange {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                expected: expected.unwrap_or(None),
            })
        }
        Route::MemberDropPartition => {
            let mut partition: Option<u32> = None;
            let mut stint: Option<Option<u64>> = None;
            let mut expected_move: Option<Option<LearnerMove>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "stint" => {
                        if stint.is_some() {
                            return Err("duplicate field 'stint'");
                        }
                        if c.try_parse_null() {
                            stint = Some(None);
                        } else {
                            stint = Some(Some(c.parse_u64()?));
                        }
                        Ok(())
                    }
                    "expected_move" => {
                        if expected_move.is_some() {
                            return Err("duplicate field 'expected_move'");
                        }
                        expected_move = Some(parse_expected_move(c)?);
                        Ok(())
                    }
                    _ => Err("unknown field in drop-partition request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::DropPartition {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                stint: stint.unwrap_or(None),
                expected_move: expected_move.unwrap_or(None),
            })
        }
        Route::MemberForget => {
            let mut partition: Option<u32> = None;
            let mut force: Option<bool> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "force" => {
                        if force.is_some() {
                            return Err("duplicate field 'force'");
                        }
                        force = Some(c.parse_bool()?);
                        Ok(())
                    }
                    _ => Err("unknown field in forget request"),
                })
                .map_err(bad_json)?;
            let partition =
                partition.ok_or_else(|| bad_json("missing required field 'partition'"))?;
            if force.unwrap_or(false) {
                Ok(AdminCommand::ForgetForced { partition })
            } else {
                Ok(AdminCommand::Forget { partition })
            }
        }
        Route::MemberNewGroup => {
            let mut partition: Option<u32> = None;
            let mut members: Option<Members> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "members" => {
                        if members.is_some() {
                            return Err("duplicate field 'members'");
                        }
                        members = Some(parse_members(c)?);
                        Ok(())
                    }
                    _ => Err("unknown field in new-group request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::NewGroup {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                members: members.ok_or_else(|| bad_json("missing required field 'members'"))?,
            })
        }
        Route::MemberTransferLeadership => {
            let mut partition: Option<u32> = None;
            let mut target: Option<u16> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "target" => {
                        if target.is_some() {
                            return Err("duplicate field 'target'");
                        }
                        let node = c.parse_u16()?;
                        if node == NO_NODE {
                            return Err("target node 65535 is reserved");
                        }
                        target = Some(node);
                        Ok(())
                    }
                    _ => Err("unknown field in transfer-leadership request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::TransferLeadership {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                target: target.ok_or_else(|| bad_json("missing required field 'target'"))?,
            })
        }
        Route::ViewRebuild => {
            let mut partition: Option<u32> = None;
            let mut name_field: Option<String> = None;
            let mut view_field: Option<String> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    "name" => {
                        if name_field.is_some() {
                            return Err("duplicate field 'name'");
                        }
                        if view_field.is_some() {
                            return Err("specify only one of 'view' or 'name'");
                        }
                        let text = c.parse_plain_string()?;
                        if text.is_empty() {
                            return Err("field 'name' must not be empty");
                        }
                        name_field = Some(text.to_string());
                        Ok(())
                    }
                    "view" => {
                        if view_field.is_some() {
                            return Err("duplicate field 'view'");
                        }
                        if name_field.is_some() {
                            return Err("specify only one of 'view' or 'name'");
                        }
                        let text = c.parse_plain_string()?;
                        if text.is_empty() {
                            return Err("field 'view' must not be empty");
                        }
                        view_field = Some(text.to_string());
                        Ok(())
                    }
                    _ => Err("unknown field in view rebuild request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::RebuildView {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
                name: view_field
                    .or(name_field)
                    .ok_or_else(|| bad_json("missing required field 'view' (or 'name')"))?,
            })
        }
        Route::Fence | Route::Unfence => {
            let mut partition: Option<Option<u32>> = None;
            let mut epoch: Option<u64> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        if c.try_parse_null() {
                            partition = Some(None);
                        } else {
                            partition = Some(Some(c.parse_u32()?));
                        }
                        Ok(())
                    }
                    "epoch" => {
                        if epoch.is_some() {
                            return Err("duplicate field 'epoch'");
                        }
                        epoch = Some(c.parse_u64()?);
                        Ok(())
                    }
                    _ => Err("unknown field in fence request"),
                })
                .map_err(bad_json)?;
            let epoch = epoch.ok_or_else(|| bad_json("missing required field 'epoch'"))?;
            let partition = partition.unwrap_or(None);
            if route == Route::Fence {
                Ok(AdminCommand::FenceReadOnly { partition, epoch })
            } else {
                Ok(AdminCommand::UnfenceReadOnly { partition, epoch })
            }
        }
        Route::AcceptLoss => {
            let mut partition: Option<u32> = None;
            cursor
                .parse_object(|field, c| match field {
                    "partition" => {
                        if partition.is_some() {
                            return Err("duplicate field 'partition'");
                        }
                        partition = Some(c.parse_u32()?);
                        Ok(())
                    }
                    _ => Err("unknown field in accept-loss request"),
                })
                .map_err(bad_json)?;
            Ok(AdminCommand::AcceptLoss {
                partition: partition
                    .ok_or_else(|| bad_json("missing required field 'partition'"))?,
            })
        }
        _ => Err(error_response(404, "notfound", "no such resource")),
    }
}

fn push_member_addresses(out: &mut String, addrs: &[MemberAddress]) {
    out.push('[');
    for (i, a) in addrs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"use\":\"{}\",\"address\":",
            address_use_name(a.use_kind)
        );
        json_string(out, &a.address);
        out.push('}');
    }
    out.push(']');
}

fn push_member(out: &mut String, m: &Member) {
    let _ = write!(
        out,
        "{{\"node\":{},\"stint\":{},\"addresses\":",
        m.node, m.stint
    );
    push_member_addresses(out, &m.addresses);
    out.push('}');
}

fn push_members(out: &mut String, members: &Members) {
    out.push('[');
    for (i, m) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_member(out, m);
    }
    out.push(']');
}

fn push_group_record(out: &mut String, rec: &GroupRecord) {
    let _ = write!(
        out,
        "{{\"epoch\":{},\"q\":{},\"hash\":{},\"first_view\":{},\"members\":",
        rec.epoch, rec.q, rec.hash, rec.first_view
    );
    push_members(out, &rec.members);
    out.push('}');
}

fn push_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => json_string(out, text),
        None => out.push_str("null"),
    }
}

fn push_replace_opt(out: &mut String, replace: Option<(u16, u64)>) {
    match replace {
        Some((node, stint)) => {
            let _ = write!(out, "{{\"node\":{node},\"stint\":{stint}}}");
        }
        None => out.push_str("null"),
    }
}

fn push_member_change(out: &mut String, change: &MemberChange) {
    match change {
        MemberChange::Add(m) => {
            out.push_str("{\"kind\":\"add\",\"member\":");
            push_member(out, m);
            out.push('}');
        }
        MemberChange::Remove { node, stint } => {
            let _ = write!(
                out,
                "{{\"kind\":\"remove\",\"node\":{node},\"stint\":{stint}}}"
            );
        }
        MemberChange::Replace {
            old_node,
            old_stint,
            new,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"replace\",\"old_node\":{old_node},\"old_stint\":{old_stint},\"new\":"
            );
            push_member(out, new);
            out.push('}');
        }
        MemberChange::NewAddress {
            node,
            stint,
            addresses,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"new_address\",\"node\":{node},\"stint\":{stint},\"addresses\":"
            );
            push_member_addresses(out, addresses);
            out.push('}');
        }
    }
}

fn member_role_name(role: MemberRole) -> &'static str {
    match role {
        MemberRole::Member => "member",
        MemberRole::Learner => "learner",
        MemberRole::Retired => "retired",
    }
}

fn consensus_role_name(role: Role) -> &'static str {
    match role {
        Role::Primary => "primary",
        Role::Backup => "backup",
        Role::ViewChange => "view_change",
        Role::Recovering => "recovering",
        Role::Stopped => "stopped",
    }
}

fn push_active_members(out: &mut String, active: &ActiveMembers) {
    let info = &active.info;
    let _ = write!(
        out,
        "\"state\":\"active\",\"role\":\"{}\",\"consensus_role\":\"{}\",\"stint\":{},\"epoch\":{},\"durable_epoch\":",
        member_role_name(info.role),
        consensus_role_name(active.consensus_role),
        info.stint,
        info.record.epoch,
    );
    match active.durable_epoch {
        Some(ep) => {
            let _ = write!(out, "{ep}");
        }
        None => out.push_str("null"),
    }
    let _ = write!(out, ",\"view\":{},\"durable_log_view\":", active.view);
    match info.durable_log_view {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
    let _ = write!(out, ",\"settling\":{},\"leader\":", info.settling);
    match active.leader {
        Some(node) => {
            let _ = write!(out, "{node}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"leader_admin\":");
    push_opt_str(out, active.leader_admin.as_deref());
    out.push_str(",\"mark\":");
    match info.mark {
        AreaMark::None => out.push_str("\"none\""),
        AreaMark::Healing => out.push_str("\"healing\""),
        AreaMark::Mark(m) => {
            let _ = write!(out, "{{\"view\":{},\"position\":{}}}", m.view, m.position);
        }
    }
    let _ = write!(out, ",\"survives\":{},\"wait_reason\":", info.survives);
    push_opt_str(out, info.wait_reason);
    let _ = write!(
        out,
        ",\"commit\":{},\"readable\":{},\"held\":{},\"addresses\":",
        active.commit, active.readable, active.held
    );
    push_member_addresses(out, &active.addresses);
    let _ = write!(
        out,
        ",\"views_live\":{},\"skipped_views\":[",
        active.views_live
    );
    for (i, name) in active.skipped_views.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_string(out, name);
    }
    let _ = write!(out, "],\"sinks_live\":{},\"record\":", active.sinks_live);
    push_group_record(out, &info.record);
    out.push_str(",\"learner_move\":");
    match active.learner_move {
        Some(lm) => {
            out.push_str("{\"replace\":");
            push_replace_opt(out, lm.move_for.replace);
            let _ = write!(out, ",\"joined_at_ms\":{}}}", lm.joined_at_ms);
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"pending\":");
    match &info.pending {
        Some(p) => {
            out.push_str("{\"change\":");
            push_member_change(out, &p.change);
            out.push_str(",\"proposed\":");
            push_members(out, &p.proposed);
            let _ = write!(
                out,
                ",\"hold_ns\":{},\"holding\":{},\"handed_out\":{},\"learner_held\":",
                p.hold, p.holding, p.handed_out
            );
            match p.learner_held {
                Some(h) => {
                    let _ = write!(out, "{h}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"blocked_reason\":");
            push_opt_str(out, p.blocked_reason.as_deref());
            out.push_str(",\"not_converging\":");
            match p.not_converging {
                Some(nc) => {
                    let _ = write!(
                        out,
                        "{{\"distance\":{},\"learner_rate\":{},\"load_rate\":{},\"needed_hold_ns\":",
                        nc.distance, nc.learner_rate, nc.load_rate
                    );
                    match nc.needed_hold {
                        Some(ns) => {
                            let _ = write!(out, "{ns}");
                        }
                        None => out.push_str("null"),
                    }
                    out.push('}');
                }
                None => out.push_str("null"),
            }
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"open_entry\":");
    match &info.open_entry {
        Some(o) => {
            let _ = write!(
                out,
                "{{\"position\":{},\"epoch\":{},\"batch_view\":{},\"proposed\":",
                o.position, o.epoch, o.batch_view
            );
            push_members(out, &o.proposed);
            out.push_str(",\"waiting_old\":[");
            for (i, &(n, s)) in o.waiting_old.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"node\":{n},\"stint\":{s}}}");
            }
            out.push_str("],\"waiting_new\":[");
            for (i, &(n, s)) in o.waiting_new.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"node\":{n},\"stint\":{s}}}");
            }
            let _ = write!(
                out,
                "],\"old_have\":{},\"old_need\":{},\"new_have\":{},\"new_need\":{}}}",
                o.old_have, o.old_need, o.new_have, o.new_need
            );
        }
        None => out.push_str("null"),
    }
}

fn format_partition_members(snap: &PartitionMembers) -> String {
    let mut out = String::with_capacity(256);
    let _ = write!(
        out,
        "{{\"partition\":{},\"cluster\":{},\"node\":{},",
        snap.partition, snap.cluster_id, snap.node
    );
    match &snap.state {
        PartitionSlotState::Empty => {
            out.push_str("\"state\":\"empty\",\"role\":\"none\"");
        }
        PartitionSlotState::Retired {
            stint,
            record,
            durable_epoch,
            forgotten,
        } => {
            let _ = write!(
                out,
                "\"state\":\"retired\",\"role\":\"retired\",\"stint\":{stint},\"epoch\":{},\"durable_epoch\":{durable_epoch},\"forgotten\":{forgotten},\"survives\":{},\"record\":",
                record.epoch,
                record.members.survives(),
            );
            push_group_record(&mut out, record);
        }
        PartitionSlotState::Active(active) => {
            push_active_members(&mut out, active);
        }
    }
    out.push('}');
    out
}

fn placement_source_name(source: PlacementSource) -> &'static str {
    match source {
        PlacementSource::Formation => "formation",
        PlacementSource::Hint => "hint",
        PlacementSource::Sent => "sent",
        PlacementSource::Own => "own",
        _ => "unknown",
    }
}

fn format_placement_snapshot(snap: &PlacementSnapshot) -> String {
    let mut out = String::with_capacity(
        160 + snap.nodes.len().saturating_mul(64) + snap.entries.len().saturating_mul(128),
    );
    let seed_fp = format!("{:016x}", snap.routing_seed.fingerprint());
    let _ = write!(
        out,
        "{{\"cluster_id\":{},\"node_id\":{},\"partitions\":{},\"routing_seed\":",
        snap.cluster_id, snap.node_id, snap.partitions
    );
    json_string(&mut out, &seed_fp);
    let _ = write!(out, ",\"table_version\":{},\"nodes\":[", snap.table_version);
    for (i, node) in snap.nodes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"node\":{},\"version\":{},\"counter\":{},\"draining\":{},\"caught_up\":{},\"archive_full\":{},\"unheard\":[",
            node.node, node.version, node.counter, node.draining, node.caught_up, node.archive_full
        );
        for (j, u) in node.unheard.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(out, "{u}");
        }
        let _ = write!(
            out,
            "],\"source\":\"{}\"}}",
            placement_source_name(node.source)
        );
    }
    out.push_str("],\"entries\":[");
    for (i, entry) in snap.entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"partition\":{},\"count\":{},\"epoch\":{},\"view\":",
            entry.partition, entry.count, entry.epoch
        );
        match entry.view {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"primary\":");
        match entry.primary {
            Some(p) => {
                let _ = write!(out, "{p}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"source\":\"{}\",\"held_locally\":{},\"version\":{},\"members\":[",
            placement_source_name(entry.source),
            entry.held_locally,
            entry.version
        );
        for (j, m) in entry.members.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"node\":{},\"stint\":{},\"peer_addr\":",
                m.node, m.stint
            );
            push_opt_str(&mut out, m.peer_addr.as_deref());
            out.push_str(",\"client_addr\":");
            push_opt_str(&mut out, m.client_addr.as_deref());
            out.push_str(",\"admin_addr\":");
            push_opt_str(&mut out, m.admin_addr.as_deref());
            out.push_str(",\"lag_batches\":");
            match m.lag_batches {
                Some(b) => {
                    let _ = write!(out, "{b}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"lag_bytes\":");
            match m.lag_bytes {
                Some(b) => {
                    let _ = write!(out, "{b}");
                }
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

fn format_command_status(id: u64, status: AdminCommandStatus) -> HttpResponse {
    match status {
        AdminCommandStatus::Pending => {
            HttpResponse::json(200, format!("{{\"command\":{id},\"status\":\"pending\"}}"))
        }
        AdminCommandStatus::Unknown => {
            error_response(404, "notfound", &format!("unknown command id {id}"))
        }
        AdminCommandStatus::Gone => error_response(
            410,
            "gone",
            &format!("command {id} completed earlier and is no longer retained"),
        ),
        AdminCommandStatus::Done(outcome) => {
            let mut out = format!("{{\"command\":{id},\"status\":\"done\",\"outcome\":");
            match outcome {
                AdminOutcome::Joined(j) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"joined\",\"partition\":{},\"node\":{},\"stint\":{},\"already_learner\":{},\"addresses\":",
                        j.partition, j.node, j.stint, j.already_learner
                    );
                    push_member_addresses(&mut out, &j.addresses);
                    out.push_str(",\"replace\":");
                    push_replace_opt(&mut out, j.move_for.replace);
                    out.push('}');
                }
                AdminOutcome::Changed(acc) => {
                    let state = match acc {
                        ChangeAccepted::Done => "done",
                        ChangeAccepted::UnderWay => "under_way",
                    };
                    let _ = write!(out, "{{\"kind\":\"changed\",\"state\":\"{state}\"}}");
                }
                AdminOutcome::DroppedChange(dropped) => {
                    let _ = write!(out, "{{\"kind\":\"dropped_change\",\"dropped\":{dropped}}}");
                }
                AdminOutcome::DroppedPartition(dropped) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"dropped_partition\",\"dropped\":{dropped}}}"
                    );
                }
                AdminOutcome::Forgotten(f) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"forgotten\",\"partition\":{},\"deleted_data\":{},\"kept_tombstone\":{},\"epoch\":",
                        f.partition, f.deleted_data, f.kept_tombstone
                    );
                    match f.epoch {
                        Some(ep) => {
                            let _ = write!(out, "{ep}");
                        }
                        None => out.push_str("null"),
                    }
                    out.push('}');
                }
                AdminOutcome::Formed(f) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"formed\",\"partition\":{},\"epoch\":{},\"already_formed\":{},\"members\":",
                        f.partition, f.epoch, f.already_formed
                    );
                    push_members(&mut out, &f.members);
                    out.push('}');
                }
                AdminOutcome::TransferredLeadership { partition, status } => match status {
                    TransferStatus::Started { target, view } => {
                        let _ = write!(
                            out,
                            "{{\"kind\":\"transferred_leadership\",\"partition\":{partition},\"state\":\"started\",\"target\":{target},\"view\":{view}}}"
                        );
                    }
                    TransferStatus::AlreadyLeader => {
                        let _ = write!(
                            out,
                            "{{\"kind\":\"transferred_leadership\",\"partition\":{partition},\"state\":\"already_leader\",\"target\":null,\"view\":null}}"
                        );
                    }
                },
                AdminOutcome::RebuiltView(rebuilt) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"rebuilt_view\",\"partition\":{},\"name\":",
                        rebuilt.partition
                    );
                    json_string(&mut out, &rebuilt.name);
                    let _ = write!(out, ",\"checkpoint\":{}}}", rebuilt.checkpoint.0);
                }
                AdminOutcome::FencedReadOnly { epoch, partitions } => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"fenced_read_only\",\"epoch\":{epoch},\"partitions\":["
                    );
                    for (i, (p, lsn)) in partitions.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        let _ = write!(out, "{{\"partition\":{p},\"lsn\":{}}}", lsn.0);
                    }
                    out.push_str("]}");
                }
                AdminOutcome::UnfencedReadOnly { epoch, partitions } => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"unfenced_read_only\",\"epoch\":{epoch},\"partitions\":["
                    );
                    for (i, (p, lsn)) in partitions.iter().enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        let _ = write!(out, "{{\"partition\":{p},\"lsn\":{}}}", lsn.0);
                    }
                    out.push_str("]}");
                }
                AdminOutcome::AcceptedLoss(res) => {
                    let _ = write!(
                        out,
                        "{{\"kind\":\"accepted_loss\",\"partition\":{},\"durable_head\":{},\"commit\":{},\"incarnation\":{},\"decided\":",
                        res.partition, res.durable_head.0, res.commit.0, res.incarnation
                    );
                    match res.decided {
                        Some(c) => {
                            let cause = match c.cause {
                                IncarnationCause::Automatic => "automatic",
                                IncarnationCause::Operator => "operator",
                            };
                            let _ = write!(
                                out,
                                "{{\"partition\":{},\"view\":{},\"incarnation\":{},\"boundary\":{},\"boundary_hash\":{},\"decided_at\":{},\"cause\":\"{}\"}}",
                                c.partition,
                                c.view,
                                c.incarnation,
                                c.boundary.0,
                                c.boundary_hash,
                                c.decided_at,
                                cause
                            );
                        }
                        None => out.push_str("null"),
                    }
                    out.push('}');
                }
                _ => out.push_str("{\"kind\":\"unknown\"}"),
            }
            out.push('}');
            HttpResponse::json(200, out)
        }
        AdminCommandStatus::Refused(err) => {
            let reason = err.reason_code();
            let (leader, leader_admin) = err.leader_hint();
            let detail = cap_detail(err.to_string());
            let mut out = format!(
                "{{\"command\":{id},\"status\":\"refused\",\"reason\":\"{reason}\",\"leader\":"
            );
            match leader {
                Some(n) => {
                    let _ = write!(out, "{n}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"leader_admin\":");
            push_opt_str(&mut out, leader_admin);
            out.push_str(",\"detail\":");
            json_string(&mut out, &detail);
            out.push('}');
            HttpResponse::json(200, out)
        }
    }
}

fn token_job_of(kind: TokenOpKind, request: &HttpRequest) -> Result<TokenJob, HttpResponse> {
    if !request.query.is_empty() {
        return Err(error_response(
            400,
            "badrequest",
            "token admin POST requests take no query parameters",
        ));
    }
    match kind {
        TokenOpKind::Rotate => {
            if !request.body.is_empty() {
                return Err(error_response(
                    413,
                    "payloadtoolarge",
                    "rotate-token-keys takes no request body",
                ));
            }
            Ok(TokenJob::Rotate)
        }
        TokenOpKind::Retire => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut keys: Option<Vec<u32>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "keys" => {
                        if keys.is_some() {
                            return Err("duplicate field 'keys'");
                        }
                        keys = Some(c.parse_u32_array(MAX_RETIRE_KEYS)?);
                        Ok(())
                    }
                    _ => Err("unknown field in retire-token-keys request"),
                })
                .map_err(bad_json)?;
            let keys = keys.ok_or_else(|| bad_json("missing required field 'keys'"))?;
            if keys.is_empty() {
                return Err(bad_json("keys must list at least one key id"));
            }
            Ok(TokenJob::Retire(keys))
        }
        TokenOpKind::Revoke => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut id: Option<[u8; 16]> = None;
            let mut until_ns: Option<u64> = None;
            cursor
                .parse_object(|field, c| match field {
                    "id" => {
                        if id.is_some() {
                            return Err("duplicate field 'id'");
                        }
                        id = Some(decode_hex_16(c.parse_plain_string()?)?);
                        Ok(())
                    }
                    "until_ns" => {
                        if until_ns.is_some() {
                            return Err("duplicate field 'until_ns'");
                        }
                        until_ns = Some(c.parse_u64()?);
                        Ok(())
                    }
                    _ => Err("unknown field in revoke-token request"),
                })
                .map_err(bad_json)?;
            let id = id.ok_or_else(|| bad_json("missing required field 'id'"))?;
            let until =
                Timestamp(until_ns.ok_or_else(|| bad_json("missing required field 'until_ns'"))?);
            Ok(TokenJob::Revoke { id, until })
        }
        TokenOpKind::Unrevoke => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut id: Option<[u8; 16]> = None;
            cursor
                .parse_object(|field, c| match field {
                    "id" => {
                        if id.is_some() {
                            return Err("duplicate field 'id'");
                        }
                        id = Some(decode_hex_16(c.parse_plain_string()?)?);
                        Ok(())
                    }
                    _ => Err("unknown field in unrevoke-token request"),
                })
                .map_err(bad_json)?;
            let id = id.ok_or_else(|| bad_json("missing required field 'id'"))?;
            Ok(TokenJob::Unrevoke { id })
        }
    }
}

impl AdminBinding {
    /// Checks route existence, browser origin, operator credentials, method,
    /// CSRF header, early-data safety, query absence, and JSON content type
    /// before reading a request body or returning a body-limit response.
    fn check_head(&self, head: &HttpRequest, conn: &ConnInfo) -> Result<Route, HttpResponse> {
        let Some(route) = Route::from_path(head.path_str()) else {
            return Err(error_response(404, "notfound", "no such resource")
                .header("cache-control", "no-store"));
        };
        if head.headers.get("origin").is_some() {
            // A browser sends it with a request a page made, of this site
            // or another: no page has a say here.
            return Err(error_response(
                403,
                "forbidden",
                "the operator's path takes no request a browser sends for a page",
            )
            .header("cache-control", "no-store"));
        }
        if !self.proved(head, conn) {
            let response = if self.require_cert {
                error_response(
                    401,
                    "unauthorized",
                    "a non-loopback administration listener requires an authorized client \
                     certificate",
                )
            } else {
                error_response(
                    401,
                    "unauthorized",
                    "the operator's path needs the operator's token or certificate",
                )
                .header("www-authenticate", "Bearer")
            };
            return Err(response.header("cache-control", "no-store"));
        }
        if route.is_read_only() {
            return match head.method_str() {
                "GET" | "HEAD" => {
                    if !head.query.is_empty() {
                        Err(error_response(
                            400,
                            "badrequest",
                            "this administration resource takes no query parameters",
                        )
                        .header("cache-control", "no-store"))
                    } else {
                        Ok(route)
                    }
                }
                _ => Err(error_response(
                    405,
                    "methodnotallowed",
                    "use GET or HEAD to read this administration resource",
                )
                .header("allow", "GET, HEAD")
                .header("cache-control", "no-store")),
            };
        }
        if route.is_member_post() {
            return match head.method_str() {
                "POST" => {
                    if head.headers.get(OPERATOR_HEADER).is_none() {
                        return Err(error_response(
                            403,
                            "forbidden",
                            "a request that changes something carries the header x-zr-admin",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if head.early {
                        return Err(error_response(
                            425,
                            "tooearly",
                            "a request that changes something cannot be sent as early data",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if !head.query.is_empty() {
                        return Err(error_response(
                            400,
                            "badrequest",
                            "membership POST requests take no query parameters",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if let Err(resp) = require_json_content_type(head) {
                        return Err(resp.header("cache-control", "no-store"));
                    }
                    Ok(route)
                }
                _ => Err(error_response(
                    405,
                    "methodnotallowed",
                    "use POST to submit a membership command",
                )
                .header("allow", "POST")
                .header("cache-control", "no-store")),
            };
        }
        match head.method_str() {
            "POST" => {
                if head.headers.get(OPERATOR_HEADER).is_none() {
                    return Err(error_response(
                        403,
                        "forbidden",
                        "a request that changes something carries the header x-zr-admin",
                    )
                    .header("cache-control", "no-store"));
                }
                if head.early {
                    return Err(error_response(
                        425,
                        "tooearly",
                        "a request that changes something cannot be sent as early data",
                    )
                    .header("cache-control", "no-store"));
                }
                if route == Route::Fence {
                    if !head.query.is_empty() {
                        return Err(error_response(
                            400,
                            "badrequest",
                            "fence POST requests take no query parameters",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if let Err(resp) = require_json_content_type(head) {
                        return Err(resp.header("cache-control", "no-store"));
                    }
                }
                if let Route::Token(kind) = route {
                    if !head.query.is_empty() {
                        return Err(error_response(
                            400,
                            "badrequest",
                            "token admin POST requests take no query parameters",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if kind != TokenOpKind::Rotate
                        && let Err(resp) = require_json_content_type(head)
                    {
                        return Err(resp.header("cache-control", "no-store"));
                    }
                }
                Ok(route)
            }
            "GET" | "HEAD" => {
                if route == Route::Fence && !head.query.is_empty() {
                    return Err(error_response(
                        400,
                        "badrequest",
                        "this administration resource takes no query parameters",
                    )
                    .header("cache-control", "no-store"));
                }
                Ok(route)
            }
            _ => Err(error_response(
                405,
                "methodnotallowed",
                "use POST to submit an operator job, GET to inspect its status",
            )
            .header("allow", "GET, HEAD, POST")
            .header("cache-control", "no-store")),
        }
    }
}

impl HttpBinding for AdminBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        Route::from_path(head.path_str()).is_some()
    }

    fn head(&self, head: &HttpRequest, conn: &ConnInfo) -> Result<Option<Message>, HttpResponse> {
        match self.check_head(head, conn) {
            Ok(_) => Ok(None),
            Err(resp) => {
                let action = if resp.status == 401 {
                    "unauthorized"
                } else {
                    Route::from_path(head.path_str()).map_or("unknown", route_action_name)
                };
                self.emit_action(head, conn, action, false, resp.status, "refused");
                Err(resp)
            }
        }
    }

    /// Strict per-route body limit. Certificate and token key reloads take no
    /// body so secret key material never crosses HTTP.
    fn body_limit(&self, head: &HttpRequest) -> Option<usize> {
        if head.method_str() != "POST" {
            return Some(0);
        }
        match Route::from_path(head.path_str()) {
            Some(
                Route::Node
                | Route::Placement
                | Route::Members(_)
                | Route::CommandStatus(_)
                | Route::ReloadTls
                | Route::Token(TokenOpKind::Rotate),
            ) => Some(0),
            Some(Route::Token(TokenOpKind::Retire)) => Some(MAX_RETIRE_BODY),
            Some(Route::Token(TokenOpKind::Revoke)) => Some(MAX_REVOKE_BODY),
            Some(Route::Token(TokenOpKind::Unrevoke)) => Some(MAX_UNREVOKE_BODY),
            Some(Route::Fence) => Some(MAX_MEMBER_BODY),
            Some(r) if r.is_member_post() => Some(MAX_MEMBER_BODY),
            _ => Some(0),
        }
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        let route = match self.check_head(&request, conn) {
            Ok(route) => route,
            Err(resp) => {
                let action = if resp.status == 401 {
                    "unauthorized"
                } else {
                    Route::from_path(request.path_str()).map_or("unknown", route_action_name)
                };
                self.emit_action(&request, conn, action, false, resp.status, "refused");
                return Step::Respond(resp);
            }
        };
        let answer = match (request.method_str(), route) {
            ("POST", Route::ReloadTls) => match job_of(&request) {
                Err(refused) => refused,
                Ok(job) => match self.admin.ask_tls(job) {
                    Some(number) => HttpResponse::json(202, format!("{{\"reload\":{number}}}")),
                    None => error_response(
                        503,
                        "unavailable",
                        "too many reloads with files of their own wait already",
                    ),
                },
            },
            ("POST", Route::Token(kind)) => match token_job_of(kind, &request) {
                Err(refused) => refused,
                Ok(job) => match self.admin.ask_token(kind, job) {
                    Some(number) => HttpResponse::json(202, format!("{{\"job\":{number}}}")),
                    None => {
                        error_response(503, "unavailable", "too many token admin jobs wait already")
                    }
                },
            },
            ("POST", r) if r.is_member_post() || r == Route::Fence => {
                match parse_member_command(r, &request.body) {
                    Err(refused) => refused,
                    Ok(cmd) => match self.runtime.submit_command(cmd) {
                        None => error_response(
                            404,
                            "notfound",
                            "membership commands are only available on a replication group runtime",
                        ),
                        Some(Ok(number)) => {
                            HttpResponse::json(202, format!("{{\"command\":{number}}}"))
                        }
                        Some(Err(AdminQueueError::Full)) => error_response(
                            503,
                            "unavailable",
                            "too many membership administration commands wait already",
                        ),
                        Some(Err(AdminQueueError::Stopped)) => error_response(
                            503,
                            "unavailable",
                            "the runtime administration thread has stopped",
                        ),
                    },
                }
            }
            ("GET" | "HEAD", Route::Node) => {
                HttpResponse::json(200, format_node_report(self.runtime.node_snapshot()))
            }
            ("GET" | "HEAD", Route::Fence) => {
                HttpResponse::json(200, format_fence_report(&self.runtime.fence_snapshot()))
            }
            ("GET" | "HEAD", Route::Placement) => match self.runtime.placement() {
                Some(snap) => HttpResponse::json(200, format_placement_snapshot(&snap)),
                None => error_response(
                    404,
                    "notfound",
                    "placement table is only available on a replication group runtime",
                ),
            },
            ("GET" | "HEAD", Route::Members(partition)) => match self.runtime.members(partition) {
                Some(snap) => HttpResponse::json(200, format_partition_members(&snap)),
                None => error_response(
                    404,
                    "notfound",
                    &format!("no membership state for partition {partition}"),
                ),
            },
            ("GET" | "HEAD", Route::CommandStatus(id)) => match self.runtime.command_status(id) {
                Some(status) => format_command_status(id, status),
                None => error_response(
                    404,
                    "notfound",
                    "membership commands are only available on a replication group runtime",
                ),
            },
            ("GET" | "HEAD", Route::ReloadTls) => HttpResponse::json(200, self.admin.report_tls()),
            ("GET" | "HEAD", Route::Token(kind)) => match query_job_id(&request) {
                Err(refused) => refused,
                Ok(id) => self.admin.report_token(kind, id),
            },
            _ => {
                let allow = if route.is_read_only() {
                    "GET, HEAD"
                } else if route.is_member_post() {
                    "POST"
                } else {
                    "GET, HEAD, POST"
                };
                error_response(405, "methodnotallowed", "method not allowed").header("allow", allow)
            }
        };
        let status = answer.status;
        let accepted = status < 400;
        self.emit_action(
            &request,
            conn,
            route_action_name(route),
            accepted,
            status,
            if accepted { "ok" } else { "refused" },
        );
        Step::Respond(answer.header("cache-control", "no-store"))
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::json(
            500,
            "{\"error\":\"internal\",\"detail\":\"\"}",
        ))
    }
}

fn route_action_name(route: Route) -> &'static str {
    match route {
        Route::Node => "node",
        Route::Placement => "placement",
        Route::ReloadTls => "reload_tls",
        Route::Token(TokenOpKind::Rotate) => "rotate_token_keys",
        Route::Token(TokenOpKind::Retire) => "retire_token_keys",
        Route::Token(TokenOpKind::Revoke) => "revoke_token",
        Route::Token(TokenOpKind::Unrevoke) => "unrevoke_token",
        Route::Members(_) => "members",
        Route::CommandStatus(_) => "command_status",
        Route::MemberJoin => "member_join",
        Route::MemberChange => "member_change",
        Route::MemberDropChange => "member_drop_change",
        Route::MemberDropPartition => "member_drop_partition",
        Route::MemberForget => "member_forget",
        Route::MemberNewGroup => "member_new_group",
        Route::MemberTransferLeadership => "member_transfer_leadership",
        Route::ViewRebuild => "view_rebuild",
        Route::Fence => "fence",
        Route::Unfence => "unfence",
        Route::AcceptLoss => "accept_loss",
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use zr_gateway::VerifiedName;
    use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use zr_transport::rustls;

    use crate::{ClientAuth, Protocol, Server, TlsSettings};

    type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);
    type Ca = (rcgen::Certificate, rcgen::KeyPair);

    /// A certificate for `names` that `ca` signs, and its key.
    fn issue(ca: &Ca, names: &[&str]) -> Pair {
        issue_with(ca, names, |_| {})
    }

    /// A certificate as [`issue`] makes, with the settings `change` makes.
    fn issue_with(
        ca: &Ca,
        names: &[&str],
        change: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Pair {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        change(&mut params);
        let cert = params.signed_by(&key, &ca.0, &ca.1).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    /// A certificate authority of its own.
    fn authority() -> Ca {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        (params.self_signed(&key).unwrap(), key)
    }

    /// A revocation list of `ca` that names the certificates with these
    /// serial numbers.
    fn crl(
        ca: &Ca,
        serials: &[u8],
    ) -> zr_transport::pki_types::CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
            crl_number: rcgen::SerialNumber::from_slice(&[1]),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|&serial| rcgen::RevokedCertParams {
                    serial_number: rcgen::SerialNumber::from_slice(&[serial]),
                    revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params.signed_by(&ca.0, &ca.1).unwrap().der().clone()
    }

    /// A runtime for a server, in memory.
    fn runtime() -> zr_runtime::Runtime<zr_testkit::Ledger> {
        zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap()
    }

    /// The TLS of a client that trusts `ca` and presents `identity`, if it
    /// has one, offering the protocols `alpn`.
    fn client_tls(
        ca: &CertificateDer<'static>,
        identity: Option<Pair>,
        alpn: &[&[u8]],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// Reads an SMTP reply, all its lines, and returns its code.
    fn smtp_reply(reader: &mut impl BufRead) -> u16 {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.len() >= 4, "short reply {line:?}");
            if line.as_bytes()[3] == b' ' {
                return line[..3].parse().unwrap();
            }
        }
    }

    /// A TLS connection that trusts `ca` and presents `identity`, if it
    /// has one.
    fn connect(
        addr: std::net::SocketAddr,
        ca: &CertificateDer<'static>,
        identity: Option<Pair>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        rustls::StreamOwned::new(conn, tcp)
    }

    /// Asks for `/healthz` on the connection, and checks that it is served.
    fn healthz(stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>) {
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
    }

    #[test]
    fn a_clients_name_is_kept_in_its_connections_gateway_state_and_its_certificate_checked_once() {
        const REQUESTS: u64 = 200;
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = (params.self_signed(&key).unwrap(), key);
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Https, local, ClientAuth::Optional)
            .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Https).unwrap();
        let clients = server.certificates().clients.clone().unwrap();
        let names = || server.faults().names.lock().unwrap().clone();

        let alice = issue(&ca, &["alice.clients.test"]);
        let mut stream = connect(addr, &root, Some(alice));
        healthz(&mut stream);
        let alice = Some(VerifiedName::Dns("alice.clients.test".into()));
        assert_eq!(names(), std::slice::from_ref(&alice));
        assert_eq!(clients.lookups(), 1);
        // What the connection carries reads neither the roots nor the name
        // from the certificate again.
        for _ in 1..REQUESTS {
            healthz(&mut stream);
        }
        assert_eq!(clients.lookups(), 1);
        assert_eq!(names().len(), 1);
        // A client with no certificate has no name, and nothing to check.
        healthz(&mut connect(addr, &root, None));
        assert_eq!(names(), [alice, None]);
        assert_eq!(clients.lookups(), 1);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn a_clients_name_over_smtps_and_after_starttls_is_kept_as_over_https() {
        let ca = authority();
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let runtime = runtime();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Smtps, local, ClientAuth::Optional)
            .listen_with_client_auth(Protocol::Smtp, local, ClientAuth::Optional)
            .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
            .start()
            .unwrap();
        let names = || server.faults().names.lock().unwrap().clone();
        let name = ServerName::try_from("localhost").unwrap();

        // SMTPS: TLS from the first byte.
        let alice = issue(&ca, &["alice.clients.test"]);
        let tls = client_tls(&root, Some(alice), &[]);
        let conn = rustls::ClientConnection::new(tls, name.clone()).unwrap();
        let tcp = TcpStream::connect(server.addr(Protocol::Smtps).unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut smtps = BufReader::new(rustls::StreamOwned::new(conn, tcp));
        assert_eq!(smtp_reply(&mut smtps), 220);
        smtps.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut smtps), 250);
        let alice = Some(VerifiedName::Dns("alice.clients.test".into()));
        assert_eq!(names(), std::slice::from_ref(&alice));

        // SMTP, turned into TLS by STARTTLS.
        let tcp = TcpStream::connect(server.addr(Protocol::Smtp).unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut plain = BufReader::new(tcp.try_clone().unwrap());
        let mut writer = tcp;
        assert_eq!(smtp_reply(&mut plain), 220);
        writer.write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut plain), 250);
        writer.write_all(b"STARTTLS\r\n").unwrap();
        assert_eq!(smtp_reply(&mut plain), 220);
        assert!(plain.buffer().is_empty());
        let bob = issue(&ca, &["bob.clients.test"]);
        let conn = rustls::ClientConnection::new(client_tls(&root, Some(bob), &[]), name).unwrap();
        let mut smtp = BufReader::new(rustls::StreamOwned::new(conn, plain.into_inner()));
        smtp.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut smtp), 250);
        let bob = Some(VerifiedName::Dns("bob.clients.test".into()));
        assert_eq!(names(), [alice, bob]);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn a_clients_common_name_is_its_name_only_where_the_server_is_told_to_take_it() {
        let ca = authority();
        let root = ca.0.der().clone();
        let runtime = runtime();
        for take in [false, true] {
            let (chain, own) = issue(&ca, &["localhost"]);
            let local = "127.0.0.1:0".parse().unwrap();
            let server = Server::builder(&runtime)
                .listen_with_client_auth(Protocol::Https, local, ClientAuth::Required)
                .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
                .configure(|cfg| cfg.client_common_name = take)
                .start()
                .unwrap();
            let addr = server.addr(Protocol::Https).unwrap();
            // No alternative name, and a common name.
            let bob = issue_with(&ca, &[], |params| {
                params.distinguished_name = rcgen::DistinguishedName::new();
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, "Bob");
            });
            healthz(&mut connect(addr, &root, Some(bob)));
            let expected = take.then(|| VerifiedName::CommonName("Bob".into()));
            let names = server.faults().names.lock().unwrap().clone();
            assert_eq!(names, [expected], "taken: {take}");
            server.shutdown();
        }
        runtime.shutdown();
    }

    #[test]
    fn a_reload_rechecks_each_open_certificate_once_and_what_connections_carry_never() {
        const REQUESTS: u64 = 100;
        let ca = authority();
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let settings = TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]);
        let runtime = runtime();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Https, local, ClientAuth::Optional)
            .tls(settings.clone())
            .configure(|cfg| cfg.edges = 1)
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Https).unwrap();
        let clients = server.certificates().clients.clone().unwrap();
        let serial = |n: u8| {
            move |params: &mut rcgen::CertificateParams| {
                params.serial_number = Some(rcgen::SerialNumber::from_slice(&[n]));
            }
        };
        let alice = issue_with(&ca, &["alice.clients.test"], serial(5));
        let bob = issue_with(&ca, &["bob.clients.test"], serial(6));
        let copy = |pair: &Pair| Some((pair.0.clone(), pair.1.clone_key()));
        // Alice twice, Bob once, and a client with no certificate.
        let mut open: Vec<_> = [copy(&alice), copy(&alice), copy(&bob), None]
            .into_iter()
            .map(|identity| connect(addr, &root, identity))
            .collect();
        for _ in 0..REQUESTS {
            for stream in &mut open {
                healthz(stream);
            }
        }
        assert_eq!(clients.rechecks(), 0);
        assert_eq!(clients.lookups(), 3);

        // Bob's certificate goes on the list: each certificate the open
        // connections gave is checked once, and Bob's connection closed.
        let listed = settings.with_client_crls(vec![crl(&ca, &[6])]);
        assert!(server.reload_tls(listed).unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while clients.rechecks() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(clients.rechecks(), 2);
        let mut bob_open = open.remove(2);
        let mut line = String::new();
        let _ = bob_open.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n");
        let read = BufReader::new(&mut bob_open).read_line(&mut line);
        assert!(read.is_err() || line.is_empty(), "{line}");
        for _ in 0..REQUESTS {
            for stream in &mut open {
                healthz(stream);
            }
        }
        assert_eq!(clients.rechecks(), 2);
        assert_eq!(clients.lookups(), 3);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn admin_cert_policy_validates_node_operator_and_canonical_der_rules() {
        use super::{AdminCertPolicy, NO_NODE, NodeSnapshot, PartitionRole, format_node_report};
        use rcgen::SanType;

        let ia5 = |text: &str| rcgen::Ia5String::try_from(text).unwrap();
        let ca = authority();
        let cert_for = |names: &[&str]| issue(&ca, names).0.remove(0);

        // Suffix-only policy: accepts canonical n<0..=65534>.<suffix> once without wildcards.
        let suffix = AdminCertPolicy::from_config(Some("ZR.Example.Test"), &[]).unwrap();
        assert!(suffix.allows(&cert_for(&["n0.zr.example.test"])));
        assert!(suffix.allows(&cert_for(&["N42.ZR.EXAMPLE.TEST"])));
        assert!(suffix.allows(&cert_for(&["n65534.zr.example.test"])));
        assert!(suffix.allows(&cert_for(&[
            "n7.zr.example.test",
            "api.zr.example.test",
            "other.example.net",
            "*.other.example.net",
            "sub.n8.zr.example.test",
        ])));
        for bad in [
            &[][..],
            &["ops.zr.example.test"],
            &["n0.other.example.test"],
            &["n0.zr.example.test", "n1.zr.example.test"],
            &["n0.zr.example.test", "N1.ZR.EXAMPLE.TEST"],
            &["n0.zr.example.test", "n0.zr.example.test"],
            &["*.zr.example.test"],
            &["n0.zr.example.test", "*.zr.example.test"],
            &["n0.zr.example.test", "n*.zr.example.test"],
            &["n65535.zr.example.test"],
            &["n65536.zr.example.test"],
            &["n00.zr.example.test"],
            &["n01.zr.example.test"],
            &["n.zr.example.test"],
            &["127.0.0.1"],
        ] {
            assert!(
                !suffix.allows(&cert_for(bad)),
                "expected suffix policy refusal for {bad:?}"
            );
        }

        // Substring traps: literal node name in CN, URI SAN, or RFC822 SAN must never authorize.
        let cn_only = issue_with(&ca, &[], |params| {
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "n0.zr.example.test");
        })
        .0
        .remove(0);
        assert!(!suffix.allows(&cn_only));
        let non_dns_sans = issue_with(&ca, &[], |params| {
            params.subject_alt_names = vec![
                SanType::URI(ia5("https://n0.zr.example.test/admin")),
                SanType::Rfc822Name(ia5("ops@n0.zr.example.test")),
                SanType::IpAddress("127.0.0.1".parse().unwrap()),
            ];
        })
        .0
        .remove(0);
        assert!(!suffix.allows(&non_dns_sans));

        // Malformed / non-canonical DER blobs fail closed without panicking.
        assert!(!suffix.allows(&CertificateDer::from(Vec::new())));
        assert!(!suffix.allows(&CertificateDer::from(b"n0.zr.example.test".to_vec())));
        let mut truncated = cert_for(&["n0.zr.example.test"]).as_ref().to_vec();
        truncated.pop();
        assert!(!suffix.allows(&CertificateDer::from(truncated)));

        // Operator-only policy: exact single match, case-insensitive, zero wildcards.
        let ops = AdminCertPolicy::from_config(
            None,
            &["Alice.Ops.Test".to_string(), "bob.ops.test".to_string()],
        )
        .unwrap();
        assert!(ops.allows(&cert_for(&["alice.ops.test"])));
        assert!(ops.allows(&cert_for(&["BOB.OPS.TEST"])));
        assert!(ops.allows(&cert_for(&["alice.ops.test", "extra.other.test"])));
        for bad in [
            &[][..],
            &["carol.ops.test"],
            &["n0.zr.example.test"],
            &["alice.ops.test", "bob.ops.test"],
            &["alice.ops.test", "alice.ops.test"],
            &["*.ops.test"],
            &["alice.ops.test", "*.ops.test"],
            &["alice.ops.test", "*.other.test"],
        ] {
            assert!(
                !ops.allows(&cert_for(bad)),
                "expected operator policy refusal for {bad:?}"
            );
        }

        // Combined policy accepts either one node or one operator, never both or wildcard overlap.
        let combined =
            AdminCertPolicy::from_config(Some("zr.example.test"), &["ops.admin.test".to_string()])
                .unwrap();
        assert!(combined.allows(&cert_for(&["n3.zr.example.test"])));
        assert!(combined.allows(&cert_for(&["ops.admin.test"])));
        assert!(!combined.allows(&cert_for(&["n3.zr.example.test", "ops.admin.test"])));
        assert!(!combined.allows(&cert_for(&["n3.zr.example.test", "*.admin.test"])));
        assert!(!combined.allows(&cert_for(&["ops.admin.test", "*.zr.example.test"])));

        // Loopback default policy (neither suffix nor operators): requires exactly one
        // valid non-wildcard DNS SAN without a trailing dot.
        let default = AdminCertPolicy::from_config(None, &[]).unwrap();
        assert!(default.allows(&cert_for(&["ops.clients.test"])));
        assert!(!default.allows(&cert_for(&["a.clients.test", "b.clients.test"])));
        assert!(!default.allows(&cert_for(&["ops.clients.test", "ops.clients.test"])));
        let trailing_dot = issue_with(&ca, &[], |params| {
            params.subject_alt_names = vec![SanType::DnsName(ia5("ops.clients.test."))];
        })
        .0
        .remove(0);
        assert!(!default.allows(&trailing_dot));
        assert!(!default.allows(&cert_for(&["*.clients.test"])));
        assert!(!default.allows(&cn_only));
        assert!(!default.allows(&non_dns_sans));

        // Configuration validation errors.
        for bad_suffix in ["", "*.zr.test", ".zr.test", "zr.test.", "127.0.0.1"] {
            assert!(AdminCertPolicy::from_config(Some(bad_suffix), &[]).is_err());
        }
        let label = "a".repeat(61);
        let long_suffix = format!("{label}.{label}.{label}.{label}");
        assert!(AdminCertPolicy::from_config(Some(&long_suffix), &[]).is_err());
        for bad_op in ["", "*.ops.test", ".ops.test", "ops.test.", "127.0.0.1"] {
            assert!(AdminCertPolicy::from_config(None, &[bad_op.to_string()]).is_err());
        }
        assert!(
            AdminCertPolicy::from_config(None, &["ops.test".to_string(), "OPS.TEST".to_string()],)
                .is_err()
        );
        assert!(
            AdminCertPolicy::from_config(
                Some("zr.example.test"),
                &["n12.zr.example.test".to_string()],
            )
            .is_err()
        );

        // Node report formatting sorts partitions, escapes role strings, and masks NO_NODE.
        let json = format_node_report(NodeSnapshot {
            node: Some(7),
            cluster: Some(42),
            partitions: vec![
                PartitionRole {
                    partition: 2,
                    role: "learner".to_string(),
                },
                PartitionRole {
                    partition: 0,
                    role: "primary".to_string(),
                },
            ],
        });
        assert_eq!(
            json,
            "{\"node\":7,\"cluster\":42,\"partitions\":[{\"partition\":0,\"role\":\"primary\"},{\"partition\":2,\"role\":\"learner\"}]}"
        );
        let standalone = format_node_report(NodeSnapshot {
            node: Some(NO_NODE),
            cluster: None,
            partitions: Vec::new(),
        });
        assert_eq!(
            standalone,
            "{\"node\":null,\"cluster\":null,\"partitions\":[]}"
        );
    }

    #[test]
    fn membership_admin_routes_parse_and_format_strictly() {
        use super::{
            Route, format_command_status, format_partition_members, format_placement_snapshot,
            parse_member_command,
        };
        use zr_core::{Lsn, RoutingSeed};
        use zr_runtime::{
            ActiveMembers, AddressUse, AdminCommand, AdminCommandStatus, AdminOutcome, AreaMark,
            ChangeAccepted, DEFAULT_CHANGE_HOLD, ExpectedChange, ForgetResult, GroupRecord,
            JoinResult, LearnerMove, LearnerMoveInfo, Member, MemberAddress, MemberChange,
            MemberRole, Members, MembersInfo, PartitionMembers, PartitionSlotState,
            PlacementSnapshot, RebuildViewResult, Role, TransferStatus,
        };

        assert_eq!(
            Route::from_path("/admin/members/0"),
            Some(Route::Members(0))
        );
        assert_eq!(
            Route::from_path("/admin/members/42"),
            Some(Route::Members(42))
        );
        assert_eq!(Route::from_path("/admin/members/00"), None);
        assert_eq!(Route::from_path("/admin/members/01"), None);
        assert_eq!(Route::from_path("/admin/members/abc"), None);
        assert_eq!(
            Route::from_path("/admin/commands/1"),
            Some(Route::CommandStatus(1))
        );
        assert_eq!(Route::from_path("/admin/commands/0"), None);
        assert_eq!(Route::from_path("/admin/commands/01"), None);
        assert_eq!(
            Route::from_path("/admin/members/join"),
            Some(Route::MemberJoin)
        );
        assert_eq!(
            Route::from_path("/admin/members/change"),
            Some(Route::MemberChange)
        );
        assert_eq!(
            Route::from_path("/admin/members/drop-change"),
            Some(Route::MemberDropChange)
        );
        assert_eq!(
            Route::from_path("/admin/members/drop-partition"),
            Some(Route::MemberDropPartition)
        );
        assert_eq!(
            Route::from_path("/admin/members/forget"),
            Some(Route::MemberForget)
        );
        assert_eq!(
            Route::from_path("/admin/members/new-group"),
            Some(Route::MemberNewGroup)
        );
        assert_eq!(
            Route::from_path("/admin/members/transfer-leadership"),
            Some(Route::MemberTransferLeadership)
        );
        assert_eq!(
            Route::from_path("/admin/views/rebuild"),
            Some(Route::ViewRebuild)
        );
        assert_eq!(Route::from_path("/admin/placement"), Some(Route::Placement));

        let join_body = br#"{"partition":0,"record":{"epoch":1,"q":5,"hash":99,"first_view":2,"members":[{"node":0,"stint":0,"addresses":[{"use":"peer","address":"127.0.0.1:7000"},{"use":"admin","address":"127.0.0.1:8000"}]}]},"replace":{"node":2,"stint":0}}"#;
        let cmd = parse_member_command(Route::MemberJoin, join_body).unwrap();
        match cmd {
            AdminCommand::Join {
                partition,
                record,
                move_for,
            } => {
                assert_eq!(partition, 0);
                assert_eq!(record.epoch, 1);
                assert_eq!(record.q, 5);
                assert_eq!(record.hash, 99);
                assert_eq!(record.first_view, 2);
                assert_eq!(record.members.len(), 1);
                assert_eq!(
                    move_for,
                    LearnerMove {
                        replace: Some((2, 0))
                    }
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let add_body = br#"{"partition":0,"kind":"add","member":{"node":3,"stint":77,"addresses":[{"use":"peer","address":"127.0.0.1:7003"}]}}"#;
        match parse_member_command(Route::MemberChange, add_body).unwrap() {
            AdminCommand::Change {
                partition,
                change: MemberChange::Add(m),
                hold,
            } => {
                assert_eq!(partition, 0);
                assert_eq!(m.node, 3);
                assert_eq!(m.stint, 77);
                assert_eq!(hold, DEFAULT_CHANGE_HOLD);
            }
            other => panic!("unexpected change: {other:?}"),
        }

        // Excessive hold (> 60s) and unknown fields are rejected with 400.
        let bad_hold =
            br#"{"partition":0,"kind":"remove","node":2,"stint":0,"hold_ns":61000000000}"#;
        assert_eq!(
            parse_member_command(Route::MemberChange, bad_hold)
                .unwrap_err()
                .status,
            400
        );
        let unknown_field = br#"{"partition":0,"extra":1}"#;
        assert_eq!(
            parse_member_command(Route::MemberForget, unknown_field)
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(
            parse_member_command(Route::MemberForget, br#"{"partition":0}"#).unwrap(),
            AdminCommand::Forget { partition: 0 }
        );
        assert_eq!(
            parse_member_command(Route::MemberForget, br#"{"partition":0,"force":false}"#).unwrap(),
            AdminCommand::Forget { partition: 0 }
        );
        assert_eq!(
            parse_member_command(Route::MemberForget, br#"{"partition":0,"force":true}"#).unwrap(),
            AdminCommand::ForgetForced { partition: 0 }
        );
        for bad in [
            &br#"{"partition":0,"force":"true"}"#[..],
            br#"{"partition":0,"force":1}"#,
            br#"{"partition":0,"force":null}"#,
            br#"{"partition":0,"force":true,"force":false}"#,
        ] {
            assert_eq!(
                parse_member_command(Route::MemberForget, bad)
                    .unwrap_err()
                    .status,
                400,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        let drop_body = br#"{"partition":0,"expected":{"kind":"replace","old_node":1,"old_stint":0,"new_node":3,"new_stint":77}}"#;
        assert_eq!(
            parse_member_command(Route::MemberDropChange, drop_body).unwrap(),
            AdminCommand::DropChange {
                partition: 0,
                expected: Some(ExpectedChange::Replace {
                    old_node: 1,
                    old_stint: 0,
                    new_node: 3,
                    new_stint: 77,
                }),
            }
        );

        let drop_part_body = br#"{"partition":0,"stint":77,"expected_move":{"replace":null}}"#;
        assert_eq!(
            parse_member_command(Route::MemberDropPartition, drop_part_body).unwrap(),
            AdminCommand::DropPartition {
                partition: 0,
                stint: Some(77),
                expected_move: Some(LearnerMove { replace: None }),
            }
        );

        // Verify formatted JSON parses cleanly and carries both epoch and durable_epoch.
        let m0 = Member::new(
            0,
            0,
            vec![
                MemberAddress::new(AddressUse::Peer, "127.0.0.1:7000").unwrap(),
                MemberAddress::new(AddressUse::Admin, "127.0.0.1:8000").unwrap(),
            ],
        )
        .unwrap();
        let rec = GroupRecord {
            epoch: 2,
            q: 10,
            hash: 123,
            first_view: 3,
            members: Members::from_vec(vec![m0]).unwrap(),
        };
        let snap = PartitionMembers {
            partition: 0,
            cluster_id: 7,
            node: 0,
            state: PartitionSlotState::Active(Box::new(ActiveMembers {
                info: MembersInfo {
                    record: rec.clone(),
                    node: 0,
                    stint: 0,
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    survives: 0,
                    wait_reason: None,
                    pending: None,
                    open_entry: None,
                    settling: false,
                    durable_log_view: Some(3),
                },
                durable_epoch: Some(1),
                consensus_role: Role::Primary,
                view: 3,
                leader: Some(0),
                leader_admin: Some("127.0.0.1:8000".to_string()),
                learner_move: Some(LearnerMoveInfo {
                    move_for: LearnerMove { replace: None },
                    joined_at_ms: 42,
                }),
                commit: 10,
                readable: 10,
                held: 10,
                addresses: vec![
                    MemberAddress::new(AddressUse::Peer, "127.0.0.1:7000").unwrap(),
                    MemberAddress::new(AddressUse::Admin, "127.0.0.1:8000").unwrap(),
                ],
                views_live: false,
                skipped_views: vec!["balances".to_string()],
                sinks_live: true,
            })),
        };
        let formatted = format_partition_members(&snap);
        let parsed: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(parsed["epoch"], 2);
        assert_eq!(parsed["durable_epoch"], 1);
        assert_eq!(parsed["view"], 3);
        assert_eq!(parsed["durable_log_view"], 3);
        assert_eq!(parsed["settling"], false);
        assert_eq!(parsed["leader"], 0);
        assert_eq!(parsed["leader_admin"], "127.0.0.1:8000");
        assert_eq!(parsed["views_live"], false);
        assert_eq!(parsed["skipped_views"], serde_json::json!(["balances"]));
        assert_eq!(parsed["sinks_live"], true);
        assert_eq!(parsed["addresses"][0]["use"], "peer");

        // Verify settling / unanchored view serialization (`null` + `true`).
        let mut settling_snap = snap.clone();
        if let PartitionSlotState::Active(ref mut active) = settling_snap.state {
            active.info.settling = true;
            active.info.durable_log_view = None;
        }
        let settling_parsed: serde_json::Value =
            serde_json::from_str(&format_partition_members(&settling_snap)).unwrap();
        assert_eq!(settling_parsed["settling"], true);
        assert!(settling_parsed["durable_log_view"].is_null());

        let done_resp = format_command_status(
            5,
            AdminCommandStatus::Done(AdminOutcome::Changed(ChangeAccepted::UnderWay)),
        );
        assert_eq!(done_resp.status, 200);
        let done_json: serde_json::Value = serde_json::from_slice(done_resp.body.as_ref()).unwrap();
        assert_eq!(done_json["status"], "done");
        assert_eq!(done_json["outcome"]["state"], "under_way");

        let join_resp = format_command_status(
            6,
            AdminCommandStatus::Done(AdminOutcome::Joined(JoinResult {
                partition: 0,
                node: 3,
                stint: 99,
                addresses: vec![MemberAddress::new(AddressUse::Peer, "127.0.0.1:7003").unwrap()],
                already_learner: false,
                move_for: LearnerMove { replace: None },
            })),
        );
        let join_json: serde_json::Value = serde_json::from_slice(join_resp.body.as_ref()).unwrap();
        assert_eq!(join_json["outcome"]["stint"], 99);

        let forget_resp = format_command_status(
            7,
            AdminCommandStatus::Done(AdminOutcome::Forgotten(ForgetResult {
                partition: 0,
                deleted_data: true,
                kept_tombstone: true,
                epoch: Some(2),
            })),
        );
        let forget_json: serde_json::Value =
            serde_json::from_slice(forget_resp.body.as_ref()).unwrap();
        assert_eq!(forget_json["outcome"]["kept_tombstone"], true);
        assert_eq!(forget_json["outcome"]["epoch"], 2);

        let transfer_body = br#"{"partition":1,"target":2}"#;
        assert_eq!(
            parse_member_command(Route::MemberTransferLeadership, transfer_body).unwrap(),
            AdminCommand::TransferLeadership {
                partition: 1,
                target: 2,
            }
        );
        let bad_target = br#"{"partition":1,"target":65535}"#;
        assert_eq!(
            parse_member_command(Route::MemberTransferLeadership, bad_target)
                .unwrap_err()
                .status,
            400
        );
        let transfer_resp = format_command_status(
            8,
            AdminCommandStatus::Done(AdminOutcome::TransferredLeadership {
                partition: 1,
                status: TransferStatus::Started { target: 2, view: 5 },
            }),
        );
        let transfer_json: serde_json::Value =
            serde_json::from_slice(transfer_resp.body.as_ref()).unwrap();
        assert_eq!(transfer_json["outcome"]["kind"], "transferred_leadership");
        assert_eq!(transfer_json["outcome"]["state"], "started");
        assert_eq!(transfer_json["outcome"]["target"], 2);
        assert_eq!(transfer_json["outcome"]["view"], 5);

        let rebuild_body = br#"{"partition":0,"name":"balances"}"#;
        assert_eq!(
            parse_member_command(Route::ViewRebuild, rebuild_body).unwrap(),
            AdminCommand::RebuildView {
                partition: 0,
                name: "balances".to_string(),
            }
        );
        let rebuild_view_body = br#"{"partition":0,"view":"balances"}"#;
        assert_eq!(
            parse_member_command(Route::ViewRebuild, rebuild_view_body).unwrap(),
            AdminCommand::RebuildView {
                partition: 0,
                name: "balances".to_string(),
            }
        );
        let both_fields = br#"{"partition":0,"view":"balances","name":"balances"}"#;
        assert_eq!(
            parse_member_command(Route::ViewRebuild, both_fields)
                .unwrap_err()
                .status,
            400
        );
        let empty_name = br#"{"partition":0,"name":""}"#;
        assert_eq!(
            parse_member_command(Route::ViewRebuild, empty_name)
                .unwrap_err()
                .status,
            400
        );
        let empty_view = br#"{"partition":0,"view":""}"#;
        assert_eq!(
            parse_member_command(Route::ViewRebuild, empty_view)
                .unwrap_err()
                .status,
            400
        );
        let rebuild_resp = format_command_status(
            9,
            AdminCommandStatus::Done(AdminOutcome::RebuiltView(RebuildViewResult {
                partition: 0,
                name: "balances".to_string(),
                checkpoint: Lsn(42),
            })),
        );
        let rebuild_json: serde_json::Value =
            serde_json::from_slice(rebuild_resp.body.as_ref()).unwrap();
        assert_eq!(rebuild_json["outcome"]["kind"], "rebuilt_view");
        assert_eq!(rebuild_json["outcome"]["name"], "balances");
        assert_eq!(rebuild_json["outcome"]["checkpoint"], 42);

        let placement_json = format_placement_snapshot(&PlacementSnapshot {
            cluster_id: 7,
            node_id: 0,
            partitions: 2,
            routing_seed: RoutingSeed::NONE,
            table_version: 3,
            entries: Vec::new(),
            nodes: Vec::new(),
        });
        let placement_val: serde_json::Value = serde_json::from_str(&placement_json).unwrap();
        assert_eq!(placement_val["cluster_id"], 7);
        assert_eq!(placement_val["node_id"], 0);
        assert_eq!(placement_val["partitions"], 2);
        assert_eq!(placement_val["table_version"], 3);
    }
}
