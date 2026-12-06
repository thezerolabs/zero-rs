//! Settings of the JMAP binding.

use std::collections::BTreeMap;

/// The capability every JMAP server has.
pub const CORE_CAPABILITY: &str = "urn:ietf:params:jmap:core";

/// A JSON object, as the Session object carries one for each capability.
pub type JsonObject = serde_json::Map<String, serde_json::Value>;

/// How a method call reaches the application.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MethodKind {
    /// As a command: it may change state.
    Command,
    /// As a query: it only reads.
    Query,
}

/// An account, as the Session object lists it (RFC 8620 section 2).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Account {
    /// A name to show for the account, such as the owner's email address.
    pub name: String,
    /// Whether the account belongs to the user, rather than being a group
    /// account or one that another user shares.
    pub is_personal: bool,
    /// Whether the whole account is read-only.
    pub is_read_only: bool,
    /// The capabilities whose methods may be used with this account, each
    /// with what the capability's specification says to put there.
    pub account_capabilities: BTreeMap<String, JsonObject>,
}

/// Settings of the JMAP binding: what the Session object says, and the
/// limits on a request.
#[derive(Clone, Debug, PartialEq)]
pub struct JmapConfig {
    /// The capabilities of the server besides [`CORE_CAPABILITY`], each with
    /// its details. A request may name only these and the core capability in
    /// `using`. An entry for the core capability itself is ignored: that one
    /// is made from the limits below.
    pub capabilities: BTreeMap<String, JsonObject>,
    /// The accounts, by account id.
    pub accounts: BTreeMap<String, Account>,
    /// The default account id for a capability, by capability.
    pub primary_accounts: BTreeMap<String, String>,
    /// The `username` of the Session object.
    pub username: String,
    /// Put before `/jmap/api` to make `apiUrl`, and before each of the three
    /// URL templates below that starts with a slash. Empty gives URLs
    /// relative to the server; set it to the public origin, such as
    /// `https://jmap.example.com`, for clients that want absolute ones.
    pub base_url: String,
    /// The `downloadUrl` template. It must have the variables `accountId`,
    /// `blobId`, `type` and `name`. The binding serves downloads under
    /// `/jmap/download/`, which the default names; a template that names
    /// another place is for a server there to answer.
    pub download_url: String,
    /// The `uploadUrl` template. It must have the variable `accountId`. The
    /// binding serves uploads under `/jmap/upload/`, which the default
    /// names.
    pub upload_url: String,
    /// The `eventSourceUrl` template. It must have the variables `types`,
    /// `closeafter` and `ping`. The binding serves the event source at
    /// `/jmap/eventsource/`, which the default names, from
    /// [`state_topic`](JmapConfig::state_topic).
    pub event_source_url: String,
    /// The `state` of the Session object and the `sessionState` of every
    /// response. Empty means: make it from everything else in the Session
    /// object, so that it changes exactly when something else does.
    pub state: String,
    /// `maxSizeUpload`: the largest upload, in bytes. It is the body limit
    /// of an upload, and the whole body is held in memory until it is
    /// stored.
    pub max_size_upload: u64,
    /// `maxConcurrentUpload`: uploads at once. Only announced.
    pub max_concurrent_upload: u64,
    /// `maxSizeRequest`: the largest request to the API endpoint, in bytes.
    /// It is also what the result references of one request may read and
    /// copy in total. When the connection's guaranteed least memory share
    /// is smaller than twice this value, the Session advertises half that
    /// share instead so requests up to the advertised size fit alongside
    /// their call names and ids.
    pub max_size_request: usize,
    /// `maxConcurrentRequests`: API requests at once. Only announced.
    pub max_concurrent_requests: u64,
    /// `maxCallsInRequest`: the most method calls in one request.
    pub max_calls_in_request: usize,
    /// `maxObjectsInGet`: the most objects in one `/get` call. Only
    /// announced: the application is what counts them.
    pub max_objects_in_get: u64,
    /// `maxObjectsInSet`: the most objects in one `/set` call. Only
    /// announced: the application is what counts them.
    pub max_objects_in_set: u64,
    /// `collationAlgorithms`: the collations the application can sort by.
    pub collation_algorithms: Vec<String>,
    /// Methods that are not what their name suggests. A method not listed
    /// here is a query if its name ends in `/get`, `/query`, `/changes` or
    /// `/queryChanges`, and a command otherwise.
    pub methods: BTreeMap<String, MethodKind>,
    /// How deep the arrays and objects of a request may nest. Taken as at
    /// least 4, which the smallest method call needs, and at most 127.
    pub max_depth: usize,
    /// Whether the application is asked for each caller's accounts. Either
    /// way each request for the Session resource is judged by the gateway's
    /// checks, as a query named `jmap.session` with the bearer token, if
    /// there is one, as its credential and `{}` as its payload: a caller
    /// they refuse as unauthorized is answered 401 with
    /// `www-authenticate: Bearer`, as RFC 8620 has it, and one refused
    /// otherwise as the refusal calls for.
    ///
    /// Off, as it is by default, the query is only judged and never sent
    /// on: each caller the checks let through is served the Session object
    /// made from the settings above, which is the same for everyone, and
    /// the application is not asked. A server with no check that judges
    /// credentials lets everyone through.
    ///
    /// On, the query is sent to the application, which the checks judge on
    /// the way, and its answer is a JSON object whose `accounts`,
    /// `primaryAccounts` and `username`, those it has, take the place of
    /// the ones above; anything else in it is not used, and the `state`
    /// stays the server's. An application that refuses the query as
    /// unsupported has the caller served the Session object that is the
    /// same for everyone. The application must answer the query, or return
    /// `CodecError::unsupported()` for a query name it does not know: one
    /// that answers a name it does not know with another error has the
    /// Session refused with 400 until it does so, or until this is turned
    /// off. Every such query goes to one partition.
    ///
    /// Either way, a check that refuses the caller as unsupported lets it
    /// see the Session that is the same for everyone.
    pub session_per_caller: bool,
    /// Where the topics of the event source begin: the topic of each
    /// account is this, a slash and the account id
    /// ([`account_topic`](JmapConfig::account_topic)). The event source
    /// subscribes, with the caller's bearer token, to the topic of each
    /// account the caller can see: those above, or, when the application is
    /// asked for each caller's accounts, those it gives the caller. The
    /// application records a fact for each change a client should hear of
    /// under the topic of the account it changed, and publishes its items
    /// (`App::publish`) as StateChange objects, `@type` `StateChange`, with
    /// the new state of each type that changed in that account. The binding
    /// sends each client only the types it asked for, of the accounts it
    /// can see, so that a caller hears of the accounts it can see alone and
    /// a change wakes only the event sources of the callers who see its
    /// account. The gateway's checks judge each subscribe.
    ///
    /// Empty: the binding has no event source, and answers it 501, which
    /// is right for an application that publishes no changes. The Session
    /// object announces `eventSourceUrl` either way, since RFC 8620 makes it
    /// part of the Session.
    pub state_topic: String,
}

impl JmapConfig {
    /// The topic the changes of `account` are published on: the routing key
    /// under which the application records a fact for each change to the
    /// account that a client should hear of, and whose items it publishes
    /// as StateChange objects of that account alone. The event source
    /// subscribes each caller to the topic of each account it can see.
    pub fn account_topic(&self, account: &str) -> String {
        topic_of(&self.state_topic, account)
    }
}

/// The topic the changes of `account` are published on, where the
/// event source's topic is `state_topic`: the two with a slash between.
pub(crate) fn topic_of(state_topic: &str, account: &str) -> String {
    let mut topic = String::with_capacity(state_topic.len() + 1 + account.len());
    topic.push_str(state_topic);
    topic.push('/');
    topic.push_str(account);
    topic
}

impl Default for JmapConfig {
    /// No accounts and no capabilities but the core one, relative URLs, a
    /// state made from the rest, the limits RFC 8620 suggests as minimums
    /// (50 MB uploads, 4 at once; 10 MB requests, 4 at once, 16 calls each;
    /// 500 objects in a get or a set), no collations, no methods out of the
    /// ordinary, nesting up to 64 deep, the Session served to each caller
    /// the gateway's checks let through, without asking the application, and
    /// the topic of each account under `jmap.state`.
    fn default() -> JmapConfig {
        JmapConfig {
            capabilities: BTreeMap::new(),
            accounts: BTreeMap::new(),
            primary_accounts: BTreeMap::new(),
            username: String::new(),
            base_url: String::new(),
            download_url: "/jmap/download/{accountId}/{blobId}/{name}?accept={type}".to_string(),
            upload_url: "/jmap/upload/{accountId}/".to_string(),
            event_source_url:
                "/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}".to_string(),
            state: String::new(),
            max_size_upload: 50_000_000,
            max_concurrent_upload: 4,
            max_size_request: 10_000_000,
            max_concurrent_requests: 4,
            max_calls_in_request: 16,
            max_objects_in_get: 500,
            max_objects_in_set: 500,
            collation_algorithms: Vec::new(),
            methods: BTreeMap::new(),
            max_depth: 64,
            session_per_caller: false,
            state_topic: "jmap.state".to_string(),
        }
    }
}
