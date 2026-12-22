//! The JMAP core envelope (RFC 8620) as a binding over the HTTP request
//! model.
//!
//! [`JmapBinding`] serves the two resources every JMAP server has: the
//! Session resource, which tells a client what the server can do and where,
//! and the API endpoint, to which a client posts a batch of method calls.
//! It also serves the upload and the download of blobs (RFC 8620 section
//! 6) through the blob store of the gateway, and the event source (section
//! 7.3), through which a client hears of changes as they are made. What
//! the methods are and what they mean is up to the application behind the
//! gateway. The binding knows the envelope, and the one method the core
//! specification defines, `Core/echo`.
//!
//! | Request | What it gets |
//! |---|---|
//! | `GET /.well-known/jmap`, `GET /jmap/session` | for a caller the gateway's checks let through, judged as the query [`SESSION_QUERY`], the Session object made from [`JmapConfig`], and with [`JmapConfig::session_per_caller`] from the application's answer to that query; for a caller they refuse, what the refusal calls for, 401 with a challenge for one unknown |
//! | `POST /jmap/api` with a Request object | a Response object: one gateway message per method call, in order, once the checks have judged the caller by its bearer token as the message [`REQUEST_NAME`], at the head; a caller they refuse gets what the refusal calls for, 401 with a challenge for one unknown, before any of the body is read or its length held against a limit |
//! | `POST /jmap/upload/{accountId}/` | the body stored as a blob; 201 with `accountId`, `blobId`, `type` and `size`; the caller is judged at the head as for the API endpoint |
//! | `GET /jmap/download/{accountId}/{blobId}/{name}?accept={type}` | the blob, as an attachment of the type asked for |
//! | `GET /jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}` | an event stream: a `state` event with a StateChange object for each change the application publishes on the topic of an account the caller can see ([`JmapConfig::account_topic`]) to a type the client asked for, and a `ping` event whenever the interval passes with nothing else sent; with an empty topic, 501 |
//!
//! | Of a method call | In the gateway message |
//! |---|---|
//! | the method name | the name |
//! | the string in the `accountId` argument | the routing key |
//! | the arguments | the payload, as JSON text |
//! | a name ending in `/get`, `/query`, `/changes` or `/queryChanges` | a query, and any other name a command, unless [`JmapConfig::methods`] says otherwise |
//! | the bearer token of the HTTP request | the credential |
//! | for a command, the `idempotency-key` header field of the HTTP request and the call's place in the request | the idempotency key |
//!
//! | Reply | Method response |
//! |---|---|
//! | `Accepted` or `Answer` whose body is a JSON object | `[name, body, id]` |
//! | `Rejected` whose body is a JSON object with a string `type` | `["error", body, id]` |
//! | any other `Rejected` | the error `invalidArguments`, with the body as its `description` |
//! | `Refused` as overloaded, stopped, shutting down, rate limited, too early, not leader, unavailable or unknown | the error `serverUnavailable` |
//! | `Refused` as unauthorized or forbidden | the error `forbidden` |
//! | `Refused` as too large | the error `requestTooLarge` for a method ending in `/get` or `/set`, and `serverFail` with the refusal's detail otherwise |
//! | `Refused` as not found or unsupported | the error `unknownMethod` |
//! | `Refused` as a bad message: the application could not decode the arguments | the error `invalidArguments` |
//! | anything else | the error `serverFail` |
//!
//! # How it behaves
//!
//! A request is checked as a whole before any of its calls is made: its
//! size, its content type, that it is I-JSON (UTF-8, well formed, no member
//! name twice in an object, nested no deeper than [`JmapConfig::max_depth`]),
//! that it has the shape of a Request object, that the server has every
//! capability in `using`, and the number of its calls. A request that fails
//! one of these is answered 400 with a problem details body of the type
//! `notJSON`, `notRequest`, `unknownCapability` or `limit`, and none of its
//! calls is made.
//!
//! The calls are then made strictly in order, one at a time: a call is not
//! looked at before the one ahead of it has its response. Just before a call
//! is made, the result references in its arguments are replaced by what they
//! refer to in the responses so far. A call that fails gets an `error`
//! response in its place and the calls after it go on. `Core/echo` is
//! answered at once with its own arguments.
//!
//! No tree of JSON values is built at any point. The arguments of a call
//! reach the application as the very bytes the client sent, unless a result
//! reference had to be replaced among them; the answers of the application
//! go into the response as the bytes it gave, after a check that each is one
//! JSON object.
//!
//! The binding holds nothing per connection and nothing between requests.
//! What one request can take is bounded: its body by `maxSizeRequest`, its
//! calls by `maxCallsInRequest`, and what all its result references together
//! may read and copy out of earlier responses by `maxSizeRequest` once more.
//! While a call waits on the engine, the binding tells the HTTP layer what
//! the request holds so far: each reply kept whole, since the response is a
//! part of it, and the name and id of each call still to be answered. The
//! HTTP layer charges that, with the body, to
//! the connection's share of the server's memory budget. A call the budget
//! has no room for is not made but answered `serverUnavailable`, or
//! `serverFail` where the connection's whole share could never hold
//! what it needs, and the response still says what every other call came
//! to, so a client knows which of its commands were carried out. Where the
//! first call is the one, or the body itself is larger than the share, no
//! call has been made, and the request is answered with the `limit` problem
//! naming `maxSizeRequest` (status 400) or 503 as a whole.
//!
//! # Choices worth knowing
//!
//! * Each request for the Session object is judged by the gateway's
//!   checks as the query [`SESSION_QUERY`], with its bearer token if it has
//!   one. By default the checks alone decide: a caller they let through is
//!   served the Session made from [`JmapConfig`], which holds only the
//!   settings, and the application is not asked. With
//!   [`JmapConfig::session_per_caller`] the query goes on to the
//!   application, which sees the caller's principal and says which
//!   accounts it shows; every such query goes to one partition. The
//!   application must then answer the query, or return
//!   `CodecError::unsupported()` for a query name it does not know, in
//!   which case every caller the checks let through is served the Session
//!   made from [`JmapConfig`]; one that answers a name it does not know
//!   with another error has the Session refused with 400 until it does so,
//!   or until the setting is turned off. A check that refuses a caller as
//!   unsupported lets that caller see the Session made from [`JmapConfig`]
//!   too. Its `state` is the server's either way.
//! * A request that arrives as TLS early data is answered 425 as a whole,
//!   before any of it is read: which of its calls could be repeated safely
//!   is not known until it is.
//! * Every other request to the API endpoint is judged by the gateway's
//!   checks before its body is looked at, as the query [`REQUEST_NAME`]
//!   with the bearer token and nothing else, which is not sent on: a caller
//!   they refuse is answered with the refusal, never with what is wrong with
//!   its body. Each method call is judged again as its own message, so a
//!   check that counts messages counts one more per request.
//! * A client that may send a request again, after a lost connection, gives
//!   it an id in the `idempotency-key` header field. Each command of the
//!   request then gets an idempotency key made from the id and the call's
//!   place in the request, so that the engine carries out a command sent
//!   again only once and answers it as it did the first time. Queries and
//!   `Core/echo` get none. A request without the field gets no keys, as
//!   before. The gateway derives the keys with the deployment's routing
//!   seed, so no client can compute one from an id; with no seed, in a
//!   directory made before seeds, they are a hash of the id that anyone can
//!   compute. A client that knows another's id can still send it, so the id
//!   should be random. Idempotency keys are scoped by routing key and, with
//!   `EngineConfig::idem_scope = true` (the default), by caller tenant and
//!   principal; keys are shared only within the same `(tenant, principal)`
//!   scope (such as unauthenticated callers) or when `idem_scope` is
//!   disabled.
//! * Of the limits in the Session object, the binding enforces
//!   `maxSizeRequest`, `maxCallsInRequest` and `maxSizeUpload`. The others
//!   are announced for the application and the server around it to keep.
//!   When the connection's guaranteed least memory share is bounded, the
//!   Session advertises `maxSizeRequest` no higher than half of that share,
//!   so a request up to the advertised size has room for its body and every
//!   call's name and id together and is not refused for its size.
//! * An upload is held in memory whole until it is stored. A blob id is the
//!   hash of the blob and its length, as the blob store names it. Blobs are
//!   not kept apart by account in the blob store itself; on upload and
//!   download, the gateway check message carries the URL's percent-decoded
//!   account id in `Message::key` and, on download, the canonical blob id
//!   (`<hex>-<len>`) in `Message::payload`. Whether a caller may upload to an
//!   account or download a given blob id from it is for the gateway's checks
//!   to say.
//! * The upload and download URLs of the Session object are served where
//!   the default templates put them. A template that points elsewhere is
//!   for the server there to answer.
//! * The event source subscribes, with the caller's bearer token, to the
//!   topic of each account the caller can see
//!   ([`JmapConfig::account_topic`]), on which the application publishes a
//!   StateChange object for each change to the account: the accounts of
//!   the settings, or those the application gives the caller when it is
//!   asked for each caller's accounts. The gateway's checks judge each
//!   subscribe, or, where there is no account to subscribe to, the query
//!   [`SESSION_QUERY`]; a caller they refuse is answered as the refusal
//!   calls for, 401 with a challenge for one they do not know. The
//!   parameters `types`, `closeafter` and `ping` are required: a request
//!   without one, or with one it cannot read, is answered 400 and asks
//!   nothing. Each change goes out as
//!   it was published when every type was asked for and it names only
//!   accounts the caller can see, and is otherwise written anew with the
//!   types asked for of those accounts alone, or not sent when none of them
//!   changed. What is published that is not a StateChange object is not
//!   sent at all. The id of each event names where the subscription of
//!   each account has got to, and a client that comes back with it in
//!   `last-event-id` is sent the changes after it; an id it cannot read
//!   starts from now. A ping interval is kept between 5 and 300 seconds.
//! * Because the binding reports `maxSizeRequest` as its body limit, an HTTP
//!   layer that honours body limits answers a longer body with 413 before
//!   the binding sees it, except where the body exceeds the connection's
//!   whole memory share, in which case the API endpoint returns the `limit`
//!   problem naming `maxSizeRequest` (status 400). The same `limit` problem
//!   is what a longer body gets that is handed over all the same.
//! * The Session resource, the event source and downloads take no body. A
//!   request to one of them with a body is told so with 413 once the body
//!   shows itself, by its declared length or its first bytes, but only
//!   after the gateway's checks have judged its caller as the query
//!   [`REQUEST_NAME`]: a caller they refuse is answered with the refusal,
//!   and learns nothing of any limit.
//! * An API request without a content type, or with one other than
//!   `application/json`, is `notJSON`. An upload may have any.
//! * A number too large for a double, a byte order mark and a member name
//!   that appears twice in one object each make a request `notJSON`.
//! * `createdIds` comes back as it was sent. The binding does not follow
//!   which ids the calls of a request create.
//! * The binding does not know which method belongs to which capability, so
//!   a method may be called whether or not `using` names its capability.
//! * Every `accountId` that is a string is passed on as the routing key,
//!   whatever it holds. A call without one, other than `Core/echo`, is
//!   answered `invalidArguments` and does not reach the application.
//! * A result reference finds the first response with the call id it names,
//!   as the specification says. If that response is an error, the reference
//!   resolves only if it asked for the name `error`.
//! * A call whose result references would read more than is left of the
//!   request's allowance is answered `invalidResultReference`, as is a call
//!   whose arguments would nest deeper than 124 levels once resolved.
//! * An answer of the application that nests deeper than 124 levels is not
//!   passed on: the call is answered `serverFail`. With the three levels of
//!   the envelope around them, 124 levels make the 127 that the JSON parser
//!   underneath reads, so the binding writes nothing it could not read.
//! * The text of a refusal by the gateway goes to the client as the
//!   `description` of the error.
//! * Each call has one response. The positions that come with the replies of
//!   the application are not passed on.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod binding;
mod config;
mod error;
mod events;
mod json;
mod reference;
mod request;
mod session;

pub use binding::{
    API_PATH, DOWNLOAD_PATH, EVENT_SOURCE_PATH, JmapBinding, REQUEST_NAME, SESSION_PATH,
    SESSION_QUERY, UPLOAD_PATH, WELL_KNOWN_PATH,
};
pub use config::{Account, CORE_CAPABILITY, JmapConfig, JsonObject, MethodKind};
pub use events::{ACCESS_CHANGED, MAX_EVENT_ACCOUNTS};
