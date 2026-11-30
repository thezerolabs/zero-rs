//! The JMAP core envelope (RFC 8620) as a binding over the HTTP request
//! model.
//!
//! [`JmapBinding`] serves the two resources every JMAP server has: the
//! Session resource, which tells a client what the server can do and where,
//! and the API endpoint, to which a client posts a batch of method calls.
//! What the methods are and what they mean is up to the application behind
//! the gateway. The binding knows the envelope, and the one method the core
//! specification defines, `Core/echo`.
//!
//! | Request | What it gets |
//! |---|---|
//! | `GET /.well-known/jmap`, `GET /jmap/session` | the Session object, made from [`JmapConfig`] |
//! | `POST /jmap/api` with a Request object | a Response object: one gateway message per method call, in order |
//!
//! | Of a method call | In the gateway message |
//! |---|---|
//! | the method name | the name |
//! | the string in the `accountId` argument | the routing key |
//! | the arguments | the payload, as JSON text |
//! | a name ending in `/get`, `/query`, `/changes` or `/queryChanges` | a query, and any other name a command, unless [`JmapConfig::methods`] says otherwise |
//! | the bearer token of the HTTP request | the credential |
//!
//! | Reply | Method response |
//! |---|---|
//! | `Accepted` or `Answer` whose body is a JSON object | `[name, body, id]` |
//! | `Rejected` whose body is a JSON object with a string `type` | `["error", body, id]` |
//! | any other `Rejected` | the error `invalidArguments`, with the body as its `description` |
//! | `Refused` as overloaded, stopped, shutting down, rate limited or too early | the error `serverUnavailable` |
//! | `Refused` as unauthorized or forbidden | the error `forbidden` |
//! | `Refused` as too large | the error `requestTooLarge` |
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
//!
//! # Choices worth knowing
//!
//! * The Session object is the same for everyone and is served without a
//!   credential. Only what [`JmapConfig`] holds is in it.
//! * Of the limits in the Session object, the binding enforces
//!   `maxSizeRequest` and `maxCallsInRequest`. The others are announced for
//!   the application and the server around it to keep.
//! * The download, upload and event source URLs are announced only. This
//!   crate serves none of them.
//! * Because the binding reports `maxSizeRequest` as its body limit, an HTTP
//!   layer that honours body limits answers a longer body with 413 before
//!   the binding sees it. The `limit` problem is what a longer body gets
//!   that is handed over all the same.
//! * A content type other than `application/json` is `notJSON`. A request
//!   without a content type is read as JSON.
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
mod json;
mod reference;
mod request;
mod session;

pub use binding::{API_PATH, JmapBinding, SESSION_PATH, WELL_KNOWN_PATH};
pub use config::{Account, CORE_CAPABILITY, JmapConfig, JsonObject, MethodKind};
