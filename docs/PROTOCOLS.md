# Protocols

Each protocol zero-rs speaks is a subset chosen on purpose (`D63`, `D64`,
`D65`, `D125`, `D126`, `D127`): what maps onto a gateway message is served,
and what would need semantics the engine does not have is left out. This
page has one section for each protocol. Each says what is supported, what
is refused and how the client is told, what is left out and why, and what a
client must do to be safe: what it may send again, and how it learns what
it missed.

The protocol conformance scripts are not in the repository yet. Until they
are, each supported line names the tests that check it. The crate
documentation of each binding has the full rules.

## MQTT 3.1.1

A transport for commands and signals in MQTT framing, with subscriptions
that follow a routing key. It is not a general broker.

### Supported

| What | How | Checked by |
|---|---|---|
| Topic layout | PUBLISH to `c/<name>/<key>` is a command, to `c/<name>/<key>/<idem>` a command with an idempotency key, to `s/<name>/<key>` a signal. SUBSCRIBE to `t/<key>` follows the routing key. | `protocols/mqtt/tests/carrier.rs` |
| QoS 0 and QoS 1 publishes | A QoS 1 PUBLISH gets its PUBACK once the gateway has handled it: accepted, or rejected by the application (3.1.1 cannot say rejected). A repeat of a publish still in flight is answered by the one PUBACK. | `carrier.rs`, `sessions.rs` |
| QoS 0 and QoS 1 pushes | A subscription asked for at QoS 0 is pushed at QoS 0; one asked for at 1 or 2 is granted 1 and pushed at QoS 1, each push waiting for its PUBACK. Subscribing again to a filter changes its QoS. | `sessions.rs`, `carrier.rs` |
| Sessions (CleanSession 0) | The client's subscriptions are kept under its caller and its client identifier, each with the position up to which the client has had everything: that of the last record whose pushes it acknowledged, once a push from a later record shows the record was whole. The caller is the password itself, not an identity the gateway's checks establish: two passwords are two callers, and every client without a password is the same caller; the table holds a keyed digest of the password, never the password. A session is kept, ended or taken over only for a client whose CONNECT the checks have judged and accepted. CONNACK says truthfully whether a session was present. On reconnect each subscription is made again without a SUBSCRIBE, and a QoS 1 one is sent what the log holds after that position. A kept session counts against the server's memory budget from the moment it is kept, and against the bounds of `SessionLimits`: 65,536 sessions and 64 MiB in all, and 1,024 sessions and 4 MiB for one caller. One no connection has held for `max_idle`, a day, is ended at the next CONNECT that names a session, and is charged until then. | `sessions.rs` |
| Takeover | A CONNECT with the client identifier of an open connection, from the same caller, takes the session over once the checks accept it. The older connection is closed at its next turn: when its client next sends something, when the gateway next answers or pushes to it, or at its deadline for silence, one and a half keep-alives after it last heard from its client, or `idle_timeout` (65,535 × 1.5 s) if the client asked for no keep-alive. Until then nothing more is read from it and nothing is pushed to it; what it had queued and not sent is dropped, though bytes it had already written may still reach its client, and it can no longer change the session. A publish it had already handed to the gateway is still carried out, but not acknowledged: the client sends it again on the new connection. | `sessions.rs` |
| Keep-alive, PINGREQ, DISCONNECT | Silence for one and a half keep-alives closes the connection. | `carrier.rs`, `pace.rs` |
| Credential | The password is the credential of every message, judged by the gateway's checks; with `require_credential` it is judged at CONNECT too. A CONNECT that would keep, end or take over a session is judged even without it, as the query `zr.mqtt.connect`, so checks that refuse names they do not know turn every kept session away, with CONNACK return code 5 (4 if they refuse it as a bad message). | `connect.rs`, `sessions.rs` |

### Refused, and how the client is told

| What | Answer |
|---|---|
| Another protocol level | CONNACK return code 1 |
| With CleanSession 0, an empty client identifier, or one longer than `max_client_id` (128 bytes; the specification has servers take 1 to 23) | CONNACK return code 2 |
| A will | CONNACK return code 5 |
| A new session asked for when the table, the caller's share of it or the memory budget has no room for it | CONNACK return code 3; no other session is ended to make room |
| A session whose subscriptions cannot be made again for now | CONNACK return code 3; the session is kept |
| A credential the checks refuse, at a CONNECT that would keep, end or take over a session, or at any CONNECT with `require_credential` | CONNACK return code 4, 5 or 3, as the refusal is bad, lasting or passing; nothing is kept and no session is ended |
| A wildcard or any filter other than `t/<key>`; a subscription the gateway refuses; one the session has no room for | SUBACK failure code 0x80 |
| A QoS 2 PUBLISH, PUBREC, PUBREL or PUBCOMP; a PUBLISH to a topic outside the layout | the connection is closed |
| A publish refused for good (unauthorized, forbidden, too large, bad message, unsupported, not found) | the connection is closed, at QoS 0 as well |
| A QoS 1 publish refused for now (overloaded, rate limited, stopping) | no PUBACK; nothing more is read, the publishes before it are answered, and the connection ends cleanly |
| A QoS 0 publish refused for now | lost, as QoS 0 allows; the connection goes on |
| More than `max_unacknowledged` pushes (4,096) held for their PUBACK | the connection is closed |
| A subscription the gateway drops because the client fell behind | the connection is closed; a kept session resumes where it got to |
| A session the log can no longer catch up: a QoS 1 subscription made again that lags before anything is pushed for it | the connection is closed and the session ended: the next CONNACK says session present = 0 |
| A session with a subscription the gateway refuses for good when it is made again | CONNACK return code 3, or the connection is closed; the session is ended, as above |

### Left out, and why

- **Wildcards.** The engine routes by key; a filter over many keys would be
  a subscription to every partition.
- **QoS 2.** Exactly-once is what an idempotency key in the topic gives, at
  QoS 1, without the four-packet exchange and its state. A subscription that
  asks for QoS 2 is granted 1, which 3.1.1 allows.
- **Retained messages.** A PUBLISH here is a command or a signal for the
  application, not a message kept on a topic. The retain flag is ignored,
  since 3.1.1 has no way to refuse it, and pushes never set it. A subscriber
  that wants what it missed keeps its session.
- **Wills.** A will is a publish made for a client after it has gone; at
  QoS 1 it would have to be sent again with no connection left to do it.
- **Durable sessions.** Sessions are held in memory, per server: a server
  that restarts, or another node, has none, and says session present = 0.
- **Sessions kept for ever.** A session no connection has held for
  `max_idle` (a day) is ended at the next CONNECT that names a session;
  3.1.1 leaves this to the server.
- **Signals in a session.** Signals are not in the log, so a session does
  not catch up on them.
- **Original packet identifiers on resume.** Pushes sent again after a
  reconnect are new PUBLISH packets, with new identifiers and DUP = 0.

### What a client must do to be safe

- Connect with CleanSession 0 and a client identifier to have publishes and
  pushes survive a lost connection. With CleanSession 1 the specification
  has the client drop what it had not had acknowledged.
- Connect again with the same password: a session belongs to the caller
  and the client identifier together, and the caller is the password
  itself, not an identity the checks establish. A client that comes back
  with another password finds none, so a client whose password is a token
  that rotates finds no session after the rotation.
- Where clients connect without a password, every client is the same
  caller. Sessions are then told apart by client identifier alone, as the
  specification has it: a client that names another's identifier takes
  that session over, or ends it with CleanSession 1. The caller's share
  bounds all such clients together, so a flood of kept sessions makes
  later ones wait, answered CONNACK return code 3, until those sessions
  have been idle for `max_idle`; it ends none. Such a client picks an
  identifier no other client uses.
- Expect, on a server whose checks accept any password, that each password
  is a caller with a share of its own, so only the table's totals bound a
  flood of kept sessions: a full table answers a new kept session CONNACK
  return code 3 until old ones have been idle for `max_idle`.
- Send again, when it reconnects, every QoS 1 PUBLISH that has no PUBACK.
  The server closes the connection after a publish it could not take for
  now, so that this happens.
- Put an idempotency key in the topic (`c/<name>/<key>/<idem>`) of every
  command that must not be applied twice: a publish sent again is then
  taken once.
- Subscribe at QoS 1 to learn what it missed, and acknowledge each push
  once it has handled it. A session resumes after the last record whose
  pushes were all acknowledged in order, and a record counts only once a
  push from a later one was sent: the items of one record share its
  position, and more of them may have been on their way.
- Expect to see items again after a reconnect, those of the last record
  at least, and handle them the same.
- When CONNACK says session present = 0, subscribe again: anything the
  session held is gone, and what was published meanwhile is not sent.

## SMTP

A receiving server (RFC 5321). Each message is stored as a blob and handed
to the application as one command, `smtp.message`. It does not relay,
deliver or queue anything itself.

### Supported

| What | How | Checked by |
|---|---|---|
| Commands | HELO, EHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY (252) | `protocols/smtp/tests/carrier.rs`, `session.rs` |
| Extensions | SIZE, 8BITMIME, PIPELINING, ENHANCEDSTATUSCODES, STARTTLS where the connection can turn into TLS, AUTH where it is encrypted | `carrier.rs`, `starttls.rs`, `auth.rs` |
| AUTH | PLAIN, OAUTHBEARER and XOAUTH2; the password or bearer token is the session's credential, judged by the gateway's checks | `auth.rs` |
| Recipients judged one by one | Each RCPT is judged by the gateway's checks as a query, `smtp.envelope`, before any content is taken | `envelope.rs` |
| The reply to a message | `250` with the log position once the application accepted it; `550 5.7.1` with its text if it rejected it | `carrier.rs` |
| A message sent again | Its idempotency key comes from the content and the envelope, so the same message sent again after a lost reply is applied once | `carrier.rs` |

### Refused, and how the client is told

| What | Answer |
|---|---|
| A message larger than `max_message_size` (declared or found) | `552 5.3.4`; one far past it is cut off with 552 and the connection closed |
| Mail data with a CR or an LF that is not part of a CRLF | `554 5.6.0` at the end of the data; nothing is stored; the session goes on |
| A line of mail data longer than `max_data_line` (998 bytes) | `554 5.6.0` at the end of the data, as above |
| A recipient the checks refuse | `550 5.1.1` (not found), `530 5.7.0` (no credential), `550 5.7.1`, or a 4yz for a passing refusal |
| A refusal that may pass (overloaded, stopping, rate limited) | `452 4.3.1` or `451 4.3.2` |
| A refusal that will not pass | `554 5.7.1` |
| Too many recipients | `452`; the ones before stay |
| A command not offered, unknown, malformed or out of order | 502, 500, 501 or 503 |
| Too many errors, too slow, a session too long, a shutdown | `421`, and the connection is closed |

### Left out, and why

- **Relaying and delivery.** What becomes of a message is the
  application's.
- **A `Received:` line.** The content is stored as it was sent, so that the
  same message always has the same blob and idempotency key; the carrier
  never reads the clock, so it has no date to write. The application has
  the envelope and the time, and can add the line when it relays.
- **Lenient line endings.** Only CRLF ends a line. Turning a bare LF into
  CRLF would change the bytes, and with them the blob and its key.
- **Recipient lookup by the carrier.** Every well-formed recipient is
  taken unless a check refuses it.
- **EXPN, HELP, and the obsolete SEND, SOML, SAML and TURN.** Answered 502.

### What a client must do to be safe

- Send a message again after a 4yz reply, or when the connection was lost
  before the reply to its data: the idempotency key makes the second one
  count once.
- Not send again after a 5yz reply: it would be refused again.
- End every line with CRLF, and keep lines to 998 bytes.
- Use STARTTLS before AUTH: AUTH is offered only on an encrypted
  connection.

## JMAP

The core envelope of RFC 8620 as an HTTP binding: the Session resource, the
API endpoint, and blob upload and download. What the methods mean is the
application's.

### Supported

| What | How | Checked by |
|---|---|---|
| The Session resource | `GET /.well-known/jmap` and `/jmap/session`. Each request for it is judged by the gateway's checks, with its bearer token if it has one, and the application is then asked for the caller's accounts (the query `jmap.session`). Where the application does not describe its callers (it answers the query as unsupported), every caller the checks let through gets the Session made from the settings. The application must answer the query, or return `CodecError::unsupported()` for a name it does not know: one that answers an unknown name with another error has the Session refused with 400 until it does so or the setting is turned off. A check that refuses a caller as unsupported lets that caller see that shared Session too, which holds only the settings. Every Session fetch goes to one partition. A server whose checks judge no credential lets every request through, and the application's answer decides. With `session_per_caller` off, the Session made from the settings is served to anyone without asking: for a server with no authentication | `protocols/jmap/tests/binding.rs`, `caller.rs` |
| The API endpoint | `POST /jmap/api`. A request is checked as a whole before any call is made; calls are made in order, with result references | `binding.rs`, `robustness.rs` |
| Core/echo | Answered by the binding | `binding.rs` |
| Upload and download | `POST /jmap/upload/{accountId}/` and `GET /jmap/download/{accountId}/{blobId}/{name}`, through the gateway's blob store. An upload may have any content type, which becomes the blob's type | `blobs.rs` |
| A request sent again | With an `Idempotency-Key` header field, each command gets a key from the id and its place in the request, and is carried out once | `repeat.rs` |

### Refused, and how the client is told

| What | Answer |
|---|---|
| A request to the API that does not say it is JSON: no content type, or one other than `application/json` (parameters such as a charset are allowed, and case does not matter) | 400 with a problem of the type `notJSON`; no call is made |
| A request that is not I-JSON, not a Request, with an unknown capability, or with more than `maxCallsInRequest` calls | 400 with a problem of the type `notJSON`, `notRequest`, `unknownCapability` or `limit`; no call is made |
| A body over `maxSizeRequest` or `maxSizeUpload` | 413 from the HTTP layer, before the binding sees it |
| A request in TLS early data | 425 as a whole; no call is made |
| The Session for a caller the checks refuse as unauthorized, such as one with no token where the checks need one | 401 with `www-authenticate: Bearer`; other refusals get their own status (403, 429, 503, …) |
| The Session where the application answers `jmap.session` with an error other than unsupported, such as a plain codec error for a name it does not know | 400; with `session_per_caller` off the application is not asked |
| A call the gateway refuses | an `error` response in its place: `serverUnavailable`, `forbidden`, `requestTooLarge`, `unknownMethod`, `invalidArguments` or `serverFail`; the calls after it go on |
| The event source | 501 |

### Left out, and why

- **The event source.** The HTTP layer's event streams are not JMAP's
  `state` events, so a client is told plainly there are none rather than
  given a stream it cannot read.
- **Blobs kept apart by account.** The blob store is per tenant and
  content-addressed; the gateway judges each store and load by the
  credential.
- **Following created ids.** `createdIds` comes back as it was sent.
- **Keys kept apart by caller.** A command's key is made from the request's
  id and the call's place, not from who sent it: when two callers on the
  same accounts send the same id, the later one is given the earlier one's
  answers, and its commands are taken as repeats and not carried out. Until
  callers are told apart by the principal the checks establish, the id must
  be random.

### What a client must do to be safe

- Give each API request that it may send again a random id in the
  `Idempotency-Key` header field, and send the same request with the same
  id after a lost connection. A request without it may be carried out
  twice.
- Send a request answered 425 again after the handshake.
- Send API requests with `content-type: application/json`.
- Find what changed with the `/changes` methods: there is no event source.
- Fetch the Session again when `sessionState` in a response differs from
  the one it holds.
