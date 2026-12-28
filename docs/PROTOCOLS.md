# Protocols

Each protocol zero-rs speaks is a subset chosen on purpose (`D63`, `D64`
as changed by `D186`, `D191` and `D193`, `D65`, `D125`, `D126`, `D127`;
for the HTTP pages also `D103`, `D120` and `D140`): what maps onto a
gateway message is served, and what would need
semantics the engine does not have is left out. This page has one section
for each of HTTP/1.1, HTTP/2, HTTP/3, the web binding (the plain requests,
the WebSocket and server-sent events, over all three versions of HTTP), MQTT
3.1.1, SMTP and JMAP, in that order. Each says what is supported, what is
refused and how the client is told, what is left out and why, and what a
client must do to be safe: what it may send again, and how it learns what
it missed.

Where a protocol carries no idempotency key of its own, its binding hands
the gateway what one is derived from: an HTTP `idempotency-key` value or an
MQTT topic level that is not exactly 32 hex digits, an SMTP message's
content and envelope, or a JMAP request's id and the place of a call in it.
Exactly 32 hex digits, in either case, are a key as they are, most
significant digit first, as a native client sends one. The gateway derives
the key with SipHash-2-4 with 128 bits of output, keyed with the derivation
key of the deployment's routing seed, over the protocol's number (1 HTTP,
2 MQTT, 3 SMTP, 4 JMAP) followed by those bytes. No client can compute a
derived key, so none can send one as a key of its own, and one value sent
over two protocols gives two keys. A directory made before seeds keeps
deriving keys as 0.2.0 did, with a hash that anyone can compute, the same
for HTTP, MQTT and SMTP. No reply in any protocol carries a key.

Each supported line names the tests that check it. Where a conformance
script checks the same case with a tool from outside the project, the line
names the script too, and the Supported heading of a protocol says what its
script runs and what its last result is. The scripts are in
`scripts/conformance/` (`http1.sh`, `http2.sh`, `http3.sh`, `websocket.sh`,
`mqtt.sh`, `smtp.sh` and `jmap.sh`). `scripts/conformance/run.sh` builds the
sample server, starts it on free loopback ports and runs them, all or those
named, and the nightly step `conformance` of `scripts/nightly.sh` runs it. A
script whose tool is not installed prints a `skipped` line and does not fail
the run (unless `CONFORMANCE_REQUIRE` names it). The last result of each
protocol is kept in `scripts/conformance/results/<protocol>.txt`, with its
date and commit. In addition, the gate step `interop` runs `scripts/interop.sh`
against one live `zr-ledger` across all 10 protocol surfaces (`tls`, `http1`,
`http2`, `http3`, `websocket`, `sse`, `mqtt`, `jmap`, `smtp` and `native`)
with third-party clients and never skips missing tools. The crate
documentation of each binding has the full rules.

## HTTP/1.1

The carrier is `protocols/h1` (`H1Carrier`). It serves HTTP/1.1 and answers
HTTP/1.0, over TCP and TLS (ALPN `http/1.1`). Its requests go to the web
binding (see "The web binding").

### Supported

HTTP/1.1 has `scripts/conformance/http1.sh` (using `curl --http1.1` and
Python `http.client`/raw sockets for keep-alive reuse, pipelining, HTTP/1.0
framing, chunked extensions and trailers, `Expect: 100-continue`, bare LF
rules, RFC 9112 framing refusals, `CONNECT` 501, bad version 505, idempotency,
`zr-position`/`after=`, blobs and SSE with `Last-Event-ID`). The gate's
`interop` step (`scripts/interop.sh http1`) also exercises cleartext and HTTPS
HTTP/1.1 with `curl` and Python `http.client`. The WebSocket upgrade over
HTTP/1.1 is also run by the script of the web binding. The last recorded
result is in `scripts/conformance/results/http1.txt`.

| What | Checked by |
|---|---|
| Persistent connections, one exchange at a time in order; pipelined requests wait and are answered in order. | `protocols/h1/tests/carrier.rs` |
| Request bodies framed by `Content-Length` or by the chunked coding, with chunk extensions and trailers (checked, then dropped). | `protocols/h1/tests/carrier.rs` |
| `Expect: 100-continue`: `100 Continue` before the body is read, unless the body is already refused (413). | `protocols/h1/tests/carrier.rs` (`expect_100_continue_is_answered_before_the_body_is_read`) |
| Streamed responses, chunked; to HTTP/1.0, ended by the close. | `protocols/h1/tests/carrier.rs` |
| The WebSocket upgrade of RFC 6455 (version 13), handed to the web binding as a tunnel. | `protocols/web/tests/websocket.rs`, `protocols/web/tests/end_to_end.rs`; the script of the web binding runs it |
| HTTP/2 on the same cleartext listener, chosen by the first four bytes (`PRI `), and over TLS by ALPN (D103). | `crates/server/tests/h2.rs` |
| The check of an authority and of `content-length` that HTTP/2 and HTTP/3 use too; field names and values are held by the parser to the same rules. The 54 cases of the shared table (authorities, field names and values, `content-length`) are refused or taken by HTTP/1.1 as by HTTP/2 and HTTP/3; outside the table the versions differ where their RFCs do. Differential fuzzing (`fuzz_h1_diff`, `fuzz_hcodec_diff`) holds zero open discrepancies (`OPEN = &[]`, `OPEN_SPLIT = &[]`; `D898`). | `protocols/h1/tests/conformance.rs`, `fuzz/src/targets/h1_diff.rs` |
| A bare LF ends a line of the request head as CRLF does (RFC 9112 section 2.2 lets a server take it); the size line of a chunk must end in CRLF. | `protocols/h1/src/parse.rs` (`bare_line_feeds_end_lines_too`), `protocols/h1/tests/carrier.rs` |
| A minimum rate both ways (1 KiB a second by default) for slow requests and slow readers. | `protocols/h1/tests/pace.rs` |

### Refused, and how the client is told

Every refusal is a response, after which the connection is closed.

- Framing that could be read two ways (RFC 9112 section 6.3):
  `Content-Length` with `Transfer-Encoding`, `Content-Length` values that
  differ or are not one number, a `Transfer-Encoding` that does not end in
  `chunked`, `Transfer-Encoding` in an HTTP/1.0 request: 400.
- A request with no `Host`, two, or one that holds what a URI does not allow
  in an authority (RFC 3986 section 3.2), or a comma: 400. Field names that
  are not tokens and field values with control characters: 400.
- A head over 16 KiB or 64 fields: 431. A target too long: 414. A body over
  the handler's limit (1 MiB by default): 413. A request slower than the
  minimum rate: 408. A body that finds the server's memory budget full: 503.
- `CONNECT`: 501. A version other than 1.0 and 1.1: 505.
- A client that does not read what is sent to it at the minimum rate, or
  lets more than 1 MiB of a streamed response wait: the connection is
  closed.

### Left out, and why

- `CONNECT` tunnels: this is an origin server, and the only tunnel it opens
  is the WebSocket.
- `Upgrade: h2c` is not acted on: RFC 9113 section 3.1 deprecates it, and
  prior knowledge does the same in fewer round trips.
- Interim responses other than `100 Continue`: the handler interface has no
  call for them.
- Lingering after an error response to read what the client still sends (RFC
  9112 section 9.6): that is for the owner of the socket.
- Request trailers are not given to the application, which has no use for
  them.

### What a client must do to be safe

- A request whose response did not arrive, because the connection closed,
  has an unknown outcome. Queries, subscriptions and blob loads can be sent
  again as they are. A command can be sent again only with the same
  `idempotency-key` (see "The web binding").
- Pipelined requests behind one that closed the connection were not read:
  send them again.
- A 503 with `retry-after` means wait that long before sending again. Some
  503s (`stopped`, `notleader`) leave a command's outcome unknown: send a
  command again only with the same `idempotency-key`.

## HTTP/2

The carrier is `protocols/h2` (`H2Carrier`), for RFC 9113. Header
compression (HPACK, RFC 7541) is `zero_rs_h2::hpack`.

### Supported

The script is `scripts/conformance/http2.sh`. It runs h2spec twice against
the sample server: over TLS on the HTTPS listener, and over cleartext by
prior knowledge on the plain HTTP listener. The one case it expects to fail
over cleartext, 3.5/2 (see `D140`), counts as neither passed nor failed. The
last result is in `scripts/conformance/results/http2.txt`. The gate's
`interop` step (`scripts/interop.sh http2`) also runs `curl --http2`
(including a 24 KiB `memo` crossing the 16 KiB frame boundary and `--parallel`),
`curl --http2-prior-knowledge`, and Node `node:http2` 8-stream concurrent
multiplexing over TLS and `h2c`.

| What | Checked by |
|---|---|
| HTTP/2 over TLS (ALPN `h2`) and over cleartext by prior knowledge. Because `/healthz` refuses bodies with 413 at head, `scripts/conformance/http2.sh` seeds `key=h2spec` and runs h2spec against `-P '/q/balance?key=h2spec'` on the plain binding over TLS (all 146 cases, including `6.9.2/2`) and over cleartext (`http2/3.5` expected), with results recorded in `scripts/conformance/results/http2.txt`. | `protocols/h2/tests/carrier/framing.rs`, `states.rs`, `settings.rs`, `wire.rs`; `scripts/conformance/http2.sh` |
| Every frame type, checked as section 6 asks; errors answered as section 5.4 asks. Frames of unknown types are ignored. | `protocols/h2/tests/carrier/framing.rs`, `robustness.rs` |
| Up to 128 streams at once (`max_concurrent_streams`), flow control both ways, a 1 MiB stream window and a 4 MiB connection window. | `protocols/h2/tests/carrier/flow.rs`, `session.rs` |
| HPACK decoding with the dynamic table; responses encoded with the static table and Huffman coding only. Differential header-codec fuzzing (`fuzz_hcodec_diff`) holds zero open discrepancies (`D898`). | `protocols/h2/tests/carrier/compression.rs`, `vectors.rs`, `fuzz/src/targets/hcodec_diff.rs` |
| The checks of a request of section 8, shared with HTTP/3 (HTTP/1.1 shares the check of an authority and of `content-length`). The 54 cases of the shared table (authorities, field names and values, `content-length`) are refused or taken by HTTP/2 as by HTTP/1.1 and HTTP/3; outside the table the versions differ where their RFCs do. | `protocols/h2/tests/carrier/validation.rs`, `conformance.rs` |
| Extended `CONNECT` (RFC 8441), for the WebSocket. | `protocols/h2/tests/carrier/tunnel.rs`, `crates/server/tests/ws_extended_connect.rs` |
| `Expect: 100-continue`. | `protocols/h2/tests/carrier/validation.rs` (`a_client_that_waits_for_100_continue_gets_it`) |
| Streamed responses. | `protocols/h2/tests/carrier/streaming.rs` |
| An orderly shutdown in two steps (section 6.8): a GOAWAY naming the highest stream id there can be, a PING, then a GOAWAY naming the last stream taken on, once the PING is answered, when the client sends a GOAWAY of its own, or after 10 s. Requests that cross the first GOAWAY are served. With nothing open, one GOAWAY. | `protocols/h2/tests/carrier/drain.rs`, `shutdown.rs` |
| A minimum rate for request bodies and for output (1,024 bytes a second by default). | `protocols/h2/tests/carrier/pace.rs` |

### Refused, and how the client is told

- A frame that breaks the protocol: GOAWAY with the code section 5.4 gives
  (PROTOCOL_ERROR, FRAME_SIZE_ERROR, FLOW_CONTROL_ERROR, COMPRESSION_ERROR,
  STREAM_CLOSED), and the connection ends. A frame larger than 16,384 bytes
  is FRAME_SIZE_ERROR, whatever the client allowed.
- A malformed request (a missing or repeated pseudo-header field, an
  uppercase name, a connection-specific field, `te` other than `trailers`, a
  value with a blank at either end or a control character, an authority a
  URI does not allow, a `host` that differs from `:authority`, a wrong
  `content-length`): RST_STREAM with PROTOCOL_ERROR. The application never
  sees it.
- A stream beyond the 128 allowed: RST_STREAM with REFUSED_STREAM.
- A header list over 64 KiB: 431. A body over the handler's limit: 413. A
  request that stops arriving: 408. A body that finds the memory budget
  full: 503; output that does not fit: RST_STREAM with CANCEL.
- `CONNECT` without `:protocol`: 501.
- Clients that waste the server's work, with GOAWAY and ENHANCE_YOUR_CALM:
  more than 1,000 stream resets in 30 s that the client brings on, SETTINGS
  floods, header blocks that grow too large or too slow across CONTINUATION
  frames, 16 empty frames in a row, PING or SETTINGS sent faster than their
  acknowledgements are read.

### Left out, and why

- Server push: disabled in the SETTINGS the server sends. Clients have
  dropped it, and nothing here has anything to push before it is asked.
- Priorities, both the PRIORITY frames of RFC 7540 and RFC 9218's: read and
  not acted on. They are hints a server may ignore; streams take turns, one
  frame each. The clients of this server send small requests and hold long
  streams, and do not load pages of many resources whose order matters.
- A dynamic table for responses: what a response says cannot then be
  recovered by probing the compression.
- Frames larger than 16,384 bytes: they would only let one stream hold the
  connection longer.
- `Upgrade: h2c`: deprecated by RFC 9113.

### What a client must do to be safe

- A stream reset with REFUSED_STREAM, or opened above the last stream id
  that a GOAWAY names, was not processed (section 8.7): send it again, on
  another connection after a GOAWAY.
- Answer PING promptly. During a shutdown the server waits for that answer,
  or 10 s, before it stops taking new streams.
- Any other reset, or a connection that ends while a request is open, leaves
  the outcome unknown: send a command again only with the same
  `idempotency-key`.

## HTTP/3

The carrier is `protocols/h3` (`H3Carrier`), for RFC 9114 over QUIC, with
QPACK (RFC 9204) in `zero_rs_h3::qpack`.

### Supported

The script is `scripts/conformance/http3.sh`. With each client from outside
the project that it finds (curl built with HTTP/3, `quiche-client` parsed by
`scripts/conformance/quiche_dump.py`, and `aioquic` driving `H3Connection`
directly), it runs a widened HTTP/3 matrix against the sample server:
`GET /healthz`, empty-body `POST /c/touch`, sequential deposits, an 8 KiB
`POST /c/memo`, `GET /q/balance`, `404`/`400`/`405`/`422`,
`GET /.well-known/jmap`, custom headers (`zr-key`, `Idempotency-Key`,
`zr-position` + `after=`), `HEAD /q/balance`, `POST /jmap/api` (`Core/echo`),
and concurrent multi-URL streams in one QUIC connection. With one client it
says so in its line (the aim is two). The gate's `interop` step
(`scripts/interop.sh http3`) runs every available HTTP/3 stack and fails if
none is found. The last recorded result is in
`scripts/conformance/results/http3.txt`.

| What | Checked by |
|---|---|
| Requests on the client's bidirectional streams; its control stream and its two QPACK streams; SETTINGS, GOAWAY and MAX_PUSH_ID on the control stream; frames and streams of unknown types skipped or refused politely, as section 9 asks. | `protocols/h3/tests/exchange.rs`, `errors.rs`; `scripts/conformance/http3.sh` (requests, from clients from outside the project) |
| QPACK with no dynamic table in either direction (capacity zero, no blocked streams). | `protocols/h3/tests/exchange.rs`, `errors.rs` |
| The checks of a request of section 4, shared with HTTP/2 (HTTP/1.1 shares the check of an authority and of `content-length`). The 54 cases of the shared table (authorities, field names and values, `content-length`) are refused or taken by HTTP/3 as by HTTP/1.1 and HTTP/2; outside the table the versions differ where their RFCs do. | `protocols/h3/tests/errors.rs`, `conformance.rs` |
| Extended `CONNECT` (RFC 9220), for the WebSocket. | `protocols/h3/tests/tunnel.rs`, `crates/server/tests/ws_extended_connect.rs` |
| `expect: 100-continue`: `100 Continue` once the head is taken and none of the body has come, unless the body is already refused (413) or the request is a `CONNECT`. | `protocols/h3/tests/interim.rs` |
| Early data (0-RTT), with each request marked early; the web binding takes only what is safe to repeat. | `protocols/h3/tests/exchange.rs`, `protocols/web/tests/handler.rs`, `end_to_end.rs` |
| Up to 128 request streams at once, all of which may hold a request that is still arriving. | `protocols/h3/tests/limits.rs` |
| A minimum rate for requests and for output (1,024 bytes a second by default). | `protocols/h3/tests/pace.rs` |
| An orderly shutdown: GOAWAY names the first stream that will not be served, open exchanges are carried through, and the connection closes with H3_NO_ERROR. | `protocols/h3/tests/limits.rs` |

### Refused, and how the client is told

- A connection error closes the connection with the code of RFC 9114 section
  8.1 or RFC 9204 section 6: frames out of order or on the wrong stream
  (H3_FRAME_UNEXPECTED), a stream that ends inside a frame (H3_FRAME_ERROR),
  a push stream from the client (H3_STREAM_CREATION_ERROR), a second control
  stream (H3_STREAM_CREATION_ERROR) or one that closes
  (H3_CLOSED_CRITICAL_STREAM), a field section that refers to a dynamic
  table or cannot be decoded (QPACK_DECOMPRESSION_FAILED).
- A one-way stream of an unknown type: STOP_SENDING with
  H3_STREAM_CREATION_ERROR; the connection goes on.
- A malformed request, by the same rules as HTTP/2, a `host` that differs
  from `:authority` among them (both versions refuse it), with one
  difference: blanks at the ends of a field value are dropped, as RFC 9110
  section 5.5 lets a recipient do, where HTTP/2 refuses them (RFC 9113
  section 8.2.1). The stream is reset with H3_MESSAGE_ERROR.
- A field section over 64 KiB: 431. A body over the handler's limit: 413. A
  request slower than the minimum rate: 408. Each is followed by
  STOP_SENDING with H3_NO_ERROR.
- A stream beyond the limits, or opened after a GOAWAY at or above the id it
  names: reset with H3_REQUEST_REJECTED.
- Output the client does not take in time, or more than 1 MiB of a streamed
  body waiting: the stream is reset with H3_REQUEST_CANCELLED.
- More than 1,000 streams in 30 s that the client brings to an early end:
  the connection closes with H3_EXCESSIVE_LOAD. Streams it resets or asks to
  stop count, and so do streams reset for its mistakes or for output it does
  not take, and streams refused because the carrier's own limits
  (`max_request_streams`, `max_partial_requests`) are reached. The last is
  fair only while those limits equal the limit on streams that QUIC tells
  the client (128 for all three by default): nothing tells an HTTP/3 client
  of the carrier's own, so with them set lower a client that keeps to every
  limit it was told of can be counted.

### Left out, and why

- Server push: nothing here has anything to push before it is asked.
  MAX_PUSH_ID is noted; CANCEL_PUSH is an error, since nothing is ever
  pushed.
- A QPACK dynamic table: allowed by RFC 9204 at capacity zero, and it
  removes a store of state per connection that a client could fill or probe.
- Priorities (RFC 9218): PRIORITY_UPDATE frames are skipped and the
  `priority` field ignored, as for HTTP/2.
- HTTP datagrams (RFC 9297): nothing in the server uses them.
- Interim responses other than `100 Continue`: the handler interface has no
  call for them.
- A GOAWAY from the client changes nothing but what it says about pushes
  (section 5.2), and nothing is pushed.
- Responses are not measured against the client's
  SETTINGS_MAX_FIELD_SECTION_SIZE, which is recorded only.

### What a client must do to be safe

- A stream reset with H3_REQUEST_REJECTED was not processed (section 8.1):
  send it again, on a new connection after a GOAWAY.
- In early data send only what may be repeated; anything else is answered
  425, and is to be sent again once the handshake is done.
- Any other reset, or a connection that ends while a request is open, leaves
  the outcome unknown: send a command again only with the same
  `idempotency-key`.

## The web binding

`protocols/web` is the handler the three carriers hand requests to
(`GatewayHandler`), with the default meaning of requests (`PlainBinding`),
the WebSocket (RFC 6455) and server-sent events. It speaks the same over
HTTP/1.1, HTTP/2 and HTTP/3.

### Supported

The script, for the WebSocket, is `scripts/conformance/websocket.sh`. It
runs the Autobahn test suite (`wstest`, in its fuzzing-client mode) against
`/echo`, the sample server's standalone WebSocket echo endpoint
(`zr-ledger --ws-echo /echo`), which exercises `zr-web`'s RFC 6455 framing,
UTF-8, and fragmentation layer directly without the gateway or `PlainBinding`
(`/ws`), across Autobahn groups `1..7, 9, 10` with >1 MiB group-9 `1009`
refusals checked against
`scripts/conformance/websocket-expected-failures.txt`. The gate's `interop`
step (`scripts/interop.sh websocket`) also drives Node's built-in `WebSocket`
over `ws://` and `wss://` against `/echo` and `/ws` (`zr.v3`), and
`scripts/interop.sh sse` checks server-sent events (including `Last-Event-ID`
WAL catch-up and `406`) with `curl -N`, Python `http.client` and Node `fetch`.
The last recorded result is in `scripts/conformance/results/websocket.txt`.
The other lines of this table are checked by the tests they name and over
HTTP/1.1 and HTTP/3 by `scripts/conformance/http1.sh` and `http3.sh`.

| What | Checked by |
|---|---|
| `POST /c/{name}` a command, `GET` or `POST /q/{name}` a query, `POST /s/{name}` a signal, `GET /sub?key=K` a subscription as server-sent events, `GET /ws` a WebSocket, `POST /blobs` and `GET /blobs/{id}` blobs, `GET /healthz`. `HEAD` wherever `GET` is, except `/sub` and `/ws`. | `protocols/web/tests/handler.rs`, `end_to_end.rs`; over HTTP/3, `scripts/conformance/http3.sh` (`/healthz`, a command, a query) |
| The routing key in `key` or `zr-key`, a bearer token in `authorization`, an idempotency key in `idempotency-key` (32 hex digits are the key; the gateway derives the key of any other value, trimmed), `after=<partition>:<lsn>` on queries, and `after=<partition>:<lsn>[:<fact>][@<run>]` on subscriptions; every accepted command and answered query names its position in `zr-position`. | `protocols/web/tests/handler.rs` |
| Subscriptions that resume from `Last-Event-ID` or `after` (position or mark, with opening id-only block, terminal `<partition>:<lsn>!` id answered 204, and optional compatible ids): what was published after that mark first, from the log, then the live items. | `protocols/web/tests/events.rs` |
| The WebSocket over all three versions (the upgrade over HTTP/1.1, extended `CONNECT` over HTTP/2 and HTTP/3), binary messages in the gateway's encoding, three subprotocol versions (`zr.v1`, `zr.v2`, `zr.v3`), a ping every 15 s. | `protocols/web/tests/websocket.rs`, `crates/server/tests/ws_extended_connect.rs`; `scripts/conformance/websocket.sh` (the framing of RFC 6455, over HTTP/1.1) |
| An origin policy for each listener: by default a WebSocket handshake, or a request with any method but GET, HEAD, OPTIONS and TRACE, whose `Origin` is not the server's own is answered 403; an `https` origin is let in on a request that arrived as `http`, for a proxy in front that ends TLS. A listener can let in more origins or any, name the hosts it answers for, and require a media type for commands. | `protocols/web/tests/policy.rs` |
| Refusals of the gateway as HTTP statuses with one JSON body, `{"error": ..., "detail": ...}`, and retry hints in `retry-after` and `zr-retry-after-ms`. | `protocols/web/tests/handler.rs` |

Setting the origin policy:

- `OriginPolicy::any_origin()`, or `allow_origin("*")`, lets a page of any
  site send commands and open WebSockets through a visitor's browser. It is
  safe only on a listener that takes no request on the strength of what a
  browser adds by itself: a cookie, HTTP authentication, a client
  certificate, or the visitor's address inside a network. A listener whose
  clients each send a bearer token they hold themselves is such a listener;
  one that trusts a cookie is not.
- Behind a proxy that ends TLS, requests arrive as `http`. An `https` origin
  of the same host is let in, as above, but `allow_host` reads a request
  with no port as on port 80, not 443, so `allow_host("api.example:443")`
  would answer it 421. Name the host with no port there
  (`allow_host("api.example")`), which answers it on any port.
- A browser sends `Origin: null` on a form `POST` from a page served with
  `Referrer-Policy: no-referrer`, even to the page's own server. `null` is
  refused and cannot be let in, so such a page keeps another referrer
  policy.

### Refused, and how the client is told

- A path no binding handles: 404. A method a resource does not have: 405
  with `allow`. A plain request to `/ws`: 426 with `upgrade: websocket` over
  HTTP/1.1, 405 with `allow: CONNECT` over HTTP/2 and HTTP/3. A `CONNECT`
  that does not ask for a WebSocket: 501.
- A request the origin policy does not let in (an `Origin` of another
  origin, two `Origin` fields, or `null`): 403; one for a host the listener
  does not answer for, when it names its hosts: 421; a command whose
  `content-type` does not name the required media type (parameters and case
  aside), or that has none or two: 415. None of them reaches a binding.
- A body over 1 MiB (`WebLimits::max_body`; blobs 16 MiB): 413. A WebSocket
  in early data: 425.
- The gateway's refusals: `Overloaded`, `Stopped`, `ShuttingDown`,
  `NotLeader` and `Unknown` 503 (`NotLeader` naming the primary in
  `zr-leader`), `Unauthorized` 401, `Forbidden` 403, `TooLarge` 413,
  `BadMessage` 400, `TooEarly` 425, `RateLimited` 429, `NotFound` 404,
  `Unsupported` 501, `Internal` 500. A rejected command is 422.
- On the WebSocket: a text message closes it with 1003, a message that
  cannot be decoded with 1007, a message over 1 MiB with 1009, a frame that
  breaks RFC 6455 with 1002, and a client that sends nothing for two pings
  with 1001, ending its subscriptions.
- An event stream ends after a `lagged` event when the log no longer holds
  what the subscriber missed, or after a `refused` event.

### Left out, and why

- CORS: no `access-control-*` fields are sent and preflights are not
  answered. A page of another origin that a listener lets in can open a
  WebSocket and send requests, but its browser does not show it the answers
  of plain requests. Serving pages from the API's origin, or a proxy in
  front that adds the fields, covers it; a CORS policy is a separate piece
  of configuration that nothing here needs yet.
- WebSocket extensions, `permessage-deflate` among them: the reserved bits
  must be clear. Compressing what a client chooses next to what it must not
  learn lets it learn it, and each connection would hold a compression
  window.
- Text WebSocket messages: the protocol is binary, the gateway's encoding.
- Origins are not checked on reads (GET, HEAD, OPTIONS, TRACE): a page of
  another origin can send one but its browser does not let it read the
  answer, and no binding changes anything on a read.

### What a client must do to be safe

- Send every command with an `idempotency-key`, 128 random bits as 32 hex
  digits. A command whose reply was lost can then be sent again with the
  same key and routing key, to the primary after a failover too: while the
  key is remembered it is carried out at most once, and the repeat gets the
  first reply, marked as a repeat.
- After 503, wait for `retry-after` (`zr-retry-after-ms` in milliseconds)
  before sending again; after `notleader`, send to the server `zr-leader`
  names. `stopped` and `notleader` can leave a command's outcome unknown, so
  a command is sent again only with the same `idempotency-key`.
- To read its own writes, send `after` with the `zr-position` of the command
  on the query.
- **On a dropped event stream,** reconnect with `Last-Event-ID`. A browser does
  it by itself, even before the first event.
- **A stream answered 204 on a reconnect** was told to read the state. Read it,
  and open a new stream after its position.
- **On a dropped WebSocket (`zr.v3`),** subscribe again with `after` set to the
  mark of the last push received: its position and index, and the run its
  `Subscribed` gave.
- **On a session that is not `zr.v3`** (a `zr.v2` session, or a `zr.v3` offer
  that an older server answered with `zr.v2`), subscribe again after the
  position before your last push's. Pushes there carry no index, so that record
  comes again from its start: some items twice, none missed.
- **After `lagged`:**
  - if nothing came since `subscribed`, read the state again and subscribe
    after its position;
  - otherwise, reconnect after your last event, or read the state.
- A browser page served from another origin than the API needs the listener
  to let that origin in; requests from programs that send no `Origin` are
  not checked.

A listener can send compatible event ids (`EventIds::Compatible`). An older
server reads them too, so they are for the time a fleet is being upgraded or
rolled back. A reconnect then gets the record of its last event again from its
start. Set it back to marks (`EventIds::Marks`) once every node runs this
version.

## MQTT 3.1.1

A transport for commands and signals in MQTT framing, with subscriptions
that follow a routing key. It is not a general broker.

### Supported

The script is `scripts/conformance/mqtt.sh`. It runs the MQTT 3.1.1 tests of
the Eclipse Paho interoperability suite (`client_test.py`) against the MQTT
listener of the sample server, plus `scripts/conformance/mqtt_binding_test.py`
driving Eclipse Paho's MQTT 3.1.1 client stack directly against `MqttBinding`'s
`c/<name>/<key>[/<idem>]`, `s/<name>/<key>`, `t/<key>`, QoS 0/1,
`CleanSession=0` resume/takeover, and refusal contracts (`D897`). The
broker-oriented suite expects a general broker, so
`scripts/conformance/mqtt-expected-failures.txt` lists the cases that fail
by design (wildcards, wills, retained messages and the like); such a case
counts as neither passed nor failed. The gate's `interop` step
(`scripts/interop.sh mqtt`) also exercises `curl mqtt://` (`PUBLISH`,
idempotent `PUBLISH`, and race-free `SUBSCRIBE` with `s/ping` signals) and
runs `mqtt_binding_test.py` and the Paho suite when present. The last
recorded result is in `scripts/conformance/results/mqtt.txt`.

| What | How | Checked by |
|---|---|---|
| Topic layout | PUBLISH to `c/<name>/<key>` is a command, to `c/<name>/<key>/<idem>` a command with an idempotency key (32 hex digits are the key; the gateway derives the key of any other level), to `s/<name>/<key>` a signal. SUBSCRIBE to `t/<key>` follows the routing key. | `protocols/mqtt/tests/carrier.rs` |
| QoS 0 and QoS 1 publishes | A QoS 1 PUBLISH gets its PUBACK once the gateway has handled it: accepted, or rejected by the application (3.1.1 cannot say rejected). A repeat of a publish still in flight is answered by the one PUBACK. | `carrier.rs`, `sessions.rs` |
| QoS 0 and QoS 1 pushes | A subscription asked for at QoS 0 is pushed at QoS 0; one asked for at 1 or 2 is granted 1 and pushed at QoS 1, each push waiting for its PUBACK. Subscribing again to a filter changes its QoS. | `sessions.rs`, `carrier.rs` |
| Sessions (CleanSession 0) | The client's subscriptions are kept under its caller and its client identifier, each with the position up to which the client has had everything: that of the last record whose pushes it acknowledged, once a push from a later record shows the record was whole. The caller is the password itself, not an identity the gateway's checks establish: two passwords are two callers, and every client without a password is the same caller; the table holds a keyed digest of the password, never the password. A session is kept, ended or taken over only for a client whose CONNECT the checks have judged and accepted. CONNACK says truthfully whether a session was present. On reconnect each subscription is made again without a SUBSCRIBE, and a QoS 1 one is sent what the log holds after that position. A kept session counts against the server's memory budget from the moment it is kept, and against the bounds of `SessionLimits`: 65,536 sessions and 64 MiB in all, and 1,024 sessions and 4 MiB for one caller. One no connection has held for `max_idle`, a day, is ended at the next CONNECT that names a session, and is charged until then. | `sessions.rs` |
| Takeover | A CONNECT with the client identifier of an open connection, from the same caller, takes the session over once the checks accept it. The older connection is closed at its next turn: when its client next sends something, when the gateway next answers or pushes to it, or at its deadline for silence, one and a half keep-alives after it last heard from its client, or `idle_timeout` (60 s by default) if the client asked for no keep-alive. Until then nothing more is read from it and nothing is pushed to it; what it had queued and not sent is dropped, though bytes it had already written may still reach its client, and it can no longer change the session. A publish it had already handed to the gateway is still carried out, but not acknowledged: the client sends it again on the new connection. | `sessions.rs` |
| Keep-alive, PINGREQ, DISCONNECT | Silence for one and a half keep-alives closes the connection; keep-alive values above `max_keep_alive` (300 s by default) are capped there (at most 450 s silence). | `carrier.rs`, `pace.rs` |
| Credential | The password is the credential of every message, judged by the gateway's checks; with `require_credential` (enabled automatically by `Server` when its checks require a credential, unless overridden with `ServerBuilder::mqtt_require_credential`) it is judged at CONNECT too. A CONNECT that would keep, end or take over a session is judged even without it, as the query `zr.mqtt.connect`, so checks that refuse names they do not know turn every kept session away, with CONNACK return code 5 (4 if they refuse it as a bad message). | `connect.rs`, `sessions.rs` |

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

The script is `scripts/conformance/smtp.sh`. It runs a client from outside
the project, Python's `smtplib`, against the plain listener of the sample
server, its SMTPS listener, and `--mail-accept` (with `--mail-http`). The
gate's `interop` step (`scripts/interop.sh smtp`) checks the same three
listeners (`STARTTLS` and `AUTH` gating, `SMTP_SSL` `AUTH PLAIN`, and mail
mode `535`/`235` auth, dot-stuffed `250` delivery, unstuffed blob readback,
and `550` closed mailbox). The last recorded result is in
`scripts/conformance/results/smtp.txt`. The lines whose rows name the script
are those whose cases the script checks by name; the others are checked by
the tests.

| What | How | Checked by |
|---|---|---|
| Commands | HELO, EHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY (252) | `protocols/smtp/tests/carrier.rs`, `session.rs`; `scripts/conformance/smtp.sh` (all but HELO and VRFY) |
| Extensions | SIZE, 8BITMIME, PIPELINING, ENHANCEDSTATUSCODES, STARTTLS where the connection can turn into TLS, AUTH where it is encrypted | `carrier.rs`, `starttls.rs`, `auth.rs`; `scripts/conformance/smtp.sh` |
| AUTH | PLAIN, OAUTHBEARER and XOAUTH2; the password or bearer token is the session's credential, judged by the gateway's checks | `auth.rs`; `scripts/conformance/smtp.sh` (PLAIN, and AUTH before TLS) |
| Recipients judged one by one | Each RCPT is judged by the gateway's checks as a query, `smtp.envelope`, before any content is taken | `envelope.rs` |
| The reply to a message | `250` with the log position once the application accepted it; `550 5.7.1` with its text if it rejected it | `carrier.rs` |
| A message sent again | The gateway derives its idempotency key from the content and the envelope, so the same message sent again after a lost reply is applied once. Two identical messages with one envelope are therefore one record while the first's key is remembered (`D64`) | `carrier.rs` |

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

The script is `scripts/conformance/jmap.sh`. It runs `curl` and Python
`urllib.request`/`http.client` against `/.well-known/jmap`, `/jmap/session`,
`/jmap/api` (`Core/echo`, `Balance/*`, valid and invalid `#` result
references, `overdrawn` rejection, `unknownMethod`/`invalidArguments` batch
continuation, `Idempotency-Key` deduplication, `createdIds`, `400` problem
details for `notJSON`, `notRequest`, `unknownCapability` and `limit`, and
`413`), and `/jmap/upload` + `/jmap/download` blob round-trips. The gate's
`interop` step (`scripts/interop.sh jmap`) runs the core JMAP checks on every
gate run. The last recorded result is in
`scripts/conformance/results/jmap.txt`.

| What | How | Checked by |
|---|---|---|
| The Session resource | `GET /.well-known/jmap` and `/jmap/session`. Each request for it is judged by the gateway's checks, with its bearer token if it has one, and the application is then asked for the caller's accounts (the query `jmap.session`). Where the application does not describe its callers (it answers the query as unsupported), every caller the checks let through gets the Session made from the settings. The application must answer the query, or return `CodecError::unsupported()` for a name it does not know: one that answers an unknown name with another error has the Session refused with 400 until it does so or the setting is turned off. A check that refuses a caller as unsupported lets that caller see that shared Session too, which holds only the settings. Every Session fetch goes to one partition. A server whose checks judge no credential lets every request through, and the application's answer decides. With `session_per_caller` off, the Session made from the settings is served to anyone without asking: for a server with no authentication. | `protocols/jmap/tests/binding.rs`, `caller.rs` |
| The API endpoint | `POST /jmap/api`. A request is checked as a whole before any call is made; calls are made in order, with result references | `binding.rs`, `robustness.rs` |
| Core/echo | Answered by the binding | `binding.rs` |
| Upload and download | `POST /jmap/upload/{accountId}/` and `GET /jmap/download/{accountId}/{blobId}/{name}`, through the gateway's blob store. An upload may have any content type, which becomes the blob's type | `blobs.rs` |
| The event source | `GET /jmap/eventsource/`, with the three parameters `types`, `closeafter` and `ping`. It subscribes, with the caller's bearer token, to the topic `jmap.state/<accountId>` of each account the caller can see, and the gateway's checks judge each subscribe. The application publishes a StateChange object on an account's topic for each change to it, and the client is sent the types it asked for as `state` events. `ping` events are sent when nothing else has been for the interval asked for, kept within 5 and 300 seconds; 0 asks for none. A client that sends the id of its last event back as `Last-Event-ID` is sent at once what it missed, as far as the log still holds it. The accounts are fixed when the stream opens: when who may see an account changes, the application must publish `{"@type":"AccessChanged"}` on that account's topic, as the last item of the record that makes the change. Each stream that follows the account then ends, and its client reconnects and is given the accounts it may see now; without it, an open stream goes on sending that account's changes. The setting `state_topic`, `jmap.state` by default, is where the topics begin; left empty, it turns the event source off. | `event_source.rs` |
| A request sent again | With an `Idempotency-Key` header field, each command gets a key the gateway derives from the id and its place in the request, and is carried out once | `repeat.rs` |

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
| A request for the event source without `types`, `closeafter` or `ping`, or with one it cannot read | 400; nothing is subscribed to |
| The event source for a caller who can see more than 1,024 accounts | 400 with a problem of the type `limit`, which names `maxEventSourceAccounts` |
| The event source where `state_topic` is empty | 501 |

### Left out, and why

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
- Learn that something changed from the event source, and find what changed
  with the `/changes` methods. When the stream ends, open it again with the
  id of the last event as `Last-Event-ID`. Where the server answers 501, it
  has no event source, and the `/changes` methods are the only way.
- Fetch the Session again when `sessionState` in a response differs from
  the one it holds.
