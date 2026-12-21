# The native protocol

This is the specification of the native protocol of zero-rs, version 2: the
binary protocol a client speaks to a server's native listener, or to its TLS
listener under the protocol identifier `zr1`. It is written to build a
client from. Where this document and the code disagree,
the code in `crates/wire` and `crates/gateway/src/codec.rs` is what runs, and
the disagreement is a bug in one of them.

The Rust crates `zero-rs-wire` (the protocol with no I/O) and
`zero-rs-client` (a blocking client) implement it.

Section 11 states the protocol the nodes of a group speak to each other,
which no client speaks, and the rule that lets a group be upgraded one node
at a time.

## 1. Conventions

* All integers of fixed size are unsigned and little-endian: `u8`, `u16`,
  `u32`, `u64`, `u128`.
* `var` is an unsigned LEB128 integer of at most 64 bits: seven bits to a
  byte, the lowest first, the top bit set on every byte but the last, at
  most ten bytes. A sender writes the shortest form, and a receiver takes
  no other: it refuses a longer form of the same number, and a tenth byte
  with a bit that does not fit 64 bits. So each number has one encoding.
* `bytes` is a `var` length, then that many bytes.
* `position` is a `u32` partition number, then a `u64` log sequence number:
  12 bytes. It names a place in a partition's log.
* Lengths of frames are given as the value of the frame's length field,
  which counts the type byte and the body (section 3).

## 2. Transports

The protocol runs on one reliable, ordered stream of bytes in each
direction:

* **TCP**, on a native listener. Everything travels in clear.
* **TLS** over TCP, on a TLS listener, with the application protocol
  `zr1` negotiated by ALPN. A TLS listener that serves HTTPS as well picks
  the protocol by ALPN.
* **QUIC** is not served yet: a server's QUIC listener offers HTTP/3 alone,
  and a client that asks it for `zr1` fails the handshake. What follows is
  how the protocol will run there, and what the server's code for it
  already does: with the application protocol `zr1`, on the first
  bidirectional stream the client opens, stream 0. Any other stream the
  client opens is refused: the server stops it, and resets it if it is
  bidirectional, both with the application error code 2. When the server
  gives a connection up (section 9) it closes it with the application error
  code 1.
* **Shared memory (`ServerConfig::shm_*`)**, on a local Unix-domain stream
  socket (`shm_path`, permission mode `shm_socket_mode` default `0o600` in
  `1..=0o777`, peer authorization `shm_peer_uid` default
  `PeerUidRule::SameAsOwner`; where the mapping cannot be sealed against
  truncation — every platform other than Linux, and whenever a backing
  directory is configured — only the server's own effective UID is admitted).
  The client sends a 16-byte handshake request: 8 bytes `"ZRSHMHS1"`, `u32`
  version `1`, `u8` requested wake mode (`0` = `None`, `1` = `Enabled`/split
  pipes, `2` = `EventFd`), and 3 zero reserved bytes. The server replies with
  a 24-byte handshake response: 8 bytes `"ZRSHMHS1"`, `u32` version `1`, `u8`
  status (`0` = accepted), `u8` wire wake mode (`0` = `None` with 1 descriptor
  `[map_fd]`, `1` = `EventFd` with 3 descriptors `[map_fd, c2s, s2c]`, `2` =
  `Pipe` with 3 descriptors `[map_fd, c2s_write, s2c_read]`), 2 zero reserved
  bytes, `u32` `ring_cap` (power of two in `4096..=67_108_864`, default
  `262_144`), and `u32` `max_frame` (`1..=ring_cap - 4`, default `65_536`),
  passing the descriptors via `SCM_RIGHTS`. The mapped region is
  `4096 + 2 * ring_cap` bytes:
  * bytes `0..64`: `"ZRSHM001"`, `u32` layout version `1`, `u32` flags `0`,
    `u64` `cap`, `u64` `max_frame`, and zero bytes at `32..64`;
  * six 64-byte cache-line-aligned `AtomicU64` slots at offsets `64`
    (`c2s` producer `tail`), `128` (`c2s` consumer `head`), `192` (`c2s`
    `closed`: `0` open, `1` closed), `256` (`s2c` producer `tail`), `320`
    (`s2c` consumer `head`), and `384` (`s2c` `closed`), followed by zeroed
    reserved padding at `448..4096`;
  * the `c2s` byte ring at offset `4096` and the `s2c` byte ring at offset
    `4096 + ring_cap`, each `ring_cap` bytes long. Each chunk in a ring is
    framed as a `u32` length (`0..=max_frame`) followed by that many bytes of
    the `zr1` byte stream.

Under TLS 1.3 a server may take a client's first bytes as early
data. The server marks every message that arrives that way, and refuses one
that is not safe to repeat with `TooEarly` (section 7.4).

## 3. Frames

After the preface (section 4), each direction is a sequence of frames:

```text
frame:
  u32  length   the number of bytes that follow this field: 1 or more
  u8   type
  ...  body     length - 1 bytes
```

A frame's type says which body follows and how long the frame may be. The
two directions have frame types of their own; a number may mean one thing
to the server and another to the client.

### 3.1 Two classes of type

* Types `0x01` to `0x7F` must be understood. A receiver that gets one it
  does not know ends the connection (section 9).
* Types `0x80` to `0xFF` may be skipped. A receiver that gets one it does
  not know discards it and goes on, as long as its length is within the
  receiver's frame limit for a `MESSAGE` (section 8). Type `0x81`
  (`CAUSAL_ENVELOPE_FRAME`) is defined in `zero-rs-wire::envelope`: a
  canonical `"ZREN"` version-1 causal metadata header (`108` bytes without
  `base_cursor`, `116` bytes with `base_cursor`, protected by a trailing
  CRC-32C) followed by an inner payload. `WireCarrier` does not emit `0x81`
  today and skips it like any unknown `0x80..=0xFF` frame within `max_frame`.
  A sender sends one only on a connection whose version is 2
  or more (section 4.3), since a receiver of version 1 ends the connection
  on any type it does not know.
* Type `0x00` is never used.

### 3.2 Frames a client sends

| Type | Name | Body | Largest length |
|---|---|---|---|
| 1 | `MESSAGE` | a message (section 5) | the server's `max_frame` |
| 2 | `STORE_BLOB` | `u64` request id, `u16` length of the credential, the credential, then the blob's content to the end of the body | the server's `max_blob_frame` |
| 3 | `LOAD_BLOB` | `u64` request id, 32 bytes of the blob's hash, `u64` length of the blob, `u16` length of the credential, the credential. The body is exactly that long: 50 bytes and the credential | 51 + the credential, at most 65,586 |
| 4 | `PING` | 0 to 16 bytes of the client's choosing; as the first frame, the client's hello (section 4) | 17 |
| 6 | `MESSAGE_BATCH` | `u16` count of messages, `u16` length of the shared credential, the shared credential, then for each message an entry: `var` length and the message (section 5). Nothing follows the last entry | the server's `max_batch_frame` |
| 9 | `ATTACH` | `var` target partition id (`0..=u32::MAX`); sent at most once before the first request, only when `CAP_AFFINE` is in use (section 7.6) | 11 |

Type 5, type 7, and type 8 are not used in this direction, and a server ends
the connection on them. On a connection where `CAP_AFFINE` (section 4.3) is
not in use, a server treats type 9 as an unknown frame type and ends the
connection with `GOAWAY` (`BadMessage`).

### 3.3 Frames a server sends

| Type | Name | Body | Largest length |
|---|---|---|---|
| 1 | `OUTBOUND` | a reply or a push (section 6) | see section 8.2 |
| 4 | `PONG` | the body of the `PING` it answers | 17 |
| 5 | `GOAWAY` | `u8` refusal code (section 6.2), then 0 to 1024 bytes of UTF-8 text for a person | 1026 |
| 7 | `OUTBOUND_BATCH` | `u16` count, then for each reply or push an entry: `var` length and the reply or push as `OUTBOUND` carries it. Nothing follows the last entry | 65,536 (section 8.2) |
| 8 | `HELLO` | the server's hello (section 4.2) | 1025 |
| 9 | `ATTACHED` | `u8` status (`0` for attached, else a refusal code of section 6.2), `var` partition id, then `(var id, var length, value)` fields using the hello's ids (section 7.6); sent only when `CAP_AFFINE` is in use | 1025 |

A batch frame of either direction carries 1 to `max_batch` entries, and each
entry is 1 byte or longer and no longer than the body of the frame its
content would otherwise travel in: a `MESSAGE` for a `MESSAGE_BATCH`, an
`OUTBOUND` for an `OUTBOUND_BATCH`. A batch whose layout breaks these rules
is a protocol error, and none of it is taken.

## 4. The start of a connection

```text
client                                        server
  "ZRW1"                          ------>
  PING (the client's hello)       ------>
  requests, pings                 ------>
                                  <------     HELLO, or PONG from a server of version 1
                                  <------     OUTBOUND, PONG, OUTBOUND_BATCH ...
```

1. The client sends the four bytes `ZRW1`, the preface. The server sends
   nothing before it has the whole preface. If anything else arrives first,
   or the preface is not complete within the server's preface timeout (5
   seconds unless set otherwise), the server closes the connection without
   a word.
2. A client of version 2 sends its hello as its first frame. A client that
   sends no hello speaks version 1, the protocol of zero-rs 0.2, and is sent
   nothing version 1 does not have (section 4.4).
3. The client may send requests at once, without waiting for the answer to
   its hello, but it sends a `MESSAGE_BATCH` only once the server has named
   `CAP_BATCHES` (section 4.3), and it holds what it sends to the limits it
   knows (section 8.1).
4. A server of version 2 answers the hello with a `HELLO`, the first frame
   it sends. A server of version 1 answers it with a `PONG` that carries the
   hello's body, as it answers any ping; the connection then speaks
   version 1. A server that is closing may send a `GOAWAY` in place of
   either, which ends the connection.

### 4.1 The client's hello

The body of the first `PING` after the preface, 13 to 16 bytes:

```text
  4 bytes  "ZRHI"
  u8       version: the highest the client speaks, 2 for this version
  u32      capabilities: section 4.3
  u32      the largest frame the client takes, as a length field's value
  ...      0 to 3 bytes for a later version; a server ignores them
```

A `PING` whose body is shorter, does not start with `ZRHI`, or names version
0 is an ordinary ping. So is any `PING` after the first frame, whatever its
body: the server answers it with a `PONG`.

A hello that names version 1 is a hello all the same: a server of version 2
answers it with a `HELLO`, not an echo, takes the client's capabilities and
largest frame from it, and the connection speaks version 1 (section 4.3).

### 4.2 The server's hello

The body of a `HELLO`, at most 1024 bytes:

```text
  u8      version: the highest the server speaks, 2 or more
  u32     capabilities: section 4.3
  fields, to the end of the body, each:
    var     id
    var     length of the value
    ...     the value
```

The fields are the server's limits and what a client needs to know of
how the server places keys and how long it waits. Each is a `var` that
fills its value exactly, except fields 10 and 12. A field the server does
not send has no announced value. A client skips a field whose id it does not
know; a field cut short, or a known field other than 10 and 12 whose value
is not one `var`, is a protocol error. A field 10 that is empty, names a
scheme the client does not know, or has a key of another length than its
scheme's is taken as not sent. A field 12 that is empty, has an unknown rule
tag, has the wrong length for its tag, or carries a prefix field count
outside `1..=4` is a protocol error.

| Id | Name | What it says |
|---|---|---|
| 1 | `max_frame` | the longest `MESSAGE` the server takes |
| 2 | `max_blob_frame` | the longest `STORE_BLOB` the server takes |
| 3 | `max_batch_frame` | the longest `MESSAGE_BATCH` the server takes |
| 4 | `max_batch` | the most messages in a `MESSAGE_BATCH` |
| 5 | `max_in_flight` | the most requests the server works on at once for the connection (section 8.3) |
| 6 | `max_subscriptions` | the most subscriptions the connection may have |
| 7 | | kept for the largest payload of a message; not sent yet |
| 8 | | unused; not sent (field 9 already carries the partition count) |
| 9 | `partitions` | the number of partitions keys are placed on |
| 10 | `routing` | how keys are placed on the partitions, not a `var`: a `u8` scheme, then its key. Scheme 0 has no key: a placement key's partition is its 64-bit FNV-1a hash, followed by MurmurHash3's 64-bit finalizer (`hash64` of `zero-rs-core`), modulo the number of partitions, as in a directory made before routing seeds. Scheme 1 has a 16-byte key: SipHash-1-3 of the placement key under it, with 64 bits of output, modulo the number of partitions |
| 11 | `idle_timeout` | the server's idle timeout, in milliseconds (section 8.3); a client that is not sent it takes it to be 60 seconds, and sends a `PING` within a third of it |
| 12 | `partition_rule` | how a routing key is turned into its placement key, not a `var`: tag `0` (1 byte total) for `WholeKey`, or tag `1` followed by `u8` `separator` and `u8` `fields` in `1..=4` (3 bytes total) for `Prefix`. When omitted by an older server, `WholeKey` applies |
| 13 | `cluster_id` | the non-zero 64-bit fleet identity of a formatted replication group node; omitted (`None`) on standalone or unformatted servers |

A server of this version sends fields 1 to 6, 9 and 11 on every
connection (plus field 13 when running in a formatted replication group),
in the order of their ids, and fields 10 and 12 only
on the listeners its operator names in `tell_routing`, which are none by
default. Whoever knows the scheme-1 key can choose routing keys that all go
to one partition, which the routing seed is there to stop; the seed and the
key that idempotency keys are derived with cannot be worked out from it.

### 4.3 Version and capabilities

Each side speaks the lower of the two versions: the client the lower of its
own and the server's hello, the server the lower of its own and the client's
hello. With no hello, or with an echo for an answer, the version is 1.

A capability is a bit. It is in use on a connection only when both hellos
name it. Bits a side does not know are ignored.

| Bit | Name | When it is in use |
|---|---|---|
| 0 (value 1) | `CAP_BATCHES` | The server takes `MESSAGE_BATCH` frames, and gathers what it sends into `OUTBOUND_BATCH` frames of at most 65,536 bytes and 4096 entries. A client names it only if it takes frames that large. |
| 1 (value 2) | `CAP_NOT_LEADER` | The client reads refusal code 13, `NotLeader`, with its leader hint and `var`-length-prefixed TLV field block, as well as codes 16 (`Damaged`) and 17 (`Unavailable`) (section 6.2). |
| 2 (value 4) | `CAP_AFFINE` | Opt-in capability: the client may send one `ATTACH` frame (type 9) before its first request to hand a TCP or TLS-over-TCP connection to one partition's thread, and the server answers with `ATTACHED` (type 9) (section 7.6). A server with partition-affine connections turned off does not offer this bit. |
| 3 (value 8) | `CAP_PROMISE` | The client reads which promise an answer reached: it may send message flag bits 4 and 5 and the kinds 6 and 7 (section 5), and it is sent reply tags 14 to 16 (section 6) and refusal codes 14 and 15 (section 6.2). |
| 4 (value 16) | `CAP_MARKS` | The client reads pushes with the index of their fact (tag 12) and subscriptions with their mark (tag 13), and may send a subscribe with a mark (flag bit 2). |
| 5 (value 32) | `CAP_WITHHELD` | The client reads reply tag 17, `Withheld` (section 6), which the server sends in place of the reply to a command it carried out when that reply is longer than the client takes (section 8.2). |
| 6 (value 64) | `CAP_MOVED` | The client reads refusal code 18, `Moved`, and its optional partition hint (section 6.2). Without it, the server sends code 2 (`Stopped`), naming the partition in the detail text. |
| 7 (value 128) | `CAP_REPLY_ERASED` | The client reads reply tag 18, `ReplyErased` (section 6), which the server sends when a repeated idempotent command's stored reply was cryptographically erased. Without it, the server sends refusal code 12 (`Internal`). |

An opt-in capability (`CAP_AFFINE`) is offered by a server only when its
corresponding setting is enabled and by a client only when its caller asks for
it; with the setting off, the server does not offer bit 2. `CAP_PROMISE` is
offered by default on version 2 servers and negotiated when the client names
bit 3 in its hello.

### 4.4 A client and a server of different versions

* **A client of version 1 at a server of version 2.** It sends no hello. The
  server sends it no `HELLO`, no `OUTBOUND_BATCH` until it has sent a
  `MESSAGE_BATCH` itself, no refusal code it cannot read (`NotLeader` and
  `Moved` become `Stopped`, section 6.2), no reply of a tag it cannot read, and no
  `OUTBOUND` longer than 16 MiB and 65,599 bytes, the most a client of
  zero-rs 0.2 takes. A reply that would need a longer frame is replaced by
  a refusal (section 8.2).
* **A client of version 2 at a server of version 1.** The server echoes the
  hello in a `PONG`. The client then sends no `MESSAGE_BATCH`, since that
  server does not know the type and ends the connection on it, and holds
  its requests to what zero-rs 0.2 took by default: a `MESSAGE` of at most
  1 MiB and 64 bytes and a `STORE_BLOB` of at most 16 MiB and 65,599
  bytes.
* Until 1.0 a server also takes two signs from a client of version 1 that
  came before the hello: a `PING` whose body is `zr1 reads 13`, at any
  point, says the client reads `NotLeader` in its legacy hint-only form
  (section 6.2) without downgrading a hello that already negotiated
  `CAP_NOT_LEADER`, and without turning on `CAP_MOVED`; and a
  `MESSAGE_BATCH` turns on gathered replies for the rest of the connection.
  WebSocket subprotocols `zr.v2` and `zr.v3` likewise take code 13 in
  hint-only form and receive code 2 (`Stopped`) in place of `Moved`. The
  two version-1 signs will be removed at 1.0.

## 5. Messages

The body of a `MESSAGE`, and each entry of a `MESSAGE_BATCH`:

```text
  u8        kind
  u8        flags
  var       request id
  u128      idempotency key          if flag bit 0
  position  "after"                  if flag bit 1
  mark tail "after" mark tail        if flag bit 2 (section 7.3.1)
  bytes     name, which is UTF-8
  bytes     key
  bytes     credential
  bytes     payload
  var       incarnation of "after"   if flag bit 5, where CAP_PROMISE is in use
  ...       what other flag bits of 4 to 7 bring, to the end of the body
```

| Kind | Name | What it asks | Its answer (section 6) |
|---|---|---|---|
| 1 | command | to change state: the outcome is written to the log before it is answered | `Accepted`, `Rejected` or `Refused` |
| 2 | query | to read state: nothing is written | `Answer` or `Refused` |
| 3 | signal | to pass something to the subscribers of the key, in order with the key's commands; never written | `Signalled` or `Refused` |
| 4 | subscribe | to receive what is published for the key (section 7.3) | `Subscribed`, then pushes; or `Refused` |
| 5 | unsubscribe | to end the subscription whose request id it carries; its key is the subscription's | `Unsubscribed` or `Refused` |
| 6 | wait durable | to be answered once a position is durable: the "after" position and its incarnation (flag bits 1 and 5) name it. With `CAP_PROMISE` | `Durable` or `Refused` |
| 7 | boundaries | the boundary of each incarnation of a partition after a given one: the "after" position names the partition, with 0 for its sequence number, and its incarnation (flag bit 5), if given, the incarnation after which they are listed, 0 if not. With `CAP_PROMISE` | `Boundaries` or `Refused` |

The name says which handler of the application the message is for, and the
key which entity, which decides the partition it goes to. The credential is
what the server's checks see; an empty one is no credential. In a
`MESSAGE_BATCH` a message with an empty credential is sent with the shared
credential of the batch. The payload is the application's.

The flags:

| Bit | Meaning |
|---|---|
| 0 | An idempotency key follows (section 7.4). |
| 1 | An "after" position follows: a subscribe receives what was published for its key after that position (section 7.3). |
| 2 | The "after" position is followed by the rest of a mark (section 7.3.1). Valid only on a subscribe and only with bit 1; otherwise `BadMessage`. Where `CAP_MARKS` is not in use, refused `Unsupported`. It must be understood. |
| 3 | Not defined. It must be understood. |
| 4 | The memory point, where `CAP_PROMISE` is in use. On a command: an answer once the command is held in the memory of the partition's replicas is enough (section 6, tag 14). On a query or a subscribe: read at the memory point. It brings no bytes. |
| 5 | The incarnation of "after", where `CAP_PROMISE` is in use: a `var` of at most 32 bits follows the payload. Set only with bit 1. |
| 6, 7 | Not defined. They may be skipped, with what they bring after the payload. |

Bytes after the payload are allowed only when one of bits 4 to 7 is set.
What those bits bring follows the payload in the order of the bits, so a
receiver reads the fields of the bits it knows and skips the rest.

Bits 4 and 5, and the kinds 6 and 7, are sent only where `CAP_PROMISE` is in
use. Where it is not, a server reads neither bit, as a server that does not
know them, and refuses either kind as a kind it does not know. A server
that does not read bit 4 answers at the durable point, which is the
stronger promise. Where it is in use, a message with bit 5 and not bit 1, a
wait durable without both, and a boundaries without bit 1 or with a
sequence number other than 0 are refused alone with `BadMessage`; an
incarnation over 32 bits is a message that cannot be read.

A message of a kind, or with a flag bit 2 or 3, that the server does not
know is refused alone with `BadMessage`, in a `MESSAGE` or in a batch, as
long as its request id can be read. Any other message that cannot be read,
in either kind of frame, is a protocol error.

The fields of a message that say who sent it and whether it arrived as
early data are never on the wire: the server sets them.

## 6. Replies and pushes

The body of an `OUTBOUND`, and each entry of an `OUTBOUND_BATCH`:

```text
  u8    tag
  var   request id
  ...   by tag, below
```

| Tag | Name | Fields after the request id | Answers |
|---|---|---|---|
| 1 | `Accepted` | `position`, `bytes` body | a command that was carried out, at that position of the log |
| 2 | `Rejected` | `bytes` body | a command the application turned down; nothing was written |
| 3 | `Answer` | `position`, `bytes` body | a query, as of that position |
| 4 | `Signalled` | none | a signal |
| 5 | `Subscribed` | `position` | a subscribe: the subscription starts after that position |
| 6 | `Unsubscribed` | none | an unsubscribe |
| 7 | `Push` | `bytes` topic, `position`, `bytes` body | nothing: something published for a subscription, at that position |
| 8 | `Lagged` | `bytes` topic, `position` | nothing: the server ended the subscription because the client fell behind; the client reads the state at or after the position, then subscribes again |
| 9 | `Refused` | `u8` code, `u32` milliseconds to wait before trying again (0 for no hint), `bytes` detail (UTF-8 text for a person), then fields of the code | any request |
| 10 | `BlobStored` | 32 bytes hash, `u64` length | a blob to store |
| 11 | `Blob` | 32 bytes hash, `u64` length, `bytes` content | a blob to load |
| 12 | `Push` with its fact | `bytes` topic, `position`, `var` fact, `bytes` body | nothing: a push of a record's item, with the 0-based index of its fact, where `CAP_MARKS` is in use (a signal's push is tag 7) |
| 13 | `Subscribed` with its mark | `position`, mark tail (section 7.3.1) | a subscribe, with its mark and run token, where `CAP_MARKS` is in use |
| 14 | `Promised` | `var` incarnation, `var` durable_through, `u8` inner tag, then the inner tag's fields after its request id | what the inner tag answers, with the server's incarnation and its durable point when it was sent. With `CAP_PROMISE` |
| 15 | `Durable` | `var` incarnation, `position` | a wait durable: the position is durable in that incarnation. With `CAP_PROMISE` |
| 16 | `Boundaries` | `var` count, then for each: `var` incarnation, `u64` boundary | a boundaries request: each incarnation after the one asked for, with the last sequence number it kept. With `CAP_PROMISE` |
| 17 | `Withheld` | `position`, `u64` length | a command that was carried out, at that position of the log, whose reply, of that many bytes, is longer than the client takes and is not sent. The same command sent again with the same idempotency key gets the same answer and is not carried out again. With `CAP_WITHHELD` |
| 18 | `ReplyErased` | `position` | a repeated idempotent command that was carried out at that position, whose stored reply was cryptographically erased before the repeat arrived. With `CAP_REPLY_ERASED` |

Nothing follows the fields of a tag, except after a refusal code the reader
does not know (section 6.2).

A reply of a tag the client does not know, whose request id can be read, is
taken as a refusal with the code `Unknown` for that request: the server did
something with the request, and the client cannot tell what. A server sends a tag above 11 only to a client that has said it reads it:
tags 12 and 13 only where `CAP_MARKS` is in use, tags 14 to 16 only where
`CAP_PROMISE` is in use, tag 17 only where `CAP_WITHHELD` is, and tag 18 only
where `CAP_REPLY_ERASED` is.

Where `CAP_PROMISE` is in use, every reply that names a position (tags 1,
3, 5, 7, 8, 12, 13, 17 and 18) comes as `Promised`,
and in no other form. The request id is the wrapper's, and the inner reply
carries none of its own. The answer reached the stronger promise, durable,
if its position's sequence number is at or below durable_through, and the
weaker one, held in the replicas' memory, if it is above it. An incarnation
is a `var` of at most 32 bits. An inner tag the client does not know makes
the whole reply one of a tag it does not know; an inner tag that names no
position, or one of 14 to 16, is a body that cannot be read. `Durable` and
`Boundaries` are never wrapped.

### 6.1 Blob names

A blob is named by the SHA-256 of its content and its length. A server that
keeps tenants' blobs apart puts a name derived from the SHA-256 with a key
of the tenant's in place of the hash. A client loads a blob by the name the
server gave it.

### 6.2 Refusal codes

| Code | Name | Meaning | May a command it answers have been carried out? |
|---|---|---|---|
| 1 | `Overloaded` | a queue was full, or a bound was reached (catch-ups at once on a partition; a primary whose local archive reaches 95% of its bound, cause `archive`, docs/ARCHIVE.md section 5); try again after the hint | no |
| 2 | `Stopped` | the partition has stopped; or, for a client that does not read code 13, the replica is not the primary (the detail names the primary and any members when known); or, for a client without `CAP_MOVED`, the key has moved (the detail names the partition when known) | yes: the outcome is not known |
| 3 | `Unauthorized` | no valid credential | no |
| 4 | `Forbidden` | the caller may not do this | no |
| 5 | `TooLarge` | over a limit (section 8); never in place of the reply to a command that was carried out | no |
| 6 | `BadMessage` | the message cannot be taken as it is | no |
| 7 | `TooEarly` | it arrived as early data and is not safe to repeat; send it again after the handshake | no |
| 8 | `RateLimited` | the caller is over a rate limit, or the connection has as many subscriptions as it may | no |
| 9 | `NotFound` | the thing named does not exist | no |
| 10 | `Unsupported` | not supported here | no |
| 11 | `ShuttingDown` | the server is shutting down, or is closing a connection that was idle for its idle timeout or on which a frame arrived below its minimum rate (section 8.3) | yes, for a command that was already on its way to the log |
| 12 | `Internal` | a fault inside the server, such as a handler that panicked; also, to a client that does not read `Withheld`, in place of the reply to a command that was carried out, when that reply is longer than the client takes (section 8.2) | yes: the outcome is not known |
| 13 | `NotLeader` | the replica is not the primary (or does not hold the partition); after the detail comes a `var` leader hint (0 for none, n + 1 for node n), followed when `CAP_NOT_LEADER` is in use by a `var`-length-prefixed TLV field block (below) | yes: the outcome is not known |
| 14 | `PositionLost` | a position of an earlier incarnation, above that incarnation's boundary, names no record any more; two more fields follow the detail: `var` the position's incarnation, `u64` that incarnation's boundary. Never in answer to a command. With `CAP_PROMISE` | no |
| 15 | `NotCaughtUp` | a position of an incarnation the server has not reached; try again after the hint; one more field follows the detail: `var` the server's incarnation. With `CAP_PROMISE` | no |
| 16 | `Damaged` | the log holds a record a subscription needs and cannot read it back, or reads it back whole and cannot decode it: it is damaged there; one more field follows the detail: `u64` the position of the damage. Never in answer to a command: it ends a subscription | no |
| 17 | `Unavailable` | this node cannot serve the request now: its copy of the revoked tokens is not fresh enough to verify a token; try again after the hint, or another node. Nothing was carried out | no |
| 18 | `Moved` | the caller's key belongs to another partition; one more field follows the detail: a `var` partition hint, 0 for none, p + 1 for partition p (p in `0..=u32::MAX`). Sent only where `CAP_MOVED` is in use; any other client receives code 2 (`Stopped`) with the partition named in the detail | yes: the outcome is not known |

#### `NotLeader` (code 13) forms and field block

Each connection sends code 13 in one of three forms:

1. **No sign:** code 2 (`Stopped`), with detail text naming the leader, address, partition, and members when known.
2. **Legacy hint-only (`PING` `zr1 reads 13`, or WebSocket `zr.v2` / `zr.v3`):** code 13 ending immediately after the `var` leader hint, with any address, partition, or member hints appended to the detail text for operators.
3. **`CAP_NOT_LEADER` in client hello:** code 13 with the `var` leader hint followed by a `var` byte length and a sequence of `(var id, var length, value)` fields inside that block (length `0` when no fields are present):

| Id | Name | Value | Notes |
|---|---|---|---|
| 1 | `address` | UTF-8 bytes | Hinted leader's client address (at most 512 bytes). |
| 2 | `partition` | `u32` | Little-endian partition number (exact length 4). |
| 3 | `epoch` | `var` | Committed membership epoch. |
| 4 | `view` | `var` | View in which the leader was heard as primary. |
| 5 | `member` | `var` node (`0..=65535`) + UTF-8 address bytes (may be empty, at most 512 bytes) | One per member in record order. The only id that may repeat (at most 256 entries). |
| 6 | `own` | empty (length 0) | Present only when answered from a member's own committed record in normal status. |
| 7 | `count` | `var` | Placement entry correction count; omitted when 0. |

Fields must appear in non-decreasing `id` order; only `id` 5 may repeat (out-of-order ids or duplicate non-5 ids are protocol errors). Unknown field ids are skipped by their length. All `var` integers use shortest-form unsigned LEB128.

#### `Moved` (code 18), privacy, and client redirect bound

A server attaches a partition hint (`p + 1`) to `Moved` only when the request's key is the caller's own key. A read after a position that does not belong to the key's partition or lies past it keeps returning `BadMessage` (code 6, `"the key has no such position"`) with no partition and no position, so one tenant learns nothing about where another tenant's keys live.

A client following redirects (`NotLeader` and `Moved`) shares a single hop bound of 3 across both codes for each request and returns the last refusal once the bound is exhausted. Only messages safe to repeat (queries, subscribes, unsubscribes, and commands carrying an idempotency key) are sent again; commands without an idempotency key and signals return the refusal immediately without retrying, while still updating client routing state.

A client takes a code it does not know as `Unknown` and skips the rest of
the reply, so that a later code may carry fields of its own. Code 0 is
never a code. A server sends code 13 only to a client that named
`CAP_NOT_LEADER` (TLV field-block form) or sent the ping of section 4.4
(hint-only form), and code 2 to any other, since a client of zero-rs 0.2
fails on a code it does not know. Code 18 goes only where `CAP_MOVED` is
in use, and code 2 (`Stopped`, preserving any retry hint and naming the
partition in the detail) to any other. Codes 14 and 15 go only where
`CAP_PROMISE` is in use, and a later code likewise only to a client that
has said it reads it. Codes 16 and 17 go to the clients code 13 goes to;
any other is sent code 12 in place of 16 and code 1, with the same hint,
in place of 17, each with the same text.

Where the outcome is not known, a command with an idempotency key can be
sent again, to the primary where one is named, to learn it (section 7.4).
Sending again does not settle the case of a reply longer than the client
takes (section 8.2): the command is not carried out again, but its reply
is again replaced by `Internal`, so the outcome stays not known, never
wrong.

## 7. Requests

### 7.1 Request ids

Every `MESSAGE`, `STORE_BLOB` and `LOAD_BLOB` is a request and carries a
request id that the client chooses, from 0 to 2^64 - 1: a `var` in a
message, a `u64` in a blob frame. The answer to a request carries the same
id. A client may send any number of requests without waiting, and the
answers come back as they are ready, in any order.

* An id must be unique among the client's open requests and
  subscriptions. Two requests that share an id and are not subscriptions
  are not told apart by the server, nor are their answers.
* An unsubscribe is the one message that reuses an id: it carries the id
  of the subscription it ends. Any other request under the id of a
  subscription that has not ended is refused with `BadMessage` under that
  id, from the subscribe on, answered or not, and the refusal ends the
  subscription (section 7.3).
* The id of a subscribe must be greater than the id of every request the
  client has sent before it on the connection: requests of every kind,
  blobs among them, answered or not, taken or refused. A subscribe under
  any other id is refused with `BadMessage`. So an id names at most one
  subscription for as long as the connection lasts, and nothing sent
  before a subscribe can be answered under its id. A client that numbers
  its requests upward keeps the rule without knowing it.

### 7.2 Pings

A `PING` is answered by a `PONG` with the same body. A client that has its
pong has every answer the server had queued before the ping; answers to
requests still being worked on may come after it, in any order (section
7.1).

A server answers pings while it works on requests, and also while it holds
as many unanswered requests as it takes (`max_in_flight`, section 8.3):
it then reads on for pings alone, no more than 16 KiB ahead of the last
frame it took, and answers those at the front of what the client sent. It
stops at the first frame that is not a ping, so a ping behind a request
the server has not taken waits until it has taken that request. A client
that keeps to the server's `max_in_flight` is therefore answered while all
its requests are in flight. No ping is answered while output waits for the
client past `max_pending_output`, nor after a `GOAWAY`.

### 7.3 Subscriptions

A subscribe is answered with `Subscribed`, which gives the position the
subscription starts after. Pushes with the same id follow, in log order,
until a final reply for that id: `Unsubscribed`, `Lagged` or `Refused`.

* `Unsubscribed` answers the client's unsubscribe.
* `Lagged` and `Refused` come when the server ends the subscription itself,
  and answer no request: the client was too slow for it, or the partition
  stopped, stepped down or is shutting down.
* A `Refused` under the id of a subscription ends it, whatever it answers,
  on both sides: the server ends the subscription as it sends the refusal.
  So does a refusal of the subscribe itself. The server refuses an
  unsubscribe it has taken only when it holds the subscription no longer;
  it also refuses one at once, for example one over its limits (section
  8.1) or under a key that is not the subscription's, and refuses a
  message it cannot read (section 5), which may be the unsubscribe, and
  any other request sent under the id (section 7.1). If the subscribe had
  not been answered by then, its answer still comes, after the refusal,
  and opens nothing.
* If the server ends a subscription while the client's unsubscribe for it
  is on its way, the client is sent one final reply for the id, the answer
  to the unsubscribe. A client that has sent an unsubscribe and is sent
  `Lagged` for the subscription is still sent the answer to the
  unsubscribe after it.

**What a push carries.** Each push from a record carries the record's position.
Where capability 4 (`CAP_MARKS`) is in use, it also carries the index in the
record of the fact it was published for (tag 12).

* The pushes of one record come in the order of their facts.
* Their indexes come from the record, so they are the same whether the push is
  live or read from the log, on any member of a group and after a restart.
* Where capability 4 is in use, a push without an index (tag 7) is a signal's.
* Signals are not in the log, and those pushed while a client is away are not
  had.

**The mark.** A subscriber's mark is where it is.

* It starts at what its `Subscribed` says.
* Each push moves it to that push's position and index. A signal's push moves
  it to the signal's position, as a whole record.
* It never moves back.
* A mark without an index stands for the whole record.

**Resuming.** A client that lost its connection subscribes again after its mark
(flag 2). It gets, in order:

1. the pushes of the facts after the mark's index, in the mark's record;
2. those of every later record;
3. the live ones.

None is missed and none is had twice, however often the connection is lost. If
the log no longer holds what came after that mark, the subscription ends at
once with `Lagged`; the client reads the state again and subscribes from its
position. If the log holds it but cannot read it back, because it is damaged,
or reads a record of it back whole and cannot decode it, the subscription ends
with the refusal `Damaged` (code 16), after the pushes of every record before
the damage. The refusal names the position of the damage; a single node also
reports it in its health, until the log no longer holds that position. A
subscribe from before that position ends the same way each time; the records
from there on are lost to it, not released.

**The run.** Every `Subscribed` with a mark carries the run that answered it,
and the mark carries the run back. The run is what the server needs to tell
whether the record at a mark is still the one the subscriber had.

* A run ends at a restart or a change of primary. A log restored from a backup
  within the runs a node keeps is told apart by the chain hash where the run
  began. `docs/GUARANTEES.md` lists what is not checked.
* If the record at the mark may since have been lost or replaced, the
  subscription is answered `Subscribed`, giving back the mark and run it was
  asked with, and at once `Lagged`. It is never resumed past a record the
  subscriber did not have.
* If that `Lagged` is lost on the way, the next resume is told again.

**Reading `Lagged`.** One rule applies:

* A `Lagged` with no push since the last `Subscribed` means: read the state
  again from its position, and subscribe after that.
* Any other `Lagged` means the subscriber fell behind. It may subscribe again
  after its mark, or read the state.

**Without capability 4.** Where capability 4 is not in use, a client gets
pushes without an index, and cannot tell a record's push from a signal's.

* After a push of record `P`, its mark is the whole record before `P`. Its
  resume therefore gets record `P`'s pushes again from their start: some twice,
  none missed.
* A client writes a mark with flag 2 only once the server's answer to its hello
  names capability 4.

#### 7.3.1 The mark tail

In tag 13 (`Subscribed` with its mark) and in a subscribe with flag bit 2
(`HAS_MARK`), the `position` is followed by the rest of the mark (at most 32
bytes):

| Field | Present | Meaning |
|-------|---------|---------|
| `var` fact + 1 | always | 0: the whole record; `f + 1`: 0-based fact index `f` |
| `u8` run kind | always | 0: none; 1: strict; 2: relaxed; 3: a group's view, strict; 4: a group's view, relaxed; any other value is refused `BadMessage` |
| `var` floor | if the kind is not 0 | where the run began |
| `u64` id (LE) | if the kind is not 0 | the run's nonce, or the view |
| `u64` hash (LE) | if the kind is not 0 | the log's chain hash at the floor |

#### 7.3.2 Event streams

Over HTTP server-sent events:

* **Ids.** An event's id is `<partition>:<lsn>:<index>` for a record's item and
  `<partition>:<lsn>` for a signal. When the subscription carries a run, each
  is followed by `@<run>`: the run, in the binary form of section 7.3.1 from
  its kind byte on, in unpadded base64url.
* **The opening block.** An unfiltered stream opens with an id-only block
  (`id: <mark>\n\n`), which a browser keeps and dispatches nothing for.
* **A terminal id.** A `lagged` event that means "read the state" has the id
  `<partition>:<lsn>!`. A reconnect carrying it is answered `204 No Content`,
  which ends the stream.
* **What is read.** `Last-Event-ID` and `after` take any of these forms.
* **Compatible ids.** A listener set to compatible ids sends
  `<partition>:<lsn - 1>` for an item of record `lsn`, `<partition>:<lsn>` for
  a signal, and no run. A reconnect then gets that record again from its start,
  from this server or from an older one.

### 7.4 Idempotency keys and what may be sent again

A command with an idempotency key is carried out at most once for that key
and its routing key while the server remembers the key: a server that has
carried out a command with the same key answers as it did then, without
carrying it out again. The rules of how long keys are remembered, and
across which restarts and changes of primary, are those of
`docs/GUARANTEES.md`, "Idempotency".

So a client may send again, after a lost connection or an answer whose
outcome is not known: a query, a signal it does not mind repeating, a
subscribe (with its "after" position), and a command with an idempotency
key. A command without one, sent again, may be carried out twice. A message
that is not safe to repeat is refused with `TooEarly` when it arrives as
early data.

### 7.5 Blobs

A blob request carries a credential as a message does, and the server's
checks see it as a command named `zr.blob.store` or a query named
`zr.blob.load`. A blob is stored whole or not at all, and is never stored
from early data.

A server may judge the caller of a `STORE_BLOB` by its request id and
credential, which come first, before it keeps the blob. Where its checks
refuse the caller, the rest of the frame is read and thrown away as it
arrives, and the request is refused when the frame ends, as if the whole
frame had been read. The client sees what it would see either way: one
refusal for the request, after the frame.

### 7.6 Partition-affine connections (`ATTACH` and `ATTACHED`)

When both the client's hello and the server's hello name `CAP_AFFINE` (bit 2,
value 4), the client may ask the server to hand the connection directly to one
partition's serving thread so requests for that partition run with lower
cross-thread hand-off overhead. A server whose partition-affine setting is off
does not offer bit 2 in its `HELLO`. The partition count is already announced
in `HELLO` field 9 (`partitions`); field 8 is unused and not sent.

#### Wire format

`ATTACH` (client to server, frame type `9`, largest `length` `11` bytes):

```text
  var   partition    target partition id, 0..=u32::MAX (shortest LEB128, no trailing bytes)
```

An empty body, a non-shortest varint, trailing bytes, or a partition value past
`u32::MAX` is a protocol error (`GOAWAY` with `BadMessage`).

`ATTACHED` (server to client, frame type `9`, largest `length` `1025` bytes):

```text
  u8    code         0 if attached; otherwise a refusal code from section 6.2
  var   partition    the partition id named in the client's ATTACH (0..=u32::MAX)
  fields, to the end of the body, each:
    var   id         hello field id (section 4.2); 1..=4 carry attached limits
    var   length     byte length of value
    ...   value      for ids 1..=4, one shortest unsigned LEB128 filling length exactly
```

A client skips unknown field ids by length and treats any unknown non-zero
status code as `Unknown`. An empty body, a truncated field, a non-shortest
varint, a partition id past `u32::MAX`, or a malformed known field is a protocol
error. An unsolicited `ATTACHED` or one naming a different partition than the
pending `ATTACH` is a protocol error.

#### Rules and ordering

* **Once, before the first request.** A client may send `ATTACH` at most once
  per connection, after receiving the server's `HELLO` naming `CAP_AFFINE` and
  before sending any request (`MESSAGE`, `MESSAGE_BATCH`, `STORE_BLOB`, or
  `LOAD_BLOB`). `PING` frames sent before `ATTACH` do not count as requests.
* **Refusal keeps the connection open.** A refused `ATTACH` receives `ATTACHED`
  with a non-zero refusal code and no limit fields, and the connection stays
  open as an ordinary connection under its hello limits:
  * `BadMessage` (6): sent after a request (including an in-flight or refused
    request) or after an earlier `ATTACH` (whether accepted or refused).
  * `Unsupported` (10): sent over a transport that does not support attaching
    (such as QUIC or multi-stream connections), or by a backend that declines
    attaching.
  * `NotFound` (9): the named partition does not exist on this server.
  * `Overloaded` (1): the partition's attach capacity or hand-over queue is full.
  * `Stopped` (2): the partition has stopped or could not complete adoption.
  * `ShuttingDown` (11): the server is shutting down / draining.
* **Input hold during hand-over.** A well-behaved client waits for `ATTACHED`
  before sending further frames. If a client pipelines frames behind `ATTACH`
  anyway, the server holds all frames after `ATTACH` (including `PING`) without
  decoding or dispatching them until `ATTACHED` is queued; it then takes those
  frames in order and judges them against the resulting limits (attached limits
  if `code == 0`, hello limits if refused). Idle time while waiting for the
  hand-over to finish does not count against `idle_timeout`.

#### Attached-connection limits

When `ATTACHED` carries `code == 0`, fields 1 to 4 announce the connection's
effective inbound limits, each intersected with (never raised above) the
connection's hello limits:

| Field id | Name | Attached ceiling |
|---|---|---|
| 1 | `max_frame` | `min(hello.max_frame, 65,536)` (64 KiB) |
| 2 | `max_blob_frame` | `0` (blobs disallowed) |
| 3 | `max_batch_frame` | `min(hello.max_batch_frame, 65,536)` (64 KiB) |
| 4 | `max_batch` | `min(hello.max_batch, intake_burst, 1,024)` |

* `MESSAGE` frames above the attached `max_frame` up to four times it are
  discarded without buffering the body and refused `TooLarge` alone; longer
  frames close the connection with `GOAWAY` (`BadMessage`).
* `MESSAGE_BATCH` frames exceeding `max_batch_frame` or `max_batch` close the
  connection with `GOAWAY` (`BadMessage`).
* `STORE_BLOB` frames up to four times the attached `max_frame` are discarded
  without allocating the body and refused `Unsupported` for their request alone
  (the connection stays open; repeated small `STORE_BLOB` frames are each
  refused alone without exhausting the oversize-blob allowance). Longer
  `STORE_BLOB` frames, or truncated ones shorter than 11 bytes, close the
  connection with `GOAWAY` (`BadMessage`).
* `LOAD_BLOB` frames on an attached connection are refused `Unsupported` for
  their request alone, keeping the connection open.
* Replies (`OUTBOUND`) are **not** capped at 64 KiB by attaching: the server
  retains the outbound frame limit negotiated during `HELLO` (section 8.2).

#### Compatibility with older peers

| Client | Server | Behaviour |
|---|---|---|
| Version 1 (no hello) | `CAP_AFFINE` enabled | No `HELLO`, no `CAP_AFFINE`; type 9 ends the connection with `GOAWAY` (`BadMessage`, `"unknown frame type 9"`). |
| Version 2 without `CAP_AFFINE` | `CAP_AFFINE` enabled | Client ignores bit 2 in `HELLO` and reads field 9 (skipping any unknown field); `CAP_AFFINE` is not in use; type 9 ends the connection as unknown. |
| Version 2 with `CAP_AFFINE` | Version 1, older version 2, or `CAP_AFFINE` disabled | Server echoes hello or omits bit 2 from `HELLO`; client must not send `ATTACH`. If sent anyway, the server ends the connection as unknown type 9. |
| Version 2 with `CAP_AFFINE` | `CAP_AFFINE` enabled | Both name bit 2; client may send one `ATTACH` before its first request and wait for `ATTACHED`. |

## 8. Limits

### 8.1 What a client sends

The server's frame limits, with their defaults:

| Setting | Default | Limits |
|---|---|---|
| `max_frame` | 1,064,960 (1 MiB + 16 KiB) | a `MESSAGE`, each entry of a `MESSAGE_BATCH` (its body), and a frame of a skippable type |
| `max_blob_frame` | 67,174,463 (64 MiB + 65,599) | a `STORE_BLOB` |
| `max_batch_frame` | 4,194,368 (4 MiB + 64) | a `MESSAGE_BATCH` |
| `max_batch` | 4096 | the messages of a `MESSAGE_BATCH`, 1 to 65,535 |

No frame limit is below 1024. The server's gateway also limits each part of
a message: by default a name of 256 bytes, a key of 1024, a credential of
8 KiB, a payload of 1 MiB and a blob of 64 MiB. A part over its limit is
refused with `TooLarge`. A server refuses to start if its gateway allows a
message or a blob that does not fit its frames.

A client learns the server's limits from its hello and holds what it sends
to them. What happens to a frame over its limit:

* A `MESSAGE` over its limit by up to four times it, and the first
  `STORE_BLOB` on the connection over its limit by up to twice it, is read
  and thrown away as it arrives, and its request is refused with
  `TooLarge`. The connection goes on. Its request id is read from its first
  12 bytes; if it cannot be, the connection ends.
* Anything longer, a second `STORE_BLOB` over its limit, and a
  `LOAD_BLOB`, `PING` or `MESSAGE_BATCH` over its limit, or a frame of a
  skippable type over `max_frame`, is a protocol error, found from the
  frame's header alone. A blob's limit is large, so a server reads past at
  most one blob's worth of what it refuses on a connection.

### 8.2 What a server sends

The largest `OUTBOUND` the server sends is the larger of its `max_frame`
and its `max_blob_frame`, lowered to the largest frame the client takes:
what the client said in its hello, never taken to be less than 1024, or,
with no hello, 16 MiB and 65,599 bytes. A reply that would be longer is
replaced. In place of the reply to a command that was carried out, a
client that reads `Withheld` is sent `Withheld`, with the command's
position and the length of the reply, and any other client the refusal
`Internal`, whose outcome it then takes as not known. In place of any
other reply, the refusal `TooLarge`. Where capability 4 (`CAP_MARKS`) is in
use, a push's length includes the index of its fact, a varint of 1 to 5 bytes.
A push that would be longer than the frame ends the connection with a `GOAWAY`
of the code `TooLarge`, since dropping it would leave a gap the client could
not see.

Where `CAP_PROMISE` is in use, a reply that names a position comes wrapped
(section 6), which adds at most 16 bytes to it: the tag, an incarnation of
at most 5 bytes and a durable_through of at most 10. There the server's
own bound above is 16 bytes higher, and a client that names `CAP_PROMISE`
takes frames 16 bytes longer than it would without it.

An `OUTBOUND_BATCH` is at most 65,536 bytes and 4096 entries, and no more
than the server's own `max_batch_frame` and `max_batch`, whichever client
it goes to.

### 8.3 Flow and time

| Setting | Default | What happens at it |
|---|---|---|
| `max_in_flight` | 1024 | When this many requests are unanswered, the server takes no more until it has answered one. It reads on only for the pings at the front of what the client sent, at most 16 KiB ahead, and answers them (section 7.2). A client that goes on sending is held back by the transport's flow control. The server looks between frames, so a batch can take the count past it; the gateway still refuses each message past its own limit. |
| `max_subscriptions` | 1024 | A subscribe beyond it is refused with `RateLimited`. |
| `max_pending_output` | 4 MiB | While this much output waits for the client to take it, the server reads nothing, pings included. Replies are never dropped. A push that leaves more than this waiting closes the connection without a word: the client is too slow for its subscriptions. |
| `idle_timeout` | 60 s | A connection with no complete frame from the client for this long is closed with a `GOAWAY` of the code `ShuttingDown`, whose detail says so. Time during which the client waits for the server, with a request unanswered or output still on its way, does not count. A client with nothing to say sends a `PING`. |
| `min_rate` | 1024 bytes a second | A frame that has begun to arrive is held to this rate in place of the idle timeout: it may stand still for as long as the idle timeout, and the bytes that arrive buy time only at this rate. One that arrives more slowly closes the connection with a `GOAWAY` of the code `ShuttingDown`, whose detail says so, and what the frame held is let go at once. Output that waits for the client is held to the same rate with the write timeout. |
| `write_timeout` | 30 s | Output that the client does not take for this long, at the rate above, closes the connection without a word. It is also the longest a server waits for a client to take what was queued ahead of a `GOAWAY`. |
| `preface_timeout` | 5 s | Section 4. |

A server under memory pressure may send a `GOAWAY` with the code
`Overloaded` and close the connection, or, if it cannot hold even that,
close it without a word.

## 9. Errors and closing

A protocol error is any of: a frame whose length is zero; a frame of a type
that must be understood and is not known, in the direction it travels; a
frame over its limit, beyond what is refused alone (section 8.1); a body
that cannot be read; a hello field that cannot be read; and a stream that
ends inside a frame.

* **A server** answers a protocol error with a `GOAWAY` of the code
  `BadMessage`, whose detail says what was wrong, and reads nothing more.
* **A client** gives up the connection on a protocol error from the server.

A `GOAWAY` is the last frame a server sends. The frames queued before it are
sent first, then the `GOAWAY`, then the server ends its side of the stream.
Requests that were not answered by then get no answer: the outcome of each
is not known. Once it has sent a `GOAWAY` a server reads nothing more, so a
request that arrives after it is neither taken nor answered. A server sends
one on its own account too: `ShuttingDown` when it shuts down, when a
connection has been idle for the idle timeout and when a frame arrives
below the minimum rate (section 8.3), `Overloaded` when it is short of
memory, `TooLarge` for a push that does not fit a frame.

A server closes a connection without a `GOAWAY` on a bad preface and at the
preface timeout, when the client has not shown that it speaks the protocol;
when output, a `GOAWAY` among it, waits for the client past the write
timeout; for a client too slow for its pushes (section 8.3); when it is so
short of memory that it cannot hold a `GOAWAY`; and when the stream itself
fails. A client cannot tell these from a lost connection; for all of them,
the outcome of every request it has not had an answer to is not known.

A client that has finished ends its side of the stream between frames. The
server then answers the requests it still holds and ends its own side. A
client that ends its side inside a frame is sent a `GOAWAY` of the code
`BadMessage`.

## 10. What a client keeps to

A short list for a client written from this document:

1. Send `ZRW1`, then the hello as the first frame.
2. Number requests upward from 1, one id each; an unsubscribe carries the
   id of its subscription.
3. Until the server's answer to the hello, send no `MESSAGE_BATCH`, and keep
   to the limits of version 1 (section 4.4) or lower.
4. Take a `HELLO` or the echo of the hello as the answer; take an `OUTBOUND`
   or `OUTBOUND_BATCH` entry of a tag you do not know as a refusal whose
   outcome is not known; skip a frame of a type from `0x80` to `0xFF` you do
   not know; give up on any other frame you do not know.
5. Take a refusal code you do not know as one that may pass later, and skip
   what follows its detail. Name `CAP_WITHHELD` and take `Withheld` as a
   command carried out whose reply you cannot be sent; send it again with
   its idempotency key only to have the same answer.
6. Send a `PING` when you have sent nothing for a while, well within the
   server's idle timeout (field 11 of its hello, 60 seconds if it sends
   none); a missing `PONG` says the server or the path to it has gone. Keep to the server's `max_in_flight` and the server answers
   it however long its requests take (section 7.2).
7. Send nothing under the id of a subscription but its unsubscribe:
   anything else is refused, and the refusal ends the subscription (section
   7.1). Take any `Refused` under the id as its end, and a `Subscribed` that
   comes after it as the answer to the subscribe, which opens nothing
   (section 7.3).
8. After a `GOAWAY`, or a connection lost in any other way, take the outcome
   of every unanswered request as not known. Send again only what is safe
   to (section 7.4), and subscribe again after the mark of the last push you
   had, with the run its `Subscribed` gave (section 7.3). Nothing published to
   the log is missed or had twice. Signals sent while you were away do not
   come. After `Lagged`, follow the rule in section 7.3.
   What is sent again on a new connection may keep its request ids if it
   goes in the order of its ids and before anything new, which then has
   higher ids: a subscribe sent again keeps the rule of section 7.1.

## 11. Between nodes

The nodes of a group speak the peer protocol to each other, over plain TCP
or over TLS under the protocol identifier `zr-peer`. Its messages are those
of `crates/cluster/src/message.rs`, and the connections that carry them are
those of `crates/runtime/src/links.rs`. Where this section and that code
disagree, the code is what runs.

### 11.1 Frames

A connection between two nodes carries frames, each a `u32` length and then
that many bytes. Bit 31 of the length says whose frame it is:

* Bit 31 clear: a message of a partition's group, of the length given. A
  frame of length 0 holds nothing and is skipped.
* Bit 31 set: a frame of the node, of the length in the other 31 bits. It
  begins with a `u8` kind, a `u8` version of the kind and the `u32`
  CRC-32C (Castagnoli) of the rest of the frame.

A reader takes no frame, of either class, longer than the largest message
it takes, and closes the connection on one.

The kinds of frames of the node:

| Kind | What it carries |
|------|-----------------|
| 1 | The hello (section 11.2). |
| 2 | Reserved in an early design; never sent (placement gossip travels as version-2 partition messages instead; see below). |
| 3 | Reserved in an early design; never sent. |
| 4 | Reserved in an early design; never sent. |
| 5 | A control frame of the RDMA transport (`KIND_RDMA = 5`, version `1`). The first byte of what follows the CRC names it: 1 `Offer`, 2 `Accept`, 3 `No`, 4 `Switch`, 5 `Down`, 6 `Ping`, 7 `Pong`. |

Kinds 2 to 4 were reserved in an early design and are never sent; placement
gossip travels instead as version-2 partition messages with tags `20`
(`GossipPush`), `21` (`GossipDigest`), and `22` (`GossipDiff`) in the control
traffic class, alongside tag `23` (`LowWater`). Kind 5 is live on Linux glibc:
under `RdmaMode::Auto` or `RdmaMode::On` it sends `1 Offer`, `2 Accept`,
`3 No`, `4 Switch`, `5 Down`, `6 Ping`, and `7 Pong`, and even under the
default `RdmaMode::Off` a Linux glibc node answers a proven peer's `Offer`
with `3 No` (`NoReason::Off`). Non-Linux (and non-glibc Linux) builds skip
kind 5 as an unknown kind (step 5 of section 11.2). A new kind, or a new
first byte of kind 5, is added to this table in the same commit that first
sends it. A number once in the table is never given another meaning.

### 11.2 The hello

Every connection between nodes opens with a hello: a frame of the node of
kind 1, which each end sends once.

```
u32  length, with bit 31 set: Hello::read accepts a bare 22-byte body (26 framed
     bytes), while Hello::encode always writes field 2, giving body lengths
     36..=189 (0x8000_0024..=0x8000_00bd on the wire) and total wire lengths
     40..=193 bytes
u8   kind = 1
u8   version of the kind = 1
u32  CRC-32C of everything after it
u64  cluster id
u16  node number
u16  node number the hello is meant for: the replica dialled, or in an
     answer the node that dialled
u16  lowest version of the peer protocol the node speaks
u16  highest version of the peer protocol the node speaks
...  fields to the end of the frame: u8 id, u8 length, that many bytes
```

The cluster id is the group's: a node's links take it from the group they
carry, and a node whose links are set to name another does not start.

The bytes from the cluster id to the highest version are the fixed part,
which no later version of the kind changes: a later version only adds
fields, and a reader reads the fixed part whatever the version of the kind.
A reader skips a field whose id it does not know. The five defined fields
are:

| Id | Name | Value | Notes |
|----|------|-------|-------|
| 1 | `FIELD_ADDRESS` | 1 to 128 ASCII bytes (`"host:port"`, non-zero port) | Listening address the dialler says; omitted in answers and when unset. |
| 2 | `FIELD_PLACEMENT` | 12 bytes: `u32` partitions, `u64` routing seed fingerprint | How the node places keys. Always written by `Hello::encode`; defaults to `(0, 0)` when omitted by a bare hello. |
| 3 | `FIELD_KEEP_ALIVE` | 8 bytes: `u64` milliseconds (`>= 1`) | Dialler's optional keep-alive period; omitted in answers and when disabled. |
| 4 | `FIELD_PARTITION_RULE` | tag `0` (1 byte) for `WholeKey`, or tag `1`, `u8` `separator`, `u8` `fields` in `1..=4` (3 bytes) for `Prefix` | Same encoding as client hello field 12. Omitted for `WholeKey`; absent defaults to `WholeKey`. |
| 5 | `FIELD_WIRE_CAPS` | 6 bytes: three `u16` values (`min_supported_ver`, `max_supported_ver`, `active_wire_ver`) | Optional `PeerWireCaps` (`1 <= min <= active <= max`); omitted when unset. |

A repeated or malformed field 1, 2, 3, 4, or 5 is refused as no hello.

1. The node that dials makes the connection. Over TLS, the handshake and the
   proof of each end's replica number come first. It sends its hello, and
   then nothing until it has read the answer.
2. Until a hello has been read, a frame that is not a frame of the node of
   at most 1024 bytes closes the connection: a hello and its fields fit in
   that, and a node holds no more for a connection that has not yet said
   who it is. So do a hello of another kind, one of version 0 of the kind,
   one whose CRC does not match, one whose fields do not fill it, one with
   a repeated or mis-sized field 2, a repeated or malformed field 1, 3, 4, or
   5, one whose range holds no version (a
   lowest of 0, or a lowest above the highest), and a hello that has not
   come whole within the setup time, 2 seconds from the connection, over
   TLS as over plain TCP, however its bytes are spaced.
3. The node that accepts checks the cluster, that the hello is meant for
   it, the node, and how the peer places keys. A hello meant for another
   node is refused before the connection counts as that peer's, so a node
   with a wrong list of peers cannot take the place of a live connection.
   Over TLS the node must be the replica its certificate proved. Over plain
   TCP a node number that is a replica of the group is the sender each
   message on the connection must then name (rule 2 of section 11.4). It
   answers with its own hello, meant for the node that dialled, whether it
   takes the connection or not, so that the other end can tell why, and
   closes the connection if it does not take it.
4. The node that dialled checks the answer: the cluster, that it is meant
   for it, that the node is the one it dialled, how the peer places keys,
   and the version (section 11.3).
5. From then on, frames go one way, from the node that dialled. A frame of
   the node of a kind the reader does not know, a second hello among them,
   is skipped by its length and counted, as is a frame of length 0.

Over plain TCP nothing a hello says is proved, which is why plain links are
for a network the group trusts. Two things follow there. The answer tells
whoever dials the cluster id, before it has proved anything. And a node
keeps the reasons for the newest 16 refused links, each with a count of
how often it came again: hellos made up to differ from each other can push
the true reasons out of that record, though the counts of refused links
stay right.

### 11.3 The version of a link

Versions of the peer protocol are numbered from 1. Each node speaks a range
of them, from its lowest to its highest. Each end of a connection works out
the version of the link alone, from the two ranges: the lower of the two
highest, if it is not below the higher of the two lowest. When a node has
local `PeerWireCaps` configured (hello field 5), it further intersects that
range with both sides' `[min_supported_ver, max_supported_ver]` (treating a
peer without field 5 as having its hello version range and
`active_wire_ver = Versions::RELEASED.lowest().clamp(lowest, highest)`),
refuses the link if the intersection is empty, and clamps
`max(ours.active_wire_ver, theirs.active_wire_ver)` into the intersection so
upgraded pairs remain on the active wire version until Phase 2. Both ends get
the same answer, so no byte says it.

If the ranges share no version, both ends refuse the link, name why (no
shared version, with both ranges) and count it. The node that dialled tries
again later, since the other may be upgraded in the meantime. A hello of
another cluster, or a link that reached a node other than the one dialled,
is refused the same way, with a reason of its own; both ends of such a link
record the same reason, the node meant and the node reached.

Every message on a link is written and read at the link's version. Before
a link's first hello, a node encodes what it sends over it at the highest
version it speaks, the one most peers speak while a group is upgraded one
node at a time. A message encoded at another version than its link speaks
when it is to be written is dropped there, not sent, and counted as stale:
each time a link's version changes, as when a peer starts again with
another range, that is at most what waited in the link's queue and what
each partition encoded for that peer in the round it was in. The protocol
sends again what matters.

### 11.4 The rule

1. At a given version every message is frozen: its tag, its bytes, and that
   nothing follows them. A reader refuses bytes after a message.
2. Every message of every version begins with the same 15 bytes: a `u8`
   tag, the `u64` cluster id, the `u32` partition and the `u16` sender at
   bytes 13 and 14. A node reads them without knowing the version: the
   sender is checked against the node the connection proved, or over plain
   TCP the replica of the group its hello named, and a connection that
   sends a message from another is closed. What follows
   the sender may differ from one version to the next.
3. A change a node cannot do without, such as a field added to a message or
   a meaning changed, comes as a new version. A release that raises its
   newest version keeps the one before it in the range it speaks unless
   told otherwise, so that a node of the release before links with it and
   a group is upgraded one node at a time; a later release may drop it.
4. A field added at a version has a meaning stated for its absence, which
   holds at every version before it, since a node reads its peers at every
   version of its range. A value that a version cannot say is not sent at
   that version.
5. **An addition a node can do without comes as a new tag**, which a node that
   does not know it drops and counts while the link stays up; or, if it is
   not a partition's, as a new kind of frame of the node, which a node that
   does not know it skips and counts. Either is one a node can do without,
   and a node that sends it never waits on an answer to it from a node at
   an older version. Tag `23` (`Body::LowWater { low_water: u64 }`, control
   traffic class, 8-byte little-endian `low_water` payload after the 27-byte
   version-2 message header = 35 bytes total) uses this rule: a primary
   broadcasts its aggregated group `replay_low_water` when it advances so
   version-2+ backups can advance node-local cryptographic erasure gates at
   `LowWaterPassed`, while version-1 peers refuse encoding/decoding tag `23`
   and earlier version-2 builds drop and count `UnknownTag(23)` cleanly and
   fall back to `erase_deadline`.
6. The protocol identifier `zr-peer` names the framing below the hello. It
   does not change with the version.
7. Version 1 is the messages as release 0.2 sends them, with no hello, so a
   group of 0.2 is upgraded to 0.3 all at once. Version 2 is released
   (`NEWEST = 2`, `Versions::RELEASED` is `2..=2`): it gathers every field
   0.3 added to a message, and is spoken alone because 0.2 sent no hello.
   Release 0.4 adds optional rule-5 tags `18..=23` at version 2. A later
   release that adds a version speaks that version and the one before it
   (rule 3), so from then on a group is upgraded one node at a time.
