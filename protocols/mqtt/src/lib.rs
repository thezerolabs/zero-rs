//! MQTT 3.1.1 carrier with a plain binding.
//!
//! [`MqttCarrier`] speaks MQTT 3.1.1 as a server on a single-stream
//! connection. It turns publishes and subscriptions into gateway messages
//! and turns the replies into acknowledgements and pushes. The [`codec`]
//! module holds the packets themselves, in both directions.
//!
//! # The plain binding
//!
//! What a client asks for is in the topic. Topics are split at `/`, no level
//! may be empty, and a routing key is always one level.
//!
//! * PUBLISH to `c/<name>/<key>` is a command with that name and routing
//!   key, and the payload as its payload. A fourth level,
//!   `c/<name>/<key>/<idem>`, makes it safe to repeat: exactly 32 hex
//!   digits are the idempotency key itself, and the gateway derives the key
//!   of any other level with the deployment's routing seed.
//! * PUBLISH to `s/<name>/<key>` is a signal.
//! * PUBLISH to any other topic closes the connection.
//! * SUBSCRIBE to `t/<key>` subscribes to the routing key. Every item
//!   pushed for the subscription reaches the client as a PUBLISH to
//!   `t/<key>`, at the QoS granted. Any other filter, wildcards included,
//!   gets the failure return code.
//!
//! # How it behaves
//!
//! * CONNECT must be the first packet and must arrive within
//!   [`MqttConfig::connect_timeout`]. A client that starts with any other
//!   packet is closed at that packet's first byte: nothing of it is kept.
//!   Another protocol level is answered
//!   with return code 1, a will with return code 5, and an empty client
//!   identifier without the clean-session flag with return code 2; the
//!   connection is closed after each. An accepted CONNECT says whether a
//!   session was kept for the client: see [Sessions](#sessions).
//! * The password, if there is one, is the credential stamped on every
//!   message from the connection, and is judged with each. It is counted
//!   with what the carrier holds for the client; a CONNECT whose password
//!   the server's memory budget has no room for is answered with return
//!   code 3. The user name is not used.
//! * A session that is not kept, one with the clean-session flag, lasts as
//!   long as its connection, and so do its name (the client identifier,
//!   of any length the protocol allows) and the filters of its
//!   subscriptions: they are counted with what the carrier holds for the
//!   client. A CONNECT whose session name the budget has no room for is
//!   answered with return code 3, and a connection whose subscriptions
//!   take it past the budget is closed. A kept session charges its name and
//!   filters itself: see [Sessions](#sessions).
//! * With [`MqttConfig::require_credential`] set (enabled automatically by
//!   `Server` when its checks require a credential, unless overridden), the
//!   password is judged
//!   at CONNECT as well: the gateway is asked to judge a query named
//!   [`CONNECT_NAME`] that carries it, and sends it nowhere. A CONNECT with
//!   no password, or with one the gateway refuses as unauthorized, too
//!   large or malformed, is answered with return code 4; one refused for
//!   good on other grounds with return code 5; and one refused for now (a
//!   rate limit, a server that is stopping) with return code 3. The
//!   connection is closed after each.
//! * A QoS 1 PUBLISH is acknowledged when its reply arrives: `Accepted` or
//!   `Rejected` for a command, `Signalled` for a signal. MQTT 3.1.1 has no
//!   way to report a rejection, so a rejected command is acknowledged too.
//!   A refusal that would be repeated every time (unauthorized, forbidden,
//!   too large, bad message, unsupported, not found) closes the connection,
//!   at QoS 0 as well.
//! * A QoS 1 PUBLISH refused for now (the server is busy or stopping, a
//!   rate limit) is not acknowledged. MQTT 3.1.1 has no packet that says
//!   so, and a client sends a publish again only when it connects again.
//!   So nothing more is read; the publishes already in flight are answered,
//!   for up to [`MqttConfig::write_timeout`]; and then the connection ends
//!   cleanly. A client that keeps its session sends again what was not
//!   acknowledged when it reconnects. A QoS 0 PUBLISH refused for now is
//!   lost, as QoS 0 allows.
//! * When [`MqttConfig::max_inflight`] QoS 1 publishes are waiting for
//!   replies, the connection is not read until one completes.
//! * A SUBACK is sent once every filter of its SUBSCRIBE has an outcome. A
//!   request for QoS 1 or 2 is granted QoS 1, and QoS 0 is granted QoS 0.
//!   Subscribing again to a filter already subscribed to changes the QoS of
//!   its pushes from then on.
//! * A push at QoS 1 carries a packet identifier of its own and waits for
//!   the client's PUBACK. A client that leaves more than
//!   [`MqttConfig::max_unacknowledged`] of them unacknowledged is
//!   disconnected. A PUBACK for an identifier that waits for nothing is
//!   ignored.
//! * UNSUBSCRIBE is answered at once. From then on nothing more is sent for
//!   its filters.
//! * A SUBSCRIBE or an UNSUBSCRIBE that names more topic filters than
//!   [`MqttConfig::max_subscriptions`] closes the connection. It is not
//!   parsed past the first filter too many, so nothing is built for the
//!   rest of it. MQTT 3.1.1 has no answer that refuses a whole packet.
//! * If the gateway drops a subscription because the client fell behind, or
//!   ends one for any other reason of its own, the connection is closed. A
//!   client whose session is kept reconnects and is sent again what it may
//!   not have had (see Sessions below); any other subscribes again.
//! * A CONNECT with the client identifier of a connection that is open,
//!   from the same caller (see [Sessions](#sessions)), takes over: the
//!   older connection is closed (MQTT 3.1.1 section 3.1.4).
//! * The client is disconnected when nothing arrives for one and a half
//!   times its keep-alive interval (capped at [`MqttConfig::max_keep_alive`]
//!   when non-zero), or for [`MqttConfig::idle_timeout`] if
//!   it asked for no keep-alive, and when more than
//!   [`MqttConfig::max_pending_output`] bytes would have to wait for it to
//!   read.
//! * A client that owes bytes is held to a minimum rate. Output that waits
//!   for it, and a packet of its own that has begun to arrive, may stand
//!   still for [`MqttConfig::write_timeout`]. Bytes that move buy time only
//!   at [`MqttConfig::min_rate`], so a client that moves a byte now and
//!   then is disconnected as one that moves none is, while one that keeps
//!   to the rate never is. Output is owed faster by a connection that holds
//!   more than the minimum rate drains within [`MqttConfig::drain_time`].
//!
//! # Choices worth knowing
//!
//! * Time is never read. Until the first call to `drive`, `next_timeout`
//!   returns `Some(0)`, which asks the owner to call `drive` at once so the
//!   CONNECT deadline can be set from the time it passes in.
//! * A clean end (after DISCONNECT, after a refused CONNECT, after the
//!   client finishes its side) writes what is queued and then calls `finish`
//!   on the stream. Everything else closes the connection with a non-zero
//!   code and a short reason.
//! * QoS 2 is not supported. A QoS 2 PUBLISH closes the connection.
//! * Will messages and retained messages are not supported. The retain flag
//!   of a PUBLISH is ignored: MQTT 3.1.1 has no way to refuse it.
//! * A QoS 1 PUBLISH whose packet identifier is still waiting for its reply
//!   is taken for a repeat and dropped; the one PUBACK answers both.
//! * Any bytes arriving count for the keep-alive, not only whole packets.
//!   The keep-alive does not run while reading is held back. A packet that
//!   has begun has a time of its own beside it, which starts again with
//!   each packet.
//! * CONNACK, SUBACK, UNSUBACK and PINGRESP from the client close the
//!   connection.
//! * On a transport with many streams the carrier uses the first stream the
//!   client opens and turns the others away.
//! * A server that shuts down has nothing to tell an MQTT 3.1.1 client
//!   with: only the client may send DISCONNECT. The carrier leaves
//!   `shutdown` as the gateway defines it, which has the owner close the
//!   connection once nothing is on its way.
//!
//! # Sessions
//!
//! A client that connects with the clean-session flag off has its session
//! kept, in the [`Sessions`] table of the configuration, under its caller
//! and client identifier. The caller is the principal the gateway's checks
//! established when they judged the CONNECT, within its tenant: the
//! passwords of one principal are one caller, so a client whose password is
//! a token that rotates finds its session after the rotation, and a client
//! the checks know by its connection, as by a certificate, is a caller of
//! its own, password or not. One principal in two tenants is two callers.
//! Where the checks establish no principal (they let the client through
//! without saying who it is, or the gateway does not say), the caller is
//! the password the client presented, within the tenant the checks gave
//! it, if they gave one: two passwords are two callers, clients of two
//! tenants are two callers whatever they present, and every such client
//! of one tenant, or of none, without a password is the same caller. The
//! same identifier under another caller is another session, which neither
//! takes over nor ends the first. On a server whose checks accept any
//! password and establish no principal, each password is a caller with a
//! share of its own, so only the table's totals bound a flood of kept
//! sessions: a full table refuses new kept sessions until old ones have
//! been idle for [`SessionLimits::max_idle`]. The table holds keyed
//! digests of principals, tenants and passwords, never a principal, a
//! tenant or a password. A session is the client's subscriptions,
//! each with the QoS granted and, at QoS 1, the position in the log up to
//! which the client has had everything: the position the subscription was
//! made at, then that of the last record whose pushes were all
//! acknowledged, each with every push before it. The items a record
//! publishes share its position, and a record counts only once a push from
//! a later one has been sent, since until then more of its items may be to
//! come. The messages themselves are in the log, not in the session.
//!
//! * When the client comes back with the flag off, CONNACK says session
//!   present = 1, and its subscriptions are made again without a SUBSCRIBE.
//!   Those at QoS 1 push what was published after that position, so the
//!   client may see again pushes it had acknowledged, those of the last
//!   record at least; those at QoS 0 push what is published from then on.
//!   Pushes sent again carry new packet identifiers and DUP = 0.
//! * With the flag on, a kept session is ended, and CONNACK says session
//!   present = 0. The session lasts as long as the connection.
//! * If the log no longer holds what a session missed, the gateway makes
//!   the subscription and says at once that it lags. A subscription made
//!   again from a position that lags before anything has been pushed for it
//!   is taken for that: the connection is closed and the session ended, so
//!   the client
//!   is told no session is present when it next connects, and starts
//!   afresh. One that lags later is kept, and resumes where it got to. A
//!   session whose subscriptions cannot be made again for now is answered
//!   with return code 3, or its connection closed, and is kept for the next
//!   try. One with a subscription that the gateway refuses for good, as it
//!   would at every try, is answered the same way and ended.
//! * Nothing is kept, and no session is ended or taken over, for a client
//!   whose password the gateway has not judged and accepted: a CONNECT
//!   that would do any of these is judged first, as every CONNECT is where
//!   a credential is required. So is a CONNECT with the clean-session flag
//!   on whose client identifier a client the gateway judged has used, under
//!   any caller, while its session lasts: only the checks can say whether
//!   it is the same caller. One the gateway refuses is answered as a
//!   refused CONNECT is, and changes nothing. A CONNECT with the flag on
//!   for an identifier no judged client holds is not judged; its session
//!   lasts as long as its connection, under its password, and a later
//!   CONNECT with the same identifier and password, judged and given any
//!   principal or tenant, takes it over.
//! * Sessions are held in memory: a server that restarts has none, and
//!   says so. What a kept session holds is charged to the server's memory
//!   budget from the moment it is kept, and counted against the bounds of
//!   [`SessionLimits`]: sessions and bytes in all, sessions and bytes for
//!   one caller. A client that asks for a session to be kept when the
//!   budget, the table or its caller's share has no room is answered with
//!   return code 3, and a subscription with no room gets the failure
//!   return code. No session is ended to make room: one client cannot
//!   end another's. A client identifier longer than the bound for a kept
//!   session is answered with return code 2.
//! * A kept session that no connection has held for the bound's time (a
//!   day by default) is ended at the next drive of any MQTT connection
//!   that shares the table, or at the next CONNECT that names any session,
//!   whichever comes first, and what it held is given back then. One drive
//!   ends at most 32, the oldest first, and the next drive goes on. When
//!   none is due, the sweep at the start of a drive takes no lock and costs
//!   one load of an atomic; the rest of the drive still locks the table for
//!   what its own connection does. A drive that finds the table locked by
//!   another connection ends none and does not wait for it, so a session
//!   can outlive its time by the drives that found the lock taken. A
//!   CONNECT ends every session that is due, as many as the table's
//!   `max_kept`, while it holds the lock. Where no MQTT connection is
//!   driven, none is ended: such sessions stay counted in the table and
//!   charged to the memory budget until a connection is driven again.
//! * A signal is pushed only to the connections there are when it is
//!   signalled: a session does not catch up on signals.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod binding;
mod carrier;
pub mod codec;
mod config;
mod session;

pub use carrier::{CONNECT_NAME, MqttCarrier};
pub use config::MqttConfig;
pub use session::{SessionLimits, Sessions};
