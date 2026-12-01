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
//!   `c/<name>/<key>/<idem>`, makes it safe to repeat: see [`idem_key`].
//! * PUBLISH to `s/<name>/<key>` is a signal.
//! * PUBLISH to any other topic closes the connection.
//! * SUBSCRIBE to `t/<key>` subscribes to the routing key. Every item
//!   pushed for the subscription reaches the client as a QoS 0 PUBLISH to
//!   `t/<key>`. Any other filter, wildcards included, gets the failure
//!   return code.
//!
//! # How it behaves
//!
//! * CONNECT must be the first packet and must arrive within
//!   [`MqttConfig::connect_timeout`]. A client that starts with any other
//!   packet is closed at that packet's first byte: nothing of it is kept.
//!   Another protocol level is answered
//!   with return code 1, a will with return code 5, and an empty client
//!   identifier without the clean-session flag with return code 2; the
//!   connection is closed after each. An accepted CONNECT is answered with
//!   session present = 0: no session state is kept.
//! * The password, if there is one, is the credential stamped on every
//!   message from the connection, and is judged with each. It is counted
//!   with what the carrier holds for the client; a CONNECT whose password
//!   the server's memory budget has no room for is answered with return
//!   code 3. The user name is not used.
//! * With [`MqttConfig::require_credential`] set, the password is judged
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
//!   A refusal is not acknowledged, and the client sends the message again.
//!   A refusal that would be repeated every time (unauthorized, forbidden,
//!   too large, bad message, unsupported, not found) closes the connection,
//!   at QoS 0 as well.
//! * When [`MqttConfig::max_inflight`] QoS 1 publishes are waiting for
//!   replies, the connection is not read until one completes.
//! * A SUBACK is sent once every filter of its SUBSCRIBE has an outcome. A
//!   request for QoS 1 or 2 is granted QoS 1, though pushes are sent at
//!   QoS 0.
//! * UNSUBSCRIBE is answered at once. From then on nothing more is sent for
//!   its filters.
//! * A SUBSCRIBE or an UNSUBSCRIBE that names more topic filters than
//!   [`MqttConfig::max_subscriptions`] closes the connection. It is not
//!   parsed past the first filter too many, so nothing is built for the
//!   rest of it. MQTT 3.1.1 has no answer that refuses a whole packet.
//! * If the gateway drops a subscription because the client fell behind, or
//!   ends one for any other reason of its own, the connection is closed: the
//!   client reconnects and subscribes again.
//! * The client is disconnected when nothing arrives for one and a half
//!   times its keep-alive interval, or for [`MqttConfig::idle_timeout`] if
//!   it asked for no keep-alive, and when more than
//!   [`MqttConfig::max_pending_output`] bytes would have to wait for it to
//!   read.
//! * A client that owes bytes is held to a minimum rate. Output that waits
//!   for it, and a packet of its own that has begun to arrive, may stand
//!   still for [`MqttConfig::write_timeout`]. Bytes that move buy time only
//!   at [`MqttConfig::min_rate`], so a client that moves a byte now and
//!   then is disconnected as one that moves none is, while one that keeps
//!   to the rate never is.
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
//! * Will messages, retained messages and session state are not supported.
//!   The retain flag of a PUBLISH is ignored.
//! * A QoS 1 PUBLISH whose packet identifier is still waiting for its reply
//!   is taken for a repeat and dropped; the one PUBACK answers both.
//! * Any bytes arriving count for the keep-alive, not only whole packets.
//!   The keep-alive does not run while reading is held back. A packet that
//!   has begun has a time of its own beside it, which starts again with
//!   each packet.
//! * A PUBACK from the client is ignored. CONNACK, SUBACK, UNSUBACK and
//!   PINGRESP from the client close the connection.
//! * On a transport with many streams the carrier uses the first stream the
//!   client opens and turns the others away.
//! * A server that shuts down has nothing to tell an MQTT 3.1.1 client
//!   with: only the client may send DISCONNECT. The carrier leaves
//!   `shutdown` as the gateway defines it, which has the owner close the
//!   connection once nothing is on its way.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod binding;
mod carrier;
pub mod codec;
mod config;

pub use binding::idem_key;
pub use carrier::{CONNECT_NAME, MqttCarrier};
pub use config::MqttConfig;
