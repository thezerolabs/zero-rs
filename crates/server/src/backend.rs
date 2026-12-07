//! The gateway's backend in a server: an edge port of the runtime.

use bytes::Bytes;
use zr_core::{
    App, BlobRef, CodecError, IdemDomain, IdemKey, PartitionId, PartitionRule, Promise, Refusal,
    RefusalCode,
};
use zr_gateway::message::Promised;
use zr_gateway::{Backend, Kind, Message, Outbound, Reply, RequestId, codec};
use zr_runtime::{EdgeEvent, EdgePort, EdgeRelease, Origin, Outcome};

/// Decodes admitted messages on the edge core and queues them on the edge
/// port.
pub(crate) struct EdgeBackend<A: App> {
    pub(crate) port: EdgePort<A>,
}

fn codec_refusal(error: CodecError) -> Refusal {
    if error == CodecError::unsupported() {
        Refusal::new(RefusalCode::Unsupported, error.0)
    } else {
        Refusal::new(RefusalCode::BadMessage, error.0)
    }
}

impl<A: App> Backend for EdgeBackend<A> {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.port.partition_of(key)
    }

    fn partition_rule(&self) -> PartitionRule {
        self.port.partition_rule()
    }

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        self.port.derive_idem(domain, input)
    }

    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        codec::check_promised(&message).map_err(codec_refusal)?;
        let Message {
            kind,
            request,
            name,
            key,
            payload,
            idem,
            after,
            after_incarnation,
            promise,
            principal,
            tenant,
            ..
        } = message;
        let name = std::str::from_utf8(&name).unwrap_or("");
        match kind {
            Kind::Command => {
                let command = self
                    .port
                    .app()
                    .decode_command(name, &payload)
                    .map_err(codec_refusal)?;
                let origin = Origin::new(key, principal, tenant);
                self.port
                    .command_with(conn, request, origin, idem, command, promise)
            }
            Kind::Query => {
                let query = self
                    .port
                    .app()
                    .decode_query(name, &payload)
                    .map_err(codec_refusal)?;
                let origin = Origin::new(key, principal, tenant);
                self.port.query_with(
                    conn,
                    request,
                    origin,
                    after.map(|at| at.position().lsn),
                    after_incarnation,
                    query,
                    promise,
                )
            }
            Kind::Signal => self.port.signal_for(conn, request, tenant, key, payload),
            Kind::Subscribe => {
                let after = after.map(|at| at.mark());
                self.port.subscribe_with(
                    conn,
                    request,
                    tenant,
                    key,
                    after,
                    after_incarnation,
                    promise,
                )
            }
            Kind::Unsubscribe => self.port.unsubscribe_for(conn, request, tenant, key),
            Kind::WaitDurable => {
                let pos = after
                    .ok_or_else(|| {
                        codec_refusal(CodecError::new("a wait durable names no position"))
                    })?
                    .position();
                let incarnation = after_incarnation.ok_or_else(|| {
                    codec_refusal(CodecError::new("a wait durable names no incarnation"))
                })?;
                self.port
                    .wait_durable(conn, request, tenant, pos.partition, incarnation, pos.lsn)
            }
            Kind::Boundaries => {
                let pos = after
                    .ok_or_else(|| {
                        codec_refusal(CodecError::new("a boundaries request names no partition"))
                    })?
                    .position();
                self.port
                    .boundaries(conn, request, tenant, pos.partition, after_incarnation)
            }
        }
    }

    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes) {
        // A drop that finds the queue full is kept by the port and sent
        // again, so it is never lost.
        let _sent_now = self.port.drop_subscription(conn, request, key);
    }

    fn store_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.port.store_blob_for(conn, request, tenant, data)
    }

    fn load_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.port.load_blob_for(conn, request, tenant, blob)
    }
}

/// What an edge event becomes on its way to a connection.
pub(crate) enum Delivery {
    /// A reply or a push, to pass through the gateway.
    Out(Outbound),
    /// A subscription ended by the server.
    Ended(RequestId, Refusal),
}

fn encoded(buf: &mut Vec<u8>, encode: impl FnOnce(&mut Vec<u8>)) -> Bytes {
    buf.clear();
    encode(buf);
    Bytes::copy_from_slice(buf)
}

/// Turns an edge event into what is delivered, encoding the application's
/// values on this core. Returns the connection it is for.
pub(crate) fn delivery<A: App>(
    app: &A,
    event: EdgeEvent<A>,
    released: Option<EdgeRelease>,
    buf: &mut Vec<u8>,
) -> (u64, Delivery) {
    let (conn, request) = event.target();
    let reply = match event {
        EdgeEvent::Outcome { outcome, .. } => match outcome {
            Outcome::Accepted {
                position, reply, ..
            } => Reply::Accepted {
                position,
                body: encoded(buf, |out| app.encode_client_reply(&reply, out)),
            },
            Outcome::Rejected(rejection) => Reply::Rejected {
                body: encoded(buf, |out| app.encode_rejection(&rejection, out)),
            },
            Outcome::Answer { position, answer } => Reply::Answer {
                position,
                body: encoded(buf, |out| app.encode_answer(&answer, out)),
            },
            Outcome::Signalled => Reply::Signalled,
            Outcome::Subscribed { mark } => Reply::Subscribed { mark },
            Outcome::Unsubscribed => Reply::Unsubscribed,
            Outcome::Push { key, place, body } => Reply::Push {
                topic: key,
                place,
                body,
            },
            Outcome::Lagged { key, position } => Reply::Lagged {
                topic: key,
                position,
            },
            Outcome::Ended { refusal, .. } => return (conn, Delivery::Ended(request, *refusal)),
            Outcome::Durable {
                incarnation,
                position,
            } => Reply::Durable {
                incarnation,
                position,
            },
            Outcome::Boundaries(boundaries) => Reply::Boundaries { boundaries },
            Outcome::Refused(refusal) => Reply::Refused(refusal),
            _ => Reply::Refused(Refusal::new(
                RefusalCode::Internal,
                "unexpected outcome from engine",
            )),
        },
        EdgeEvent::BlobStored { result, .. } => match result {
            Ok(blob) => Reply::BlobStored { blob },
            Err(refusal) => Reply::Refused(refusal),
        },
        EdgeEvent::Blob { result, .. } => match result {
            Ok((blob, body)) => Reply::Blob { blob, body },
            Err(refusal) => Reply::Refused(refusal),
        },
    };
    let promised = reply.position().and_then(|pos| {
        released.map(|r| {
            // Under relaxed durability every gate is 0, so the engine reports
            // `Promise::Durable` even when `pos.lsn > durable_through`.
            // `Outbound::promise()` treats `pos.lsn > durable_through` as
            // `Replicated`, so clamp up when the engine promised `Durable`.
            let durable_through = match r.release.promise {
                Promise::Durable => r.release.durable_through.max(pos.lsn),
                Promise::Replicated => r.release.durable_through,
            };
            Promised {
                incarnation: r.incarnation,
                durable_through,
            }
        })
    });
    let mut outbound = Outbound::new(request, reply);
    outbound.promised = promised;
    (conn, Delivery::Out(outbound))
}
