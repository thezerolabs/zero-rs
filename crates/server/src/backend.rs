//! The gateway's backend in a server: an edge port of the runtime.

use bytes::Bytes;
use zr_core::{App, BlobRef, CodecError, IdemDomain, IdemKey, PartitionId, Refusal, RefusalCode};
use zr_gateway::{Backend, Kind, Message, Outbound, Reply, RequestId};
use zr_runtime::{EdgeEvent, EdgePort, Origin, Outcome};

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

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        self.port.derive_idem(domain, input)
    }

    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        let Message {
            kind,
            request,
            name,
            key,
            payload,
            idem,
            after,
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
                let origin = Origin {
                    key: key.into(),
                    principal: principal.into(),
                    tenant: tenant.into(),
                };
                self.port.command(conn, request, origin, idem, command)
            }
            Kind::Query => {
                let query = self
                    .port
                    .app()
                    .decode_query(name, &payload)
                    .map_err(codec_refusal)?;
                let origin = Origin {
                    key: key.into(),
                    principal: principal.into(),
                    tenant: tenant.into(),
                };
                self.port.query(
                    conn,
                    request,
                    origin,
                    after.map(|at| at.position().lsn),
                    query,
                )
            }
            Kind::Signal => self.port.signal_for(conn, request, tenant, key, payload),
            Kind::Subscribe => {
                let after = after.map(|at| at.mark());
                self.port.subscribe_for(conn, request, tenant, key, after)
            }
            Kind::Unsubscribe => self.port.unsubscribe_for(conn, request, tenant, key),
            Kind::WaitDurable | Kind::Boundaries => Err(codec_refusal(CodecError::unsupported())),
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
pub(crate) fn delivery<A: App>(app: &A, event: EdgeEvent<A>, buf: &mut Vec<u8>) -> (u64, Delivery) {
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
            Outcome::Ended { refusal, .. } => return (conn, Delivery::Ended(request, refusal)),
            Outcome::Refused(refusal) => Reply::Refused(refusal),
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
    (conn, Delivery::Out(Outbound::new(request, reply)))
}
