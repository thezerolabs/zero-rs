//! The gateway's backend in a server: an edge port of the runtime.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
#[cfg(feature = "latency-breakdown")]
use zr_core::Nanos;
use zr_core::{
    App, BlobRef, CodecError, IdemDomain, IdemKey, Incarnation, PartitionId, PartitionRule,
    Promise, Refusal, RefusalCode,
};
use zr_gateway::message::Promised;
use zr_gateway::{Backend, Kind, Message, Outbound, Reply, RequestId, codec};
#[cfg(feature = "latency-breakdown")]
use zr_runtime::RequestStamps;
use zr_runtime::{EdgeEvent, EdgePort, EdgeRelease, Origin, Outcome, OwnedIngressPermit};

use crate::dock::{Dock, PlaceGuard, ReserveError};
use crate::ingress_shed::{EdgeIngressShedder, overloaded_refusal};

enum PermitSlot {
    One(OwnedIngressPermit),
    Many(Vec<OwnedIngressPermit>),
}

/// Decodes admitted messages on the serving core (an edge thread, or a
/// partition thread when running as a resident) and queues them on its port.
pub(crate) struct EdgeBackend<A: App> {
    port: Option<EdgePort<A>>,
    /// Per-partition docks shared with every edge thread when
    /// `attach_to_partitions` is enabled; `None` on residents or when off.
    pub(crate) docks: Option<Arc<[Arc<Dock>]>>,
    /// Optional server-wide hard ingress queue-depth shedder.
    ingress_shedder: Option<EdgeIngressShedder>,
    /// Active RAII ingress permits held while admitted requests are in flight
    /// on `port`, keyed by `(conn, request, is_blob)`.
    ingress_permits: HashMap<(u64, RequestId, bool), PermitSlot>,
    /// Whether the connection currently being driven may advertise
    /// `CAP_AFFINE` in its native hello.
    pub(crate) allow_attach: bool,
    /// Whether the connection currently being driven may be handed over to a
    /// partition resident (`Phase::Running`, `Upgrade::No`, unpooled).
    pub(crate) can_attach_conn: bool,
    /// Whether the owning edge is draining for shutdown.
    pub(crate) draining: bool,
    /// Pending hand-over reserved during `Carrier::drive`, taken immediately
    /// afterward by `Edge::serve`.
    pub(crate) pending_attach: Option<(u64, PartitionId, PlaceGuard)>,
    /// Cumulative requests routed by a partition resident to a partition other
    /// than its own.
    pub(crate) foreign_routed: u64,
    /// Monotonic read timestamp of the connection currently being driven.
    #[cfg(feature = "latency-breakdown")]
    pub(crate) current_read_at: Option<Nanos>,
}

impl<A: App> EdgeBackend<A> {
    /// Wraps `port` with optional per-partition attach `docks` and optional
    /// server-wide `ingress_shedder`.
    pub(crate) fn new(
        port: EdgePort<A>,
        docks: Option<Arc<[Arc<Dock>]>>,
        ingress_shedder: Option<EdgeIngressShedder>,
    ) -> EdgeBackend<A> {
        EdgeBackend {
            port: Some(port),
            docks,
            ingress_shedder,
            ingress_permits: HashMap::new(),
            allow_attach: false,
            can_attach_conn: false,
            draining: false,
            pending_attach: None,
            foreign_routed: 0,
            #[cfg(feature = "latency-breakdown")]
            current_read_at: None,
        }
    }

    /// Takes ownership of the underlying port during clean resident shutdown
    /// so it can be returned to the runtime's reusable pool.
    pub(crate) fn take_port(&mut self) -> Option<EdgePort<A>> {
        self.ingress_permits.clear();
        self.port.take()
    }

    /// Flushes queued cross-partition sends on the underlying port.
    pub(crate) fn flush_port(&mut self) {
        if let Some(port) = &mut self.port {
            port.flush();
        }
    }

    /// Pops the next outcome and optional release metadata from the port.
    #[cfg(not(feature = "latency-breakdown"))]
    pub(crate) fn poll_released(&mut self) -> Option<(EdgeEvent<A>, Option<EdgeRelease>)> {
        let item = self.port.as_mut().and_then(EdgePort::poll_released);
        if let Some((event, _)) = &item {
            self.release_ingress_permit_for_event(event);
        }
        item
    }

    /// Pops the next outcome, optional release metadata, and per-request
    /// monotonic timestamps from the port.
    #[cfg(feature = "latency-breakdown")]
    pub(crate) fn poll_released_stamped(
        &mut self,
    ) -> Option<(EdgeEvent<A>, Option<EdgeRelease>, Option<RequestStamps>)> {
        let item = self.port.as_mut().and_then(EdgePort::poll_released_stamped);
        if let Some((event, _, _)) = &item {
            self.release_ingress_permit_for_event(event);
        }
        item
    }

    #[inline]
    fn acquire_ingress_permit(&self) -> Result<Option<OwnedIngressPermit>, Refusal> {
        match &self.ingress_shedder {
            Some(shedder) => shedder.admit_owned().map(Some).map_err(overloaded_refusal),
            None => Ok(None),
        }
    }

    #[inline]
    fn track_ingress_permit(
        &mut self,
        conn: u64,
        request: RequestId,
        is_blob: bool,
        permit: Option<OwnedIngressPermit>,
    ) {
        let Some(permit) = permit else { return };
        match self.ingress_permits.remove(&(conn, request, is_blob)) {
            None => {
                self.ingress_permits
                    .insert((conn, request, is_blob), PermitSlot::One(permit));
            }
            Some(PermitSlot::One(first)) => {
                self.ingress_permits.insert(
                    (conn, request, is_blob),
                    PermitSlot::Many(vec![first, permit]),
                );
            }
            Some(PermitSlot::Many(mut list)) => {
                list.push(permit);
                self.ingress_permits
                    .insert((conn, request, is_blob), PermitSlot::Many(list));
            }
        }
    }

    #[inline]
    fn release_ingress_permit_for_event(&mut self, event: &EdgeEvent<A>) {
        if self.ingress_permits.is_empty() || !event.is_answer() {
            return;
        }
        let (conn, request) = event.target();
        let is_blob = !matches!(event, EdgeEvent::Outcome { .. });
        if let Some(slot) = self.ingress_permits.remove(&(conn, request, is_blob)) {
            match slot {
                PermitSlot::One(_dropped) => {}
                PermitSlot::Many(mut list) => {
                    let _dropped = list.pop();
                    if list.len() == 1 {
                        let only = list.pop().expect("len == 1");
                        self.ingress_permits
                            .insert((conn, request, is_blob), PermitSlot::One(only));
                    } else if !list.is_empty() {
                        self.ingress_permits
                            .insert((conn, request, is_blob), PermitSlot::Many(list));
                    }
                }
            }
        }
    }

    /// Number of held subscription drops/unsubscribes waiting at the port.
    pub(crate) fn undropped(&self) -> usize {
        self.port.as_ref().map_or(0, EdgePort::undropped)
    }

    /// Prepares the port for sleep (`EdgePort::sleep`).
    pub(crate) fn sleep_port(&mut self) -> bool {
        self.port.as_mut().is_some_and(EdgePort::sleep)
    }

    /// Marks the port awake again (`EdgePort::awake`).
    pub(crate) fn awake_port(&self) {
        if let Some(port) = &self.port {
            port.awake();
        }
    }

    /// Drops a subscription directly on the port (used when capping an
    /// oversize push during budgeted hand-out).
    pub(crate) fn drop_subscription_raw(&mut self, conn: u64, request: RequestId, key: Bytes) {
        if let Some(port) = &mut self.port {
            let _ = port.drop_subscription(conn, request, key);
        }
    }

    /// Consumes a pending partition hand-over reserved during `Carrier::drive`.
    pub(crate) fn take_pending_attach(&mut self) -> Option<(u64, PartitionId, PlaceGuard)> {
        self.pending_attach.take()
    }

    /// Counts a request routed on a partition resident when `target` is a
    /// different partition than the resident's own.
    fn note_route_partition(&mut self, target: PartitionId) {
        if let Some(own) = self.port.as_ref().and_then(EdgePort::resident_partition)
            && target != own
        {
            self.foreign_routed = self.foreign_routed.saturating_add(1);
        }
    }
}

fn codec_refusal(error: CodecError) -> Refusal {
    if error == CodecError::unsupported() {
        Refusal::new(RefusalCode::Unsupported, error.0)
    } else {
        Refusal::new(RefusalCode::BadMessage, error.0)
    }
}

fn port_closed_refusal() -> Refusal {
    Refusal::new(RefusalCode::Stopped, "the serving port is closed")
}

#[cfg(feature = "latency-breakdown")]
#[inline]
fn arm_stamps<A: App>(
    port: &mut EdgePort<A>,
    conn: u64,
    request: u64,
    current_read_at: Option<Nanos>,
) {
    let decode_at = zr_runtime::stamp_now();
    let read_at = current_read_at.unwrap_or(decode_at);
    port.set_next_stamps(conn, request, read_at, decode_at);
}

impl<A: App> Backend for EdgeBackend<A> {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.port.as_ref().map_or(0, |port| port.partition_of(key))
    }

    fn partition_rule(&self) -> PartitionRule {
        self.port
            .as_ref()
            .map_or(PartitionRule::WholeKey, EdgePort::partition_rule)
    }

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        self.port
            .as_ref()
            .map_or(IdemKey(0), |port| port.derive_idem(domain, input))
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
            background_catch_up,
            ..
        } = message;
        let permit = if kind != Kind::Unsubscribe {
            self.acquire_ingress_permit()?
        } else {
            None
        };
        #[cfg(feature = "latency-breakdown")]
        let current_read_at = self.current_read_at;
        let Some(port) = &mut self.port else {
            return Err(port_closed_refusal());
        };
        let is_resident = port.resident_partition().is_some();
        let name = std::str::from_utf8(&name).unwrap_or("");
        let res = match kind {
            Kind::Command => {
                let command = port
                    .app()
                    .decode_command(name, &payload)
                    .map_err(codec_refusal)?;
                let target = is_resident.then(|| port.partition_of(&key));
                let mut origin = Origin::new(key, principal, tenant);
                if background_catch_up {
                    origin = origin.with_admission(zr_runtime::AdmissionClass::BackgroundCatchUp);
                }
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.command_with(conn, request, origin, idem, command, promise)
                    .map(|()| target)
            }
            Kind::Query => {
                let query = port
                    .app()
                    .decode_query(name, &payload)
                    .map_err(codec_refusal)?;
                let target = is_resident.then(|| port.partition_of(&key));
                let mut origin = Origin::new(key, principal, tenant);
                if background_catch_up {
                    origin = origin.with_admission(zr_runtime::AdmissionClass::BackgroundCatchUp);
                }
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.query_with(
                    conn,
                    request,
                    origin,
                    after.map(|at| at.position().lsn),
                    after_incarnation,
                    query,
                    promise,
                )
                .map(|()| target)
            }
            Kind::Signal => {
                let target = is_resident.then(|| port.partition_of(&key));
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.signal_for(conn, request, tenant, key, payload)
                    .map(|()| target)
            }
            Kind::Subscribe => {
                // A subscribe from the network is always judged by
                // `App::admit`, as the empty caller if no check named one:
                // only the embedding program's own subscribe is not.
                let target = is_resident.then(|| port.partition_of(&key));
                let after = after.map(|at| at.mark());
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.subscribe_as_with(
                    conn,
                    request,
                    tenant,
                    key,
                    after,
                    after_incarnation,
                    promise,
                    principal,
                )
                .map(|()| target)
            }
            Kind::Unsubscribe => {
                let target = is_resident.then(|| port.partition_of(&key));
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.unsubscribe_for(conn, request, tenant, key)
                    .map(|()| target)
            }
            Kind::WaitDurable => {
                let pos = after
                    .ok_or_else(|| {
                        codec_refusal(CodecError::new("a wait durable names no position"))
                    })?
                    .position();
                let incarnation = after_incarnation.ok_or_else(|| {
                    codec_refusal(CodecError::new("a wait durable names no incarnation"))
                })?;
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.wait_durable(
                    conn,
                    request,
                    tenant,
                    pos.partition,
                    Incarnation(incarnation),
                    pos.lsn,
                )
                .map(|()| is_resident.then_some(pos.partition))
            }
            Kind::Boundaries => {
                let pos = after
                    .ok_or_else(|| {
                        codec_refusal(CodecError::new("a boundaries request names no partition"))
                    })?
                    .position();
                #[cfg(feature = "latency-breakdown")]
                arm_stamps(port, conn, request, current_read_at);
                port.boundaries(conn, request, tenant, pos.partition, after_incarnation)
                    .map(|()| is_resident.then_some(pos.partition))
            }
            _ => Err(Refusal::new(
                RefusalCode::Unsupported,
                "unsupported request kind",
            )),
        };
        #[cfg(feature = "latency-breakdown")]
        if res.is_err() {
            port.clear_next_stamps();
        }
        let target = res?;
        self.track_ingress_permit(conn, request, false, permit);
        if let Some(target) = target {
            self.note_route_partition(target);
        }
        Ok(())
    }

    fn subscribe_as(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        if message.kind != Kind::Subscribe {
            return self.route(conn, message);
        }
        codec::check_promised(&message).map_err(codec_refusal)?;
        let permit = self.acquire_ingress_permit()?;
        let Message {
            request,
            key,
            after,
            after_incarnation,
            promise,
            principal,
            tenant,
            ..
        } = message;
        #[cfg(feature = "latency-breakdown")]
        let current_read_at = self.current_read_at;
        let Some(port) = &mut self.port else {
            return Err(port_closed_refusal());
        };
        let target = port
            .resident_partition()
            .is_some()
            .then(|| port.partition_of(&key));
        let after = after.map(|at| at.mark());
        #[cfg(feature = "latency-breakdown")]
        arm_stamps(port, conn, request, current_read_at);
        let res = port.subscribe_as_with(
            conn,
            request,
            tenant,
            key,
            after,
            after_incarnation,
            promise,
            principal,
        );
        #[cfg(feature = "latency-breakdown")]
        if res.is_err() {
            port.clear_next_stamps();
        }
        res?;
        self.track_ingress_permit(conn, request, false, permit);
        if let Some(target) = target {
            self.note_route_partition(target);
        }
        Ok(())
    }

    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes) {
        // A drop that finds the queue full is kept by the port and sent
        // again, so it is never lost.
        if let Some(port) = &mut self.port {
            let _sent_now = port.drop_subscription(conn, request, key);
        }
    }

    fn store_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        let permit = self.acquire_ingress_permit()?;
        let Some(port) = &mut self.port else {
            return Err(port_closed_refusal());
        };
        if port.resident_partition().is_some() {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "blob frames are not allowed on an attached connection",
            ));
        }
        port.store_blob_for(conn, request, tenant, data)?;
        self.track_ingress_permit(conn, request, true, permit);
        Ok(())
    }

    fn load_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        let permit = self.acquire_ingress_permit()?;
        let Some(port) = &mut self.port else {
            return Err(port_closed_refusal());
        };
        if port.resident_partition().is_some() {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "blob frames are not allowed on an attached connection",
            ));
        }
        port.load_blob_for(conn, request, tenant, blob)?;
        self.track_ingress_permit(conn, request, true, permit);
        Ok(())
    }

    fn attach(&mut self, conn: u64, partition: PartitionId) -> Result<(), Refusal> {
        let Some(port) = &self.port else {
            return Err(port_closed_refusal());
        };
        let Some(docks) = self.docks.as_ref() else {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "partition-affine connections are not enabled",
            ));
        };
        if self.draining {
            return Err(Refusal::new(
                RefusalCode::ShuttingDown,
                "the server is shutting down",
            ));
        }
        if !self.can_attach_conn {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "this connection cannot attach to a partition",
            ));
        }
        if self.pending_attach.is_some() {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "an attach hand-over is already pending",
            ));
        }
        let Some(dock) = docks.get(partition as usize) else {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                format!("partition {partition} does not exist"),
            ));
        };
        if port.is_stopped(partition) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                format!("partition {partition} has stopped"),
            ));
        }
        let guard = match dock.reserve() {
            Ok(guard) => guard,
            Err(ReserveError::Full) => {
                let mut refusal = Refusal::overloaded(10);
                refusal.detail =
                    format!("partition {partition} already holds its maximum attached connections");
                return Err(refusal);
            }
            Err(ReserveError::ShuttingDown) => {
                return Err(Refusal::new(
                    RefusalCode::ShuttingDown,
                    "the server is shutting down",
                ));
            }
            Err(ReserveError::Closed) => {
                return Err(Refusal::new(
                    RefusalCode::Stopped,
                    format!("partition {partition}'s resident is no longer running"),
                ));
            }
            Err(ReserveError::Unheld) => {
                return Err(port.unheld_refusal(partition));
            }
        };
        self.pending_attach = Some((conn, partition, guard));
        Ok(())
    }

    fn partitions(&self) -> Option<u32> {
        self.port.as_ref().map(EdgePort::partitions)
    }

    fn supports_attach(&self) -> bool {
        self.docks.is_some() && self.allow_attach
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
            Outcome::ReplyErased { position } => Reply::ReplyErased { position },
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
