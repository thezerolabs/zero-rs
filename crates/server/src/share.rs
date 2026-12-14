//! The gateway as one connection's carrier sees it, with the connection's
//! share of the server's memory budget in place of the whole budget.

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, PartitionId, Refusal, Timestamp};
use zr_gateway::{Budget, Dispatch, Message, RequestId, SharedCredential};

/// Per-turn decoded-frame and request intake allowance shared across
/// connections served in one budgeted take-in turn.
#[derive(Debug)]
pub(crate) struct FrameAllowance {
    /// Remaining decoded frame wire bytes before pausing further frames.
    pub(crate) bytes: usize,
    /// Remaining routed requests before pausing further frames.
    pub(crate) requests: usize,
    /// Whether input decoding is explicitly paused for the current connection.
    pub(crate) paused: bool,
}

impl FrameAllowance {
    /// Creates an unpaused allowance for `bytes` of decoded frames and
    /// `requests` routed messages.
    pub(crate) fn new(bytes: usize, requests: usize) -> FrameAllowance {
        FrameAllowance {
            bytes,
            requests,
            paused: false,
        }
    }

    /// Whether the current connection must stop decoding further frames.
    pub(crate) fn exhausted(&self) -> bool {
        self.paused || self.bytes == 0 || self.requests == 0
    }
}

/// The gateway for one call to a connection's carrier.
///
/// Everything the carrier asks goes to the edge's gateway as it is. The
/// budget it is shown is the connection's share of
/// [`ServerConfig::memory_budget`](crate::ServerConfig::memory_budget), so
/// that whatever the carrier charges, in one charge or in one for each
/// stream, counts against the one share and against the server's budget
/// both (DX11102).
///
/// Every method of [`Dispatch`] is passed on by name, those that have a
/// default too: left out, such a method would give the carrier the default
/// in place of what the gateway does.
pub(crate) struct Sharing<'a, D> {
    gate: D,
    share: &'a Budget,
    finished: &'a mut Vec<Nanos>,
    frame_budget: Option<&'a mut FrameAllowance>,
}

impl<'a, D: Dispatch> Sharing<'a, D> {
    /// `gate` with `share` as its budget, recording finished request start
    /// times into `finished`.
    pub(crate) fn new(gate: D, share: &'a Budget, finished: &'a mut Vec<Nanos>) -> Sharing<'a, D> {
        Sharing {
            gate,
            share,
            finished,
            frame_budget: None,
        }
    }

    /// `gate` with `share` as its budget and an optional per-turn decoded-frame
    /// and request intake allowance.
    pub(crate) fn with_frame_budget(
        gate: D,
        share: &'a Budget,
        finished: &'a mut Vec<Nanos>,
        frame_budget: Option<&'a mut FrameAllowance>,
    ) -> Sharing<'a, D> {
        Sharing {
            gate,
            share,
            finished,
            frame_budget,
        }
    }
}

impl<D: Dispatch> Dispatch for Sharing<'_, D> {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        let res = self.gate.submit(message);
        if res.is_ok()
            && let Some(budget) = self.frame_budget.as_deref_mut()
        {
            budget.requests = budget.requests.saturating_sub(1);
        }
        res
    }

    fn submit_shared(
        &mut self,
        message: Message,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        let res = self.gate.submit_shared(message, shared);
        if res.is_ok()
            && let Some(budget) = self.frame_budget.as_deref_mut()
        {
            budget.requests = budget.requests.saturating_sub(1);
        }
        res
    }

    fn judge(&mut self, message: Message) -> Result<(), Refusal> {
        self.gate.judge(message)
    }

    fn judge_head(&mut self, message: Message) -> Result<SharedCredential, Refusal> {
        self.gate.judge_head(message)
    }

    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal> {
        self.gate.store_blob(ask, data)
    }

    fn store_blob_shared(
        &mut self,
        ask: Message,
        data: Bytes,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        self.gate.store_blob_shared(ask, data, shared)
    }

    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal> {
        self.gate.load_blob(ask, blob)
    }

    fn drop_subscription(&mut self, request: RequestId) {
        self.gate.drop_subscription(request)
    }

    fn wall(&self) -> Timestamp {
        self.gate.wall()
    }

    fn budget(&self) -> &Budget {
        self.share
    }

    fn judge_caller(
        &mut self,
        message: Message,
    ) -> Result<Option<zr_gateway::carrier::Judged>, Refusal> {
        self.gate.judge_caller(message)
    }

    fn request_finished(&mut self, started: Nanos) {
        self.finished.push(started);
        self.gate.request_finished(started);
    }

    fn attach(&mut self, partition: PartitionId) -> Result<(), Refusal> {
        self.gate.attach(partition)
    }

    fn partitions(&self) -> Option<u32> {
        self.gate.partitions()
    }

    fn supports_attach(&self) -> bool {
        self.gate.supports_attach()
    }

    fn input_paused(&self) -> bool {
        self.frame_budget
            .as_deref()
            .is_some_and(FrameAllowance::exhausted)
            || self.gate.input_paused()
    }

    fn frame_decoded(&mut self, bytes: usize) {
        if let Some(budget) = self.frame_budget.as_deref_mut() {
            budget.bytes = budget.bytes.saturating_sub(bytes);
        }
        self.gate.frame_decoded(bytes);
    }
}

#[cfg(test)]
mod tests {
    use zr_core::RefusalCode;
    use zr_gateway::Charge;
    use zr_gateway::carrier::Judged;

    use super::*;

    /// A gateway that records which of its methods were called, and has a
    /// budget of its own.
    struct Spy {
        calls: Vec<&'static str>,
        budget: Budget,
    }

    impl Dispatch for Spy {
        fn submit(&mut self, _message: Message) -> Result<(), Refusal> {
            self.calls.push("submit");
            Ok(())
        }

        fn submit_shared(
            &mut self,
            _message: Message,
            _shared: &mut SharedCredential,
        ) -> Result<(), Refusal> {
            self.calls.push("submit_shared");
            Err(Refusal::new(RefusalCode::Overloaded, "from the gateway"))
        }

        fn judge(&mut self, _message: Message) -> Result<(), Refusal> {
            self.calls.push("judge");
            Err(Refusal::new(RefusalCode::Unauthorized, "judged"))
        }

        fn judge_head(&mut self, _message: Message) -> Result<SharedCredential, Refusal> {
            self.calls.push("judge_head");
            Err(Refusal::new(
                RefusalCode::Unauthorized,
                "judged at the head",
            ))
        }

        fn store_blob(&mut self, _ask: Message, _data: Bytes) -> Result<(), Refusal> {
            self.calls.push("store_blob");
            Ok(())
        }

        fn store_blob_shared(
            &mut self,
            _ask: Message,
            _data: Bytes,
            _shared: &mut SharedCredential,
        ) -> Result<(), Refusal> {
            self.calls.push("store_blob_shared");
            Ok(())
        }

        fn load_blob(&mut self, _ask: Message, _blob: BlobRef) -> Result<(), Refusal> {
            self.calls.push("load_blob");
            Ok(())
        }

        fn drop_subscription(&mut self, _request: RequestId) {
            self.calls.push("drop_subscription");
        }

        fn wall(&self) -> Timestamp {
            Timestamp(77)
        }

        fn budget(&self) -> &Budget {
            &self.budget
        }

        fn judge_caller(&mut self, _message: Message) -> Result<Option<Judged>, Refusal> {
            self.calls.push("judge_caller");
            Ok(Some(Judged::new("spy", "the spy's tenant")))
        }

        fn request_finished(&mut self, _started: Nanos) {
            self.calls.push("request_finished");
        }

        fn attach(&mut self, _partition: PartitionId) -> Result<(), Refusal> {
            self.calls.push("attach");
            Ok(())
        }

        fn partitions(&self) -> Option<u32> {
            Some(4)
        }

        fn supports_attach(&self) -> bool {
            true
        }

        fn input_paused(&self) -> bool {
            false
        }

        fn frame_decoded(&mut self, _bytes: usize) {
            self.calls.push("frame_decoded");
        }
    }

    #[test]
    fn the_carrier_learns_from_the_gateway_who_the_caller_is() {
        let server = Budget::new(1000);
        let spy = Spy {
            calls: Vec::new(),
            budget: server.clone(),
        };
        let share = server.share(100);
        let mut finished = Vec::new();
        let mut gate = Sharing::new(spy, &share, &mut finished);
        let message = Message::query(1, "name", "", Bytes::new());
        // The gateway's own answer, not the default's, which would have
        // called `judge` and said nothing of the caller.
        assert_eq!(
            gate.judge_caller(message),
            Ok(Some(Judged::new("spy", "the spy's tenant")))
        );
        assert_eq!(gate.gate.calls, ["judge_caller"]);
    }

    #[test]
    fn every_call_reaches_the_gateway_and_the_budget_is_the_share() {
        let server = Budget::new(1000);
        let spy = Spy {
            calls: Vec::new(),
            budget: server.clone(),
        };
        let share = server.share(100);
        let mut finished = Vec::new();
        let mut gate = Sharing::new(spy, &share, &mut finished);
        let message = || Message::command(1, "name", "key", Bytes::new());
        assert!(gate.submit(message()).is_ok());
        // The gateway's own answer, not the default's, which would have
        // called `submit`.
        let refused = gate.submit_shared(message(), &mut SharedCredential::new(Bytes::new()));
        assert_eq!(refused.unwrap_err().detail, "from the gateway");
        assert_eq!(gate.judge(message()).unwrap_err().detail, "judged");
        assert_eq!(
            gate.judge_head(message()).unwrap_err().detail,
            "judged at the head"
        );
        assert!(gate.store_blob(message(), Bytes::new()).is_ok());
        let mut shared = SharedCredential::new(Bytes::new());
        assert!(
            gate.store_blob_shared(message(), Bytes::new(), &mut shared)
                .is_ok()
        );
        let blob = BlobRef {
            hash: [0; 32],
            len: 0,
        };
        assert!(gate.load_blob(message(), blob).is_ok());
        gate.drop_subscription(1);
        gate.request_finished(1234);
        assert!(gate.attach(2).is_ok());
        assert_eq!(gate.partitions(), Some(4));
        assert!(gate.supports_attach());
        assert!(!gate.input_paused());
        gate.frame_decoded(64);
        assert_eq!(gate.wall(), Timestamp(77));
        // What the carrier charges counts against the share, and against
        // the server's budget through it.
        let mut charge = Charge::new();
        assert!(charge.hold(gate.budget(), 100));
        assert!(!charge.hold(gate.budget(), 101));
        assert_eq!((share.used(), server.used()), (100, 100));
        assert_eq!(
            gate.gate.calls,
            [
                "submit",
                "submit_shared",
                "judge",
                "judge_head",
                "store_blob",
                "store_blob_shared",
                "load_blob",
                "drop_subscription",
                "request_finished",
                "attach",
                "frame_decoded"
            ]
        );
        drop(gate);
        assert_eq!(finished, [1234]);
    }

    #[test]
    fn frame_allowance_pauses_once_bytes_or_requests_run_out() {
        let server = Budget::new(1000);
        let share = server.share(100);
        let spy = Spy {
            calls: Vec::new(),
            budget: server,
        };
        let mut finished = Vec::new();
        let mut allowance = FrameAllowance::new(100, 2);
        let mut gate = Sharing::with_frame_budget(spy, &share, &mut finished, Some(&mut allowance));
        assert!(!gate.input_paused());
        gate.frame_decoded(60);
        assert!(!gate.input_paused());
        assert!(
            gate.submit(Message::command(1, "name", "key", Bytes::new()))
                .is_ok()
        );
        assert!(!gate.input_paused());
        gate.frame_decoded(50);
        assert!(gate.input_paused());
    }
}
