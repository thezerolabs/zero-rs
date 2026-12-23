//! Views and sinks that follow the log in a world, and what the check holds
//! them to.
//!
//! The world runs them as the runtime does: each reads the durable log
//! through a reader of its own, at its own pace, and the log is released
//! only up to the slowest of them and the replica. Each keeps its files in a
//! directory of its own on the simulated disk, and every recovery opens its
//! store or sink there again.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use zr_core::{
    App, CodecCtx, DecodeOutcome, LogReader, Lsn, Nanos, PartitionId, Position, Projection, Sink,
    SinkError, SinkEvent, SinkMode, StoreError, Timestamp, ViewBatch, ViewRead, ViewStore,
};
use zr_engine::{
    EngineError, Follower, SharedView, SinkFollower, SinkLead, ViewFollower, view_checkpoint,
    view_scan,
};
use zr_io::{Clock, Dir};
use zr_store::dview::{DiskViewConfig, DiskViewStore};

use crate::SimError;
use crate::history::Rule;

/// The directory of the simulated disk under which the views keep their
/// files: the first view in `view/0`, the next in `view/1`, and so on.
pub const VIEW_DIR: &str = "view";

/// The directory under which the sinks keep their files, numbered as the
/// views are.
pub const SINK_DIR: &str = "sink";

type MakeProjection<A> = Rc<RefCell<Box<dyn FnMut() -> Box<dyn Projection<A>>>>>;
type OpenView = Rc<
    RefCell<Box<dyn FnMut(Arc<dyn Dir>, Arc<dyn Clock>) -> Result<Box<dyn ViewStore>, StoreError>>>,
>;
type OpenSink = Rc<RefCell<Box<dyn FnMut(Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError>>>>;
type ReadSink = Rc<RefCell<Box<dyn FnMut(&dyn Dir) -> Result<Vec<Delivered>, String>>>>;

/// Outcome of checking one follower slot against the log.
pub(crate) enum SlotCheck {
    /// The slot was closed or skipped (for example a sink whose last step failed).
    Skipped,
    /// The slot was checked; any rule violations were appended to `bad`.
    Checked,
    /// A view refused to scan with a corruption error after durable media damage.
    Damaged(String),
}

/// A record as a sink holds it, read back from where the sink keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The routing key of the command that caused it.
    pub key: Vec<u8>,
    /// The record's facts, each as the application encoded it.
    pub facts: Vec<Vec<u8>>,
}

/// The views and sinks of a [`World`](crate::World), besides the replica.
///
/// A view is a projection and the store it writes. A sink comes with a way
/// to read back what it holds, which the check compares with the log record
/// by record. Each is opened at every recovery, in a directory of its own,
/// with the functions given here.
pub struct Followers<A: App> {
    views: Vec<(MakeProjection<A>, OpenView)>,
    sinks: Vec<(SinkMode, Duration, OpenSink, ReadSink)>,
}

impl<A: App> Default for Followers<A> {
    fn default() -> Followers<A> {
        Followers::new()
    }
}

impl<A: App> Followers<A> {
    /// No views and no sinks.
    pub fn new() -> Followers<A> {
        Followers {
            views: Vec::new(),
            sinks: Vec::new(),
        }
    }

    /// Adds a view. `projection` makes its projection: a new one at every
    /// recovery, and another for every check, which replays the log with
    /// it. What it makes of a fact must therefore depend on the fact alone.
    /// `open` opens the store in the directory it is given.
    pub fn view(
        mut self,
        projection: impl FnMut() -> Box<dyn Projection<A>> + 'static,
        mut open: impl FnMut(Arc<dyn Dir>) -> Result<Box<dyn ViewStore>, StoreError> + 'static,
    ) -> Followers<A> {
        self.views.push((
            Rc::new(RefCell::new(Box::new(projection))),
            Rc::new(RefCell::new(Box::new(move |dir, _| open(dir)))),
        ));
        self
    }

    /// Like [`Followers::view`], and passes the world's clock to `open` so a
    /// store that timestamps damage marks stays deterministic.
    pub fn view_with_clock(
        mut self,
        projection: impl FnMut() -> Box<dyn Projection<A>> + 'static,
        open: impl FnMut(Arc<dyn Dir>, Arc<dyn Clock>) -> Result<Box<dyn ViewStore>, StoreError>
        + 'static,
    ) -> Followers<A> {
        self.views.push((
            Rc::new(RefCell::new(Box::new(projection))),
            Rc::new(RefCell::new(Box::new(open))),
        ));
        self
    }

    /// Adds a view backed by [`DiskViewStore`], opened over sorted runs in its
    /// directory with `config` and the world's clock at every start, recovery,
    /// and reopen.
    pub fn disk_view(
        self,
        projection: impl FnMut() -> Box<dyn Projection<A>> + 'static,
        config: DiskViewConfig,
    ) -> Followers<A> {
        self.view_with_clock(projection, move |dir, clock| {
            Ok(Box::new(DiskViewStore::open_runs_with_clock(
                dir,
                config.clone(),
                clock,
            )?))
        })
    }

    /// Adds a sink. `open` opens it in the directory it is given, and
    /// `read` reads back from that directory every record the sink holds,
    /// in the order it holds them.
    ///
    /// The check holds a sink to what the JSON Lines sink promises: every
    /// record once, in order, from the first.
    pub fn sink(
        self,
        open: impl FnMut(Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError> + 'static,
        read: impl FnMut(&dyn Dir) -> Result<Vec<Delivered>, String> + 'static,
    ) -> Followers<A> {
        self.sink_with_mode(SinkMode::Every, Duration::from_millis(50), open, read)
    }

    /// Adds a sink running in `mode` (`EveryNode` or `LeaderOnly` with backup
    /// poll interval `poll`).
    pub fn sink_with_mode(
        mut self,
        mode: SinkMode,
        poll: Duration,
        open: impl FnMut(Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError> + 'static,
        read: impl FnMut(&dyn Dir) -> Result<Vec<Delivered>, String> + 'static,
    ) -> Followers<A> {
        self.sinks.push((
            mode,
            poll,
            Rc::new(RefCell::new(Box::new(open))),
            Rc::new(RefCell::new(Box::new(read))),
        ));
        self
    }

    /// Total number of views and sinks configured.
    pub(crate) fn slot_count(&self) -> usize {
        self.views.len() + self.sinks.len()
    }

    /// Whether slot index `k` is a `SinkMode::LeaderOnly` sink.
    pub(crate) fn is_leader_sink(&self, k: usize) -> bool {
        k.checked_sub(self.views.len())
            .and_then(|s| self.sinks.get(s))
            .is_some_and(|(mode, ..)| *mode == SinkMode::LeaderOnly)
    }

    /// Reads back sink slot `k` (in overall slot numbering) from `dir`.
    pub(crate) fn read_sink(&mut self, k: usize, dir: &dyn Dir) -> Result<Vec<Delivered>, String> {
        let s = k
            .checked_sub(self.views.len())
            .ok_or_else(|| format!("slot {k} is not a sink"))?;
        let (_, _, _, read) = &self.sinks[s];
        let mut r = read.borrow_mut();
        r(dir)
    }

    /// Builds fresh follower slots for another host sharing the factory
    /// closures, adapting each projection from `A` to `B`.
    pub(crate) fn make_slots_mapped<B: App>(
        &self,
        wrap: impl Fn(Box<dyn Projection<A>>) -> Box<dyn Projection<B>> + Clone + 'static,
    ) -> Vec<Slot<B>> {
        let views = self
            .views
            .iter()
            .enumerate()
            .map(|(i, (projection, open))| {
                let projection = projection.clone();
                let wrap = wrap.clone();
                let mapped: MakeProjection<B> = Rc::new(RefCell::new(Box::new(move || {
                    let inner = (projection.borrow_mut())();
                    wrap(inner)
                })));
                Slot {
                    name: format!("view {i}"),
                    dir: format!("{VIEW_DIR}/{i}"),
                    make: Make::View {
                        projection: mapped,
                        open: open.clone(),
                        store: None,
                    },
                    follower: None,
                    lead: None,
                    busy: false,
                    failed: false,
                    settled: Lsn::ZERO,
                    closed_at: Some(Lsn::ZERO),
                    last_damage: None,
                }
            });
        let sinks = self
            .sinks
            .iter()
            .enumerate()
            .map(|(i, (mode, poll, open, read))| Slot {
                name: format!("sink {i}"),
                dir: format!("{SINK_DIR}/{i}"),
                make: Make::Sink {
                    mode: *mode,
                    poll: *poll,
                    open: open.clone(),
                    read: read.clone(),
                },
                follower: None,
                lead: None,
                busy: false,
                failed: false,
                settled: Lsn::ZERO,
                closed_at: Some(Lsn::ZERO),
                last_damage: None,
            });
        views.chain(sinks).collect()
    }

    /// The followers as the world runs them, each with its directory.
    pub(crate) fn into_slots(self) -> Vec<Slot<A>> {
        let views = self
            .views
            .into_iter()
            .enumerate()
            .map(|(i, (projection, open))| Slot {
                name: format!("view {i}"),
                dir: format!("{VIEW_DIR}/{i}"),
                make: Make::View {
                    projection,
                    open,
                    store: None,
                },
                follower: None,
                lead: None,
                busy: false,
                failed: false,
                settled: Lsn::ZERO,
                closed_at: Some(Lsn::ZERO),
                last_damage: None,
            });
        let sinks = self
            .sinks
            .into_iter()
            .enumerate()
            .map(|(i, (mode, poll, open, read))| Slot {
                name: format!("sink {i}"),
                dir: format!("{SINK_DIR}/{i}"),
                make: Make::Sink {
                    mode,
                    poll,
                    open,
                    read,
                },
                follower: None,
                lead: None,
                busy: false,
                failed: false,
                settled: Lsn::ZERO,
                closed_at: Some(Lsn::ZERO),
                last_damage: None,
            });
        views.chain(sinks).collect()
    }
}

/// How a follower is made.
enum Make<A: App> {
    View {
        projection: MakeProjection<A>,
        open: OpenView,
        /// The store, while the follower runs.
        store: Option<SharedView>,
    },
    Sink {
        mode: SinkMode,
        poll: Duration,
        open: OpenSink,
        read: ReadSink,
    },
}

#[allow(clippy::large_enum_variant)]
enum SlotFollower<A: App> {
    View(ViewFollower<A>),
    Sink(SinkFollower),
}

impl<A: App> SlotFollower<A> {
    fn out_of_service(&self) -> Option<String> {
        match self {
            SlotFollower::View(v) => v.out_of_service(),
            SlotFollower::Sink(s) => s.out_of_service(),
        }
    }

    fn pin(&self) -> Option<Lsn> {
        match self {
            SlotFollower::View(v) => v.pin(),
            SlotFollower::Sink(s) => s.pin(),
        }
    }

    fn settled(&self) -> Lsn {
        match self {
            SlotFollower::View(v) => v.settled(),
            SlotFollower::Sink(s) => s.settled(),
        }
    }

    fn step(&mut self) -> Result<bool, EngineError> {
        match self {
            SlotFollower::View(v) => v.step(),
            SlotFollower::Sink(s) => s.step(),
        }
    }

    fn in_flight(&self) -> bool {
        match self {
            SlotFollower::View(v) => v.in_flight(),
            SlotFollower::Sink(s) => s.in_flight(),
        }
    }

    fn set_snapshot(&mut self, newest: Lsn) {
        if let SlotFollower::Sink(s) = self {
            s.set_snapshot(newest);
        }
    }

    fn is_cut(&self) -> bool {
        match self {
            SlotFollower::View(_) => false,
            SlotFollower::Sink(s) => s.is_cut(),
        }
    }
}

/// The log as a check of the followers sees it.
#[derive(Copy, Clone)]
pub(crate) struct Held<'a> {
    /// Every record written to the log, the one at position 1 first.
    pub(crate) written: &'a [Vec<u8>],
    /// The first position the log holds.
    pub(crate) first: Lsn,
    /// The last position the log holds.
    pub(crate) last: Lsn,
}

/// A view or a sink of a world.
pub(crate) struct Slot<A: App> {
    /// What the transcript and the check call it: `view 0`, `sink 1`.
    pub(crate) name: String,
    /// Its directory on the simulated disk.
    pub(crate) dir: String,
    make: Make<A>,
    follower: Option<SlotFollower<A>>,
    lead: Option<SinkLead>,
    /// Whether its last step got further.
    pub(crate) busy: bool,
    /// Whether its last step failed. A sink's files may then end in a line
    /// it has not finished, until it tries again.
    failed: bool,
    /// The furthest it has settled over the whole run: for a view the last
    /// checkpoint it committed, for a sink the last position it was
    /// delivered up to or said it held.
    settled: Lsn,
    /// The follower's actual release floor captured when it was last closed
    /// (`None` if closed while out of service with no backup pin), preserved
    /// across repeated failed reopens so log release never advances past a
    /// healthy view's checkpoint lowered by a tail cut under media damage.
    closed_at: Option<Lsn>,
    /// Most recent out-of-service damage text observed on this slot, if any.
    /// Used when media damage occurred and a mark write failed before reopen.
    last_damage: Option<String>,
}

impl<A: App> Slot<A> {
    /// Opens the store or the sink in `dir` and starts a follower on it that
    /// reads the log with `reader`.
    pub(crate) fn open(
        &mut self,
        app: &Arc<A>,
        partition: PartitionId,
        dir: Arc<dyn Dir>,
        clock: Arc<dyn Clock>,
        reader: Box<dyn LogReader>,
    ) -> Result<(), SimError> {
        self.open_with_bounds(
            app,
            partition,
            dir,
            clock,
            reader,
            Lsn(1),
            Lsn::ZERO,
            0,
            false,
            0,
        )
    }

    /// Opens the store or sink in `dir` with log bounds `(first, newest)` and
    /// initial leader state `(is_primary, view, now)`, mirroring production
    /// `open_sink` for `SinkMode::LeaderOnly` and `SinkEvent::ReseedRequired`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_with_bounds(
        &mut self,
        app: &Arc<A>,
        partition: PartitionId,
        dir: Arc<dyn Dir>,
        clock: Arc<dyn Clock>,
        reader: Box<dyn LogReader>,
        first: Lsn,
        newest: Lsn,
        now: Nanos,
        is_primary: bool,
        view: u64,
    ) -> Result<(), SimError> {
        let failed = |error| SimError::Follower {
            name: self.name.clone(),
            error,
        };
        let (follower, lead): (SlotFollower<A>, Option<SinkLead>) = match &mut self.make {
            Make::View {
                projection,
                open,
                store,
            } => {
                let opened =
                    (open.borrow_mut())(dir, clock).map_err(|e| failed(EngineError::Store(e)))?;
                let shared = SharedView::new(opened);
                *store = Some(shared.clone());
                let proj = (projection.borrow_mut())();
                (
                    SlotFollower::View(ViewFollower::new(
                        app.clone(),
                        partition,
                        proj,
                        shared,
                        reader,
                    )),
                    None,
                )
            }
            Make::Sink {
                mode, poll, open, ..
            } => {
                let mut sink = (open.borrow_mut())(dir)
                    .map_err(|e| failed(EngineError::Sink(e.to_string())))?;
                let lead = (*mode == SinkMode::LeaderOnly).then(|| {
                    let lead = SinkLead::new();
                    lead.set_now(now);
                    if is_primary {
                        lead.set_view(view);
                    }
                    lead
                });
                let follower = match sink.position(partition) {
                    Ok(at) if at.next() < first => {
                        if let Some(h) = &lead {
                            SinkFollower::new(partition, sink, reader)
                                .starting_at(at)
                                .with_snapshot(newest)
                                .leader_only(h.clone(), *poll)
                        } else {
                            let event = SinkEvent::ReseedRequired {
                                partition,
                                held: at,
                                first,
                                snapshot: newest,
                            };
                            if let Err(e) = sink.event(&event) {
                                return Err(failed(EngineError::Sink(e.to_string())));
                            }
                            SinkFollower::new(partition, sink, reader)
                                .starting_at(at)
                                .with_snapshot(newest)
                                .awaiting_reseed(newest)
                        }
                    }
                    Ok(at) => {
                        let f = SinkFollower::new(partition, sink, reader)
                            .starting_at(at)
                            .with_snapshot(newest);
                        match &lead {
                            Some(h) => f.leader_only(h.clone(), *poll),
                            None => f,
                        }
                    }
                    Err(_) => {
                        let f = SinkFollower::new(partition, sink, reader).with_snapshot(newest);
                        match &lead {
                            Some(h) => f.leader_only(h.clone(), *poll),
                            None => f,
                        }
                    }
                };
                (SlotFollower::Sink(follower), lead)
            }
        };
        self.follower = Some(follower);
        self.lead = lead;
        self.busy = false;
        self.failed = false;
        Ok(())
    }

    /// Stops the follower, as a crash or a restart does.
    pub(crate) fn close(&mut self) {
        if let Some(follower) = self.follower.take() {
            if let Some(msg) = follower.out_of_service() {
                self.last_damage = Some(msg);
                self.closed_at = follower.pin();
            } else {
                self.closed_at = Some(match follower.pin() {
                    Some(pin) => follower.settled().min(pin),
                    None => follower.settled(),
                });
            }
        }
        self.lead = None;
        if let Make::View { store, .. } = &mut self.make {
            *store = None;
        }
        self.busy = false;
        self.failed = false;
    }

    /// Updates a `LeaderOnly` sink's [`SinkLead`] when its host replica changes role or view.
    pub(crate) fn on_role(&mut self, is_primary: bool, view: u64, now: Nanos) {
        if let Some(lead) = &self.lead {
            lead.set_now(now);
            lead.set_view(if is_primary { view } else { 0 });
        }
    }

    /// Advances a `LeaderOnly` sink's clock without changing its view.
    pub(crate) fn set_now(&mut self, now: Nanos) {
        if let Some(lead) = &self.lead {
            lead.set_now(now);
        }
    }

    /// Updates the newest durable snapshot LSN seen by a sink follower.
    pub(crate) fn set_snapshot(&mut self, newest: Lsn) {
        if let Some(f) = self.follower.as_mut() {
            f.set_snapshot(newest);
        }
    }

    /// Whether this slot holds a view rather than a sink.
    pub(crate) fn is_view(&self) -> bool {
        matches!(self.make, Make::View { .. })
    }

    /// Whether this slot holds a sink rather than a view.
    pub(crate) fn is_sink(&self) -> bool {
        matches!(self.make, Make::Sink { .. })
    }

    /// Whether this slot is a `SinkMode::LeaderOnly` sink.
    pub(crate) fn is_leader_only(&self) -> bool {
        matches!(
            self.make,
            Make::Sink {
                mode: SinkMode::LeaderOnly,
                ..
            }
        )
    }

    /// Whether this slot's follower is cut from pinning log release.
    pub(crate) fn is_cut(&self) -> bool {
        self.follower.as_ref().is_some_and(SlotFollower::is_cut)
    }

    /// Furthest position settled by this slot over its lifetime.
    pub(crate) fn settled(&self) -> Lsn {
        self.follower
            .as_ref()
            .map_or(self.settled, |f| self.settled.max(f.settled()))
    }

    /// The view's store, if this is a view and it runs.
    pub(crate) fn store(&self) -> Option<&SharedView> {
        match &self.make {
            Make::View { store, .. } => store.as_ref(),
            Make::Sink { .. } => None,
        }
    }

    /// Where the follower holds the log now: `min(settled, pin)` while in
    /// service, or `pin` alone (`None` when it has no backup) once marked out
    /// of service. A view temporarily closed by a failed reopen keeps the
    /// release floor captured when it closed.
    pub(crate) fn position(&self) -> Option<Lsn> {
        let Some(follower) = self.follower.as_ref() else {
            return self.closed_at;
        };
        if follower.out_of_service().is_some() {
            return follower.pin();
        }
        Some(match follower.pin() {
            Some(pin) => follower.settled().min(pin),
            None => follower.settled(),
        })
    }

    /// One step of the follower, if it runs. Returns the error it failed
    /// with, if it did. Out-of-service views are skipped without counting as
    /// failed.
    pub(crate) fn step(&mut self) -> Option<EngineError> {
        let follower = self.follower.as_mut()?;
        if let Some(msg) = follower.out_of_service() {
            self.last_damage = Some(msg);
            self.busy = false;
            self.failed = false;
            return None;
        }
        let result = follower.step();
        self.settled = self.settled.max(follower.settled());
        if let Some(msg) = follower.out_of_service() {
            self.last_damage = Some(msg);
            self.busy = false;
            self.failed = false;
            return None;
        }
        match result {
            Ok(progress) => {
                self.busy = progress || follower.in_flight();
                self.failed = false;
                None
            }
            Err(e) => {
                self.busy = false;
                self.failed = true;
                Some(e)
            }
        }
    }

    /// Checks the view or the sink against the log. `dir` is its directory.
    /// Pushes what is wrong to `bad`. When `media_damage` is true (the disk
    /// flipped a bit in, lost, or misdirected a synced write) and a view
    /// refuses to scan with [`StoreError::Corrupt`], returns
    /// [`SlotCheck::Damaged`] instead of recording a rule violation, since a
    /// refusing view reports detected durable damage rather than serving wrong
    /// data.
    pub(crate) fn check(
        &mut self,
        app: &A,
        partition: PartitionId,
        dir: Arc<dyn Dir>,
        log: &Held<'_>,
        media_damage: bool,
        bad: &mut Vec<(Rule, String)>,
    ) -> SlotCheck {
        self.check_with_options(app, partition, dir, log, media_damage, false, bad)
    }

    /// Like [`Slot::check`], optionally allowing identical already-committed
    /// redeliveries across stale-primary partition overlap on a shared
    /// `LeaderOnly` sink while still rejecting gaps, reordering of new records,
    /// and divergent or uncommitted records.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_with_options(
        &mut self,
        app: &A,
        partition: PartitionId,
        dir: Arc<dyn Dir>,
        log: &Held<'_>,
        media_damage: bool,
        allow_leader_redelivery: bool,
        bad: &mut Vec<(Rule, String)>,
    ) -> SlotCheck {
        let Held {
            written,
            first,
            last,
        } = *log;
        if self.follower.is_none() {
            return SlotCheck::Skipped;
        }
        let name = &self.name;
        let settled = self.settled;
        match &mut self.make {
            Make::View {
                projection, store, ..
            } => {
                let Some(store) = store else {
                    return SlotCheck::Skipped;
                };
                let mut got = BTreeMap::new();
                let scanned = view_scan(store, b"", &mut |key, value| {
                    got.insert(key.to_vec(), value.to_vec());
                    true
                });
                let checkpoint = view_checkpoint(store);
                if checkpoint > last {
                    bad.push((
                        Rule::View,
                        format!(
                            "{name} has its checkpoint at {checkpoint}, past the end of the log at {last}"
                        ),
                    ));
                }
                if media_damage && let Err(StoreError::Corrupt(msg)) = scanned {
                    return SlotCheck::Damaged(msg);
                }
                if media_damage
                    && checkpoint.next() < first
                    && let Some(msg) = &self.last_damage
                {
                    return SlotCheck::Damaged(msg.clone());
                }
                if checkpoint < settled {
                    bad.push((
                        Rule::View,
                        format!(
                            "{name} had committed up to position {settled}, and its checkpoint is {checkpoint}"
                        ),
                    ));
                }
                needs(Rule::View, name, checkpoint, first, last, bad);
                let mut proj = (projection.borrow_mut())();
                let want = replay(
                    app,
                    partition,
                    proj.as_mut(),
                    written,
                    checkpoint,
                    name,
                    bad,
                );
                match (scanned, want) {
                    (Err(e), _) => {
                        bad.push((Rule::View, format!("{name} cannot be read: {e}")));
                    }
                    (Ok(()), Some(want)) if got != want => bad.push((
                        Rule::View,
                        format!(
                            "{name} at checkpoint {checkpoint} is not what its projection makes of the log up to there: {}",
                            difference(&got, &want)
                        ),
                    )),
                    (Ok(()), _) => {}
                }
                SlotCheck::Checked
            }
            Make::Sink { read, .. } => {
                if self.failed {
                    return SlotCheck::Skipped;
                }
                let held = match (read.borrow_mut())(&*dir) {
                    Ok(held) => held,
                    Err(e) => {
                        bad.push((
                            Rule::Sink,
                            format!("what {name} holds cannot be read back: {e}"),
                        ));
                        return SlotCheck::Checked;
                    }
                };
                let mut at = Lsn::ZERO;
                for record in &held {
                    let wrong = if allow_leader_redelivery {
                        compare_leader_only(record, at, partition, written, last)
                    } else {
                        compare(record, at, partition, written, last)
                    };
                    if let Some(wrong) = wrong {
                        bad.push((Rule::Sink, format!("{name} {wrong}")));
                        return SlotCheck::Checked;
                    }
                    at = at.max(record.lsn);
                }
                if at < settled {
                    bad.push((
                        Rule::Sink,
                        format!(
                            "{name} was delivered up to position {settled}, and what it holds ends at {at}"
                        ),
                    ));
                }
                needs(Rule::Sink, name, at, first, last, bad);
                SlotCheck::Checked
            }
        }
    }
}

/// Pushes a violation if a follower at `at` needs a record the log has let
/// go of. It could then never catch up.
fn needs(rule: Rule, name: &str, at: Lsn, first: Lsn, last: Lsn, bad: &mut Vec<(Rule, String)>) {
    if at < last && at.next() < first {
        bad.push((
            rule,
            format!(
                "{name} needs position {} next, and the log holds only from {first}",
                at.next()
            ),
        ));
    }
}

/// What a fresh `projection` makes of the records written up to `upto`,
/// each fact's changes applied in turn: the puts, then the removals. Each
/// fact is given to [`Projection::project_read`] with the view as replayed
/// up to the fact before it, as the follower gives it the view after every
/// fact before. Nothing if a record cannot be read or the projection
/// fails, which is pushed to `bad`.
fn replay<A: App>(
    app: &A,
    partition: PartitionId,
    projection: &mut dyn Projection<A>,
    written: &[Vec<u8>],
    upto: Lsn,
    name: &str,
    bad: &mut Vec<(Rule, String)>,
) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut view = BTreeMap::new();
    let mut batch = ViewBatch::new();
    let upto = (upto.0 as usize).min(written.len());
    for (i, payload) in written[..upto].iter().enumerate() {
        let lsn = Lsn(i as u64 + 1);
        let (_, record) = match zr_wal::parse_enveloped_record_view(payload) {
            Ok(record) => record,
            Err(e) => {
                bad.push((
                    Rule::View,
                    format!("the record at position {lsn} cannot be read to replay {name}: {e}"),
                ));
                return None;
            }
        };
        let codec_ctx = CodecCtx::new(partition, record.key, Position { partition, lsn });
        let fact_count = record.fact_count();
        for (idx, bytes) in record.facts().enumerate() {
            let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
            let fact = match app.decode_fact(bytes, &fact_ctx) {
                Ok(DecodeOutcome::Value(fact)) => fact,
                Ok(DecodeOutcome::Erased { by }) => {
                    bad.push((
                        Rule::View,
                        format!(
                            "a fact at position {lsn} was erased at partition {} lsn {} while replaying {name}",
                            by.partition, by.lsn.0
                        ),
                    ));
                    return None;
                }
                Ok(_) => {
                    bad.push((
                        Rule::View,
                        format!(
                            "a fact at position {lsn} returned an unsupported decode outcome while replaying {name}"
                        ),
                    ));
                    return None;
                }
                Err(e) => {
                    bad.push((
                        Rule::View,
                        format!("a fact at position {lsn} cannot be decoded to replay {name}: {e}"),
                    ));
                    return None;
                }
            };
            batch.clear();
            let replayed = Replayed(&view);
            if let Err(e) =
                projection.project_read(&replayed, lsn, record.at, record.key, &fact, &mut batch)
            {
                bad.push((
                    Rule::View,
                    format!("the projection of {name} failed on replay at position {lsn}: {e}"),
                ));
                return None;
            }
            for (key, value) in batch.puts.drain(..) {
                view.insert(key, value);
            }
            for key in batch.deletes.drain(..) {
                view.remove(&key);
            }
        }
    }
    Some(view)
}

/// The view as replayed so far, as a projection reads it.
struct Replayed<'a>(&'a BTreeMap<Vec<u8>, Vec<u8>>);

impl ViewRead for Replayed<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.get(key).cloned())
    }
}

/// The first key at which `got` differs from `want`, said in words.
fn difference(got: &BTreeMap<Vec<u8>, Vec<u8>>, want: &BTreeMap<Vec<u8>, Vec<u8>>) -> String {
    let keys = got.keys().chain(want.keys());
    let Some(key) = keys.filter(|key| got.get(*key) != want.get(*key)).min() else {
        return "they hold the same".to_string();
    };
    let key_text = String::from_utf8_lossy(key);
    match (got.get(key), want.get(key)) {
        (Some(_), None) => {
            format!("it holds {key_text}, which the projection removed or never set")
        }
        (None, Some(_)) => format!("it does not hold {key_text}"),
        _ => format!("it holds another value for {key_text}"),
    }
}

/// Checks one record held by a shared `LeaderOnly` sink: tolerates identical
/// already-committed redeliveries (`1 <= lsn <= high`) across stale-primary
/// partition overlap, while rejecting any gap or reorder of new records
/// (`lsn > high.next()`), wrong partition, uncommitted position, or divergent
/// payload.
pub(crate) fn compare_leader_only(
    record: &Delivered,
    high: Lsn,
    partition: PartitionId,
    written: &[Vec<u8>],
    last: Lsn,
) -> Option<String> {
    let lsn = record.lsn;
    if lsn == Lsn::ZERO || lsn > high.next() {
        return Some(format!(
            "holds position {lsn} after high-water {high}, where at most {} was due",
            high.next()
        ));
    }
    if record.partition != partition {
        return Some(format!(
            "holds a record of partition {} at position {lsn}",
            record.partition
        ));
    }
    if lsn > last {
        return Some(format!(
            "holds position {lsn}, past the end of the log at {last}"
        ));
    }
    let Some(payload) = lsn.0.checked_sub(1).and_then(|i| written.get(i as usize)) else {
        return Some(format!(
            "holds position {lsn}, and no record was written there"
        ));
    };
    let same = zr_wal::parse_enveloped_record_view(payload).is_ok_and(|(_, view)| {
        view.at == record.at
            && view.key == record.key
            && view.facts().eq(record.facts.iter().map(Vec::as_slice))
    });
    if same {
        None
    } else {
        Some(format!(
            "holds a record at position {lsn} that is not the one written there"
        ))
    }
}

/// What is wrong with `record` if it is not the record the log holds next
/// after `at`.
fn compare(
    record: &Delivered,
    at: Lsn,
    partition: PartitionId,
    written: &[Vec<u8>],
    last: Lsn,
) -> Option<String> {
    let lsn = record.lsn;
    if lsn != at.next() {
        return Some(format!(
            "holds position {lsn} after {at}, where {} was due",
            at.next()
        ));
    }
    if record.partition != partition {
        return Some(format!(
            "holds a record of partition {} at position {lsn}",
            record.partition
        ));
    }
    if lsn > last {
        return Some(format!(
            "holds position {lsn}, past the end of the log at {last}"
        ));
    }
    let Some(payload) = lsn.0.checked_sub(1).and_then(|i| written.get(i as usize)) else {
        return Some(format!(
            "holds position {lsn}, and no record was written there"
        ));
    };
    let same = zr_wal::parse_enveloped_record_view(payload).is_ok_and(|(_, view)| {
        view.at == record.at
            && view.key == record.key
            && view.facts().eq(record.facts.iter().map(Vec::as_slice))
    });
    if same {
        None
    } else {
        Some(format!(
            "holds a record at position {lsn} that is not the one written there"
        ))
    }
}
