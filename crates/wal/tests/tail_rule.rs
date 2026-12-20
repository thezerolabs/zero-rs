//! The rule for the end of a replica's log, run over small histories.
//!
//! `class_log` decides at a start what of the end of a replica's log is
//! kept (DX15011). The rule was reasoned, and this test runs it. A small
//! store, written here as the design describes one, appends batches and
//! cuts suffixes, one write at a time; a crash stops it in any step and
//! leaves each unit of the write that was not synced as new, as it was, or
//! as noise; then at most one unit anywhere is damaged, to noise or to
//! zeros; then a start classes the files and makes its own writes, which a
//! crash can stop in turn. After every classing three things are checked:
//!
//! 1. no batch the store had answered for is missing from what is kept;
//! 2. where nothing was damaged, every batch kept is whole, with its
//!    header: the replica is clean;
//! 3. what is kept is a prefix of the log as it was written, also when the
//!    start before it was cut short; and a start that completes leaves
//!    files that class the same again, with nothing left to do.
//!
//! Every history up to a small size is run, and larger ones are drawn at
//! random from a seed. Two histories that lead to the same files and the
//! same knowledge go on the same way, so what follows a state is run once
//! and counted for every history that reaches it; the states already run
//! are remembered by a 128-bit hash. The files are kept unit by unit, not
//! byte by byte (DX15221); for a share of them the bytes are built with
//! the encoders and read back with `scan_segment`, which must see what the
//! model says.
//!
//! No history here reaches a segment header lost after a run of units the
//! file before it left loose. That needs units lost after they were synced
//! in two files: the frame and every later mark of one file's last batch,
//! then the next file's header and its first batch's frame. A history here
//! damages one unit, and a crash tears only the write in flight. The harm
//! also shows only once the loose run is written whole again, which the
//! store here never does: it only appends and cuts, and a start writes
//! headers, marks and fills but never a frame. A test of the segment
//! store's start covers that case.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};

use zr_core::{Lsn, Records};

use zero_rs_wal::segments::{
    Anchor, BatchMark, Classed, HeaderCopy, Item, ItemKind, Layout, Mark, ReplicaSegment, Scanned,
    Step, class_log, class_log_with, encode_replica_frame, frame_fits, scan_segment,
};
use zero_rs_wal::{BatchHeader, LogSecret, encode_batch};

const UNIT: u32 = 4096;
const BYTES: usize = UNIT as usize;
const CLUSTER: u64 = 0x7a65_726f;

fn layout() -> Layout {
    Layout::new(UNIT, LogSecret::new(0x1f3a_77c2_9e04_b6d5)).expect("a unit of 4096 bytes")
}

/// What one unit of a file holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum Unit {
    Zero,
    Noise,
    /// A segment header, by its number in the book.
    Head(u32),
    /// A mark, by its number in the book.
    Mark(u32),
    /// A unit of a frame: the frame's number in the book, and which unit.
    Frame(u32, u32),
    /// The first sector of a frame, which holds its header, and zeros
    /// after it: what a write torn by sectors can leave of a first unit.
    FrameHead(u32),
}

struct Frame {
    header: BatchHeader,
    units: u32,
    bytes: Vec<u8>,
}

/// Everything the units of a history refer to by number. What is equal
/// has one number, so that equal files are equal unit by unit.
#[derive(Default)]
struct Book {
    frames: Vec<Frame>,
    known_frames: HashMap<(u64, u64, u32), u32>,
    marks: Vec<Mark>,
    known_marks: HashMap<Vec<u64>, u32>,
    heads: Vec<ReplicaSegment>,
    known_heads: HashMap<(u64, u64, u64), u32>,
}

impl Book {
    /// The frame of `units` units for the batch at `first` after the batch
    /// whose chain hash is `parent`. Its body is longer than a sector and
    /// differs from that of every other frame.
    fn frame(&mut self, first: u64, parent: u64, units: u32) -> u32 {
        if let Some(id) = self.known_frames.get(&(first, parent, units)) {
            return *id;
        }
        let mut key = first.to_le_bytes().to_vec();
        key.extend_from_slice(&parent.to_le_bytes());
        key.push(0xff);
        let len = if units == 1 { 1500 } else { 5000 };
        let payload: Vec<u8> = (0..len).map(|i| key[i % key.len()]).collect();
        let mut records = Records::new();
        records.push(&payload);
        let mut batch = Vec::new();
        encode_batch(&mut batch, Lsn(first), 1, parent, &records);
        let mut bytes = Vec::new();
        let header = encode_replica_frame(&mut bytes, layout(), &batch).expect("a batch");
        assert_eq!(bytes.len(), units as usize * BYTES);
        let id = self.frames.len() as u32;
        self.frames.push(Frame {
            header,
            units,
            bytes,
        });
        self.known_frames.insert((first, parent, units), id);
        id
    }

    fn mark(&mut self, mark: Mark) -> Unit {
        let mut key = vec![
            mark.through,
            mark.hash,
            u64::from(mark.open),
            mark.seq,
            mark.at,
            mark.end,
        ];
        for copy in &mark.copies {
            let h = &copy.header;
            key.extend([
                u64::from(copy.unit),
                h.first.0,
                u64::from(h.count),
                h.view,
                h.parent,
                u64::from(h.body_len),
                u64::from(h.body_crc),
            ]);
        }
        if let Some(id) = self.known_marks.get(&key) {
            return Unit::Mark(*id);
        }
        let id = self.marks.len() as u32;
        self.marks.push(mark);
        self.known_marks.insert(key, id);
        Unit::Mark(id)
    }

    fn head(&mut self, head: ReplicaSegment) -> Unit {
        let key = (head.seq, head.first.0, head.prev_chain_hash);
        if let Some(id) = self.known_heads.get(&key) {
            return Unit::Head(*id);
        }
        let id = self.heads.len() as u32;
        self.heads.push(head);
        self.known_heads.insert(key, id);
        Unit::Head(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct File {
    seq: u64,
    units: Vec<Unit>,
}

/// A batch as the store knows it: where it is, and where it ends if its
/// header is known.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
struct Entry {
    first: u64,
    /// Its last position and its chain hash.
    end: Option<(u64, u64)>,
    seq: u64,
    at: u32,
}

/// What the store holds in memory. A crash loses it and a start builds it
/// again from what `class_log` gives back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Store {
    index: Vec<Entry>,
    pos: u64,
    hash: u64,
    /// The last batch has no header: nothing can be appended after it.
    open: bool,
    /// Where the next write goes: a segment and a unit in it.
    tail: Option<(u64, u32)>,
    /// The last segment of the log, 0 if there is none.
    last_seq: u64,
    prepared: Option<u64>,
}

/// What the test knows and the store does not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Truth {
    /// The frames of the log as it was written, in order.
    log: Vec<u32>,
    /// Where each of them was written: the segment and the unit.
    places: Vec<(u64, u32)>,
    /// How many of them the store has answered for.
    answered: usize,
    /// A cut that keeps this many batches has begun and is not durable.
    cut: Option<usize>,
    damaged: bool,
}

impl Truth {
    /// Keeps the first `n` frames of the log.
    fn keep(&mut self, n: usize) {
        self.log.truncate(n);
        self.places.truncate(n);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct World {
    files: Vec<File>,
    store: Store,
    truth: Truth,
}

/// One durable step of the store: what it writes before a sync.
#[derive(Clone, Debug)]
enum Io {
    /// One write of whole units. `repair`: it goes over a unit in use.
    Write {
        seq: u64,
        at: u32,
        units: Vec<Unit>,
        repair: bool,
    },
    SetLen {
        seq: u64,
        units: u32,
    },
    /// Remove an empty file and sync the directory.
    Unlink {
        seq: u64,
    },
    /// Create a file of a segment's size, fill it with zeros, sync it and
    /// the directory.
    Create {
        seq: u64,
    },
    /// Set the length to a segment's size and write zeros from `from`.
    Fill {
        seq: u64,
        from: u32,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Torn {
    New,
    Old,
    Noise,
    /// Of a frame's first unit: the header sector alone.
    Head,
}

/// What a crash leaves of a step that was not synced.
#[derive(Clone, Debug)]
enum Fate {
    Whole,
    Units(Vec<Torn>),
    /// A change of length, or a removal: made or not.
    Made(bool),
    /// A file being created: not there, or there with this length and
    /// noise in these units.
    Created(Option<(u32, Vec<u32>)>),
    /// A zero-fill: the length it left, and the units left as noise.
    Filled(u32, Vec<u32>),
}

#[derive(Copy, Clone, Debug)]
enum Op {
    /// Append a batch whose frame takes this many units.
    Append(u32),
    /// Cut the log so that this many batches are kept.
    Cut(usize),
}

/// One thing that happens in a history.
#[derive(Clone)]
enum Event {
    /// The store carries out an operation, every step of it.
    Does(Op),
    /// A crash stops the operation in this step and leaves this of it.
    Torn(Op, Io, Fate),
    /// A crash between two steps: nothing is torn.
    Crash,
    Damage {
        seq: u64,
        unit: usize,
        to: Unit,
    },
    /// A start, every step of it.
    Start,
    /// A crash stops a start in this step and leaves this of it.
    TornStart(Io, Fate),
}

/// One line of a history, for the message of a failure.
fn tell(event: &Event) -> String {
    match event {
        Event::Does(op) => format!("{op:?}"),
        Event::Torn(op, io, fate) => {
            format!("{op:?}, stopped by a crash in {io:?}, which left it as {fate:?}")
        }
        Event::Crash => "a crash between two steps".to_string(),
        Event::Damage { seq, unit, to } => {
            format!("unit {unit} of segment {seq} damaged to {to:?}")
        }
        Event::Start => "a start".to_string(),
        Event::TornStart(io, fate) => {
            format!("a start, stopped by a crash in {io:?}, which left it as {fate:?}")
        }
    }
}

#[derive(Clone, Copy)]
enum Begun {
    /// The frame, and where it goes: the segment and the unit.
    Append(u32, u64, u32),
    Cut(usize),
}

struct Plan {
    ios: Vec<Io>,
    /// The store once every step is done.
    store: Store,
    begun: Begun,
    /// The step whose completion answers the append or makes the cut
    /// durable.
    after: usize,
}

/// How many histories were run.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Count {
    /// Starts after a crash: each is the end of one history, and what
    /// follows it is a longer one.
    histories: u64,
    /// Operations carried out whole, each followed by a start as after a
    /// stop in order.
    stops: u64,
}

impl std::ops::AddAssign for Count {
    fn add_assign(&mut self, other: Count) {
        self.histories += other.histories;
        self.stops += other.stops;
    }
}

fn file_mut(files: &mut [File], seq: u64) -> &mut File {
    files
        .iter_mut()
        .find(|f| f.seq == seq)
        .expect("the file the store writes to")
}

fn file_of(files: &[File], seq: u64) -> &File {
    files
        .iter()
        .find(|f| f.seq == seq)
        .expect("the file the store reads")
}

fn free(unit: Option<&Unit>) -> bool {
    matches!(unit, None | Some(Unit::Zero))
}

/// Carries out a step as `fate` says. Returns a complaint if the step
/// writes where the store must not write.
fn apply(files: &mut Vec<File>, n: u32, io: &Io, fate: &Fate) -> Option<&'static str> {
    let mut complaint = None;
    match io {
        Io::Write {
            seq,
            at,
            units,
            repair,
        } => {
            let file = file_mut(files, *seq);
            for (i, unit) in units.iter().enumerate() {
                let idx = *at as usize + i;
                if !*repair && !free(file.units.get(idx)) {
                    complaint = Some("a write goes over a unit that is not zero");
                }
                let torn = match fate {
                    Fate::Whole => Torn::New,
                    Fate::Units(torn) => torn[i],
                    _ => unreachable!("a write is torn unit by unit"),
                };
                let new = match (torn, *unit) {
                    (Torn::Old, _) => continue,
                    (Torn::New, unit) => unit,
                    (Torn::Noise, _) => Unit::Noise,
                    (Torn::Head, Unit::Frame(id, 0)) => Unit::FrameHead(id),
                    (Torn::Head, _) => unreachable!("only a frame has a header sector"),
                };
                if file.units.len() <= idx {
                    file.units.resize(idx + 1, Unit::Zero);
                }
                file.units[idx] = new;
            }
        }
        Io::SetLen { seq, units } => {
            if matches!(fate, Fate::Whole | Fate::Made(true)) {
                file_mut(files, *seq)
                    .units
                    .resize(*units as usize, Unit::Zero);
            }
        }
        Io::Unlink { seq } => {
            if matches!(fate, Fate::Whole | Fate::Made(true)) {
                assert!(file_of(files, *seq).units.is_empty());
                files.retain(|f| f.seq != *seq);
            }
        }
        Io::Create { seq } => {
            let made = match fate {
                Fate::Whole => Some((n, Vec::new())),
                Fate::Created(made) => made.clone(),
                _ => unreachable!("a file is made or not"),
            };
            if let Some((len, noise)) = made {
                let mut units = vec![Unit::Zero; len as usize];
                for at in noise {
                    units[at as usize] = Unit::Noise;
                }
                assert!(files.iter().all(|f| f.seq != *seq));
                files.push(File { seq: *seq, units });
                files.sort_by_key(|f| f.seq);
            }
        }
        Io::Fill { seq, from } => {
            let file = file_mut(files, *seq);
            if file
                .units
                .iter()
                .skip(*from as usize)
                .any(|u| !free(Some(u)))
            {
                complaint = Some("a zero-fill goes over a unit that is not zero");
            }
            let (len, noise) = match fate {
                Fate::Whole => (n, Vec::new()),
                Fate::Filled(len, noise) => (*len, noise.clone()),
                _ => unreachable!("a zero-fill leaves a length and noise"),
            };
            if file.units.len() < len as usize {
                file.units.resize(len as usize, Unit::Zero);
            }
            for at in noise {
                file.units[at as usize] = Unit::Noise;
            }
        }
    }
    complaint
}

/// Every way a crash can leave a step that was not synced.
fn fates(files: &[File], n: u32, io: &Io) -> Vec<Fate> {
    match io {
        Io::Write { units, .. } => {
            let mut all: Vec<Vec<Torn>> = vec![Vec::new()];
            for unit in units {
                let mut ways = vec![Torn::New, Torn::Old, Torn::Noise];
                if matches!(unit, Unit::Frame(_, 0)) {
                    ways.push(Torn::Head);
                }
                let mut longer = Vec::with_capacity(all.len() * ways.len());
                for so_far in &all {
                    for way in &ways {
                        let mut next = so_far.clone();
                        next.push(*way);
                        longer.push(next);
                    }
                }
                all = longer;
            }
            all.into_iter().map(Fate::Units).collect()
        }
        Io::SetLen { .. } | Io::Unlink { .. } => vec![Fate::Made(false), Fate::Made(true)],
        Io::Create { .. } => {
            let mut all = vec![Fate::Created(None)];
            for len in [0, 2, n] {
                all.push(Fate::Created(Some((len, Vec::new()))));
                for at in 0..len.min(2) {
                    all.push(Fate::Created(Some((len, vec![at]))));
                }
            }
            all
        }
        Io::Fill { seq, from } => {
            // The lengthening is kept or lost on its own, and the zeros
            // that were kept make the file as long as they reach.
            let was = file_of(files, *seq).units.len() as u32;
            let mut lens = vec![was, (from + 1).min(n), (from + 3).min(n), n];
            lens.retain(|len| *len >= was);
            lens.sort_unstable();
            lens.dedup();
            let mut all = Vec::new();
            for len in lens {
                all.push(Fate::Filled(len, Vec::new()));
                let mut places = vec![*from, from + 1, from + 2, len.saturating_sub(1)];
                places.retain(|at| *at >= *from && *at < len);
                places.sort_unstable();
                places.dedup();
                all.extend(places.into_iter().map(|at| Fate::Filled(len, vec![at])));
            }
            all
        }
    }
}

/// What `scan_segment` would make of the file's bytes.
fn seen(file: &File, book: &Book) -> Scanned {
    let len = file.units.len() as u32;
    let header = match file.units.first() {
        Some(Unit::Head(id)) => Some(book.heads[*id as usize]),
        _ => None,
    };
    let blank = free(file.units.first());
    let mut items: Vec<Item> = Vec::new();
    let mut at = 1;
    while at < len {
        let (units, kind) = match file.units[at as usize] {
            Unit::Zero => (1, ItemKind::Zero),
            Unit::Mark(id) => (1, ItemKind::Mark(book.marks[id as usize].clone())),
            Unit::Frame(id, 0) | Unit::FrameHead(id)
                if book.frames[id as usize].units <= len - at =>
            {
                let frame = &book.frames[id as usize];
                let whole = (0..frame.units)
                    .all(|part| file.units[(at + part) as usize] == Unit::Frame(id, part));
                (
                    frame.units,
                    ItemKind::Frame {
                        header: frame.header,
                        mark: BatchMark::Plain,
                        whole,
                    },
                )
            }
            _ => (1, ItemKind::Other),
        };
        let more_zeros =
            kind == ItemKind::Zero && items.last().is_some_and(|i| i.kind == ItemKind::Zero);
        if more_zeros {
            items.last_mut().expect("the zeros before").units += 1;
        } else {
            items.push(Item { at, units, kind });
        }
        at += units;
    }
    Scanned {
        seq: file.seq,
        len: u64::from(len) * u64::from(UNIT),
        units: len,
        header,
        blank,
        items,
    }
}

/// The bytes of the file.
fn bytes_of(file: &File, book: &Book) -> Vec<u8> {
    let mut out = Vec::with_capacity(file.units.len() * BYTES);
    for unit in &file.units {
        let from = out.len();
        match *unit {
            Unit::Zero => out.resize(from + BYTES, 0),
            Unit::Noise => out.resize(from + BYTES, 0xa5),
            Unit::Head(id) => book.heads[id as usize].encode(layout(), &mut out),
            Unit::Mark(id) => book.marks[id as usize].encode(layout(), &mut out),
            Unit::Frame(id, part) => {
                let at = part as usize * BYTES;
                out.extend_from_slice(&book.frames[id as usize].bytes[at..at + BYTES]);
            }
            Unit::FrameHead(id) => {
                out.extend_from_slice(&book.frames[id as usize].bytes[..512]);
                out.resize(from + BYTES, 0);
            }
        }
        assert_eq!(out.len(), from + BYTES);
    }
    out
}

fn show(files: &[File]) -> String {
    let mut out = String::new();
    for file in files {
        out.push_str(&format!("    segment {}:", file.seq));
        for unit in &file.units {
            let text = match unit {
                Unit::Zero => " .".to_string(),
                Unit::Noise => " ~".to_string(),
                Unit::Head(_) => " H".to_string(),
                Unit::Mark(id) => format!(" M{id}"),
                Unit::Frame(id, part) => format!(" F{id}.{part}"),
                Unit::FrameHead(id) => format!(" F{id}.head"),
            };
            out.push_str(&text);
        }
        out.push('\n');
    }
    out
}

/// The state a start is made in, and what may still follow it, as 128
/// bits.
fn key_of(w: &World, ops: u32, crashes: u32) -> u128 {
    let half = |salt: u8| {
        let mut hasher = DefaultHasher::new();
        salt.hash(&mut hasher);
        w.files.hash(&mut hasher);
        w.truth.hash(&mut hasher);
        ops.hash(&mut hasher);
        crashes.hash(&mut hasher);
        u128::from(hasher.finish())
    };
    (half(0) << 64) | half(1)
}

/// A small generator of numbers from a seed.
struct Rng(u64);

impl Rng {
    fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.draw() % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

/// How the store under test departs from the design, to show that the
/// checks see it when one does.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Fault {
    None,
    /// It answers an append when the frame's write returns, before the
    /// mark that covers it is written.
    AnswersEarly,
    /// It writes a frame and the mark that covers it in one write.
    OneWrite,
}

struct Run {
    /// The units in a segment.
    n: u32,
    book: Book,
    fault: Fault,
    /// Whether a unit is damaged after a crash.
    damage: bool,
    trace: Vec<Event>,
    /// What follows a store that is up, by its state and what may follow.
    explored: HashMap<(World, u32, u32), Count>,
    /// What follows a start, by `key_of`.
    started: HashMap<u128, Count>,
    classings: u64,
    /// One classing in this many is also made from bytes; 0 for none.
    every: u64,
    compared: u64,
}

impl Run {
    fn new(n: u32, every: u64) -> Run {
        Run {
            n,
            book: Book::default(),
            fault: Fault::None,
            damage: true,
            trace: Vec::new(),
            explored: HashMap::new(),
            started: HashMap::new(),
            classings: 0,
            every,
            compared: 0,
        }
    }

    fn fail(&self, w: &World, what: &str) -> ! {
        let history: Vec<String> = self.trace.iter().map(tell).collect();
        panic!(
            "{what}\n  segments of {} units; the history:\n    {}\n  the files:\n{}  \
             the log as written: {:?}, answered {}, cut in progress {:?}, damaged {}",
            self.n,
            history.join("\n    "),
            show(&w.files),
            w.truth.log,
            w.truth.answered,
            w.truth.cut,
            w.truth.damaged,
        )
    }

    fn step(&self, w: &mut World, io: &Io, fate: &Fate) {
        if let Some(complaint) = apply(&mut w.files, self.n, io, fate) {
            self.fail(w, &format!("{complaint}: {io:?}"));
        }
    }

    fn ops(&self, w: &World) -> Vec<Op> {
        let mut ops = Vec::new();
        if !w.store.open {
            ops.push(Op::Append(1));
            if frame_fits(1, 2, self.n) {
                ops.push(Op::Append(2));
            }
        }
        for keep in 0..w.store.index.len() {
            if keep == 0 || w.store.index[keep - 1].end.is_some() {
                ops.push(Op::Cut(keep));
            }
        }
        ops
    }

    fn plan(&mut self, w: &World, op: Op) -> Plan {
        match op {
            Op::Append(units) => self.plan_append(w, units),
            Op::Cut(keep) => self.plan_cut(w, keep),
        }
    }

    /// An append: the mark that ends the segment if the frame does not
    /// fit, the next segment's file if none is prepared, the write of the
    /// frame with a mark at its head (and the segment's header before it
    /// in a new segment), then a mark alone that covers the frame.
    fn plan_append(&mut self, w: &World, units: u32) -> Plan {
        let unit = u64::from(UNIT);
        let mut s = w.store.clone();
        let mut ios = Vec::new();
        let id = self.book.frame(s.pos + 1, s.hash, units);
        let header = self.book.frames[id as usize].header;
        let plain = |through: u64, hash: u64, seq: u64, at: u32, end: u32| Mark {
            through,
            hash,
            open: false,
            seq,
            at: u64::from(at) * unit,
            end: u64::from(end) * unit,
            copies: Vec::new(),
        };
        if let Some((seq, tail)) = s.tail
            && !frame_fits(tail, units, self.n)
        {
            let ends = self.book.mark(plain(s.pos, s.hash, seq, tail, self.n));
            ios.push(Io::Write {
                seq,
                at: tail,
                units: vec![ends],
                repair: false,
            });
            s.tail = None;
        }
        let mut write = Vec::new();
        let (seq, tail, at) = match s.tail {
            Some((seq, tail)) => (seq, tail, tail),
            None => {
                let seq = s.last_seq + 1;
                if s.prepared != Some(seq) {
                    ios.push(Io::Create { seq });
                }
                s.prepared = None;
                s.last_seq = seq;
                write.push(self.book.head(ReplicaSegment {
                    seq,
                    first: Lsn(s.pos + 1),
                    size: u64::from(self.n) * unit,
                    cluster_id: CLUSTER,
                    prev_chain_hash: s.hash,
                }));
                (seq, 1, 0)
            }
        };
        let fresh = at == 0;
        let frame_at = tail + 1;
        let after_frame = frame_at + units;
        let head = self.book.mark(plain(s.pos, s.hash, seq, tail, after_frame));
        write.push(head);
        write.extend((0..units).map(|part| Unit::Frame(id, part)));
        let mut alone = plain(
            header.last().0,
            header.hash(),
            seq,
            after_frame,
            after_frame + 1,
        );
        alone.copies.push(HeaderCopy {
            unit: frame_at,
            header,
            mark: BatchMark::Plain,
        });
        let alone = self.book.mark(alone);
        if self.fault == Fault::OneWrite {
            write.push(alone);
        }
        ios.push(Io::Write {
            seq,
            at,
            units: write,
            repair: false,
        });
        let mut after = ios.len() - 1;
        if self.fault != Fault::OneWrite {
            ios.push(Io::Write {
                seq,
                at: after_frame,
                units: vec![alone],
                repair: false,
            });
            if self.fault != Fault::AnswersEarly {
                after = ios.len() - 1;
            }
        }
        s.index.push(Entry {
            first: header.first.0,
            end: Some((header.last().0, header.hash())),
            seq,
            at: frame_at,
        });
        s.pos = header.last().0;
        s.hash = header.hash();
        s.tail = Some((seq, after_frame + 1));
        // The next segment is made ahead of need.
        if fresh && s.prepared.is_none() {
            ios.push(Io::Create { seq: seq + 1 });
            s.prepared = Some(seq + 1);
        }
        Plan {
            ios,
            store: s,
            begun: Begun::Append(id, seq, frame_at),
            after,
        }
    }

    /// A cut: the files above it are emptied and removed, highest first;
    /// the segment that keeps frames is shortened to where the first
    /// frame cut away starts, a mark is written in two units, and the
    /// segment is made long again and filled with zeros.
    fn plan_cut(&mut self, w: &World, keep: usize) -> Plan {
        let unit = u64::from(UNIT);
        let mut s = w.store.clone();
        let cut = s.index[keep];
        let stays = keep > 0 && s.index[keep - 1].seq == cut.seq;
        let last = match (stays, keep) {
            (true, _) => cut.seq,
            (false, 0) => 0,
            (false, _) => s.index[keep - 1].seq,
        };
        let (pos, hash) = match keep {
            0 => (0, 0),
            _ => s.index[keep - 1]
                .end
                .expect("a cut after a batch that is known"),
        };
        // The file prepared ahead stays only if it is still the next.
        let next = (stays && s.prepared == Some(last + 1)).then_some(last + 1);
        let mut ios = Vec::new();
        for file in w.files.iter().rev() {
            if file.seq > last && Some(file.seq) != next {
                if !file.units.is_empty() {
                    ios.push(Io::SetLen {
                        seq: file.seq,
                        units: 0,
                    });
                }
                ios.push(Io::Unlink { seq: file.seq });
            }
        }
        let after;
        if stays {
            ios.push(Io::SetLen {
                seq: cut.seq,
                units: cut.at,
            });
            after = ios.len() - 1;
            let mut marks = Vec::new();
            for at in cut.at..cut.at + 2 {
                marks.push(self.book.mark(Mark {
                    through: pos,
                    hash,
                    open: false,
                    seq: cut.seq,
                    at: u64::from(at) * unit,
                    end: u64::from(at + 1) * unit,
                    copies: Vec::new(),
                }));
            }
            ios.push(Io::Write {
                seq: cut.seq,
                at: cut.at,
                units: marks,
                repair: false,
            });
            ios.push(Io::Fill {
                seq: cut.seq,
                from: cut.at + 2,
            });
            s.tail = Some((cut.seq, cut.at + 2));
        } else {
            after = ios.len() - 1;
            s.tail = None;
        }
        s.prepared = next;
        s.last_seq = last;
        s.index.truncate(keep);
        s.pos = pos;
        s.hash = hash;
        s.open = false;
        Plan {
            ios,
            store: s,
            begun: Begun::Cut(keep),
            after,
        }
    }

    /// The world after the first `done` steps of `plan`.
    fn part(&self, w: &World, plan: &Plan, done: usize) -> World {
        let mut next = w.clone();
        match plan.begun {
            Begun::Append(id, seq, at) => {
                next.truth.log.push(id);
                next.truth.places.push((seq, at));
            }
            Begun::Cut(keep) => next.truth.cut = Some(keep),
        }
        for io in &plan.ios[..done] {
            self.step(&mut next, io, &Fate::Whole);
        }
        if done > plan.after {
            let truth = &mut next.truth;
            match plan.begun {
                Begun::Append(..) => truth.answered = truth.log.len(),
                Begun::Cut(keep) => {
                    truth.keep(keep);
                    truth.answered = truth.answered.min(keep);
                    truth.cut = None;
                }
            }
        }
        next
    }

    /// The world after all of `plan`.
    fn whole(&self, w: &World, plan: &Plan) -> World {
        let mut next = self.part(w, plan, plan.ios.len());
        next.store = plan.store.clone();
        next
    }

    /// Classes the files as a start does.
    fn class(&mut self, w: &World) -> (Vec<Scanned>, Classed) {
        let scans: Vec<Scanned> = w.files.iter().map(|f| seen(f, &self.book)).collect();
        self.classings += 1;
        if self.every > 0 && self.classings.is_multiple_of(self.every) {
            self.compare(w, &scans);
        }
        match class_log(layout(), self.n, &scans) {
            Ok(classed) => (scans, classed),
            Err(unsound) => self.fail(w, &format!("the start gives up: {unsound}")),
        }
    }

    /// Builds the bytes of every file and reads them back.
    fn compare(&mut self, w: &World, scans: &[Scanned]) {
        for (file, model) in w.files.iter().zip(scans) {
            let bytes = bytes_of(file, &self.book);
            let read = |at: u64, buf: &mut [u8]| -> Result<(), ()> {
                let at = at as usize;
                buf.copy_from_slice(&bytes[at..at + buf.len()]);
                Ok(())
            };
            let real = scan_segment(layout(), self.n, file.seq, bytes.len() as u64, 0, read);
            if real.as_ref() != Ok(model) {
                self.fail(
                    w,
                    &format!(
                        "the bytes of segment {} read as {real:?}, the model says {model:?}",
                        file.seq
                    ),
                );
            }
        }
        self.compared += 1;
    }

    /// The three properties, on what a start keeps. Returns how many
    /// batches of the log as written it keeps.
    fn check(&self, w: &World, classed: &Classed) -> usize {
        let truth = &w.truth;
        let first_of = |id: u32| self.book.frames[id as usize].header.first.0;
        let mut held = 0;
        for (i, kept) in classed.batches.iter().enumerate() {
            let Some(id) = truth.log.get(held).copied() else {
                self.fail(w, &format!("kept, and never written or cut away: {kept:?}"));
            };
            let frame = &self.book.frames[id as usize];
            if kept.first != frame.header.first.0 {
                self.fail(w, &format!("kept out of its place in the log: {kept:?}"));
            }
            if !truth.damaged && !(kept.intact && kept.header.is_some()) {
                self.fail(
                    w,
                    &format!("nothing was damaged and a batch that is not whole is kept: {kept:?}"),
                );
            }
            held += 1;
            match kept.header {
                Some(header) => {
                    let file = &w.files[kept.seg];
                    let there = (0..frame.units).all(|part| {
                        file.units.get((kept.at + part) as usize) == Some(&Unit::Frame(id, part))
                    });
                    let right = header == frame.header && kept.units == frame.units;
                    if !right || (kept.intact && !there) {
                        self.fail(w, &format!("kept as what it is not: {kept:?}"));
                    }
                }
                None => {
                    if kept.intact {
                        self.fail(w, &format!("intact without a header: {kept:?}"));
                    }
                    // It stands for every batch up to the next one kept,
                    // or to where the log is known to end.
                    let upto = match classed.batches.get(i + 1) {
                        Some(next) => next.first - 1,
                        None => classed.last.unwrap_or(kept.first),
                    };
                    let from = held - 1;
                    while truth.log.get(held).is_some_and(|id| first_of(*id) <= upto) {
                        held += 1;
                    }
                    // It lies where the first of them was written. Its
                    // units, if it says how many, hold those of them
                    // written in its segment, and none of the next batch
                    // kept, nor where the next write goes, nor anything
                    // past its segment's end; they may hold more, which
                    // nothing kept uses.
                    let (seq, at) = truth.places[from];
                    let units: u32 = (from..held)
                        .filter(|k| truth.places[*k].0 == seq)
                        .map(|k| self.book.frames[truth.log[k] as usize].units)
                        .sum();
                    let next_at = classed
                        .batches
                        .get(i + 1)
                        .filter(|next| next.seg == kept.seg)
                        .map(|next| next.at);
                    let tail_at = classed
                        .tail
                        .filter(|(seg, _)| *seg == kept.seg)
                        .map(|(_, at)| at);
                    let bound = next_at.or(tail_at).unwrap_or(self.n);
                    let placed = w.files[kept.seg].seq == seq && kept.at == at;
                    let holds = kept.units == 0
                        || (kept.units >= units
                            && u64::from(kept.at) + u64::from(kept.units) <= u64::from(bound));
                    if !placed || !holds {
                        self.fail(
                            w,
                            &format!(
                                "kept without a header where it does not lie: {kept:?}; it was \
                                 written at unit {at} of segment {seq}, in {units} units"
                            ),
                        );
                    }
                }
            }
        }
        let owed = truth
            .cut
            .map_or(truth.answered, |keep| keep.min(truth.answered));
        if held < owed {
            self.fail(
                w,
                &format!("the store answered for {owed} batches and {held} are kept"),
            );
        }
        held
    }

    /// Whether `classed.batches` covers every position in `(base + 1)..=commit_lsn`.
    fn covers_range(classed: &Classed, base: u64, commit_lsn: u64) -> bool {
        if commit_lsn <= base {
            return true;
        }
        let mut next = base.saturating_add(1);
        for (i, batch) in classed.batches.iter().enumerate() {
            let last = match batch.header {
                Some(h) => h.last().0,
                None => classed
                    .batches
                    .get(i + 1)
                    .map(|b| b.first - 1)
                    .unwrap_or_else(|| classed.last.unwrap_or(batch.first)),
            };
            if last < next {
                continue;
            }
            if batch.first > next {
                return false;
            }
            next = last.saturating_add(1);
            if next > commit_lsn {
                return true;
            }
        }
        false
    }

    /// Evaluates the same state via `class_log_with` using the trusted
    /// superblock `Anchor` the store would hold (`commit` at the owed
    /// committed batch, plus a non-zero `base`/`base_hash` when at least two
    /// committed batches exist), checking that committed batches up to
    /// `committed_lsn` are never lost.
    fn check_anchored(&self, w: &World, scans: &[Scanned]) {
        let truth = &w.truth;
        let owed = truth
            .cut
            .map_or(truth.answered, |keep| keep.min(truth.answered));
        if owed == 0 {
            return;
        }
        let commit_frame = &self.book.frames[truth.log[owed - 1] as usize];
        let committed_lsn = commit_frame.header.last().0;
        let committed_hash = commit_frame.header.hash();
        let anchor0 = Anchor {
            base: 0,
            base_hash: Some(0),
            commit: Some((committed_lsn, committed_hash)),
        };
        let classed0 = match class_log_with(layout(), self.n, scans, &anchor0) {
            Ok(c) => c,
            Err(unsound) => self.fail(
                w,
                &format!("start with commit anchor {anchor0:?} gives up: {unsound}"),
            ),
        };
        let held0 = self.check(w, &classed0);
        if held0 < owed {
            self.fail(
                w,
                &format!("anchor {anchor0:?} kept {held0} batches, below committed {owed}"),
            );
        }
        if !Self::covers_range(&classed0, 0, committed_lsn) {
            self.fail(
                w,
                &format!(
                    "anchor {anchor0:?} lost positions in 1..={committed_lsn}: {:?}",
                    classed0.batches
                ),
            );
        }
        if owed >= 2 {
            let base_frame = &self.book.frames[truth.log[0] as usize];
            let base = base_frame.header.last().0;
            let base_hash = base_frame.header.hash();
            let anchor = Anchor {
                base,
                base_hash: Some(base_hash),
                commit: Some((committed_lsn, committed_hash)),
            };
            let classed = match class_log_with(layout(), self.n, scans, &anchor) {
                Ok(c) => c,
                Err(unsound) => self.fail(
                    w,
                    &format!("start with base anchor {anchor:?} gives up: {unsound}"),
                ),
            };
            if classed.last.is_none_or(|last| last < committed_lsn) {
                self.fail(
                    w,
                    &format!(
                        "anchor {anchor:?} ended at {:?}, below committed {committed_lsn}",
                        classed.last
                    ),
                );
            }
            if !Self::covers_range(&classed, base, committed_lsn) {
                self.fail(
                    w,
                    &format!(
                        "anchor {anchor:?} lost positions in {}..={committed_lsn}: {:?}",
                        base + 1,
                        classed.batches
                    ),
                );
            }
        }
    }

    /// What a start does after classing, as steps, and the store it is
    /// left with.
    fn plan_start(&mut self, scans: &[Scanned], classed: &Classed) -> (Vec<Io>, Store) {
        let seq = |seg: usize| scans[seg].seq;
        let mut ios = Vec::new();
        let mut gone = Vec::new();
        for step in &classed.steps {
            match step {
                Step::Remove { seg } => {
                    if scans[*seg].units > 0 {
                        ios.push(Io::SetLen {
                            seq: seq(*seg),
                            units: 0,
                        });
                    }
                    ios.push(Io::Unlink { seq: seq(*seg) });
                    gone.push(*seg);
                }
                Step::Shorten { seg, units } => ios.push(Io::SetLen {
                    seq: seq(*seg),
                    units: *units,
                }),
                Step::Marks { seg, at, marks } => {
                    let units = marks.iter().map(|m| self.book.mark(m.clone())).collect();
                    ios.push(Io::Write {
                        seq: seq(*seg),
                        at: *at,
                        units,
                        repair: false,
                    });
                }
                Step::Fill { seg, from } => ios.push(Io::Fill {
                    seq: seq(*seg),
                    from: *from,
                }),
                Step::Header {
                    seg,
                    first,
                    prev_chain_hash,
                } => {
                    let head = self.book.head(ReplicaSegment {
                        seq: seq(*seg),
                        first: Lsn(*first),
                        size: u64::from(self.n) * u64::from(UNIT),
                        cluster_id: CLUSTER,
                        prev_chain_hash: *prev_chain_hash,
                    });
                    ios.push(Io::Write {
                        seq: seq(*seg),
                        at: 0,
                        units: vec![head],
                        repair: true,
                    });
                }
            }
        }
        let index: Vec<Entry> = classed
            .batches
            .iter()
            .map(|b| Entry {
                first: b.first,
                end: b.header.map(|h| (h.last().0, h.hash())),
                seq: seq(b.seg),
                at: b.at,
            })
            .collect();
        let last_seq = (0..scans.len())
            .rev()
            .find(|seg| !gone.contains(seg) && Some(*seg) != classed.prepared)
            .map_or(0, seq);
        let store = Store {
            index,
            pos: classed.last.unwrap_or(0),
            hash: classed.hash.unwrap_or(0),
            open: classed.open,
            tail: classed.tail.map(|(seg, at)| (seq(seg), at)),
            last_seq,
            prepared: classed.prepared.map(seq),
        };
        (ios, store)
    }

    /// A start that completed must have left nothing to do.
    fn settled(&mut self, w: &World, before: &Classed, scans: &[Scanned]) {
        let (again, classed) = self.class(w);
        let kept = |c: &Classed, s: &[Scanned]| -> Vec<(u64, Option<BatchHeader>, bool, u64)> {
            c.batches
                .iter()
                .map(|b| (b.first, b.header, b.intact, s[b.seg].seq))
                .collect()
        };
        if !classed.steps.is_empty() {
            self.fail(
                w,
                &format!("a second start finds work: {:?}", classed.steps),
            );
        }
        if kept(&classed, &again) != kept(before, scans) {
            self.fail(
                w,
                &format!(
                    "a second start keeps {:?}, the first kept {:?}",
                    classed.batches, before.batches
                ),
            );
        }
        let (_, store) = self.plan_start(&again, &classed);
        if store != w.store {
            self.fail(w, &format!("a second start is left with {store:?}"));
        }
        self.ready(w);
    }

    /// The store writes into zeros that are durable: the rest of its
    /// last segment, and the file prepared for the next.
    fn ready(&self, w: &World) {
        let zeros = |file: &File, from: u32| {
            file.units.len() as u32 == self.n
                && file.units[from as usize..].iter().all(|u| *u == Unit::Zero)
        };
        if let Some((seq, tail)) = w.store.tail
            && !zeros(file_of(&w.files, seq), tail)
        {
            self.fail(w, "the store is up and what lies after its log is not zero");
        }
        if let Some(seq) = w.store.prepared
            && !zeros(file_of(&w.files, seq), 0)
        {
            self.fail(w, "the store is up and the segment prepared is not zero");
        }
    }

    /// A stop in order and a start: the whole log, and nothing to do.
    ///
    /// Where a unit was damaged earlier the start may have work: the mark
    /// that ends a segment, damaged, comes to light as noise after the log
    /// only when a cut makes its segment the last. The start must then
    /// keep the whole log all the same, and leave nothing to do.
    fn stopped(&mut self, w: &World) {
        let (scans, classed) = self.class(w);
        let held = self.check(w, &classed);
        self.check_anchored(w, &scans);
        // One damaged unit can leave one batch that is not whole, and it
        // stays so until it is written again or cut away.
        let hurt = classed.batches.iter().filter(|b| !b.intact).count();
        if held != w.truth.log.len() || hurt > usize::from(w.truth.damaged) {
            self.fail(
                w,
                &format!("after a stop in order a start makes of the log: {classed:?}"),
            );
        }
        let (ios, store) = self.plan_start(&scans, &classed);
        if w.truth.damaged {
            let mut up = w.clone();
            for io in &ios {
                self.step(&mut up, io, &Fate::Whole);
            }
            up.store = store;
            self.settled(&up, &classed, &scans);
            return;
        }
        if !ios.is_empty() {
            self.fail(
                w,
                &format!(
                    "after a stop in order a start finds work: {:?}",
                    classed.steps
                ),
            );
        }
        if store != w.store {
            self.fail(
                w,
                &format!("after a stop in order a start is left with {store:?}"),
            );
        }
        self.ready(w);
    }

    /// Every history that goes on from `w`, a world whose store is up,
    /// with at most `ops` more operations and `crashes` more crashes.
    fn explore(&mut self, w: &World, ops: u32, crashes: u32) -> Count {
        if ops == 0 {
            return Count::default();
        }
        let key = (w.clone(), ops, crashes);
        if let Some(count) = self.explored.get(&key) {
            return *count;
        }
        let mut count = Count::default();
        for op in self.ops(w) {
            let plan = self.plan(w, op);
            self.trace.push(Event::Does(op));
            let done = self.whole(w, &plan);
            self.stopped(&done);
            count.stops += 1;
            count += self.explore(&done, ops - 1, crashes);
            if crashes > 0 {
                self.trace.push(Event::Crash);
                count += self.crashed(&done, ops - 1, crashes - 1);
                self.trace.pop();
            }
            self.trace.pop();
            if crashes > 0 {
                for (i, io) in plan.ios.iter().enumerate() {
                    let before = self.part(w, &plan, i);
                    for fate in fates(&before.files, self.n, io) {
                        let mut torn = before.clone();
                        self.step(&mut torn, io, &fate);
                        self.trace.push(Event::Torn(op, io.clone(), fate));
                        count += self.crashed(&torn, ops - 1, crashes - 1);
                        self.trace.pop();
                    }
                }
            }
        }
        self.explored.insert(key, count);
        count
    }

    /// After a crash: a start, on the files as they are and on the files
    /// with one unit damaged.
    fn crashed(&mut self, w: &World, ops: u32, crashes: u32) -> Count {
        let mut w = w.clone();
        w.store = Store::default();
        let mut count = self.start(&w, ops, crashes);
        if w.truth.damaged || !self.damage {
            return count;
        }
        let places: Vec<(usize, usize)> = w
            .files
            .iter()
            .enumerate()
            .flat_map(|(file, held)| (0..held.units.len()).map(move |at| (file, at)))
            .collect();
        for (file, at) in places {
            for to in [Unit::Noise, Unit::Zero] {
                if w.files[file].units[at] == to {
                    continue;
                }
                let mut hurt = w.clone();
                hurt.files[file].units[at] = to;
                hurt.truth.damaged = true;
                self.trace.push(Event::Damage {
                    seq: hurt.files[file].seq,
                    unit: at,
                    to,
                });
                count += self.start(&hurt, ops, crashes);
                self.trace.pop();
            }
        }
        count
    }

    /// A start: the classing, checked, then its steps, whole or stopped
    /// by a crash.
    fn start(&mut self, w: &World, ops: u32, crashes: u32) -> Count {
        let key = key_of(w, ops, crashes);
        if let Some(count) = self.started.get(&key) {
            return *count;
        }
        let (scans, classed) = self.class(w);
        let held = self.check(w, &classed);
        self.check_anchored(w, &scans);
        let (ios, store) = self.plan_start(&scans, &classed);
        let mut up = w.clone();
        for io in &ios {
            self.step(&mut up, io, &Fate::Whole);
        }
        up.store = store;
        up.truth.keep(held);
        up.truth.answered = held;
        up.truth.cut = None;
        self.trace.push(Event::Start);
        self.settled(&up, &classed, &scans);
        let mut count = Count {
            histories: 1,
            stops: 0,
        };
        count += self.explore(&up, ops, crashes);
        if crashes > 0 {
            self.trace.push(Event::Crash);
            count += self.crashed(&up, ops, crashes - 1);
            self.trace.pop();
        }
        self.trace.pop();
        if crashes > 0 {
            let mut before = w.clone();
            for io in &ios {
                for fate in fates(&before.files, self.n, io) {
                    let mut torn = before.clone();
                    self.step(&mut torn, io, &fate);
                    self.trace.push(Event::TornStart(io.clone(), fate));
                    count += self.crashed(&torn, ops, crashes - 1);
                    self.trace.pop();
                }
                self.step(&mut before, io, &Fate::Whole);
            }
        }
        self.started.insert(key, count);
        count
    }

    /// How a crash leaves `io`, drawn at random: every unit on its own,
    /// and noise wherever a zero-fill reached.
    fn draw_fate(&self, files: &[File], io: &Io, rng: &mut Rng) -> Fate {
        match io {
            Io::Write { units, .. } => Fate::Units(
                units
                    .iter()
                    .map(|unit| match rng.below(4) {
                        0 => Torn::Old,
                        1 => Torn::Noise,
                        2 if matches!(unit, Unit::Frame(_, 0)) => Torn::Head,
                        _ => Torn::New,
                    })
                    .collect(),
            ),
            Io::SetLen { .. } | Io::Unlink { .. } => Fate::Made(rng.one_in(2)),
            Io::Create { .. } => {
                if rng.one_in(4) {
                    return Fate::Created(None);
                }
                let len = rng.below(self.n as usize + 1) as u32;
                let noise = (0..len).filter(|_| rng.one_in(6)).collect();
                Fate::Created(Some((len, noise)))
            }
            Io::Fill { seq, from } => {
                let was = file_of(files, *seq).units.len() as u32;
                let len = was + rng.below((self.n - was) as usize + 1) as u32;
                let noise = (*from..len).filter(|_| rng.one_in(6)).collect();
                Fate::Filled(len, noise)
            }
        }
    }

    /// Damages one unit, drawn at random, if any can be.
    fn draw_damage(&mut self, w: &mut World, rng: &mut Rng) {
        let places: Vec<(usize, usize)> = w
            .files
            .iter()
            .enumerate()
            .flat_map(|(file, held)| (0..held.units.len()).map(move |at| (file, at)))
            .collect();
        if places.is_empty() {
            return;
        }
        let (file, at) = places[rng.below(places.len())];
        let to = if rng.one_in(2) {
            Unit::Noise
        } else {
            Unit::Zero
        };
        if w.files[file].units[at] != to {
            w.files[file].units[at] = to;
            w.truth.damaged = true;
            self.trace.push(Event::Damage {
                seq: w.files[file].seq,
                unit: at,
                to,
            });
        }
    }

    /// One history of `ops` operations drawn at random. Returns how many
    /// starts after a crash it held.
    fn walk(&mut self, rng: &mut Rng, ops: u32) -> u64 {
        self.trace.clear();
        let mut starts = 0;
        let mut w = World::default();
        for _ in 0..ops {
            let choices = self.ops(&w);
            if choices.is_empty() {
                break;
            }
            // Appends come more often than cuts, so that segments fill.
            let op = match choices[rng.below(choices.len())] {
                Op::Cut(_) if rng.one_in(2) && !w.store.open => Op::Append(1),
                op => op,
            };
            let plan = self.plan(&w, op);
            if !rng.one_in(3) {
                self.trace.push(Event::Does(op));
                w = self.whole(&w, &plan);
                self.stopped(&w);
                continue;
            }
            let i = rng.below(plan.ios.len());
            let mut torn = self.part(&w, &plan, i);
            torn.store = Store::default();
            let fate = self.draw_fate(&torn.files, &plan.ios[i], rng);
            self.step(&mut torn, &plan.ios[i], &fate);
            self.trace.push(Event::Torn(op, plan.ios[i].clone(), fate));
            // Starts, until one completes.
            loop {
                if !torn.truth.damaged && rng.one_in(4) {
                    self.draw_damage(&mut torn, rng);
                }
                starts += 1;
                let (scans, classed) = self.class(&torn);
                let held = self.check(&torn, &classed);
                self.check_anchored(&torn, &scans);
                let (ios, store) = self.plan_start(&scans, &classed);
                if !ios.is_empty() && rng.one_in(4) {
                    let i = rng.below(ios.len());
                    for done in &ios[..i] {
                        self.step(&mut torn, done, &Fate::Whole);
                    }
                    let fate = self.draw_fate(&torn.files, &ios[i], rng);
                    self.step(&mut torn, &ios[i], &fate);
                    self.trace.push(Event::TornStart(ios[i].clone(), fate));
                    continue;
                }
                for io in &ios {
                    self.step(&mut torn, io, &Fate::Whole);
                }
                torn.store = store;
                torn.truth.keep(held);
                torn.truth.answered = held;
                torn.truth.cut = None;
                self.trace.push(Event::Start);
                self.settled(&torn, &classed, &scans);
                break;
            }
            w = torn;
        }
        starts
    }
}

/// Every history of at most `ops` operations and `crashes` crashes on
/// segments of `n` units; after a crash one unit is damaged or none if
/// `damage`, and none is if not.
fn enumerate(n: u32, ops: u32, crashes: u32, damage: bool, fault: Fault) -> (Run, Count) {
    let mut run = Run::new(n, 97);
    run.fault = fault;
    run.damage = damage;
    let count = run.explore(&World::default(), ops, crashes);
    (run, count)
}

/// As `enumerate`; if a history breaks a property, the histories are run
/// again from the smallest size up, without damage before with it, so
/// that the one reported is among the smallest that do.
fn enumerate_smallest_first(n: u32, ops: u32, crashes: u32) -> (Run, Count) {
    let all = || enumerate(n, ops, crashes, true, Fault::None);
    match catch_unwind(AssertUnwindSafe(all)) {
        Ok(done) => done,
        Err(_) => {
            eprintln!("a history breaks a property: the histories again, the smallest first");
            for ops in 1..=ops {
                for crashes in 1..=crashes {
                    for damage in [false, true] {
                        enumerate(n, ops, crashes, damage, Fault::None);
                    }
                }
            }
            unreachable!("a history broke a property and none does when run again")
        }
    }
}

fn scale(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

/// The sizes the histories are enumerated to unless the environment says
/// otherwise: operations, and crashes among them and the starts.
const OPS: u32 = 3;
const CRASHES: u32 = 2;

/// How many histories those sizes give, on segments of 7 and of 10 units.
const ENUMERATED: [Option<u64>; 2] = [Some(7_401_015), Some(5_645_494)];

#[test]
fn the_rule_for_the_tail_holds_over_every_small_history() {
    let ops = scale("ZR_TAIL_RULE_OPS").map_or(OPS, |n| n as u32);
    let crashes = scale("ZR_TAIL_RULE_CRASHES").map_or(CRASHES, |n| n as u32);
    for (n, expected) in [7, 10].into_iter().zip(ENUMERATED) {
        let (run, count) = enumerate_smallest_first(n, ops, crashes);
        println!(
            "segments of {n} units, {ops} operations, {crashes} crashes: {} histories and {} \
             stops in order; {} states classed, {} of them read back from bytes",
            count.histories, count.stops, run.classings, run.compared
        );
        if (ops, crashes) == (OPS, CRASHES)
            && let Some(expected) = expected
        {
            assert_eq!(count.histories, expected, "segments of {n} units");
        }
        assert!(count.histories > 0 && run.compared > 0);
    }
}

#[test]
fn the_rule_for_the_tail_holds_over_larger_histories_drawn_at_random() {
    let seed = scale("ZR_TAIL_RULE_SEED").unwrap_or(0x005e_ed0f_7a11);
    let draws = scale("ZR_TAIL_RULE_DRAWS").unwrap_or(1500);
    let mut rng = Rng(seed);
    for n in [7, 10, 16] {
        let mut run = Run::new(n, 5);
        let mut starts = 0;
        for _ in 0..draws {
            let ops = 4 + rng.below(12) as u32;
            starts += run.walk(&mut rng, ops);
        }
        println!(
            "segments of {n} units, seed {seed:#x}: {draws} histories drawn, {starts} starts \
             after a crash in them, {} classings read back from bytes",
            run.compared
        );
        assert!(starts > draws / 2 && run.compared > 0);
    }
}

/// What the run of a store that departs from the design says.
fn caught(fault: Fault) -> String {
    let broke = catch_unwind(AssertUnwindSafe(|| enumerate(10, 2, 1, true, fault).1));
    match broke {
        Ok(count) => format!("{} histories and nothing found", count.histories),
        Err(why) => why
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| "a panic without words".to_string()),
    }
}

#[test]
fn a_store_that_answers_before_its_mark_is_durable_is_caught_cutting_what_it_answered_for() {
    let said = caught(Fault::AnswersEarly);
    assert!(said.contains("the store answered for"), "{said}");
}

#[test]
fn a_store_that_writes_a_frame_and_its_mark_in_one_write_is_caught_keeping_what_is_not_whole() {
    let said = caught(Fault::OneWrite);
    assert!(said.contains("a batch that is not whole is kept"), "{said}");
}
