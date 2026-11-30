//! A partition's durable timers.

use std::collections::{BTreeSet, HashMap};

use zr_core::{Timer, TimerOps, Timestamp};

/// Timers by id and by due time. Set and cancelled only while facts are
/// applied, so replaying the log rebuilds exactly this table.
#[derive(Default)]
pub(crate) struct Timers {
    by_id: HashMap<u64, Timer>,
    due: BTreeSet<(Timestamp, u64)>,
}

impl Timers {
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    /// When the earliest timer is due.
    pub(crate) fn next_due(&self) -> Option<Timestamp> {
        self.due.first().map(|(at, _)| *at)
    }

    /// The earliest timer, if it is due at `now`.
    pub(crate) fn peek_due(&self, now: Timestamp) -> Option<&Timer> {
        let (at, id) = self.due.first()?;
        if *at > now {
            return None;
        }
        self.by_id.get(id)
    }

    pub(crate) fn remove(&mut self, id: u64) -> Option<Timer> {
        let timer = self.by_id.remove(&id)?;
        self.due.remove(&(timer.due, id));
        Some(timer)
    }

    /// The timers in the order they fall due.
    pub(crate) fn in_order(&self) -> impl Iterator<Item = &Timer> {
        self.due.iter().filter_map(|(_, id)| self.by_id.get(id))
    }
}

impl TimerOps for Timers {
    fn set(&mut self, timer: Timer) {
        self.remove(timer.id);
        self.due.insert((timer.due, timer.id));
        self.by_id.insert(timer.id, timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.remove(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timer(id: u64, due: u64) -> Timer {
        Timer {
            id,
            due: Timestamp(due),
            key: vec![id as u8],
            payload: vec![],
        }
    }

    #[test]
    fn fire_in_due_order_and_replace_by_id() {
        let mut t = Timers::default();
        t.set(timer(1, 300));
        t.set(timer(2, 100));
        t.set(timer(3, 200));
        t.set(timer(1, 50));
        assert_eq!(t.len(), 3);
        assert_eq!(t.next_due(), Some(Timestamp(50)));
        assert!(t.peek_due(Timestamp(49)).is_none());
        assert_eq!(t.peek_due(Timestamp(150)).unwrap().id, 1);
        assert_eq!(t.remove(1).unwrap().id, 1);
        assert_eq!(t.peek_due(Timestamp(150)).unwrap().id, 2);
        assert_eq!(t.remove(2).unwrap().id, 2);
        assert!(t.peek_due(Timestamp(150)).is_none());
        assert!(t.cancel(3));
        assert!(!t.cancel(3));
        assert_eq!(t.len(), 0);
        assert_eq!(t.next_due(), None);
    }

    #[test]
    fn timers_due_at_the_same_time_fire_by_id() {
        let mut t = Timers::default();
        for id in [5, 2, 9] {
            t.set(timer(id, 10));
        }
        let ids: Vec<u64> = t.in_order().map(|t| t.id).collect();
        assert_eq!(ids, vec![2, 5, 9]);
    }
}
