//! A partition's durable timers.

use std::collections::{BTreeSet, HashMap};

use zr_core::{
    PartitionRule, Refusal, RefusalCode, Timer, TimerChange, TimerOps, TimerPlan, Timestamp,
};

/// Configured bounds on one partition's durable timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimerLimits {
    /// Maximum number of live durable timers on the partition.
    pub(crate) max_timers: usize,
    /// Maximum combined `key.len() + payload.len()` of one durable timer.
    pub(crate) max_bytes: usize,
}

/// Which timer bound a record would exceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimerLimitError {
    /// Setting a new timer would exceed [`TimerLimits::max_timers`].
    Count { count: usize, limit: usize },
    /// A timer's `key.len() + payload.len()` exceeds [`TimerLimits::max_bytes`].
    Bytes { bytes: usize, limit: usize },
}

impl TimerLimitError {
    pub(crate) fn detail(self) -> String {
        match self {
            TimerLimitError::Count { count, limit } => {
                format!("the record breaks its limit of timers: {count} where the most is {limit}")
            }
            TimerLimitError::Bytes { bytes, limit } => format!(
                "the record breaks its limit of timer bytes: {bytes} where the most is {limit}"
            ),
        }
    }

    pub(crate) fn refusal(self, retry_after_ms: u32) -> Refusal {
        match self {
            TimerLimitError::Count { .. } => {
                let mut refusal = Refusal::overloaded(retry_after_ms);
                refusal.detail = self.detail();
                refusal
            }
            TimerLimitError::Bytes { .. } => Refusal::new(RefusalCode::TooLarge, self.detail()),
        }
    }
}

/// Combined byte size of a timer's routing key and payload.
#[inline]
pub(crate) fn timer_bytes(timer: &Timer) -> usize {
    timer.key.len().saturating_add(timer.payload.len())
}

/// Timers by id and by due time. Set and cancelled only while facts are
/// applied, so replaying the log rebuilds exactly this table.
#[derive(Default)]
pub(crate) struct Timers {
    by_id: HashMap<u64, (Timer, u64)>,
    due: BTreeSet<(Timestamp, u64)>,
    next_gen: u64,
}

impl Timers {
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    pub(crate) fn contains(&self, id: u64) -> bool {
        self.by_id.contains_key(&id)
    }

    /// Monotonic generation assigned to the live timer `id`, if present.
    pub(crate) fn generation(&self, id: u64) -> Option<u64> {
        self.by_id.get(&id).map(|(_, g)| *g)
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
        self.by_id.get(id).map(|(t, _)| t)
    }

    pub(crate) fn remove(&mut self, id: u64) -> Option<Timer> {
        let (timer, _) = self.by_id.remove(&id)?;
        self.due.remove(&(timer.due, id));
        Some(timer)
    }

    /// Cancels every durable timer whose routing key maps to `placement_key`
    /// under `rule`, returning the cancelled timer ids.
    pub(crate) fn cancel_by_placement_key(
        &mut self,
        rule: PartitionRule,
        placement_key: &[u8],
    ) -> Vec<u64> {
        if self.by_id.is_empty() {
            return Vec::new();
        }
        let ids: Vec<u64> = self
            .by_id
            .iter()
            .filter_map(|(&id, (timer, _))| {
                (rule.placement_key(&timer.key).ok() == Some(placement_key)).then_some(id)
            })
            .collect();
        for &id in &ids {
            self.remove(id);
        }
        ids
    }

    /// The timers in the order they fall due.
    pub(crate) fn in_order(&self) -> impl Iterator<Item = &Timer> {
        self.due
            .iter()
            .filter_map(|(_, id)| self.by_id.get(id).map(|(t, _)| t))
    }

    /// Checks whether applying `plan` (after removing `fired`, if any) stays
    /// within `limits`. Allocates nothing for plans of up to 32 changes.
    pub(crate) fn check_plan(
        &self,
        fired: Option<u64>,
        plan: &TimerPlan,
        limits: TimerLimits,
    ) -> Option<TimerLimitError> {
        let changes = plan.changes();
        if changes.is_empty() {
            return None;
        }
        let mut count = self.by_id.len();
        if fired.is_some_and(|id| self.by_id.contains_key(&id)) {
            count -= 1;
        }
        if changes.len() <= 32 {
            for (i, &change) in changes.iter().enumerate() {
                let was_live = |id: u64| {
                    changes[..i]
                        .iter()
                        .rev()
                        .find_map(|prev| match *prev {
                            TimerChange::Set { id: pid, .. } if pid == id => Some(true),
                            TimerChange::Cancel(pid) if pid == id => Some(false),
                            _ => None,
                        })
                        .unwrap_or_else(|| fired != Some(id) && self.by_id.contains_key(&id))
                };
                match change {
                    TimerChange::Set { id, bytes } => {
                        if bytes > limits.max_bytes {
                            return Some(TimerLimitError::Bytes {
                                bytes,
                                limit: limits.max_bytes,
                            });
                        }
                        if !was_live(id) {
                            count += 1;
                            if count > limits.max_timers {
                                return Some(TimerLimitError::Count {
                                    count,
                                    limit: limits.max_timers,
                                });
                            }
                        }
                    }
                    TimerChange::Cancel(id) => {
                        if was_live(id) {
                            count -= 1;
                        }
                    }
                }
            }
            return None;
        }

        let mut seen: HashMap<u64, bool> = HashMap::with_capacity(changes.len());
        for &change in changes {
            match change {
                TimerChange::Set { id, bytes } => {
                    if bytes > limits.max_bytes {
                        return Some(TimerLimitError::Bytes {
                            bytes,
                            limit: limits.max_bytes,
                        });
                    }
                    let was_live = seen
                        .get(&id)
                        .copied()
                        .unwrap_or_else(|| fired != Some(id) && self.by_id.contains_key(&id));
                    if !was_live {
                        count += 1;
                        if count > limits.max_timers {
                            return Some(TimerLimitError::Count {
                                count,
                                limit: limits.max_timers,
                            });
                        }
                    }
                    seen.insert(id, true);
                }
                TimerChange::Cancel(id) => {
                    let was_live = seen
                        .get(&id)
                        .copied()
                        .unwrap_or_else(|| fired != Some(id) && self.by_id.contains_key(&id));
                    if was_live {
                        count -= 1;
                    }
                    seen.insert(id, false);
                }
            }
        }
        None
    }
}

impl TimerOps for Timers {
    fn set(&mut self, timer: Timer) {
        self.remove(timer.id);
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.due.insert((timer.due, timer.id));
        self.by_id.insert(timer.id, (timer, self.next_gen));
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.remove(id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timer(id: u64, due: u64) -> Timer {
        Timer::new(id, Timestamp(due), vec![id as u8], vec![])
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

    #[test]
    fn check_plan_enforces_count_bytes_replace_cancel_and_fire() {
        let mut t = Timers::default();
        t.set(timer(1, 10));
        t.set(timer(2, 20));
        let limits = TimerLimits {
            max_timers: 2,
            max_bytes: 16,
        };

        // One past count limit is refused.
        let mut p = TimerPlan::new();
        p.set(3, 4, 4);
        assert_eq!(
            t.check_plan(None, &p, limits),
            Some(TimerLimitError::Count { count: 3, limit: 2 })
        );

        // Replacing an existing id stays within limit.
        p.clear();
        p.set(1, 8, 8);
        assert_eq!(t.check_plan(None, &p, limits), None);

        // Exceeding byte limit is refused even on replacement.
        p.clear();
        p.set(1, 9, 8);
        assert_eq!(
            t.check_plan(None, &p, limits),
            Some(TimerLimitError::Bytes {
                bytes: 17,
                limit: 16
            })
        );

        // Cancelling one makes room for a new one.
        p.clear();
        p.cancel(1);
        p.set(3, 4, 4);
        assert_eq!(t.check_plan(None, &p, limits), None);

        // Firing a timer frees its slot for re-arming.
        p.clear();
        p.set(1, 4, 4);
        assert_eq!(t.check_plan(Some(1), &p, limits), None);

        // Lowered limit after replay still allows replacement, refuses adding new.
        let tight = TimerLimits {
            max_timers: 1,
            max_bytes: 16,
        };
        p.clear();
        p.set(1, 1, 1);
        assert_eq!(t.check_plan(None, &p, tight), None);
        p.clear();
        p.set(3, 1, 1);
        assert_eq!(
            t.check_plan(None, &p, tight),
            Some(TimerLimitError::Count { count: 3, limit: 1 })
        );

        // Large plan (>32 entries) exercises map path.
        let mut big = TimerPlan::new();
        for i in 10..50u64 {
            big.set(i, 1, 1);
            big.cancel(i);
        }
        assert_eq!(
            t.check_plan(
                None,
                &big,
                TimerLimits {
                    max_timers: 3,
                    max_bytes: 16
                }
            ),
            None
        );
        big.set(99, 1, 1);
        big.set(100, 1, 1);
        assert_eq!(
            t.check_plan(
                None,
                &big,
                TimerLimits {
                    max_timers: 3,
                    max_bytes: 16
                }
            ),
            Some(TimerLimitError::Count { count: 4, limit: 3 })
        );
    }
}
