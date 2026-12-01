//! Checking that the appends and reads of a log were linearizable.
//!
//! In a log every append has its position, and a read at position `L` sees
//! exactly the appends up to `L`. The order the log gives is therefore
//! fixed but for reads at the same position, and a history is linearizable
//! exactly when no operation that was answered before another was invoked
//! comes later in that order. An append whose first position is `p` sorts
//! at `2p`, a read at `L` at `2L + 1`, between the appends it sees and those
//! it does not.

use zr_core::Nanos;

/// One operation of a history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    /// When it was asked for.
    pub invoked: Nanos,
    /// When it was answered, if it was. An append that was never answered
    /// but is in the log took effect at some moment after it was invoked.
    pub answered: Option<Nanos>,
    /// What it was.
    pub kind: OpKind,
}

/// What an operation was.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// An append that is in the log, from position `first`.
    Append {
        /// Its first position.
        first: u64,
    },
    /// A read that saw the log up to position `at`.
    Read {
        /// The last position it saw.
        at: u64,
    },
}

impl OpKind {
    fn key(&self) -> u64 {
        match *self {
            OpKind::Append { first } => 2 * first,
            OpKind::Read { at } => 2 * at + 1,
        }
    }
}

/// Checks that `ops`, every append of which is in the log, is linearizable.
/// On failure, says which two operations are out of order.
pub fn check_linearizable(ops: &[Op]) -> Result<(), String> {
    let mut by_invoked: Vec<&Op> = ops.iter().collect();
    by_invoked.sort_by_key(|op| (op.invoked, op.kind.key()));
    let mut by_answered: Vec<(Nanos, &Op)> = ops
        .iter()
        .filter_map(|op| op.answered.map(|t| (t, op)))
        .collect();
    by_answered.sort_by_key(|(t, op)| (*t, op.kind.key()));
    let mut firsts: Vec<u64> = ops
        .iter()
        .filter_map(|op| match op.kind {
            OpKind::Append { first } => Some(first),
            OpKind::Read { .. } => None,
        })
        .collect();
    firsts.sort_unstable();
    if let Some(w) = firsts.windows(2).find(|w| w[0] == w[1]) {
        return Err(format!("two appends start at position {}", w[0]));
    }
    // The answered operation that sorts last among those answered before
    // the moment reached so far.
    let mut latest: Option<&Op> = None;
    let mut next = 0;
    for op in by_invoked {
        while let Some(&(t, done)) = by_answered.get(next)
            && t < op.invoked
        {
            if latest.is_none_or(|l| done.kind.key() > l.kind.key()) {
                latest = Some(done);
            }
            next += 1;
        }
        if let Some(before) = latest
            && before.kind.key() > op.kind.key()
        {
            return Err(format!(
                "{:?} was answered at {} before {:?} was invoked at {}, yet the log puts it after",
                before.kind,
                before.answered.unwrap_or_default(),
                op.kind,
                op.invoked
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append(first: u64, invoked: Nanos, answered: Option<Nanos>) -> Op {
        Op {
            invoked,
            answered,
            kind: OpKind::Append { first },
        }
    }

    fn read(at: u64, invoked: Nanos, answered: Nanos) -> Op {
        Op {
            invoked,
            answered: Some(answered),
            kind: OpKind::Read { at },
        }
    }

    #[test]
    fn appends_and_reads_in_the_order_of_the_log_pass() {
        let ops = [
            append(1, 0, Some(10)),
            read(1, 11, 20),
            append(2, 12, Some(30)),
            read(1, 15, 25),
            read(2, 31, 40),
            append(3, 35, None),
        ];
        assert_eq!(check_linearizable(&ops), Ok(()));
    }

    #[test]
    fn a_read_that_misses_an_append_answered_before_it_fails() {
        let ops = [
            append(1, 0, Some(10)),
            append(2, 1, Some(10)),
            read(1, 11, 20),
        ];
        assert!(check_linearizable(&ops).is_err());
    }

    #[test]
    fn a_read_that_sees_less_than_an_earlier_read_fails() {
        let ops = [
            append(1, 0, None),
            append(2, 0, None),
            read(2, 5, 10),
            read(1, 11, 20),
        ];
        assert!(check_linearizable(&ops).is_err());
    }

    #[test]
    fn an_append_placed_before_one_answered_earlier_fails() {
        let ops = [append(5, 0, Some(10)), append(3, 11, None)];
        assert!(check_linearizable(&ops).is_err());
    }

    #[test]
    fn operations_that_overlap_may_go_either_way() {
        let ops = [
            append(2, 0, Some(10)),
            append(1, 5, Some(20)),
            read(1, 9, 12),
        ];
        assert_eq!(check_linearizable(&ops), Ok(()));
    }

    #[test]
    fn two_appends_at_one_position_fail() {
        let ops = [append(4, 0, Some(1)), append(4, 2, Some(3))];
        assert!(check_linearizable(&ops).is_err());
    }
}
