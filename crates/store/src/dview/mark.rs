//! What a store knows of damage to its view while it runs.
//!
//! Damage is stored data that fails its check where a write cut short
//! cannot be the cause. Whoever finds it (a lookup, a scan, a check, the
//! store behind at its own work, an open), the store keeps the finding
//! before it answers, and from then on every call is refused with one
//! text, the damage's own name.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Lsn, StoreError, Timestamp};
use zr_io::Clock;

use super::back::{Damage, FoundBy};

/// A time as a date and a time of day in UTC, to the second.
fn utc(at: Timestamp) -> String {
    let seconds = at.0 / 1_000_000_000;
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // The date of a count of days since the first of January 1970, by the
    // 400 years that hold it, counted from a first of March so that a leap
    // day is the last day of its year.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// One finding of damage.
struct Finding {
    damage: Damage,
    /// The view's checkpoint when it was found.
    checkpoint: Lsn,
    /// When it was found.
    at: Timestamp,
}

impl Finding {
    /// The damage's own name: which view, where, what found it and when.
    /// The positions the file holds and the two checksums are named where
    /// they are known.
    fn place(&self, view: &str) -> String {
        let damage = &self.damage;
        let file = match damage.found_by {
            FoundBy::Journal => format!("segment {} of the journal", damage.file),
            _ => format!("file {}", damage.file),
        };
        let mut known = Vec::new();
        if damage.last > Lsn(0) {
            known.push(format!(
                "changes from position {} to {}",
                damage.first, damage.last
            ));
        }
        if damage.expected != damage.found {
            known.push(format!(
                "checksum {:08x} expected, {:08x} found",
                damage.expected, damage.found
            ));
        }
        let known = if known.is_empty() {
            String::new()
        } else {
            format!(" ({})", known.join("; "))
        };
        format!(
            "{view} is damaged: {} found it in {file} at unit {}{known} on {}, with the view at \
             position {}",
            damage.found_by.words(),
            damage.unit,
            utc(self.at),
            self.checkpoint,
        )
    }

    /// What every call is refused with.
    fn told(&self, view: &str) -> String {
        format!("{}; repair is the operator's", self.place(view))
    }
}

/// What is known under the lock.
#[derive(Default)]
struct Known {
    /// What every call is refused with, once damage is known.
    text: Option<String>,
    /// The times damage was found.
    findings: u64,
}

/// What a store knows of damage to its view.
///
/// It is shared by the store and its readers. Whoever finds damage records
/// it here, on its own thread, before it returns its error; every call
/// asks here first whether it is to be refused.
pub(crate) struct Health {
    clock: Arc<dyn Clock>,
    /// The view as an error names it.
    view: String,
    /// Whether damage is known. Set once, under the lock.
    damaged: AtomicBool,
    /// A lock of its own, never held with the tables'.
    known: Mutex<Known>,
}

impl Health {
    /// What is known of a view before anything of it is read: nothing.
    pub(crate) fn new(clock: Arc<dyn Clock>, view: String) -> Health {
        Health {
            clock,
            view,
            damaged: AtomicBool::new(false),
            known: Mutex::new(Known::default()),
        }
    }

    /// The lock. One poisoned by a thread that panicked is taken all the
    /// same: what it guards is whole after every change.
    fn lock(&self) -> MutexGuard<'_, Known> {
        self.known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Refuses, by the damage's name, once damage is known.
    pub(crate) fn refuse(&self) -> Result<(), StoreError> {
        if !self.damaged.load(Ordering::Acquire) {
            return Ok(());
        }
        match self.text() {
            Some(text) => Err(StoreError::Corrupt(text)),
            None => Ok(()),
        }
    }

    /// What every call is refused with, if damage is known.
    pub(crate) fn text(&self) -> Option<String> {
        self.lock().text.clone()
    }

    /// The times damage was found.
    pub(crate) fn findings(&self) -> u64 {
        self.lock().findings
    }

    /// Records `damage`, found with the view at `checkpoint`, and returns
    /// what the caller is to be refused with: the text of the first
    /// finding. A later one is counted.
    pub(crate) fn record(&self, damage: Damage, checkpoint: Lsn) -> StoreError {
        let mut known = self.lock();
        known.findings += 1;
        if let Some(text) = &known.text {
            return StoreError::Corrupt(text.clone());
        }
        let finding = Finding {
            damage,
            checkpoint,
            at: self.clock.wall(),
        };
        let text = finding.told(&self.view);
        known.text = Some(text.clone());
        self.damaged.store(true, Ordering::Release);
        StoreError::Corrupt(text)
    }
}

#[cfg(test)]
mod tests {
    use zr_io::SimClock;

    use super::*;

    const VIEW: &str = "the view \"orders\" of partition 3";

    fn finding() -> Finding {
        Finding {
            damage: Damage {
                found_by: FoundBy::Lookup,
                file: 7,
                unit: 42,
                first: Lsn(100),
                last: Lsn(180),
                expected: 0xdead_beef,
                found: 0x0bad_f00d,
            },
            checkpoint: Lsn(190),
            at: Timestamp(1_000_000_000_123_456_789),
        }
    }

    #[test]
    fn a_time_is_written_as_its_date_and_time_of_day_in_utc() {
        assert_eq!(utc(Timestamp(0)), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(Timestamp(999_999_999)), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            utc(Timestamp(951_782_400_000_000_000)),
            "2000-02-29 00:00:00 UTC"
        );
        assert_eq!(
            utc(Timestamp(951_868_799_000_000_000)),
            "2000-02-29 23:59:59 UTC"
        );
        assert_eq!(
            utc(Timestamp(951_868_800_000_000_000)),
            "2000-03-01 00:00:00 UTC"
        );
        assert_eq!(
            utc(Timestamp(1_000_000_000_000_000_000)),
            "2001-09-09 01:46:40 UTC"
        );
        assert_eq!(
            utc(Timestamp(4_102_444_799_000_000_000)),
            "2099-12-31 23:59:59 UTC"
        );
        assert_eq!(
            utc(Timestamp(4_107_542_400_000_000_000)),
            "2100-03-01 00:00:00 UTC"
        );
    }

    #[test]
    fn a_refusal_names_the_view_the_place_what_found_it_and_when() {
        let text = finding().told(VIEW);
        assert_eq!(
            text,
            "the view \"orders\" of partition 3 is damaged: a lookup found it in file 7 at unit \
             42 (changes from position 100 to 180; checksum deadbeef expected, 0badf00d found) \
             on 2001-09-09 01:46:40 UTC, with the view at position 190; repair is the operator's"
        );
        let mut journal = finding();
        journal.damage.found_by = FoundBy::Journal;
        assert!(
            journal
                .told(VIEW)
                .contains("the reading of the journal found it in segment 7 of the journal")
        );
        // What is not known is left out: the positions, the checksums.
        journal.damage.last = Lsn(0);
        let text = journal.told(VIEW);
        assert!(
            text.contains("at unit 42 (checksum deadbeef expected, 0badf00d found) on 2001-"),
            "{text}"
        );
        journal.damage.found = journal.damage.expected;
        let text = journal.told(VIEW);
        assert!(text.contains("at unit 42 on 2001-09-09"), "{text}");
    }

    #[test]
    fn the_first_finding_is_what_every_call_is_refused_with_and_a_later_one_is_counted() {
        let clock = SimClock::new(1_000_000_000_000_000_000);
        let health = Health::new(Arc::new(clock), VIEW.to_string());
        assert!(health.refuse().is_ok());
        assert_eq!(health.text(), None);
        assert_eq!(health.findings(), 0);

        let first = finding();
        let told = health.record(first.damage, first.checkpoint);
        let StoreError::Corrupt(text) = told else {
            panic!("damage is told as corruption, not as {told:?}");
        };
        assert!(text.contains("at unit 42"), "{text}");
        assert!(text.contains("on 2001-09-09 01:46:40 UTC"), "{text}");
        assert_eq!(health.findings(), 1);

        let mut second = first.damage;
        second.unit = 43;
        let again = health.record(second, Lsn(200));
        assert!(matches!(again, StoreError::Corrupt(later) if later == text));
        assert_eq!(health.findings(), 2);
        assert!(matches!(health.refuse(), Err(StoreError::Corrupt(refused)) if refused == text));
    }
}
