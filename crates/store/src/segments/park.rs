//! The park: the batches of a replica's log that the segment store keeps
//! outside its segments, above their end, each in a file of its own in the
//! batch store's layout, in a directory inside the log's.
//!
//! The segments stay one run of positions, written only at their end.

use crate::batches::SECTOR;
use crate::batches::files::record_for;

/// The name of the park's directory inside the log's directory.
pub(super) const PARK: &str = "park";

/// The persist record of a parked batch whose header is lost: a sector
/// that is neither zeros nor a header, which the batch store's walk takes
/// for the record of a batch that was written whole and damaged since.
pub(super) const NO_HEADER: [u8; SECTOR] = [0x5a; SECTOR];

/// The bytes of the file of a parked batch: its persist record, then
/// `frame`; or, for a batch whose header is lost, the record that says so,
/// alone.
pub(super) fn entry(frame: Option<&[u8]>) -> Vec<u8> {
    match frame {
        Some(frame) => {
            let mut bytes = record_for(frame).to_vec();
            bytes.extend_from_slice(frame);
            bytes
        }
        None => NO_HEADER.to_vec(),
    }
}
