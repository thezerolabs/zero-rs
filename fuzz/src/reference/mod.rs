//! Second readers of what the server reads from the network, for the
//! differential targets: each written from the RFCs' grammar, not from the
//! code it is held against, and sharing no code with it but one piece: the
//! readers of HPACK and QPACK decode Huffman-coded strings with the
//! server's own decoder, which a differential target of its own is to hold
//! to the code of RFC 7541 appendix B ([`field_section`]).
//!
//! Where an RFC leaves a recipient a choice, a reader makes the one the
//! server documents, and says so where it makes it, with the clause that
//! allows it. Everything else follows the RFC, so that a disagreement with
//! the server is either a reader that misread the RFC or a server that does
//! not do what the RFC requires.

pub mod field_section;
pub mod http1;

use crate::work::stats_wanted;

/// A disagreement that is the server's fault, found and named but not yet
/// mended, because the server's code lies outside the fuzz workspace: the
/// server takes what a reader refuses for `reason`, or, where a target holds
/// the server to itself, reads the same bytes in two ways where it must read
/// them in one.
///
/// A differential target that meets one compares what came before it and
/// goes no further with that input, or with that comparison; nothing else
/// is let through. Each target keeps a test that the server still does what
/// each entry names, so that the entry is taken out once the server is
/// mended.
#[derive(Copy, Clone, Debug)]
pub struct Open {
    /// The reader's reason for refusing, or what the server does.
    pub reason: &'static str,
    /// The rule the server breaks, and how firmly the RFC puts it.
    pub rule: &'static str,
    /// Where the server's side of it lies.
    pub at: &'static str,
}

/// The entry of `list` for a reader's `reason`, if there is one. With
/// `ZR_FUZZ_STATS` set, each one met is printed, so that `scripts/fuzz.sh
/// stats` shows how many inputs of a corpus stop at each.
pub fn open(target: &str, list: &'static [Open], reason: &str) -> Option<&'static Open> {
    let found = list.iter().find(|open| open.reason == reason)?;
    if stats_wanted() {
        eprintln!("zr-fuzz-open {target}: {}", found.reason);
    }
    Some(found)
}
