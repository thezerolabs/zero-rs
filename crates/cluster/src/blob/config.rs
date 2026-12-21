//! How a replica's blob copier is set up: the sizes of what it sends, the
//! bound of each of its tables, and its timings.

use zr_core::Nanos;

use super::message::BlobMessage;

/// How one replica's blob copier is set up. Every replica of a group should
/// be given the same values, apart from `replica` and `seed`; replicas whose
/// sizes differ still copy to each other, more slowly.
///
/// The sizes were chosen against what a link and memory hold:
/// a transfer buffers at most `window` chunks of at most `chunk` bytes
/// (`window * chunk` per body, `incoming * window * chunk` = 4 MiB across the
/// copier at the usual settings); bytes beyond the asked length in a
/// larger-chunk peer's reply are discarded before buffering. When every peer
/// shares `chunk`, at most `asked_at_once()` is in flight on the link (~4 MiB
/// at the usual settings, matching one snapshot). Because `Want` carries no
/// length so heterogeneous `chunk` settings interoperate, network decode
/// accepts frames up to `max_frame`, bounding link bytes at
/// `incoming * window * max_frame` (~64 MiB at the usual settings).
#[derive(Clone, Debug)]
pub struct BlobConfig {
    /// The cluster the group belongs to. Never 0.
    pub cluster_id: u64,
    /// This replica's node number.
    pub replica: u16,
    /// The check value of this replica's tenant secret, 0 where bodies are
    /// named by their content alone. Replicas whose values differ do not
    /// take each other's uploads.
    pub scope: u64,
    /// Seeds the generator of the numbers this replica gives its askings.
    /// Give each replica its own.
    pub seed: u64,
    /// The most bytes of a body in one message. With the rest of the
    /// message it must fit `max_frame`.
    pub chunk: usize,
    /// The most chunks of one body asked for and not yet written: at most
    /// `window * chunk` bytes of decoded payload are buffered or being written
    /// per transfer (`incoming * window * chunk` across the copier).
    pub window: usize,
    /// The most bodies copied in from peers at once. More wait their turn.
    pub incoming: usize,
    /// The largest message a link of the group carries. A link closes the
    /// connection a longer one arrives on, and nothing checks a message's
    /// length where it is sent, so `validate` refuses settings under which
    /// this replica could send one.
    pub max_frame: usize,
    /// The most uploads waiting for enough replicas to hold their bodies.
    /// One more is refused.
    pub offers: usize,
    /// The most bodies the followers of the log wait for at once. One more
    /// is refused.
    pub wanted: usize,
    /// The most bodies that loads wait for at once. One more is refused.
    pub loads: usize,
    /// The most bodies offered by peers that this replica is copying or
    /// has yet to copy. An offer that finds no room is not answered, and
    /// its sender offers again.
    pub taking: usize,
    /// The most reads of this replica's store under way for peers. A
    /// request that finds no room is not answered, and its sender asks
    /// again.
    pub serving: usize,
    /// The most names in one page of a list, asked for or given.
    pub names_page: usize,
    /// The most partitions whose positions the copier keeps and a list
    /// carries.
    pub partitions: usize,
    /// How long an asking waits for its answer before it is sent again.
    pub retry: Nanos,
    /// How long a peer that could not help is left alone, and the longest
    /// wait between two askings for a body nobody has answered for.
    pub pause: Nanos,
    /// How long an upload waits, with no peer taking a further chunk of
    /// its body, before it is reported as timed out.
    pub offer_timeout: Nanos,
    /// How long a load waits, with no further chunk of its body arriving,
    /// before it is reported as timed out.
    pub load_timeout: Nanos,
}

impl BlobConfig {
    /// A configuration with the usual sizes, bounds and timings.
    pub fn new(cluster_id: u64, replica: u16, seed: u64) -> BlobConfig {
        BlobConfig {
            cluster_id,
            replica,
            scope: 0,
            seed,
            chunk: 256 << 10,
            window: 4,
            incoming: 4,
            max_frame: 4 << 20,
            offers: 256,
            wanted: 1024,
            loads: 64,
            taking: 512,
            serving: 64,
            names_page: 256,
            partitions: 1024,
            retry: 100_000_000,
            pause: 1_000_000_000,
            offer_timeout: 5_000_000_000,
            load_timeout: 5_000_000_000,
        }
    }

    /// The length of the longest message this replica sends: a full chunk
    /// with what goes around it.
    pub fn chunk_frame(&self) -> usize {
        self.chunk.saturating_add(BlobMessage::CHUNK_OVERHEAD)
    }

    /// The most bytes of messages this replica has asked its peers for and
    /// not yet taken, when every peer sends chunks of this replica's size:
    /// what the queue its messages arrive in must be able to hold. With a
    /// larger-chunk peer, a single incoming frame may be up to `max_frame`
    /// while buffered payload per transfer remains capped at `window * chunk`.
    pub fn asked_at_once(&self) -> usize {
        self.incoming
            .saturating_mul(self.window)
            .saturating_mul(self.chunk_frame())
    }

    /// Says what is wrong with the configuration, if anything.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.cluster_id == 0 {
            return Err("the cluster id is 0");
        }
        if self.chunk == 0
            || self.window == 0
            || self.incoming == 0
            || self.offers == 0
            || self.wanted == 0
            || self.loads == 0
            || self.taking == 0
            || self.serving == 0
            || self.names_page == 0
            || self.partitions == 0
        {
            return Err("a bound is zero");
        }
        if self.retry == 0 || self.pause == 0 || self.offer_timeout == 0 || self.load_timeout == 0 {
            return Err("a timeout is zero");
        }
        if self.pause < self.retry {
            return Err("the pause is shorter than the wait for an answer");
        }
        if self.offer_timeout <= self.retry || self.load_timeout <= self.retry {
            return Err("a timeout leaves no time to ask twice");
        }
        if self.names_page > BlobMessage::MAX_NAMES {
            return Err("a page holds more names than a message may carry");
        }
        if self.partitions > BlobMessage::MAX_PINS {
            return Err("more partitions than a list may carry positions for");
        }
        // Bit 31 of the four-byte length prefix on a link marks a node frame,
        // so a group message must be shorter than 2^31 bytes.
        const MAX_LINK_FRAME: usize = (1 << 31) - 1;
        if self.max_frame > MAX_LINK_FRAME {
            return Err("the largest message is longer than a link can say");
        }
        if self.chunk_frame() > self.max_frame {
            return Err("a chunk does not fit the largest message");
        }
        if BlobMessage::names_bytes(self.names_page) > self.max_frame {
            return Err("a page of names does not fit the largest message");
        }
        if BlobMessage::list_bytes(self.partitions) > self.max_frame {
            return Err("a list's positions do not fit the largest message");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn the_usual_settings_ask_a_link_for_no_more_at_a_time_than_a_snapshot_does() {
        let c = BlobConfig::new(1, 0, 0);
        assert!(c.validate().is_ok());
        let snapshot = Config::new(1, 0, 0, 3, 0);
        assert_eq!(
            c.incoming * c.window * c.chunk,
            snapshot.snapshot_window * snapshot.snapshot_chunk
        );
        assert_eq!(c.incoming * c.window * c.chunk, 4 << 20);
        // Sixteen messages, each far below the largest a link carries.
        assert_eq!(c.incoming * c.window, 16);
        assert_eq!(c.chunk_frame(), (256 << 10) + 139);
        assert!(c.chunk_frame() * 8 < c.max_frame);
        assert_eq!(c.asked_at_once(), 16 * ((256 << 10) + 139));
        assert_eq!(c.offers, 256);
    }

    #[test]
    fn a_chunk_a_page_of_names_or_a_list_that_a_link_would_not_carry_is_refused() {
        let good = BlobConfig::new(1, 0, 0);

        let mut c = good.clone();
        c.chunk = c.max_frame - BlobMessage::CHUNK_OVERHEAD;
        assert!(c.validate().is_ok());
        c.chunk += 1;
        assert_eq!(
            c.validate(),
            Err("a chunk does not fit the largest message")
        );
        c.chunk = usize::MAX;
        assert_eq!(
            c.validate(),
            Err("a chunk does not fit the largest message")
        );

        let mut c = good.clone();
        c.names_page = BlobMessage::MAX_NAMES;
        assert!(c.validate().is_ok());
        c.names_page += 1;
        assert_eq!(
            c.validate(),
            Err("a page holds more names than a message may carry")
        );
        c.names_page = 256;
        c.chunk = 1024;
        c.max_frame = BlobMessage::names_bytes(256) - 1;
        assert_eq!(
            c.validate(),
            Err("a page of names does not fit the largest message")
        );

        let mut c = good.clone();
        c.partitions = BlobMessage::MAX_PINS;
        assert!(c.validate().is_ok());
        c.partitions += 1;
        assert_eq!(
            c.validate(),
            Err("more partitions than a list may carry positions for")
        );
        c.partitions = 1024;
        c.chunk = 1024;
        c.names_page = 16;
        c.max_frame = BlobMessage::list_bytes(1024) - 1;
        assert_eq!(
            c.validate(),
            Err("a list's positions do not fit the largest message")
        );

        let mut c = good.clone();
        c.max_frame = (1usize << 31) - 1;
        assert!(c.validate().is_ok());
        c.max_frame = 1usize << 31;
        assert_eq!(
            c.validate(),
            Err("the largest message is longer than a link can say")
        );
        c.max_frame = u32::MAX as usize + 1;
        assert_eq!(
            c.validate(),
            Err("the largest message is longer than a link can say")
        );
    }

    #[test]
    fn a_bound_or_a_timeout_of_zero_is_refused() {
        let good = BlobConfig::new(1, 0, 0);
        let bounds: [fn(&mut BlobConfig) -> &mut usize; 10] = [
            |c| &mut c.chunk,
            |c| &mut c.window,
            |c| &mut c.incoming,
            |c| &mut c.offers,
            |c| &mut c.wanted,
            |c| &mut c.loads,
            |c| &mut c.taking,
            |c| &mut c.serving,
            |c| &mut c.names_page,
            |c| &mut c.partitions,
        ];
        for bound in bounds {
            let mut c = good.clone();
            *bound(&mut c) = 0;
            assert_eq!(c.validate(), Err("a bound is zero"));
        }
        let timeouts: [fn(&mut BlobConfig) -> &mut Nanos; 4] = [
            |c| &mut c.retry,
            |c| &mut c.pause,
            |c| &mut c.offer_timeout,
            |c| &mut c.load_timeout,
        ];
        for timeout in timeouts {
            let mut c = good.clone();
            *timeout(&mut c) = 0;
            assert_eq!(c.validate(), Err("a timeout is zero"));
        }
        let mut c = good.clone();
        c.cluster_id = 0;
        assert_eq!(c.validate(), Err("the cluster id is 0"));
        let mut c = good.clone();
        c.pause = c.retry - 1;
        assert!(c.validate().is_err());
        let mut c = good.clone();
        c.offer_timeout = c.retry;
        assert!(c.validate().is_err());
        let mut c = good;
        c.load_timeout = c.retry;
        assert!(c.validate().is_err());
    }
}
