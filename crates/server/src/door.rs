//! How many connections each address holds on an edge, for
//! [`ServerConfig::max_connections_per_address`](crate::ServerConfig::max_connections_per_address).

use std::collections::HashMap;
use std::net::IpAddr;

/// Who a connection is counted under: the client's IPv4 address, or the
/// first 64 bits of its IPv6 address.
///
/// One IPv6 host commonly holds a whole /64 network and can take any
/// address in it, so counting each address on its own would count nothing.
/// An IPv4 address that arrives written as IPv6 (`::ffff:a.b.c.d`) is the
/// IPv4 address (DX11106).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl Source {
    /// The source of a connection from `ip`.
    pub(crate) fn of(ip: IpAddr) -> Source {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Source::V4(ip.octets()),
            IpAddr::V6(ip) => {
                let mut network = [0; 8];
                network.copy_from_slice(&ip.octets()[..8]);
                Source::V6(network)
            }
        }
    }
}

/// The connections an edge holds, counted by where they came from.
///
/// Nothing is kept for a source that holds no connection, so the table is
/// never longer than the edge's table of connections. Where no limit is
/// set, nothing is counted at all.
#[derive(Debug)]
pub(crate) struct Sources {
    most: Option<usize>,
    held: HashMap<Source, usize>,
}

impl Sources {
    /// A table that lets each source hold `most` connections, or any number
    /// for `None`.
    pub(crate) fn new(most: Option<usize>) -> Sources {
        Sources {
            most,
            held: HashMap::new(),
        }
    }

    /// Counts one more connection from `ip`, if its source may have one
    /// more. `Err` says it may not. What `Ok` carries is given back with
    /// [`Sources::leave`] when the connection ends.
    pub(crate) fn admit(&mut self, ip: IpAddr) -> Result<Option<Source>, Full> {
        let Some(most) = self.most else {
            return Ok(None);
        };
        let source = Source::of(ip);
        let held = self.held.get(&source).copied().unwrap_or(0);
        if held >= most {
            return Err(Full);
        }
        self.held.insert(source, held + 1);
        Ok(Some(source))
    }

    /// A connection that was admitted has ended.
    pub(crate) fn leave(&mut self, source: Option<Source>) {
        let Some(source) = source else {
            return;
        };
        match self.held.get_mut(&source) {
            Some(held) if *held > 1 => *held -= 1,
            Some(_) => {
                self.held.remove(&source);
            }
            None => debug_assert!(false, "a connection left that was never counted"),
        }
    }

    /// How many sources hold a connection.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.held.len()
    }
}

/// The source already holds as many connections as it may.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Full;

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_holds_no_more_than_the_limit_while_others_still_get_in() {
        let mut sources = Sources::new(Some(2));
        let a = ip("192.0.2.1");
        let first = sources.admit(a).unwrap();
        let second = sources.admit(a).unwrap();
        assert_eq!(sources.admit(a), Err(Full));
        assert_eq!(sources.admit(a), Err(Full));
        // Another address is not held back by the first.
        let other = sources.admit(ip("192.0.2.2")).unwrap();
        assert!(other.is_some());
        // One that ends makes room for one more, and no more than one.
        sources.leave(first);
        let third = sources.admit(a).unwrap();
        assert_eq!(sources.admit(a), Err(Full));
        sources.leave(second);
        sources.leave(third);
        sources.leave(other);
        assert_eq!(sources.len(), 0, "nothing is kept for a source that left");
    }

    #[test]
    fn with_no_limit_nothing_is_counted_and_nothing_is_refused() {
        let mut sources = Sources::new(None);
        for _ in 0..1000 {
            assert_eq!(sources.admit(ip("192.0.2.1")), Ok(None));
        }
        assert_eq!(sources.len(), 0);
        sources.leave(None);
    }

    #[test]
    fn a_limit_of_zero_refuses_everyone() {
        let mut sources = Sources::new(Some(0));
        assert_eq!(sources.admit(ip("192.0.2.1")), Err(Full));
        assert_eq!(sources.admit(ip("2001:db8::1")), Err(Full));
        assert_eq!(sources.len(), 0);
    }

    #[test]
    fn ipv6_is_counted_by_its_first_64_bits_and_mapped_ipv4_as_ipv4() {
        // Two addresses of one /64 are one source.
        assert_eq!(
            Source::of(ip("2001:db8:1:2::1")),
            Source::of(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        // The next /64 is another.
        assert_ne!(
            Source::of(ip("2001:db8:1:2::1")),
            Source::of(ip("2001:db8:1:3::1"))
        );
        // An IPv4 address written as IPv6 is that IPv4 address, and no
        // other.
        assert_eq!(
            Source::of(ip("::ffff:192.0.2.1")),
            Source::of(ip("192.0.2.1"))
        );
        assert_ne!(
            Source::of(ip("::ffff:192.0.2.1")),
            Source::of(ip("::ffff:192.0.2.2"))
        );
        assert_ne!(Source::of(ip("192.0.2.1")), Source::of(ip("192.0.2.2")));

        let mut sources = Sources::new(Some(1));
        let held = sources.admit(ip("2001:db8:1:2::1")).unwrap();
        assert_eq!(sources.admit(ip("2001:db8:1:2::2")), Err(Full));
        assert!(sources.admit(ip("2001:db8:1:3::1")).is_ok());
        let mapped = sources.admit(ip("::ffff:192.0.2.1")).unwrap();
        assert_eq!(sources.admit(ip("192.0.2.1")), Err(Full));
        sources.leave(held);
        sources.leave(mapped);
        assert!(sources.admit(ip("192.0.2.1")).is_ok());
    }
}
