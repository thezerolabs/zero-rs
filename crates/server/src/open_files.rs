//! Checking the process's open-file-descriptor soft limit at server start.
//!
//! On Linux, [`check`] reads `/proc/self/limits` in safe code and refuses to
//! start when the `Max open files` soft limit is below what the server's
//! configuration allows it to hold. On other systems, [`check`] is a no-op.

#[cfg(any(target_os = "linux", test))]
use zr_runtime::Profile;
#[cfg(any(target_os = "linux", test))]
use zr_transport::ShmWakeMode;

use crate::config::ServerConfig;
use crate::error::ServerError;

/// Per-edge event-loop descriptors opened by the server (`Poll` and `Waker`).
#[cfg(any(target_os = "linux", test))]
const EVENT_LOOP_FDS: u128 = 2;

/// Soft limit parsed from the `Max open files` row of Linux `/proc/self/limits`.
#[cfg(any(target_os = "linux", test))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OpenFilesLimit {
    /// The kernel reported `unlimited`.
    Unlimited,
    /// A finite decimal soft limit, in file descriptors.
    Finite(u64),
}

/// Checks that the process's open-file soft limit can hold the file descriptors
/// allowed by `config`.
///
/// On Linux this reads `/proc/self/limits` and fails closed if the file cannot
/// be read or its `Max open files` row is missing or malformed.
#[cfg(target_os = "linux")]
pub(crate) fn check(config: &ServerConfig) -> Result<(), ServerError> {
    const PATH: &str = "/proc/self/limits";
    let text = std::fs::read_to_string(PATH)
        .map_err(|e| ServerError::io(format!("could not read {PATH}"), e))?;
    let limit = parse_max_open_files(&text).ok_or_else(|| {
        ServerError::io(
            format!("could not read {PATH}"),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing or malformed Max open files row",
            ),
        )
    })?;
    check_against(config, limit)
}

/// No open-file-limit check is performed on non-Linux systems.
#[cfg(not(target_os = "linux"))]
pub(crate) fn check(_config: &ServerConfig) -> Result<(), ServerError> {
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn to_u128(n: usize) -> u128 {
    u128::try_from(n).unwrap_or(u128::MAX)
}

/// Worst-case steady-state file descriptors held per connection slot on an edge:
/// - `2` when `shm_path` is set with wake descriptors (`ShmWakeMode::Enabled`
///   or `ShmWakeMode::EventFd`: `rx` + `tx` pipe or eventfd per established SHM
///   link);
/// - `1` when `shm_path` is set in no-wake mode (`ShmWakeMode::None`: zero fds
///   once mapped, one Unix stream fd while handshaking) or when at least one
///   listener speaks TCP;
/// - `0` when all listeners are UDP-only (HTTP/3 multiplexes connections over
///   its UDP sockets) and `shm_path` is unset.
#[cfg(any(target_os = "linux", test))]
fn fds_per_connection(config: &ServerConfig) -> u128 {
    if config.shm_path.is_some() {
        let profile = config.profile.unwrap_or(Profile::Frugal);
        match config.effective_shm_wake(profile) {
            ShmWakeMode::None => 1,
            ShmWakeMode::Enabled | ShmWakeMode::EventFd => 2,
        }
    } else if config.listeners.iter().any(|l| !l.protocol.is_udp()) {
        1
    } else {
        0
    }
}

/// Minimum steady-state file descriptors `config` allows a Linux server to hold:
/// per edge, one socket per configured listener (`SO_REUSEPORT` or shared Unix
/// socket when `shm_path` is set), two event-loop descriptors (`Poll` and
/// `Waker`), plus `max_connections` scaled by [`fds_per_connection`].
#[cfg(any(target_os = "linux", test))]
fn required_open_files(config: &ServerConfig) -> u128 {
    let edges = to_u128(config.edges);
    let listeners =
        to_u128(config.listeners.len()).saturating_add(u128::from(config.shm_path.is_some()));
    let per_edge_conns = to_u128(config.max_connections).saturating_mul(fds_per_connection(config));
    let per_edge = per_edge_conns
        .saturating_add(listeners)
        .saturating_add(EVENT_LOOP_FDS);
    edges.saturating_mul(per_edge)
}

/// Compares `config`'s descriptor requirement against a parsed soft limit.
#[cfg(any(target_os = "linux", test))]
fn check_against(config: &ServerConfig, limit: OpenFilesLimit) -> Result<(), ServerError> {
    let OpenFilesLimit::Finite(soft) = limit else {
        return Ok(());
    };
    let required = required_open_files(config);
    if u128::from(soft) >= required {
        return Ok(());
    }
    let edges = config.edges;
    let listeners = config
        .listeners
        .len()
        .saturating_add(usize::from(config.shm_path.is_some()));
    let max_connections = config.max_connections;
    let per_conn = fds_per_connection(config);
    if per_conn > 1 {
        Err(ServerError::Config(format!(
            "the open-files soft limit ({soft}) is below the {required} file descriptors the \
             server's settings allow it to hold ({edges} edge(s): up to {max_connections} \
             connections at {per_conn} descriptors each, {listeners} listener socket(s), and \
             {EVENT_LOOP_FDS} event-loop descriptors per edge); raise the limit (ulimit -n) or \
             lower max_connections"
        )))
    } else if per_conn == 1 {
        Err(ServerError::Config(format!(
            "the open-files soft limit ({soft}) is below the {required} file descriptors the \
             server's settings allow it to hold ({edges} edge(s): up to {max_connections} \
             connections, {listeners} listener socket(s), and {EVENT_LOOP_FDS} event-loop \
             descriptors per edge); raise the limit (ulimit -n) or lower max_connections"
        )))
    } else {
        Err(ServerError::Config(format!(
            "the open-files soft limit ({soft}) is below the {required} file descriptors the \
             server's settings require ({edges} edge(s): {listeners} listener socket(s) and \
             {EVENT_LOOP_FDS} event-loop descriptors per edge); raise the limit (ulimit -n)"
        )))
    }
}

/// Parses one limit column (`unlimited` or an unsigned ASCII decimal `u64`).
#[cfg(any(target_os = "linux", test))]
fn parse_limit_token(token: &str) -> Option<OpenFilesLimit> {
    if token == "unlimited" {
        return Some(OpenFilesLimit::Unlimited);
    }
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u64>().ok().map(OpenFilesLimit::Finite)
}

/// Parses the `Max open files` soft limit from the contents of Linux
/// `/proc/self/limits`, returning `None` if the row is absent or malformed.
#[cfg(any(target_os = "linux", test))]
fn parse_max_open_files(text: &str) -> Option<OpenFilesLimit> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Max open files") else {
            continue;
        };
        // Linux pads the label column with spaces (at least two) before
        // Soft Limit; rejecting a single space avoids matching a longer
        // label that merely shares the prefix.
        if !rest.starts_with("  ") && !rest.starts_with('\t') {
            continue;
        }
        let mut columns = rest.split_ascii_whitespace();
        let soft = parse_limit_token(columns.next()?)?;
        parse_limit_token(columns.next()?)?;
        if !matches!(columns.next(), None | Some("files")) || columns.next().is_some() {
            return None;
        }
        return Some(soft);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;
    use crate::config::{Listener, Protocol};

    fn config_with(edges: usize, max_connections: usize, protocols: &[Protocol]) -> ServerConfig {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        ServerConfig {
            edges,
            max_connections,
            listeners: protocols
                .iter()
                .map(|&protocol| Listener { protocol, addr })
                .collect(),
            ..ServerConfig::default()
        }
    }

    #[test]
    fn parses_standard_linux_proc_limits_table() {
        let sample = "\
Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              unlimited            unlimited            seconds   \n\
Max file size             unlimited            unlimited            bytes     \n\
Max data size             unlimited            unlimited            bytes     \n\
Max stack size            8388608              unlimited            bytes     \n\
Max core file size        0                    unlimited            bytes     \n\
Max resident set          unlimited            unlimited            bytes     \n\
Max processes             188420               188420               processes \n\
Max open files            1024                 1048576              files     \n\
Max locked memory         6314311680           6314311680           bytes     \n\
Max address space         unlimited            unlimited            bytes     \n\
Max file locks            unlimited            unlimited            locks     \n\
Max pending signals       188420               188420               signals   \n\
Max msgqueue size         819200               819200               bytes     \n\
Max nice priority         0                    0                    \n\
Max realtime priority     0                    0                    \n\
Max realtime timeout      unlimited            unlimited            us        \n";
        assert_eq!(
            parse_max_open_files(sample),
            Some(OpenFilesLimit::Finite(1024))
        );
    }

    #[test]
    fn parses_unlimited_and_boundary_values() {
        assert_eq!(
            parse_max_open_files(
                "Max open files            unlimited            unlimited            files"
            ),
            Some(OpenFilesLimit::Unlimited)
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files            unlimited            1048576              files"
            ),
            Some(OpenFilesLimit::Unlimited)
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files            65536                unlimited            files"
            ),
            Some(OpenFilesLimit::Finite(65_536))
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files            0                    0                    files"
            ),
            Some(OpenFilesLimit::Finite(0))
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files            1                    1                    files"
            ),
            Some(OpenFilesLimit::Finite(1))
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files            18446744073709551615 18446744073709551615 files"
            ),
            Some(OpenFilesLimit::Finite(u64::MAX))
        );
        assert_eq!(
            parse_max_open_files("Max open files  2048  4096  files   "),
            Some(OpenFilesLimit::Finite(2048))
        );
        assert_eq!(
            parse_max_open_files("Max open files\t4096\t8192\tfiles"),
            Some(OpenFilesLimit::Finite(4096))
        );
        assert_eq!(
            parse_max_open_files("Max open files            512                  1024"),
            Some(OpenFilesLimit::Finite(512))
        );
        assert_eq!(
            parse_max_open_files(
                "Limit  Soft Limit  Hard Limit  Units\r\n\
                 Max open files            8192                 16384                files\r\n"
            ),
            Some(OpenFilesLimit::Finite(8192))
        );
        assert_eq!(
            parse_max_open_files(
                "Max open files per user   64                   64                   files\n\
                 Max open files            4096                 8192                 files\n"
            ),
            Some(OpenFilesLimit::Finite(4096))
        );
    }

    #[test]
    fn rejects_missing_overflowing_and_malformed_rows() {
        let cases = [
            "",
            "Limit                     Soft Limit           Hard Limit           Units\n\
             Max processes             1024                 1024                 processes\n",
            "Max open files            18446744073709551616 unlimited            files",
            "Max open files            1024                 18446744073709551616 files",
            "Max open files            abc                  1048576              files",
            "Max open files            -1                   1048576              files",
            "Max open files            +1024                1048576              files",
            "Max open files            0x400                1048576              files",
            "Max open files            UNLIMITED            unlimited            files",
            "Max open files            1024                 bad                  files",
            "Max open files            1024                 +4096                files",
            "Max open files            ",
            "Max open files            1024",
            "Max open files 1024 4096 files",
            " Max open files           1024                 4096                 files",
            "Max open files            1024                 4096                 bytes",
            "Max open files            1024                 4096                 files extra",
            "Max open files            bad                  4096                 files\n\
             Max open files            1024                 4096                 files\n",
        ];
        for input in cases {
            assert_eq!(parse_max_open_files(input), None, "input: {input:?}");
        }
    }

    #[test]
    fn required_open_files_counts_tcp_udp_mixed_and_saturates() {
        let default_tcp = config_with(
            1,
            ServerConfig::default().max_connections,
            &[Protocol::Http],
        );
        assert_eq!(required_open_files(&default_tcp), 100_003);

        let multi_tcp = config_with(4, 100_000, &[Protocol::Http, Protocol::Native]);
        assert_eq!(required_open_files(&multi_tcp), 400_016);

        let zero_conns = config_with(1, 0, &[Protocol::Http]);
        assert_eq!(required_open_files(&zero_conns), 3);

        let udp_only = config_with(1, 100_000, &[Protocol::Http3]);
        assert_eq!(required_open_files(&udp_only), 3);

        let multi_udp = config_with(4, 100_000, &[Protocol::Http3, Protocol::Http3]);
        assert_eq!(required_open_files(&multi_udp), 16);

        let mixed = config_with(2, 500, &[Protocol::Http, Protocol::Http3]);
        assert_eq!(required_open_files(&mixed), 1_008);

        let two_max = config_with(2, usize::MAX, &[Protocol::Http]);
        assert_eq!(required_open_files(&two_max), 2 * (to_u128(usize::MAX) + 3));

        let both_max = config_with(usize::MAX, usize::MAX, &[Protocol::Http]);
        let sat = required_open_files(&both_max);
        assert!(sat > u128::from(u32::MAX));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(sat, u128::MAX);
    }

    #[test]
    fn check_against_accepts_unlimited_and_exact_fit_and_names_both_figures_when_short() {
        let huge = config_with(usize::MAX, usize::MAX, &[Protocol::Http]);
        assert!(check_against(&huge, OpenFilesLimit::Unlimited).is_ok());

        let cfg = config_with(1, 100_000, &[Protocol::Http]);
        assert!(check_against(&cfg, OpenFilesLimit::Finite(100_003)).is_ok());
        assert!(check_against(&cfg, OpenFilesLimit::Finite(200_000)).is_ok());

        match check_against(&cfg, OpenFilesLimit::Finite(100_002)) {
            Err(ServerError::Config(why)) => {
                assert!(why.contains("100002"), "{why}");
                assert!(why.contains("100003"), "{why}");
                assert!(why.contains("100000"), "{why}");
                assert!(why.contains("ulimit -n"), "{why}");
            }
            other => panic!("expected ServerError::Config, got {other:?}"),
        }

        #[cfg(target_pointer_width = "64")]
        {
            let past_u64 = config_with(2, usize::MAX, &[Protocol::Http]);
            let expected = required_open_files(&past_u64).to_string();
            match check_against(&past_u64, OpenFilesLimit::Finite(u64::MAX)) {
                Err(ServerError::Config(why)) => {
                    assert!(why.contains(&u64::MAX.to_string()), "{why}");
                    assert!(why.contains(&expected), "{why}");
                }
                other => panic!("expected ServerError::Config, got {other:?}"),
            }
        }

        let udp = config_with(2, 100_000, &[Protocol::Http3, Protocol::Http3]);
        assert!(check_against(&udp, OpenFilesLimit::Finite(8)).is_ok());
        match check_against(&udp, OpenFilesLimit::Finite(7)) {
            Err(ServerError::Config(why)) => {
                assert!(why.contains("(7)"), "{why}");
                assert!(why.contains(" 8 "), "{why}");
                assert!(!why.contains("max_connections"), "{why}");
            }
            other => panic!("expected ServerError::Config, got {other:?}"),
        }
    }

    #[test]
    fn required_open_files_and_check_account_for_shm_listener_and_wake_descriptors() {
        use std::path::PathBuf;

        let shm_path = Some(PathBuf::from("/tmp/zr-test.shm"));

        // SHM-only under default Frugal profile: 1 Unix listener + 2 event-loop + 2 fds/conn.
        let shm_frugal = ServerConfig {
            edges: 1,
            max_connections: 500,
            listeners: Vec::new(),
            shm_path: shm_path.clone(),
            ..ServerConfig::default()
        };
        assert_eq!(required_open_files(&shm_frugal), 1_003);
        assert!(check_against(&shm_frugal, OpenFilesLimit::Finite(1_003)).is_ok());
        match check_against(&shm_frugal, OpenFilesLimit::Finite(1_002)) {
            Err(ServerError::Config(why)) => {
                assert!(why.contains("(1002)"), "{why}");
                assert!(why.contains(" 1003 "), "{why}");
                assert!(why.contains("500"), "{why}");
                assert!(why.contains("2 descriptors each"), "{why}");
                assert!(why.contains("1 listener socket(s)"), "{why}");
                assert!(why.contains("ulimit -n"), "{why}");
            }
            other => panic!("expected ServerError::Config, got {other:?}"),
        }

        // Explicit EventFd wake mode also holds 2 fds per established SHM connection.
        let shm_eventfd = ServerConfig {
            edges: 2,
            max_connections: 500,
            listeners: Vec::new(),
            shm_path: shm_path.clone(),
            shm_wake: Some(ShmWakeMode::EventFd),
            ..ServerConfig::default()
        };
        assert_eq!(required_open_files(&shm_eventfd), 2_006);

        // Explicit no-wake SHM (or implicit Latency profile): 1 fd/conn for handshake + 1 listener.
        let shm_no_wake = ServerConfig {
            edges: 2,
            max_connections: 500,
            listeners: Vec::new(),
            shm_path: shm_path.clone(),
            shm_wake: Some(ShmWakeMode::None),
            ..ServerConfig::default()
        };
        assert_eq!(required_open_files(&shm_no_wake), 1_006);

        let shm_latency = ServerConfig {
            edges: 2,
            max_connections: 500,
            listeners: Vec::new(),
            shm_path: shm_path.clone(),
            profile: Some(Profile::Latency),
            ..ServerConfig::default()
        };
        assert_eq!(required_open_files(&shm_latency), 1_006);

        // Mixed TCP + SHM and UDP + SHM add the SHM Unix listener and scale shared max_connections.
        let mut mixed_tcp = config_with(2, 500, &[Protocol::Http]);
        mixed_tcp.shm_path = shm_path.clone();
        assert_eq!(required_open_files(&mixed_tcp), 2_008);

        let mut mixed_udp = config_with(2, 500, &[Protocol::Http3]);
        mixed_udp.shm_path = shm_path;
        assert_eq!(required_open_files(&mixed_udp), 2_008);

        // Extreme values saturate cleanly without overflow.
        let sat = ServerConfig {
            edges: usize::MAX,
            max_connections: usize::MAX,
            listeners: Vec::new(),
            shm_path: Some(PathBuf::from("/tmp/zr-sat.shm")),
            ..ServerConfig::default()
        };
        #[cfg(target_pointer_width = "64")]
        assert_eq!(required_open_files(&sat), u128::MAX);
        #[cfg(not(target_pointer_width = "64"))]
        assert!(required_open_files(&sat) > u128::from(u32::MAX));
    }
}
