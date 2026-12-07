//! Integration tests for `zr-bench rdma-pingpong` and `zr-bench store-write`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-bench-it-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bench_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zr-bench")
}

#[test]
fn cli_help_exits_zero_for_both_subcommands() {
    let out_rdma = Command::new(bench_bin())
        .args(["rdma-pingpong", "--help"])
        .output()
        .unwrap();
    assert!(out_rdma.status.success());
    let stdout = String::from_utf8_lossy(&out_rdma.stdout);
    assert!(stdout.contains("usage: zr-bench rdma-pingpong"));
    assert!(stdout.contains("--seal-cpu"));
    assert!(stdout.contains("--software"));

    let out_store = Command::new(bench_bin())
        .args(["store-write", "--help"])
        .output()
        .unwrap();
    assert!(out_store.status.success());
    let stdout = String::from_utf8_lossy(&out_store.stdout);
    assert!(stdout.contains("usage: zr-bench store-write"));
    assert!(stdout.contains("--i-understand-destructive"));
    assert!(stdout.contains("--backend"));
}

#[test]
fn cli_store_write_runs_dsync_skips_nvme_and_refuses_unconfirmed_device() {
    let tmp = TempDir::new("store-write");
    let dir_arg = tmp.path.to_string_lossy().into_owned();
    let unit_arg = zero_rs_bench::store_write::default_unit_bytes().to_string();

    let dsync = Command::new(bench_bin())
        .args([
            "store-write",
            "--backend",
            "dsync",
            "--path",
            &dir_arg,
            "--count",
            "4",
            "--warmup",
            "1",
            "--unit-bytes",
            &unit_arg,
            "--size",
            &unit_arg,
            "--slots",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        dsync.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dsync.stderr)
    );
    let out = String::from_utf8_lossy(&dsync.stdout);
    assert!(out.contains("store-write dsync:"));
    assert!(out.contains("p50="));
    assert!(out.contains("p99="));
    assert!(out.contains("p99.9="));
    assert!(out.contains("writes/s"));
    assert_eq!(fs::read_dir(&tmp.path).unwrap().count(), 0);

    let all = Command::new(bench_bin())
        .args([
            "store-write",
            "--backend",
            "all",
            "--path",
            &dir_arg,
            "--count",
            "4",
            "--warmup",
            "1",
            "--slots",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        all.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&all.stderr)
    );
    let out = String::from_utf8_lossy(&all.stdout);
    assert!(out.contains("store-write dsync:"));
    assert!(out.contains("store-write iopoll: skipped"));
    assert!(out.contains("nvme.poll_queues"));
    assert!(out.contains("store-write passthrough: skipped"));
    assert_eq!(fs::read_dir(&tmp.path).unwrap().count(), 0);

    for backend in ["passthrough", "iopoll", "all"] {
        let refused = Command::new(bench_bin())
            .args([
                "store-write",
                "--backend",
                backend,
                "--device",
                "/dev/ng0n1",
            ])
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        let err = String::from_utf8_lossy(&refused.stderr);
        assert!(
            err.contains("--i-understand-destructive"),
            "backend {backend} stderr: {err}"
        );
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn cli_rdma_pingpong_seal_cpu_reports_cpu_cost_and_recv_lock() {
    let out = Command::new(bench_bin())
        .args([
            "rdma-pingpong",
            "--seal-cpu",
            "--count",
            "500",
            "--warmup",
            "50",
            "--size",
            "64",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("rdma-pingpong seal-cpu:"));
    assert!(text.contains("seal_mean="));
    assert!(text.contains("open_mean="));
    assert!(text.contains("recv_lock="));
    if let Some(first) = text.lines().next() {
        println!("fact: {first}");
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[test]
fn cli_rdma_pingpong_reports_unsupported_off_linux_glibc() {
    let out = Command::new(bench_bin())
        .args(["rdma-pingpong", "--seal-cpu"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("RDMA is built only for Linux with glibc"));
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod linux_device {
    use std::net::{IpAddr, Ipv6Addr, TcpListener};

    use zero_rs_bench::rdma_pingpong::{PingPongOptions, PingPongOutcome, run};
    use zr_io::rdma::net::{self, Sysfs};
    use zr_io::rdma::verbs::{GidKind, LibVerbs, LinkLayer, Verbs};

    struct FoundDevice {
        software: bool,
    }

    fn probe_device() -> Result<FoundDevice, String> {
        let verbs = LibVerbs::load().map_err(|why| format!("no RDMA library: {why}"))?;
        let names = verbs
            .device_names()
            .map_err(|why| format!("could not list RDMA devices: {why}"))?;
        let sysfs = Sysfs::system();
        let mut saw_software = false;

        for name in names {
            let Ok(ctx) = verbs.open(&name) else {
                continue;
            };
            let Ok(facts) = verbs.query_device(&ctx) else {
                let _ = verbs.close(ctx);
                continue;
            };
            if facts.iwarp {
                let _ = verbs.close(ctx);
                continue;
            }
            let is_sw = net::software_signs(&sysfs, &name, facts.vendor_id).is_software();
            let mut active = false;
            for port in 1..=facts.ports {
                let Ok(pf) = verbs.query_port(&ctx, port) else {
                    continue;
                };
                if !pf.active() || pf.link_layer != LinkLayer::Ethernet {
                    continue;
                }
                let Ok(gids) = verbs.gids(&ctx, port) else {
                    continue;
                };
                let bindable = gids
                    .iter()
                    .filter(|g| g.kind == GidKind::RoceV2)
                    .chain(gids.iter().filter(|g| g.kind == GidKind::RoceV1))
                    .any(|g| {
                        let Some(addr) = Ipv6Addr::from(g.raw).to_ipv4_mapped().map(IpAddr::V4)
                        else {
                            return false;
                        };
                        let Ok(Some(iface)) = net::interface_of(addr) else {
                            return false;
                        };
                        net::choose_gid(&gids, pf.link_layer, &iface, addr, &sysfs).is_some()
                            && TcpListener::bind((addr, 0)).is_ok()
                    });
                if bindable {
                    active = true;
                    break;
                }
            }
            let _ = verbs.close(ctx);
            if active {
                if !is_sw {
                    return Ok(FoundDevice { software: false });
                }
                saw_software = true;
            }
        }

        if saw_software {
            Ok(FoundDevice { software: true })
        } else {
            Err("no active RoCE port with a bindable local IPv4 address".to_owned())
        }
    }

    #[test]
    fn rdma_pingpong_over_the_device() {
        let required = std::env::var("ZR_RDMA_DEVICE").ok().as_deref() == Some("required");
        let dev = match probe_device() {
            Ok(dev) => dev,
            Err(why) => {
                assert!(
                    !required,
                    "ZR_RDMA_DEVICE=required but no usable device found: {why}"
                );
                println!("skipped: no RDMA device ({why})");
                return;
            }
        };

        if dev.software {
            let plain_opts = PingPongOptions::parse(["--count", "4", "--warmup", "1"]).unwrap();
            let err = run(&plain_opts).err().unwrap();
            assert!(
                err.contains("--software"),
                "expected software opt-in error, got: {err}"
            );
        }

        for sealed in [false, true] {
            let mut args = vec![
                "--count",
                "20",
                "--warmup",
                "5",
                "--size",
                "64",
                "--mode",
                "event",
                "--timeout-secs",
                "20",
            ];
            if dev.software {
                args.push("--software");
            }
            if sealed {
                args.push("--sealed");
            }
            let opts = PingPongOptions::parse(args).unwrap();
            let PingPongOutcome::PingPong(report) = run(&opts).unwrap() else {
                panic!("expected PingPong report");
            };
            assert_eq!(report.count, 20);
            assert_eq!(report.sealed, sealed);
            assert!(report.stats.rdma_sent > 0, "expected RDMA sends: {report}");
            assert!(
                report.stats.rdma_received > 0,
                "expected RDMA receives: {report}"
            );
            assert!(report.stats.rdma_switches >= 3);
            assert_eq!(report.stats.rdma_lost, 0);
            let rl = report.rtt.summary();
            assert!(rl.p50 <= rl.p99 && rl.p99 <= rl.p999);
            let ol = report.one_way.summary();
            assert!(ol.p50 <= ol.p99 && ol.p99 <= ol.p999);
            println!(
                "fact: rdma_pingpong_over_the_device sealed={sealed} device={} software={} \
                 rtt_p50_us={:.2} rtt_p99_us={:.2} rdma_sent={} direct_hits={} switches={}",
                report.device,
                report.software,
                rl.p50 as f64 / 1000.0,
                rl.p99 as f64 / 1000.0,
                report.stats.rdma_sent,
                report.stats.direct_send_hits,
                report.stats.rdma_switches,
            );
        }
    }
}
