//! Strictly read-only offline inspector for a block-addressed batch store
//! regular backing file.
//!
//! Capacity is queried through `zr_io::File::len()`, which applies to regular
//! files; raw block or NVMe character namespaces require a device-specific
//! `BlockDevice` adapter.
//!
//! Usage:
//! `store_dump --device <path> [--unit-bytes <n>] [--secret <u64|0xhex>] [--check-free] [--json]`
//!
//! Exit codes:
//! * `0` — device inspected and clean (no corruption or metadata discrepancies).
//! * `1` — device has findings, unrecoverable metadata, or an I/O error occurred.
//! * `2` — invalid command-line arguments.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use zero_rs_store::block::{FileBlockDevice, InspectOptions, dump_device_summary_with};
use zr_io::ReadOnlyDir;
use zr_wal::LogSecret;

const USAGE: &str = "usage: store_dump --device <path> [--unit-bytes <n>] [--secret <u64|0xhex>] [--check-free] [--json]";

struct Args {
    device: String,
    unit_bytes: Option<u32>,
    secret: Option<LogSecret>,
    check_free: bool,
    json: bool,
}

fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex u64: {raw}"))
    } else {
        raw.parse::<u64>()
            .map_err(|_| format!("invalid decimal u64: {raw}"))
    }
}

fn parse_args() -> Result<Args, String> {
    let mut iter = std::env::args().skip(1);
    let mut device: Option<String> = None;
    let mut unit_bytes: Option<u32> = None;
    let mut secret: Option<LogSecret> = None;
    let mut check_free = false;
    let mut json = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--device" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--device requires a path argument".to_string())?;
                device = Some(value);
            }
            "--unit-bytes" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--unit-bytes requires an integer argument".to_string())?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --unit-bytes value: {value}"))?;
                unit_bytes = Some(parsed);
            }
            "--secret" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--secret requires a u64 argument".to_string())?;
                let bits = parse_u64_arg(&value)?;
                secret = Some(LogSecret::new(bits));
            }
            "--check-free" => check_free = true,
            "--json" => json = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }

    let device = device.ok_or_else(|| "missing required --device <path>".to_string())?;
    Ok(Args {
        device,
        unit_bytes,
        secret,
        check_free,
        json,
    })
}

fn run(args: &Args) -> Result<bool, String> {
    let path = Path::new(&args.device);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("device path has no UTF-8 file name: {}", args.device))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let ro_dir = ReadOnlyDir::open(parent)
        .map_err(|e| format!("failed to open {}: {e}", parent.display()))?;
    let device = match args.unit_bytes {
        Some(unit) => FileBlockDevice::open(&*ro_dir, file_name, unit),
        None => FileBlockDevice::open_auto(&*ro_dir, file_name),
    }
    .map_err(|e| format!("failed to open block device {}: {e}", args.device))?;
    let options = InspectOptions {
        check_free_slots: args.check_free,
    };
    let report = dump_device_summary_with(&device, args.secret, options)
        .map_err(|e| format!("failed to inspect {}: {e}", args.device))?;
    if args.json {
        println!("{}", report.format_json());
    } else {
        print!("{}", report.format_text());
    }
    Ok(report.is_clean())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}
