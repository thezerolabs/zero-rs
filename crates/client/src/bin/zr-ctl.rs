//! `zr-ctl`: asks a running server how it is, has it read its certificates
//! again, or runs offline partition archive and view commands. See
//! `zero_rs_client::ctl` for live server and view commands.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "archive")]
mod archive_cli;
mod members_cli;
mod ops_cli;

use std::ffi::OsString;
use std::io::Write;

fn main() {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = {
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        let code = if raw_args.first().and_then(|a| a.to_str()) == Some("archive")
            || (raw_args.first().and_then(|a| a.to_str()) == Some("--json")
                && raw_args.get(1).and_then(|a| a.to_str()) == Some("archive"))
        {
            #[cfg(feature = "archive")]
            {
                let pre_json = raw_args.first().and_then(|a| a.to_str()) == Some("--json");
                let skip = if pre_json { 2 } else { 1 };
                archive_cli::run(&raw_args[skip..], pre_json, &mut out, &mut err)
            }
            #[cfg(not(feature = "archive"))]
            {
                let _ = writeln!(
                    err,
                    "zr-ctl: this binary was built without the `archive` feature"
                );
                2
            }
        } else if members_cli::matches(&raw_args) {
            members_cli::run(&raw_args, &mut out, &mut err)
        } else if ops_cli::matches(&raw_args) {
            ops_cli::run(&raw_args, &mut out, &mut err)
        } else {
            let args = raw_args
                .into_iter()
                .map(|arg| arg.to_string_lossy().into_owned());
            zero_rs_client::ctl::run(args, &mut out, &mut err)
        };
        let _ = out.flush();
        let _ = err.flush();
        code
    };
    std::process::exit(code);
}
