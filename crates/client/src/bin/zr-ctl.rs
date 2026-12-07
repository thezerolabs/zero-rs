//! `zr-ctl`: asks a running server how it is, has it read its certificates
//! again, or runs offline partition archive and view commands. See
//! `zero_rs_client::ctl` for live server and view commands.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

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
        let code = if raw_args.first().and_then(|a| a.to_str()) == Some("archive") {
            archive_cli::run(&raw_args[1..], false, &mut out, &mut err)
        } else if raw_args.first().and_then(|a| a.to_str()) == Some("--json")
            && raw_args.get(1).and_then(|a| a.to_str()) == Some("archive")
        {
            archive_cli::run(&raw_args[2..], true, &mut out, &mut err)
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
