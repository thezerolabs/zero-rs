//! `zr-ctl`: asks a running server how it is, or has it read its
//! certificates again. See `zero_rs_client::ctl` for what it does.

#![forbid(unsafe_code)]

use std::io::Write;

fn main() {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned());
    let code = {
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        let code = zero_rs_client::ctl::run(args, &mut out, &mut err);
        let _ = out.flush();
        code
    };
    std::process::exit(code);
}
