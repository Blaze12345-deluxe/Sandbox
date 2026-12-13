mod cli;
mod configuration;
mod isolation;
mod launcher;
mod permissions;
mod runtime;
mod ui;
mod utils;

use std::ffi::OsString;

fn main() {
    // Rust ignores SIGPIPE, which turns `sandbox --inspect | head` into a
    // panic. Restore the normal CLI behaviour.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let args: Vec<OsString> = std::env::args_os().collect();
    let first = args.get(1).and_then(|a| a.to_str());

    let code = match first {
        // Internal supervisor: runs inside the Bubblewrap namespace.
        Some("__inner") => launcher::inner_main(),

        // Internal self-test used by the integration suite to prove that the
        // Landlock layer enforces access on its own. Debug builds only.
        #[cfg(debug_assertions)]
        Some("__landlock-selftest") => {
            let result = isolation::landlock::selftest(
                args.get(2).and_then(|a| a.to_str()).unwrap_or_default(),
                args.get(3).and_then(|a| a.to_str()).unwrap_or_default(),
            );
            match result {
                Ok(passed) => {
                    if !passed {
                        eprintln!("selftest: unexpected access result");
                        1
                    } else {
                        0
                    }
                }
                Err(err) => utils::errors::abort(&err, 2),
            }
        }

        Some("config") | Some("trust") | Some("status") => match cli::run_admin(&args) {
            Ok(code) => code,
            Err(err) => utils::errors::abort(&err, 1),
        },

        _ => match cli::run_launch() {
            Ok(code) => code,
            Err(err) => utils::errors::abort(&err, 1),
        },
    };

    std::process::exit(code);
}
