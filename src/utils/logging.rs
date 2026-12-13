//! Structured diagnostics via `tracing`.
//!
//! Logs go to stderr so they never contaminate the launched application's
//! stdout. Quiet mode disables logs entirely; `-v` enables info and `--debug`
//! enables debug output.

use tracing_subscriber::EnvFilter;

use crate::cli::Verbosity;

pub fn init(verbosity: Verbosity) {
    let level = match verbosity {
        Verbosity::Quiet => None,
        Verbosity::Normal => Some("warn"),
        Verbosity::Verbose => Some("info"),
        Verbosity::Debug => Some("debug"),
    };
    let Some(level) = level else {
        return;
    };
    let filter = EnvFilter::try_from_env("SANDBOX_LOG")
        .unwrap_or_else(|_| EnvFilter::new(format!("sandbox={level}")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .without_time()
        .try_init();
}
