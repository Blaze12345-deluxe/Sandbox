//! Error reporting helpers.
//!
//! The tool is fail-closed: every error that prevents isolation from being
//! established aborts the launch. `abort` prints a consistent, readable
//! message and returns the process exit code.

use anyhow::Error;

/// Print the error to stderr in the tool's format.
pub fn abort(err: &Error, code: i32) -> i32 {
    eprintln!("sandbox: error: {:#}", err);
    tracing::debug!(?err, "launch aborted");
    code
}
