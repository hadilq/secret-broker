//! Threads and clocks for a process that must not stop unexpectedly.
//!
//! Initiation checks the assumptions the process needs (config, files,
//! privileges, the threads it cannot serve without). A failure there is
//! returned, and the caller prints it and exits.
//!
//! After initiation, nothing here panics and nothing exits the process.
//! `std::thread::spawn` and `Instant::elapsed` both panic, and the release
//! profile is `panic = "abort"`, so either one would take the process down
//! in the middle of a request. Callers log the problem and continue.

use crate::error::{Error, Result};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn report(name: &str, err: &std::io::Error) {
    eprintln!("secret-broker: could not start {name}: {err}");
}

/// Start `name` after initiation. On failure, log and return `None`.
pub fn spawn<F>(name: &str, f: F) -> Option<JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    match std::thread::Builder::new().name(name.into()).spawn(f) {
        Ok(handle) => Some(handle),
        Err(e) => {
            report(name, &e);
            None
        }
    }
}

/// Start a thread during initiation. Failure is an error the caller prints
/// before it begins serving.
pub fn spawn_required<F>(name: &str, f: F) -> Result<JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map_err(|e| Error::msg(format!("could not start {name}: {e}")))
}

/// Time since `earlier`. Zero if that instant is still ahead, which is when
/// `Instant::elapsed` may panic.
pub fn since(earlier: Instant) -> Duration {
    Instant::now().saturating_duration_since(earlier)
}
