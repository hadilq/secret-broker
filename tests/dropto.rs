//! `secret-broker daemon --drop-to USER` (macOS launchd): refuses to start
//! unless it runs as root, so it can never silently keep the caller's uid.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

#[test]
fn drop_to_needs_root() {
    // SAFETY: geteuid never fails.
    if unsafe { libc::geteuid() } == 0 {
        println!("SKIP drop_to_needs_root: running as root");
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_secret-broker"))
        .args(["daemon", "--config", "/nonexistent.json", "--socket", "/nonexistent.sock", "--drop-to", "nobody"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--drop-to nobody needs root"), "{err}");
    let out = Command::new(env!("CARGO_BIN_EXE_secret-broker"))
        .args(["daemon", "--config", "/x", "--drop-to"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("--drop-to needs a user name"));
}
