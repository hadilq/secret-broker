//! ai-run's macOS backend against the real Seatbelt: a masked file can't be
//! read (or a masked socket connected to) inside the sandbox while an
//! allowed one can, and writes outside the writable paths fail.
//!
//! Prints `SKIP` (and passes) when sandbox-exec can't apply a profile here,
//! e.g. inside the Nix build sandbox, which is itself a Seatbelt sandbox;
//! CI's macOS job runs `cargo test` on the real filesystem and fails on SKIP.

#![cfg(target_os = "macos")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn seatbelt_usable() -> bool {
    // ai-run refuses to nest a profile inside an existing sandbox (e.g. the
    // Nix build sandbox, where a trivial sandbox-exec can still succeed).
    if secret_broker::seatbelt::is_sandboxed() {
        return false;
    }
    Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn ai_run(cfg: &Path, profile: &str, cmd: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ai-run"))
        .arg("--config")
        .arg(cfg)
        .args(["--profile", profile, "--"])
        .args(cmd)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn masked_paths_are_unreadable_inside_ai_run() {
    if !seatbelt_usable() {
        println!("SKIP seatbelt: already sandboxed, or sandbox-exec cannot apply a profile here");
        return;
    }
    // /tmp on purpose: a symlink to /private/tmp, which the profile must resolve.
    let dir = Dir(PathBuf::from(format!("/tmp/sb-seatbelt-{}", std::process::id())));
    let d = &dir.0;
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d.join("maskdir")).unwrap();
    std::fs::create_dir_all(d.join("w")).unwrap();
    std::fs::write(d.join("secret.txt"), "TOPSECRET\n").unwrap();
    std::fs::write(d.join("maskdir/inner.txt"), "INNER\n").unwrap();
    std::fs::write(d.join("allowed.txt"), "allowed\n").unwrap();
    let sock = d.join("s.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    let ds = d.to_str().unwrap();
    let cfg = d.join("ai-run.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{
              "mask": ["{ds}/secret.txt", "{ds}/maskdir", "{ds}/not-yet", "{ds}/s.sock"],
              "writable": ["{ds}/w"],
              "env_deny": ["*TOKEN*"],
              "profiles": {{"default": {{}}, "peek": {{"unmask": ["{ds}/secret.txt"]}}}}
            }}"#
        ),
    )
    .unwrap();

    let ok = ai_run(&cfg, "default", &["/bin/cat", &format!("{ds}/allowed.txt")]);
    assert!(ok.status.success(), "{ok:?}");
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "allowed\n");

    for denied in ["secret.txt", "maskdir/inner.txt"] {
        let out = ai_run(&cfg, "default", &["/bin/cat", &format!("{ds}/{denied}")]);
        assert!(!out.status.success(), "{denied}: {out:?}");
        assert!(out.stdout.is_empty(), "{denied} leaked: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
            "{denied}: {out:?}"
        );
    }
    // The real file is fine outside the sandbox.
    assert_eq!(std::fs::read_to_string(d.join("secret.txt")).unwrap(), "TOPSECRET\n");

    // A masked path that doesn't exist yet can't be created and read back.
    let out = ai_run(&cfg, "default", &["/bin/sh", "-c", &format!("echo x > {ds}/not-yet")]);
    assert!(!out.status.success(), "{out:?}");

    // Writes: only the writable paths (and the temp dirs).
    let out = ai_run(&cfg, "default", &["/bin/sh", "-c", &format!("echo hi > {ds}/w/f && cat {ds}/w/f")]);
    assert!(out.status.success(), "{out:?}");
    assert!(d.join("w/f").exists());
    let out = ai_run(&cfg, "default", &["/bin/sh", "-c", "echo hi > \"$HOME/.ai-run-seatbelt-test\""]);
    assert!(!out.status.success(), "$HOME must be read-only: {out:?}");
    let out = ai_run(&cfg, "default", &["/bin/sh", "-c", "echo hi > \"$TMPDIR/x\" && cat \"$TMPDIR/x\""]);
    assert!(out.status.success(), "own TMPDIR: {out:?}");

    // A masked unix socket can't be connected to.
    let out = ai_run(&cfg, "default", &["/usr/bin/nc", "-U", sock.to_str().unwrap()]);
    assert!(!out.status.success(), "connect to masked socket: {out:?}");
    assert!(std::os::unix::net::UnixStream::connect(&sock).is_ok(), "socket works outside");

    // unmask lets a profile see it; the environment is filtered.
    let out = Command::new(env!("CARGO_BIN_EXE_ai-run"))
        .arg("--config")
        .arg(&cfg)
        .args(["-p", "peek", "--", "/bin/sh", "-c"])
        .arg(format!("cat {ds}/secret.txt; echo \"[$GH_TOKEN][$AI_RUN_PROFILE]\""))
        .env("GH_TOKEN", "leak")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "TOPSECRET\n[][peek]\n");

    // Nesting a different profile is refused, never run unsandboxed.
    let out = ai_run(
        &cfg,
        "default",
        &[env!("CARGO_BIN_EXE_ai-run"), "--config", cfg.to_str().unwrap(), "-p", "peek", "--", "/bin/cat", &format!("{ds}/secret.txt")],
    );
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
}

#[test]
fn print_shows_the_profile() {
    let dir = Dir(PathBuf::from(format!("/tmp/sb-seatbelt-print-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let cfg = dir.0.join("c.json");
    std::fs::write(&cfg, r#"{"mask": [".netrc"], "profiles": {"default": {}}}"#).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ai-run"))
        .arg("--config")
        .arg(&cfg)
        .args(["--print", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("/usr/bin/sandbox-exec -p"), "{s}");
    assert!(s.contains("/.netrc\")"), "{s}");
    assert!(s.contains("(deny file-write*)"), "{s}");
}
