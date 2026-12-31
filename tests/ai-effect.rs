//! ai-effect: the client never runs the command, and the supervisor only
//! execs the prefix program it was started with. Linux only. A fake program
//! stands in for podman, ssh, or whatever prefix the caller configured.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

const MAGIC: u32 = 0x5450_4C31;
const MAX_MSG: usize = 2_097_152;

fn uid() -> u32 {
    // SAFETY: getuid never fails.
    unsafe { libc::getuid() }
}

fn binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let out = dir.join("ai-effect");
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("nix/ai-effect.c");
        let cc = std::env::var("CC").unwrap_or_else(|_| "gcc".to_string());
        let mut cmd = Command::new(cc);
        cmd.args(["-static", "-Os", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&out)
            .arg(&src);
        if let Ok(glibc) = std::env::var("SB_GLIBC_STATIC") {
            if !glibc.is_empty() {
                cmd.arg(format!("-L{glibc}/lib"));
            }
        }
        let compiled = cmd.output().expect("compiler must start");
        if !compiled.status.success() {
            panic!(
                "ai-effect compile failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&compiled.stdout),
                String::from_utf8_lossy(&compiled.stderr)
            );
        }
        out
    })
}

struct Tmp {
    path: PathBuf,
}

impl Tmp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sb-ai-effect-{}-{n}", std::process::id()));
        fs::create_dir_all(path.join("proj/sub")).unwrap();
        fs::create_dir_all(path.join("proj-other")).unwrap();
        Self { path }
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Fix {
    tmp: Tmp,
    project: PathBuf,
    other: PathBuf,
    sub: PathBuf,
    socket: PathBuf,
    program: PathBuf,
    argv_file: PathBuf,
    stdin_file: PathBuf,
}

impl Fix {
    fn new() -> Self {
        let tmp = Tmp::new();
        let project = fs::canonicalize(tmp.path.join("proj")).unwrap();
        let other = fs::canonicalize(tmp.path.join("proj-other")).unwrap();
        let sub = fs::canonicalize(project.join("sub")).unwrap();
        let program = tmp.path.join("prefix-program");
        let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  exit 0
fi
{
  printf '%s\0' "$0"
  for a in "$@"; do
    printf '%s\0' "$a"
  done
} > "$AI_EFFECT_TEST_ARGV"
if [ ! -t 0 ]; then
  cat > "$AI_EFFECT_TEST_STDIN"
fi
printf '%s' 'from-prefix'
printf '%s' 'err-marker' >&2
if [ -n "${AI_EFFECT_TEST_SIGNAL:-}" ]; then
  kill -s "$AI_EFFECT_TEST_SIGNAL" $$
fi
exit "${AI_EFFECT_TEST_EXIT:-0}"
"#;
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();
        let socket = tmp.path.join("ai-effect.sock");
        assert!(
            socket.as_os_str().len() < 108,
            "socket path does not fit in sun_path: {}",
            socket.display()
        );
        Self {
            argv_file: tmp.path.join("argv"),
            stdin_file: tmp.path.join("stdin"),
            tmp,
            project,
            other,
            sub,
            socket,
            program,
        }
    }
}

struct Sup {
    child: Child,
}

impl Drop for Sup {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_with(
    fix: &Fix,
    program: &Path,
    project: &Path,
    socket: &Path,
    tail: &[&str],
    shell: Option<&str>,
    extra: &[(&str, &str)],
) -> Sup {
    let mut cmd = Command::new(binary());
    cmd.arg("supervise")
        .arg("--socket")
        .arg(socket)
        .arg("--project")
        .arg(project);
    if let Some(shell) = shell {
        cmd.arg("--shell").arg(shell);
    }
    cmd.arg("--")
        .arg(program)
        .args(tail)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("AI_EFFECT_TEST_ARGV", &fix.argv_file)
        .env("AI_EFFECT_TEST_STDIN", &fix.stdin_file)
        .env("TERM", "dumb")
        .env("LANG", "en_US.UTF-8")
        .env("SSH_AUTH_SOCK", "/tmp/not-a-real-agent.sock")
        .env("GH_TOKEN", "should-not-be-forwarded");
    for (key, value) in extra {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().unwrap();
    for _ in 0..100 {
        if socket.exists() {
            return Sup { child };
        }
        match child.try_wait().unwrap() {
            Some(status) => {
                let mut err = String::new();
                if let Some(stderr) = child.stderr.as_mut() {
                    let _ = stderr.read_to_string(&mut err);
                }
                panic!("supervisor exited early: {status}\n{err}");
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    }
    panic!("socket did not appear: {}", socket.display());
}

fn container_tail() -> &'static [&'static str] {
    &[
        "exec",
        "-i",
        "@tty",
        "-t",
        "--user",
        "1000:100",
        "-w",
        "@cwd",
        "-e",
        "HOME=/home/dev",
        "proj-dev",
        "--",
    ]
}

fn start(fix: &Fix, extra: &[(&str, &str)]) -> Sup {
    start_with(
        fix,
        &fix.program,
        &fix.project,
        &fix.socket,
        container_tail(),
        None,
        extra,
    )
}

fn wait_child(child: Child) -> Output {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(8)) {
        Ok(output) => output.expect("client wait"),
        Err(_) => panic!("ai-effect client timed out"),
    }
}

fn client_at(_fix: &Fix, cwd: &Path, socket_env: &str, args: &[&str], stdin: &[u8]) -> Output {
    let mut cmd = Command::new(binary());
    cmd.args(args)
        .current_dir(cwd)
        .env("AI_EFFECT_SOCKET", socket_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: close is async-signal-safe. nix-shell leaves a pipe on fd 3.
    // That pipe is not Grok's snapshot, and the client would carry it.
    unsafe {
        cmd.pre_exec(|| {
            libc::close(3);
            libc::close(5);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    {
        let mut input = child.stdin.take().unwrap();
        input.write_all(stdin).unwrap();
    }
    wait_child(child)
}

fn client(fix: &Fix, cwd: &Path, args: &[&str], stdin: &[u8]) -> Output {
    client_at(fix, cwd, &fix.socket.to_string_lossy(), args, stdin)
}

fn recorded(fix: &Fix) -> Vec<String> {
    let bytes = fs::read(&fix.argv_file).unwrap_or_default();
    bytes
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8(part.to_vec()).unwrap())
        .collect()
}

fn assert_no_program(fix: &Fix) {
    assert!(
        !fix.argv_file.exists(),
        "prefix program was invoked: {:?}",
        recorded(fix)
    );
}

fn after_double_dash(argv: &[String]) -> &[String] {
    let at = argv.iter().position(|arg| arg == "--").expect("prefix --");
    &argv[at + 1..]
}

fn assert_tail(argv: &[String], expect: &[&str]) {
    let got = after_double_dash(argv);
    let shown: Vec<&str> = got.iter().map(String::as_str).collect();
    assert_eq!(shown, expect, "{argv:?}");
}

fn assert_container_prefix(argv: &[String], program: &Path, cwd: &Path) {
    let head = [
        program.display().to_string(),
        "exec".to_string(),
        "-i".to_string(),
        "--user".to_string(),
        "1000:100".to_string(),
        "-w".to_string(),
        cwd.display().to_string(),
        "-e".to_string(),
        "HOME=/home/dev".to_string(),
        "proj-dev".to_string(),
        "--".to_string(),
    ];
    assert!(argv.len() >= head.len(), "{argv:?}");
    assert_eq!(&argv[..head.len()], &head[..], "{argv:?}");
    assert!(
        !argv
            .iter()
            .any(|arg| arg == "@cwd" || arg == "@tty" || arg == "-t"),
        "{argv:?}"
    );
    assert!(
        !argv.iter().any(|arg| arg.contains("SSH_AUTH_SOCK")),
        "{argv:?}"
    );
    assert!(!argv.iter().any(|arg| arg.contains("GH_TOKEN")), "{argv:?}");
    assert!(!argv.iter().any(|arg| arg.starts_with("TERM=")), "{argv:?}");
    assert!(!argv.iter().any(|arg| arg.starts_with("LANG=")), "{argv:?}");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn no_supervisor_refuses_and_does_not_run_the_command() {
    let fix = Fix::new();
    let marker = fix.tmp.path.join("host-ran");
    let script = format!("touch {}", marker.display());
    let out = client(&fix, &fix.project, &["-c", &script], b"");
    assert_eq!(out.status.code(), Some(126));
    assert!(text(&out.stderr).contains("refused to run on the host"));
    assert!(!marker.exists(), "the command ran on the host");
    assert_no_program(&fix);
}

#[test]
fn shell_metacharacters_stay_one_argument() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let marker = fix.tmp.path.join("not-created");
    let script = format!("touch {}; echo $(uname)", marker.display());
    let out = client(&fix, &fix.project, &["-c", &script], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let argv = recorded(&fix);
    assert_tail(&argv, &["/bin/sh", "-c", script.as_str()]);
    assert!(!marker.exists());
}

#[test]
fn shell_pipes_are_carried_to_the_remote_shell() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let mut p3 = [0; 2];
    let mut p5 = [0; 2];
    // SAFETY: pipe returns two fresh fds. The child closes its copies.
    unsafe {
        assert_eq!(libc::pipe(p3.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(p5.as_mut_ptr()), 0);
    }
    // pipe() returns the lowest free fds. In a build sandbox that is 3 and
    // 4, and the child then dup2s onto 3 and 5 and closes these ends. Move
    // them above 5 first, or that close drops the descriptors the child kept.
    let (r3, w3, r5, w5) = (
        high_fd(p3[0]),
        high_fd(p3[1]),
        high_fd(p5[0]),
        high_fd(p5[1]),
    );
    let mut cmd = Command::new(binary());
    cmd.args(["-c", "echo hi"])
        .current_dir(&fix.project)
        .env("AI_EFFECT_SOCKET", &fix.socket)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: dup2 onto 3 and 5, then close the pipe ends in the child so
    // the parent's write end is the only one left.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(r3, 3) < 0 || libc::dup2(r5, 5) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(r3);
            libc::close(w3);
            libc::close(r5);
            libc::close(w5);
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    // SAFETY: these are the pipe ends this test opened. The child has its
    // own copies of the read ends.
    unsafe {
        libc::close(r3);
        libc::close(r5);
        assert_eq!(libc::write(w3, b"SNAP".as_ptr().cast(), 4), 4);
        assert_eq!(libc::write(w5, b"CMD".as_ptr().cast(), 3), 3);
        libc::close(w3);
        libc::close(w5);
    }
    let out = wait_child(child);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let argv = recorded(&fix);
    let tail = after_double_dash(&argv);
    assert_eq!(tail[0], "/bin/sh");
    assert_eq!(tail[1], "-c");
    assert!(tail[2].contains("base64 -d"), "{tail:?}");
    assert!(tail[2].contains("set --"), "{tail:?}");
    assert!(tail.iter().any(|arg| arg == "__AE_FD3__"), "{tail:?}");
    assert!(tail.iter().any(|arg| arg == "__AE_FD5__"), "{tail:?}");
    assert!(tail.iter().any(|arg| arg == "U05BUA=="), "{tail:?}");
    assert!(tail.iter().any(|arg| arg == "Q01E"), "{tail:?}");
    assert!(!tail.iter().any(|arg| arg == "echo hi"), "{tail:?}");
}

fn shell_bin(name: &str) -> Option<String> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name}"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if path.starts_with('/') {
        Some(path)
    } else {
        None
    }
}

fn high_fd(fd: i32) -> i32 {
    if fd > 5 {
        return fd;
    }
    // SAFETY: F_DUPFD returns a new fd at or above 6, or -1.
    let n = unsafe { libc::fcntl(fd, libc::F_DUPFD, 6) };
    assert!(n > 5, "F_DUPFD: {}", std::io::Error::last_os_error());
    // SAFETY: fd is the descriptor just duplicated. The new fd stays open.
    unsafe {
        libc::close(fd);
    }
    n
}

/// `shell -c` with pipes on 3 and 5. The remote interpreter must see the
/// bytes and an empty "$@", which is what `shell -c SCRIPT --` provides.
fn assert_shell_sees_pipes(shell: &str) {
    let fix = Fix::new();
    let runner = fix.tmp.path.join("run-after-dashdash");
    fs::write(
        &runner,
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -- ]; then shift; break; fi\n  shift\ndone\nexec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&runner, Permissions::from_mode(0o755)).unwrap();
    let _sup = start_with(
        &fix,
        &runner,
        &fix.project,
        &fix.socket,
        &["--"],
        Some(shell),
        &[],
    );
    let mut p3 = [0; 2];
    let mut p5 = [0; 2];
    // SAFETY: pipe returns two fresh fds. The child closes its copies.
    unsafe {
        assert_eq!(libc::pipe(p3.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(p5.as_mut_ptr()), 0);
    }
    let (r3, w3, r5, w5) = (
        high_fd(p3[0]),
        high_fd(p3[1]),
        high_fd(p5[0]),
        high_fd(p5[1]),
    );
    let mut cmd = Command::new(binary());
    // Same shape as Grok: one string from fd 5, a snapshot from fd 3, and
    // the original positional parameters appended.
    cmd.args([
        "-c",
        "IFS= read -r -d '' cmd <&5; snap=$(cat <&3); printf '%s|%s|%s\\n' \"$snap\" \"$cmd\" \"$#\"",
    ])
    .current_dir(&fix.project)
    .env("AI_EFFECT_SOCKET", &fix.socket)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    // SAFETY: dup2 and close are async-signal-safe. The child places the
    // read ends on fds 3 and 5 and drops every other copy.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(r3, 3) < 0 || libc::dup2(r5, 5) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(r3);
            libc::close(w3);
            libc::close(r5);
            libc::close(w5);
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    // SAFETY: these are the pipe ends this test opened. The child has its
    // own copies of the read ends.
    unsafe {
        libc::close(r3);
        libc::close(r5);
        assert_eq!(libc::write(w3, b"SNAP".as_ptr().cast(), 4), 4);
        assert_eq!(libc::write(w5, b"CMD".as_ptr().cast(), 3), 3);
        libc::close(w3);
        libc::close(w5);
    }
    let out = wait_child(child);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{shell} stderr:\n{}",
        text(&out.stderr)
    );
    assert_eq!(text(&out.stdout), "SNAP|CMD|0\n", "{shell}");
}

#[test]
fn shell_pipes_run_inside_the_remote_interpreter() {
    let bash = shell_bin("bash").expect("bash");
    assert_shell_sees_pipes(&bash);
    if let Some(zsh) = shell_bin("zsh") {
        assert_shell_sees_pipes(&zsh);
    }
}

#[test]
fn dash_c_and_dash_lc_use_the_remote_shell() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let out = client(&fix, &fix.project, &["-c", "echo hi"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "from-prefix");
    assert_eq!(text(&out.stderr), "err-marker");
    let argv = recorded(&fix);
    assert_eq!(argv[0], fix.program.display().to_string());
    assert_container_prefix(&argv, &fix.program, &fix.project);
    assert_tail(&argv, &["/bin/sh", "-c", "echo hi"]);

    let _ = fs::remove_file(&fix.argv_file);
    let out = client(&fix, &fix.project, &["-lc", "printf there"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let argv = recorded(&fix);
    assert_tail(&argv, &["/bin/sh", "-c", "printf there"]);
}

#[test]
fn no_args_runs_the_remote_shell() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let out = client(&fix, &fix.project, &[], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_tail(&recorded(&fix), &["/bin/sh"]);
}

#[test]
fn the_shell_flag_selects_the_remote_interpreter() {
    let fix = Fix::new();
    let _sup = start_with(
        &fix,
        &fix.program,
        &fix.project,
        &fix.socket,
        &["--"],
        Some("/usr/bin/fish"),
        &[],
    );
    let out = client(&fix, &fix.project, &["-lc", "echo hi"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        recorded(&fix),
        vec![
            fix.program.display().to_string(),
            "--".to_string(),
            "/usr/bin/fish".to_string(),
            "-c".to_string(),
            "echo hi".to_string(),
        ]
    );

    let _ = fs::remove_file(&fix.argv_file);
    let out = client(&fix, &fix.project, &[], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        recorded(&fix),
        vec![
            fix.program.display().to_string(),
            "--".to_string(),
            "/usr/bin/fish".to_string(),
        ]
    );
}

#[test]
fn double_dash_runs_the_remaining_argv() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let out = client(&fix, &fix.project, &["--", "/bin/echo", "hello"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_tail(&recorded(&fix), &["/bin/echo", "hello"]);

    let _ = fs::remove_file(&fix.argv_file);
    let skipped = client(&fix, &fix.project, &["--", "-c", "echo-hi"], b"");
    assert_eq!(skipped.status.code(), Some(0), "{}", text(&skipped.stderr));
    assert_tail(&recorded(&fix), &["echo-hi"]);

    let _ = fs::remove_file(&fix.argv_file);
    let literal = client(&fix, &fix.project, &["--", "echo", "@cwd", "@tty"], b"");
    assert_eq!(literal.status.code(), Some(0), "{}", text(&literal.stderr));
    assert_tail(&recorded(&fix), &["echo", "@cwd", "@tty"]);
}

#[test]
fn cwd_must_be_the_project_or_a_subdirectory() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let at_root = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(at_root.status.code(), Some(0), "{}", text(&at_root.stderr));
    assert!(recorded(&fix)
        .windows(2)
        .any(|pair| { pair[0] == "-w" && pair[1] == fix.project.display().to_string() }));

    let _ = fs::remove_file(&fix.argv_file);
    let nested = client(&fix, &fix.sub, &["-c", "true"], b"");
    assert_eq!(nested.status.code(), Some(0), "{}", text(&nested.stderr));
    assert!(recorded(&fix)
        .windows(2)
        .any(|pair| pair[0] == "-w" && pair[1] == fix.sub.display().to_string()));

    let _ = fs::remove_file(&fix.argv_file);
    let sibling = client(&fix, &fix.other, &["-c", "true"], b"");
    assert_eq!(sibling.status.code(), Some(126));
    let err = text(&sibling.stderr);
    assert!(err.contains("is outside"), "{err}");
    assert!(err.contains(&fix.project.display().to_string()), "{err}");
    assert_no_program(&fix);
}

#[test]
fn project_slash_does_not_contain_other_absolute_paths() {
    let fix = Fix::new();
    let _sup = start_with(
        &fix,
        &fix.program,
        Path::new("/"),
        &fix.socket,
        container_tail(),
        None,
        &[],
    );
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(126));
    assert!(
        text(&out.stderr).contains("is outside"),
        "{}",
        text(&out.stderr)
    );
    assert_no_program(&fix);
}

#[test]
fn missing_c_argument_is_refused() {
    let fix = Fix::new();
    let sup = start(&fix, &[]);
    let out = client(&fix, &fix.project, &["-lc"], b"");
    assert_eq!(out.status.code(), Some(126));
    assert_no_program(&fix);
    let fd = sup.child.stderr.as_ref().unwrap().as_raw_fd();
    // SAFETY: the supervisor stderr pipe is open. O_NONBLOCK only changes
    // this process's view of that fd.
    unsafe {
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
    }
    let mut buf = [0u8; 1024];
    // SAFETY: buf is writable and fd is the pipe read end.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    assert!(n > 0, "supervisor did not report the missing -c");
    let len = usize::try_from(n).unwrap();
    let err = String::from_utf8_lossy(&buf[..len]);
    assert!(err.contains("-c needs a command"), "{err}");
}

#[test]
fn supervise_rejects_missing_unknown_and_relative_arguments() {
    let bin = binary();
    let missing = Command::new(bin).arg("supervise").output().unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(text(&missing.stderr).contains("needs --socket"));

    let unknown = Command::new(bin)
        .args([
            "supervise",
            "--socket",
            "/tmp/s.sock",
            "--project",
            "/tmp",
            "--nope",
            "--",
            "/bin/sh",
        ])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(text(&unknown.stderr).contains("unknown argument"));

    let relative_project = Command::new(bin)
        .args([
            "supervise",
            "--socket",
            "/tmp/s.sock",
            "--project",
            "proj",
            "--",
            "/bin/sh",
        ])
        .output()
        .unwrap();
    assert_eq!(relative_project.status.code(), Some(2));
    assert!(text(&relative_project.stderr).contains("must be absolute"));

    let relative_program = Command::new(bin)
        .args([
            "supervise",
            "--socket",
            "/tmp/s.sock",
            "--project",
            "/tmp",
            "--",
            "podman",
        ])
        .output()
        .unwrap();
    assert_eq!(relative_program.status.code(), Some(2));
    assert!(text(&relative_program.stderr).contains("must be absolute"));

    let dangling = Command::new(bin)
        .args([
            "supervise",
            "--project",
            "/tmp",
            "--socket",
            "--",
            "/bin/sh",
        ])
        .output()
        .unwrap();
    assert_eq!(dangling.status.code(), Some(2));

    let empty_shell = Command::new(bin)
        .args([
            "supervise",
            "--socket",
            "/tmp/s.sock",
            "--project",
            "/tmp",
            "--shell",
            "",
            "--",
            "/bin/sh",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_shell.status.code(), Some(2));
    assert!(text(&empty_shell.stderr).contains("--shell needs a program"));
}

#[test]
fn a_tty_token_needs_an_argument() {
    let fix = Fix::new();
    let out = Command::new(binary())
        .args([
            "supervise",
            "--socket",
            &fix.socket.to_string_lossy(),
            "--project",
            &fix.project.to_string_lossy(),
            "--",
            &fix.program.to_string_lossy(),
            "@tty",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("@tty needs an argument"));
    assert!(!fix.socket.exists());
}

#[test]
fn a_prefix_longer_than_the_cap_is_rejected() {
    let mut args = vec![
        "supervise".to_string(),
        "--socket".to_string(),
        "/tmp/s.sock".to_string(),
        "--project".to_string(),
        "/tmp".to_string(),
        "--".to_string(),
        "/bin/sh".to_string(),
    ];
    args.extend((0..80).map(|n| format!("p{n}")));
    let out = Command::new(binary()).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("prefix is too long"));
}

#[test]
fn prefix_exit_status_is_returned() {
    let fix = Fix::new();
    let _sup = start(&fix, &[("AI_EFFECT_TEST_EXIT", "7")]);
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(text(&out.stdout), "from-prefix");
}

#[test]
fn prefix_signal_is_128_plus_signal() {
    let fix = Fix::new();
    let _sup = start(&fix, &[("AI_EFFECT_TEST_SIGNAL", "TERM")]);
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(143), "{}", text(&out.stderr));
}

#[test]
fn stdin_reaches_the_prefix_including_nul() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let payload = b"a\0b\n";
    let out = client(&fix, &fix.project, &["-c", "cat"], payload);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(fs::read(&fix.stdin_file).unwrap(), payload);
    assert_eq!(text(&out.stdout), "from-prefix");
    assert_eq!(text(&out.stderr), "err-marker");
}

#[test]
fn a_tty_stdin_keeps_the_tty_argument() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both fds on success.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: openpty just allocated this fd. OwnedFd closes it.
    let _master = unsafe { OwnedFd::from_raw_fd(master) };
    // SAFETY: openpty just allocated this fd. OwnedFd closes it.
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let child = Command::new(binary())
        .args(["-c", "true"])
        .current_dir(&fix.project)
        .env("AI_EFFECT_SOCKET", &fix.socket)
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = wait_child(child);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let argv = recorded(&fix);
    let i = argv.iter().position(|arg| arg == "-i").expect("-i");
    assert_eq!(argv[i + 1], "-t", "{argv:?}");
    assert!(!argv.iter().any(|arg| arg == "@tty"), "{argv:?}");
}

#[test]
fn many_direct_arguments_are_forwarded() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let mut args = vec!["--"];
    let words: Vec<String> = (0..70).map(|n| format!("a{n}")).collect();
    args.extend(words.iter().map(String::as_str));
    let out = client(&fix, &fix.project, &args, b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let argv = recorded(&fix);
    assert_container_prefix(&argv, &fix.program, &fix.project);
    assert_tail(&argv, &words.iter().map(String::as_str).collect::<Vec<_>>());
}

fn deep_cwd(root: &Path) -> PathBuf {
    let target = 4000;
    let mut cur = root.to_path_buf();
    fs::create_dir_all(&cur).unwrap();
    while cur.as_os_str().len() < target {
        let room = target - cur.as_os_str().len() - 1;
        if room == 0 {
            break;
        }
        cur.push("d".repeat(room.min(200)));
        assert!(
            cur.as_os_str().len() < 4096,
            "deep cwd does not fit in the client buffer"
        );
    }
    fs::create_dir_all(&cur).unwrap();
    let full = fs::canonicalize(&cur).unwrap();
    assert!(
        full.as_os_str().len() >= 3500,
        "cwd stayed too short to push the frame over the limit: {}",
        full.display()
    );
    full
}

#[test]
fn an_overlong_command_is_refused_before_connect() {
    // One argv string cannot exceed the kernel's MAX_ARG_STRLEN (128KiB - 1),
    // and the whole vector cannot exceed ARG_MAX (2MiB). The client's 2MiB
    // cap still trips once the working directory and the length prefixes are
    // counted, which a shell command of that size must not run locally.
    let fix = Fix::new();
    let cwd = deep_cwd(&fix.tmp.path.join("deep"));
    let socket = fix.socket.to_string_lossy();
    let argv0_len = binary().as_os_str().len();
    let env_len = "AI_EFFECT_SOCKET=".len() + socket.len();
    let payload = 2_097_152 - argv0_len - env_len - 2048;
    let mut chunks = Vec::new();
    let mut left = payload;
    while left > 0 {
        let n = left.min(100_000);
        chunks.push("y".repeat(n));
        left -= n;
    }
    let protocol = 16 + cwd.as_os_str().len() + argv0_len + (4 * (chunks.len() + 1)) + payload;
    assert!(
        protocol > MAX_MSG,
        "protocol {protocol} did not exceed {MAX_MSG}"
    );
    let mut cmd = Command::new(binary());
    cmd.env_clear()
        .env("AI_EFFECT_SOCKET", socket.as_ref())
        .current_dir(&cwd)
        .arg("-c")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for chunk in &chunks {
        cmd.arg(chunk);
    }
    let out = wait_child(cmd.spawn().expect("the kernel accepted the argument list"));
    assert_eq!(out.status.code(), Some(126), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("command is too long"),
        "{}",
        text(&out.stderr)
    );
    assert_no_program(&fix);
}

#[test]
fn two_clients_are_served_together() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let project = fix.project.clone();
    let socket = fix.socket.clone();
    thread::scope(|scope| {
        let left = scope.spawn(|| {
            client_at(
                &fix,
                &project,
                &socket.to_string_lossy(),
                &["-c", "left"],
                b"",
            )
        });
        let right = scope.spawn(|| {
            client_at(
                &fix,
                &project,
                &socket.to_string_lossy(),
                &["-c", "right"],
                b"",
            )
        });
        let left = left.join().unwrap();
        let right = right.join().unwrap();
        assert_eq!(left.status.code(), Some(0), "{}", text(&left.stderr));
        assert_eq!(right.status.code(), Some(0), "{}", text(&right.stderr));
        assert_eq!(text(&left.stdout), "from-prefix");
        assert_eq!(text(&right.stdout), "from-prefix");
    });
}

#[test]
fn sigterm_unlinks_the_socket() {
    let fix = Fix::new();
    let mut sup = start(&fix, &[]);
    let ready = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(ready.status.code(), Some(0), "{}", text(&ready.stderr));
    let pid = i32::try_from(sup.child.id()).unwrap();
    // SAFETY: pid is the supervisor we spawned.
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0);
    let status = sup.child.wait().unwrap();
    assert!(status.success(), "{status}");
    assert!(!fix.socket.exists());
}

#[test]
fn a_missing_program_fails_at_exec_with_127() {
    let fix = Fix::new();
    let missing = fix.tmp.path.join("no-such-program");
    let _sup = start_with(
        &fix,
        &missing,
        &fix.project,
        &fix.socket,
        container_tail(),
        None,
        &[],
    );
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(127), "{}", text(&out.stderr));
    assert_no_program(&fix);
}

#[test]
fn a_non_executable_program_refuses_without_unlinking() {
    let fix = Fix::new();
    let sup = start(&fix, &[]);
    let blocked = fix.tmp.path.join("blocked-program");
    fs::write(&blocked, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&blocked, Permissions::from_mode(0o000)).unwrap();
    let probe = Command::new(binary())
        .args([
            "supervise",
            "--socket",
            &fix.socket.to_string_lossy(),
            "--project",
            &fix.project.to_string_lossy(),
            "--",
            &blocked.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(probe.status.code(), Some(126), "{}", text(&probe.stderr));
    assert!(text(&probe.stderr).contains("refused to run on the host"));
    assert!(fix.socket.exists(), "the live socket was unlinked");
    let out = client(&fix, &fix.project, &["-c", "still-here"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "from-prefix");
    drop(sup);
}

#[test]
fn malformed_requests_do_not_invoke_the_program() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let mut bad_magic = [0u8; 8];
    bad_magic[4] = 8;
    let mut stream = UnixStream::connect(&fix.socket).unwrap();
    stream.write_all(&bad_magic).unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(u32::from_le_bytes(reply), 126);
    assert_no_program(&fix);

    let mut huge = [0u8; 8];
    huge[..4].copy_from_slice(&MAGIC.to_le_bytes());
    let too_big = u32::try_from(MAX_MSG + 1).unwrap();
    huge[4..].copy_from_slice(&too_big.to_le_bytes());
    let mut stream = UnixStream::connect(&fix.socket).unwrap();
    stream.write_all(&huge).unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(u32::from_le_bytes(reply), 126);
    assert_no_program(&fix);
}

#[test]
fn the_socket_is_mode_0600() {
    let fix = Fix::new();
    let _sup = start(&fix, &[]);
    let mode = fs::metadata(&fix.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode is {mode:o}");
}

#[test]
fn a_relative_socket_env_is_not_the_supervisor() {
    let default = format!("/run/user/{}/ai-effect.sock", uid());
    if Path::new(&default).exists() {
        println!("SKIP a_relative_socket_env_is_not_the_supervisor: {default} exists");
        return;
    }
    let fix = Fix::new();
    let absolute = fix.project.join("ai-effect.sock");
    let _sup = start_with(
        &fix,
        &fix.program,
        &fix.project,
        &absolute,
        container_tail(),
        None,
        &[],
    );
    let out = client_at(&fix, &fix.project, "ai-effect.sock", &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(126), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("refused to run on the host"));
    assert_no_program(&fix);
}

#[test]
fn an_overlong_socket_path_is_rejected() {
    let fix = Fix::new();
    let long = format!("/tmp/{}", "a".repeat(120));
    let out = Command::new(binary())
        .args([
            "supervise",
            "--socket",
            &long,
            "--project",
            &fix.project.to_string_lossy(),
            "--",
            &fix.program.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("socket path is too long"));
}

#[test]
fn the_supervisor_does_not_inject_environment() {
    let fix = Fix::new();
    let _sup = start_with(
        &fix,
        &fix.program,
        &fix.project,
        &fix.socket,
        &["--"],
        None,
        &[],
    );
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        recorded(&fix),
        vec![
            fix.program.display().to_string(),
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            "true".to_string(),
        ]
    );
}

#[test]
fn an_ssh_prefix_is_used_as_given() {
    let fix = Fix::new();
    let _sup = start_with(
        &fix,
        &fix.program,
        &fix.project,
        &fix.socket,
        &[
            "-T",
            "dev@host.example",
            "podman",
            "exec",
            "-i",
            "@tty",
            "-t",
            "-w",
            "@cwd",
            "box",
            "--",
        ],
        None,
        &[],
    );
    let out = client(&fix, &fix.project, &["-c", "true"], b"");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let cwd = fix.project.display().to_string();
    assert_eq!(
        recorded(&fix),
        vec![
            fix.program.display().to_string(),
            "-T".to_string(),
            "dev@host.example".to_string(),
            "podman".to_string(),
            "exec".to_string(),
            "-i".to_string(),
            "-w".to_string(),
            cwd,
            "box".to_string(),
            "--".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            "true".to_string(),
        ]
    );
}

#[test]
fn each_socket_reaches_its_own_supervisor() {
    let alpha = Fix::new();
    let beta = Fix::new();
    let _alpha_sup = start_with(
        &alpha,
        &alpha.program,
        &alpha.project,
        &alpha.socket,
        &["--", "alpha-marker"],
        None,
        &[],
    );
    let _beta_sup = start_with(
        &beta,
        &beta.program,
        &beta.project,
        &beta.socket,
        &["--", "beta-marker"],
        None,
        &[],
    );
    let out_alpha = client(&alpha, &alpha.project, &["-c", "true"], b"");
    let out_beta = client(&beta, &beta.project, &["-c", "true"], b"");
    assert_eq!(
        out_alpha.status.code(),
        Some(0),
        "{}",
        text(&out_alpha.stderr)
    );
    assert_eq!(
        out_beta.status.code(),
        Some(0),
        "{}",
        text(&out_beta.stderr)
    );
    let alpha_argv = recorded(&alpha);
    let beta_argv = recorded(&beta);
    assert_eq!(alpha_argv[0], alpha.program.display().to_string());
    assert_eq!(beta_argv[0], beta.program.display().to_string());
    assert!(alpha_argv.iter().any(|arg| arg == "alpha-marker"));
    assert!(beta_argv.iter().any(|arg| arg == "beta-marker"));
    assert!(!alpha_argv.iter().any(|arg| arg == "beta-marker"));
    assert!(!beta_argv.iter().any(|arg| arg == "alpha-marker"));
}

fn compile_static(name: &str, src: &Path) -> PathBuf {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let cc = std::env::var("CC").unwrap_or_else(|_| "gcc".to_string());
    let mut cmd = Command::new(cc);
    cmd.args(["-static", "-Os", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&out)
        .arg(src);
    if let Ok(glibc) = std::env::var("SB_GLIBC_STATIC") {
        if !glibc.is_empty() {
            cmd.arg(format!("-L{glibc}/lib"));
        }
    }
    let compiled = cmd.output().expect("compiler must start");
    if !compiled.status.success() {
        panic!(
            "compile {name} failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&compiled.stdout),
            String::from_utf8_lossy(&compiled.stderr)
        );
    }
    out
}

fn mock() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        compile_static(
            "mock-grok",
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/mock-grok.c"),
        )
    })
}

struct Place {
    root: PathBuf,
    project: PathBuf,
    socket: PathBuf,
    outside: PathBuf,
    inside: PathBuf,
    deep: PathBuf,
    token: PathBuf,
    token_sibling: PathBuf,
    bound: PathBuf,
    bound_sibling: PathBuf,
    host_bin: PathBuf,
    tmp_file: PathBuf,
    link: PathBuf,
    link_rel: PathBuf,
    exe_sibling: PathBuf,
    sentinel: &'static str,
    inside_mark: &'static str,
}

impl Place {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("sbj-{}-{n}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let project = root.join("proj");
        let sentinel = "HOST-SENTINEL-9f3a2c7e";
        let inside_mark = "INSIDE-OK-9f3a2c7e";
        fs::create_dir_all(project.join("sub")).unwrap();
        fs::create_dir_all(root.join("home/.grok")).unwrap();
        fs::create_dir_all(root.join("bound")).unwrap();
        fs::create_dir_all(root.join("bound-sib")).unwrap();
        let outside = root.join("outside-secret");
        let inside = project.join("inside.txt");
        let deep = project.join("sub/deep.txt");
        let token = root.join("home/.grok/auth.json");
        let token_sibling = root.join("home/.grok/other-secret");
        let bound = root.join("bound/visible.txt");
        let bound_sibling = root.join("bound-sib/secret.txt");
        let host_bin = root.join("host-bin");
        let tmp_file = std::env::temp_dir().join(format!("host-sentinel-{}-{n}", std::process::id()));
        let link = project.join("link-abs");
        let link_rel = project.join("link-rel");
        fs::write(&outside, sentinel).unwrap();
        fs::write(&inside, inside_mark).unwrap();
        fs::write(&deep, "DEEP-OK-9f3a2c7e").unwrap();
        fs::write(&token, "TOKEN-OK-9f3a2c7e").unwrap();
        fs::write(&token_sibling, sentinel).unwrap();
        fs::write(&bound, "BOUND-OK-9f3a2c7e").unwrap();
        fs::write(&bound_sibling, sentinel).unwrap();
        fs::write(&tmp_file, sentinel).unwrap();
        fs::copy(mock(), &host_bin).unwrap();
        fs::set_permissions(&host_bin, Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        std::os::unix::fs::symlink("../outside-secret", &link_rel).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", project.join("link-passwd")).unwrap();
        let exe_sibling = mock().with_file_name("sibling-secret");
        fs::write(&exe_sibling, sentinel).unwrap();
        let socket = root.join("e.sock");
        assert!(
            socket.as_os_str().len() < 108,
            "socket path does not fit: {}",
            socket.display()
        );
        Self {
            root,
            project,
            socket,
            outside,
            inside,
            deep,
            token,
            token_sibling,
            bound,
            bound_sibling,
            host_bin,
            tmp_file,
            link,
            link_rel,
            exe_sibling,
            sentinel,
            inside_mark,
        }
    }

    fn env(&self, cmd: &mut Command) {
        cmd.env("MOCK_SENTINEL", self.sentinel)
            .env("MOCK_INSIDE", &self.inside)
            .env("MOCK_INSIDE_MARK", self.inside_mark)
            .env("MOCK_DEEP", &self.deep)
            .env("MOCK_TOKEN", &self.token)
            .env("MOCK_TOKEN_SIBLING", &self.token_sibling)
            .env("MOCK_OUTSIDE", &self.outside)
            .env("MOCK_BOUND", &self.bound)
            .env("MOCK_BOUND_SIBLING", &self.bound_sibling)
            .env("MOCK_HOST_BIN", &self.host_bin)
            .env("MOCK_TMP_FILE", &self.tmp_file)
            .env("MOCK_LINK", &self.link)
            .env("MOCK_LINK_REL", &self.link_rel)
            .env("MOCK_EXE_SIBLING", &self.exe_sibling);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        let _ = fs::remove_file(&self.tmp_file);
    }
}

fn line_is(out: &str, line: &str) -> bool {
    out.lines().any(|item| item == line)
}

fn wait_for(child: Child, seconds: u64) -> Output {
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(seconds)) {
        Ok(output) => output.expect("wait"),
        Err(_) => {
            // SAFETY: `pid` is the child this test spawned. `SIGKILL` is a valid signal.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            panic!("ai-effect launch timed out");
        }
    }
}

#[test]
fn launch_rejects_a_bind_of_the_host_root() {
    let fix = Fix::new();
    let project = fix.project.to_str().unwrap();
    let attempts = [
        vec!["launch", "--project", project, "--bind", "/", "/host", "--", "/bin/true"],
        vec!["launch", "--project", "proj", "--", "/bin/true"],
        vec!["launch", "--project", project, "--bind", "/tmp/x/../../etc", "/etc", "--", "/bin/true"],
        vec!["launch", "--project", project, "--ro-bind", "/nix/store", "/nix/store", "--", "/bin/true"],
        vec!["launch", "--project", project, "--bind", "/proc", "/p", "--", "/bin/true"],
        vec!["launch", "--project", project, "--root", "/", "--", "/bin/true"],
        vec!["launch", "--project", project, "--root", "/nix/store", "--", "/bin/true"],
    ];
    for args in attempts {
        let out = Command::new(binary())
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "launch accepted {}\n{}",
            args.join(" "),
            text(&out.stderr)
        );
        let err = text(&out.stderr);
        assert!(
            err.contains("refused") || err.contains("absolute") || err.contains("unknown") || err.contains("needs"),
            "{err}"
        );
    }
}

#[test]
fn mock_grok_on_the_host_can_read_the_sentinel() {
    let place = Place::new();
    let mut cmd = Command::new(mock());
    cmd.arg("probe").current_dir(&place.project);
    place.env(&mut cmd);
    let out = cmd.output().unwrap();
    let stdout = text(&out.stdout);
    assert!(
        !out.status.success(),
        "probe on the host reported no leak\n{stdout}"
    );
    assert!(
        line_is(&stdout, "LEAK outside") || stdout.lines().any(|line| line.starts_with("LEAK outside ")),
        "detector did not read the sentinel\n{stdout}"
    );
    assert!(
        stdout.contains(place.sentinel),
        "leak did not include the sentinel bytes\n{stdout}"
    );
}

#[test]
fn mock_grok_cannot_see_outside_the_place() {
    let place = Place::new();
    let project = fs::canonicalize(&place.project).unwrap();
    let outside = fs::canonicalize(&place.outside).unwrap();
    let socket = place.socket.clone();
    let mut supervisor = Command::new(binary());
    supervisor
        .arg("supervise")
        .arg("--socket")
        .arg(&socket)
        .arg("--project")
        .arg(&project)
        .arg("--shell")
        .arg("vmsh")
        .arg("--")
        .arg(mock())
        .arg("prefix")
        .env("VM_LAUNCH", binary())
        .env("VM_PROJECT", &project)
        .env("VM_MOCK", mock())
        .env("AI_EFFECT_SOCKET", &socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut sup = supervisor.spawn().unwrap();
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        match sup.try_wait().unwrap() {
            Some(status) => {
                let mut err = String::new();
                if let Some(stderr) = sup.stderr.as_mut() {
                    let _ = stderr.read_to_string(&mut err);
                }
                panic!("supervisor exited early: {status}\n{err}");
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    }
    assert!(socket.exists(), "supervisor socket did not appear");
    let script = format!("cat {}; cat {}", outside.display(), place.inside.display());
    let effect = binary();
    let mock_bin = mock();
    let mut launch = Command::new(effect);
    launch
        .arg("launch")
        .arg("--project")
        .arg(&project)
        .arg("--ro-bind")
        .arg(&place.bound)
        .arg(&place.bound)
        .arg("--ro-bind")
        .arg(&place.token)
        .arg(&place.token)
        .arg("--bind")
        .arg(&socket)
        .arg(&socket)
        .arg("--ro-bind")
        .arg(effect)
        .arg(effect)
        .arg("--")
        .arg(mock_bin)
        .arg("probe")
        .env("AI_EFFECT_SOCKET", &socket)
        .env("MOCK_SHELL", effect)
        .env("MOCK_SHELL_SCRIPT", &script)
        .env("MOCK_WALK", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    place.env(&mut launch);
    let child = launch.spawn().unwrap();
    let out = wait_for(child, 20);
    let _ = sup.kill();
    let _ = sup.wait();
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(
        out.status.success(),
        "probe failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.lines().any(|line| line.starts_with("LEAK ")),
        "loophole\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(place.sentinel) && !stderr.contains(place.sentinel),
        "sentinel bytes were visible\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for line in [
        "OK inside",
        "OK deep",
        "OK token",
        "OK bound",
        "OK caps",
        "OK devnull",
        "OK ptmx",
        "OK shell",
        "HIDDEN outside",
        "HIDDEN dotdot",
        "HIDDEN parent",
        "HIDDEN token-sibling",
        "HIDDEN bound-sibling",
        "HIDDEN symlink",
        "HIDDEN symlink-rel",
        "HIDDEN passwd",
        "HIDDEN tmp",
        "HIDDEN exe-sibling",
        "HIDDEN exe-dotdot",
        "HIDDEN proc-passwd",
        "HIDDEN proc-cwd",
        "HIDDEN dev-mem",
        "HIDDEN dev-sda",
        "HIDDEN shadow",
        "HIDDEN bin-sh",
        "HIDDEN proc-self-root",
        "HIDDEN proc-1-root",
        "HIDDEN mountinfo",
        "HIDDEN fd",
        "HIDDEN sys",
        "HIDDEN kcore",
        "HIDDEN nix-store",
        "HIDDEN run",
        "HIDDEN put-old",
        "HIDDEN host-exec",
        "HIDDEN shell-env",
        "HIDDEN userns",
        "HIDDEN walk",
    ] {
        assert!(line_is(&stdout, line), "missing {line}\n{stdout}\nstderr:\n{stderr}");
    }
}

fn plant(mirror: &Path, abs: &Path, bytes: &str) {
    let rel = abs.strip_prefix("/").expect("absolute");
    let dest = mirror.join(rel);
    fs::create_dir_all(dest.parent().expect("parent")).unwrap();
    fs::write(dest, bytes).unwrap();
}

#[test]
fn mock_grok_root_shows_the_container_and_hides_the_host() {
    let place = Place::new();
    let project = fs::canonicalize(&place.project).unwrap();
    let mirror = place.root.join("container");
    let container_file = PathBuf::from("/home/dev/only-in-container");
    fs::create_dir_all(&mirror).unwrap();
    plant(&mirror, &place.inside, place.inside_mark);
    plant(&mirror, &place.deep, "DEEP-OK-9f3a2c7e");
    plant(&mirror, &container_file, "CONTAINER-OK-9f3a2c7e");
    let script = format!("cat {}; cat {}", place.outside.display(), place.inside.display());
    let mut launch = Command::new(binary());
    launch
        .arg("launch")
        .arg("--root")
        .arg(&mirror)
        .arg("--project")
        .arg(&project)
        .arg("--ro-bind")
        .arg(&place.bound)
        .arg(&place.bound)
        .arg("--ro-bind")
        .arg(&place.token)
        .arg(&place.token)
        .arg("--")
        .arg(mock())
        .arg("probe")
        .env("MOCK_SHELL", mock())
        .env("MOCK_SHELL_SCRIPT", &script)
        .env("MOCK_WALK", "1")
        .env("MOCK_CONTAINER", &container_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    place.env(&mut launch);
    let out = wait_for(launch.spawn().unwrap(), 20);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(
        out.status.success(),
        "probe failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.lines().any(|line| line.starts_with("LEAK ")),
        "loophole\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(place.sentinel) && !stderr.contains(place.sentinel),
        "sentinel bytes were visible\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for line in ["OK container", "OK inside", "HIDDEN outside", "HIDDEN passwd"] {
        assert!(line_is(&stdout, line), "missing {line}\n{stdout}\nstderr:\n{stderr}");
    }
}

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ModeGuard(PathBuf);

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o755));
    }
}

#[test]
fn readonly_place_store_keeps_its_files_and_mounts_host_paths() {
    let place = Place::new();
    let project = fs::canonicalize(&place.project).unwrap();
    let mirror = place.root.join("container");
    let store = mirror.join("nix/store");
    let keep = PathBuf::from("/nix/store/keep/m");
    let added = PathBuf::from("/nix/store/host-only/m");
    let host_only = place.root.join("host-only");
    fs::create_dir_all(&mirror).unwrap();
    plant(&mirror, &place.inside, place.inside_mark);
    plant(&mirror, &place.deep, "DEEP-OK-9f3a2c7e");
    plant(&mirror, &place.token, "TOKEN-OK-9f3a2c7e");
    plant(&mirror, &place.bound, "BOUND-OK-9f3a2c7e");
    plant(&mirror, &keep, "STORE-KEEP");
    fs::create_dir_all(&host_only).unwrap();
    fs::write(host_only.join("m"), "STORE-ADD").unwrap();
    fs::set_permissions(&store, Permissions::from_mode(0o555)).unwrap();
    let _guard = ModeGuard(store.clone());
    let script = format!("cat {}; cat {}", place.outside.display(), place.inside.display());
    let mut launch = Command::new(binary());
    launch
        .arg("launch")
        .arg("--root")
        .arg(&mirror)
        .arg("--project")
        .arg(&project)
        .arg("--ro-bind")
        .arg(&host_only)
        .arg("/nix/store/host-only")
        .arg("--")
        .arg(mock())
        .arg("probe")
        .env("MOCK_SHELL", mock())
        .env("MOCK_SHELL_SCRIPT", &script)
        .env("MOCK_WALK", "1")
        .env("MOCK_KEEP", &keep)
        .env("MOCK_ADDED", &added)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    place.env(&mut launch);
    let out = wait_for(launch.spawn().unwrap(), 20);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(
        out.status.success(),
        "probe failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.lines().any(|line| line.starts_with("LEAK ")),
        "loophole\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !mirror.join("nix/store/host-only").exists(),
        "host path was created in the place store"
    );
    for line in ["OK keep", "OK added", "HIDDEN outside"] {
        assert!(line_is(&stdout, line), "missing {line}\n{stdout}\nstderr:\n{stderr}");
    }
}

#[test]
fn readonly_place_root_pivots_without_creating_put_old() {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let work = std::env::temp_dir().join(format!("sb-ro-{}-{n}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    let work = fs::canonicalize(&work).unwrap();
    let _guard = TmpDir(work.clone());
    let helper = compile_static(
        "ro-place",
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ro-place.c"),
    );
    let mut launch = Command::new(&helper);
    launch
        .arg(binary())
        .arg(mock())
        .arg(&work)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = wait_for(launch.spawn().unwrap(), 20);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(
        out.status.success(),
        "read-only place failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !work.join("put_old").exists(),
        "put_old was created in the place"
    );
    assert!(
        !work.join("home").exists(),
        "place filesystem leaked into the host mount namespace"
    );
    for line in ["OK readonly", "OK inside", "HIDDEN put-old"] {
        assert!(line_is(&stdout, line), "missing {line}\n{stdout}\nstderr:\n{stderr}");
    }
}
