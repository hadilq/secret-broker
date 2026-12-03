//! macOS backend for `ai-run`: a Seatbelt profile run with
//! `/usr/bin/sandbox-exec`, planned from the same config as the bubblewrap
//! backend (`crate::sandbox`).
//!
//! Seatbelt filters operations by path instead of building a new mount tree,
//! so the sandbox runs under your uid with:
//!
//! * everything allowed by default (exec, network, GUI, mach services),
//! * writes denied everywhere except the configured writable paths, the
//!   profile's own TMPDIR, `/dev`, `/private/tmp`, `/private/var/tmp` and
//!   `/private/var/folders` (per-user temp/cache dirs),
//! * reads, writes and unix-socket connects denied on every masked path
//!   (`~/.netrc`, `~/.config/gh`, `~/.config/glab-cli`, `~/.gnupg`, `~/.ssh`,
//!   `~/.aws`, ...), including paths that don't exist yet, and on the
//!   broker's full socket and audit log (the agent socket stays reachable),
//! * the keychain daemon unreachable unless the profile sets `keychain`.
//!
//! Rules are matched last-match-wins, so masks come last. Seatbelt has no
//! pid or IPC namespaces: unlike bwrap, a sandboxed process can still list
//! (not read) your other processes and talk to mach services. Nested
//! sandboxes are not possible (`sandbox_apply` fails), so ai-run inside
//! ai-run only works for the same profile.
//!
//! This module only *plans* (pure, unit-tested on every OS).

use crate::bail;
use crate::error::Result;
use crate::sandbox::{self, expand, in_store, Config, Ctx, Kind, Probe};
use std::path::{Path, PathBuf};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// SBPL text for `sandbox-exec -p`.
    pub profile: String,
    pub env: Vec<(String, String)>,
    /// Directories ai-run creates (mode 0700) before starting.
    pub create_dirs: Vec<PathBuf>,
}

/// The full broker socket (unlock/approve/PIN) in every spelling.
const BROKER_SOCK: &[&str] = &[
    "/var/run/secret-broker/broker.sock",
    "/private/var/run/secret-broker/broker.sock",
    "/run/secret-broker/broker.sock",
];
const AUDIT_DIR: &[&str] = &["/var/log/secret-broker", "/private/var/log/secret-broker"];
/// Writable for every profile: devices/ttys and the system temp dirs.
const ALWAYS_WRITABLE: &[&str] = &["/dev", "/private/tmp", "/private/var/tmp", "/private/var/folders"];
/// Mach services of the keychain (securityd).
const KEYCHAIN_SERVICES: &[&str] = &["com.apple.SecurityServer", "com.apple.securityd"];

/// The path with symlinks resolved as far as it exists (`/tmp/x` ->
/// `/private/tmp/x` even when `x` is missing). Seatbelt matches real paths.
fn real(fs: &dyn Probe, p: &Path) -> PathBuf {
    if let Some(r) = fs.resolve(p) {
        return r;
    }
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(name)) if parent != p => real(fs, parent).join(name),
        _ => p.to_path_buf(),
    }
}

/// The path as written and its real path (if different).
fn spellings(fs: &dyn Probe, p: &Path) -> Vec<PathBuf> {
    let r = real(fs, p);
    if r == p {
        vec![r]
    } else {
        vec![p.to_path_buf(), r]
    }
}

/// An SBPL string literal.
fn lit(p: &Path) -> Result<String> {
    let Some(s) = p.to_str() else {
        bail!("path {} is not UTF-8", p.display());
    };
    if s.chars().any(char::is_control) {
        bail!("path {s:?} contains control characters");
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// An SBPL regex matching every path that starts with `p`.
fn prefix_regex(p: &Path) -> Result<String> {
    let Some(s) = p.to_str() else {
        bail!("path {} is not UTF-8", p.display());
    };
    if s.chars().any(|c| c.is_control() || c == '"') {
        bail!("writable_prefix {s:?}: unsupported character");
    }
    let mut out = String::from("#\"^");
    for c in s.chars() {
        if ".^$|?*+()[]{}\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

fn forbidden_writable(home: &Path, p: &Path) -> bool {
    const ROOTS: &[&str] = &[
        "/private", "/private/var", "/private/etc", "/private/var/run", "/System",
        "/Library", "/Applications", "/Users", "/nix", "/nix/store", "/opt",
    ];
    sandbox::is_forbidden_writable(p)
        || p == home
        || ROOTS.iter().any(|r| p == Path::new(r))
        || p.starts_with("/private/var/run/secret-broker")
        || AUDIT_DIR.iter().any(|d| p.starts_with(d))
}

fn rule(out: &mut String, action: &str, filters: &[String]) {
    if filters.is_empty() {
        return;
    }
    out.push('(');
    out.push_str(action);
    for f in filters {
        out.push_str("\n  ");
        out.push_str(f);
    }
    out.push_str(")\n");
}

fn subpaths(ps: &[PathBuf]) -> Result<Vec<String>> {
    ps.iter().map(|p| Ok(format!("(subpath {})", lit(p)?))).collect()
}

fn push_unique(v: &mut Vec<PathBuf>, p: PathBuf) {
    if !v.contains(&p) {
        v.push(p);
    }
}

pub fn plan(cfg: &Config, name: &str, ctx: &Ctx, fs: &dyn Probe) -> Result<Plan> {
    let Some(prof) = cfg.profiles.get(name) else {
        let known: Vec<&str> = cfg.profiles.keys().map(String::as_str).collect();
        bail!("unknown profile {name:?} (known: {})", known.join(", "));
    };
    let home = ctx.home.as_path();
    let mut plan = Plan::default();

    // The profile's own TMPDIR, under the host's per-user temp dir.
    let host_tmp = sandbox::env_get(&ctx.env, "TMPDIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/private/tmp"));
    let tmp = real(fs, &host_tmp).join("ai-run").join(name);
    plan.create_dirs.push(tmp.clone());

    let mut writable: Vec<PathBuf> = Vec::new();
    for w in ALWAYS_WRITABLE {
        push_unique(&mut writable, PathBuf::from(w));
    }
    push_unique(&mut writable, tmp.clone());
    for w in &cfg.writable {
        let path = expand(home, w)?;
        if let Some(r) = fs.resolve(&path).filter(|r| !in_store(r)) {
            if forbidden_writable(home, &r) {
                bail!("writable {w:?} resolves to {}, which would expose the host", r.display());
            }
            push_unique(&mut writable, r);
        }
    }
    for w in &prof.writable {
        let path = expand(home, w)?;
        let r = match fs.resolve(&path) {
            Some(r) => r,
            None => {
                plan.create_dirs.push(path.clone());
                real(fs, &path)
            }
        };
        if forbidden_writable(home, &r) {
            bail!("writable {w:?} resolves to {}, which would expose the host", r.display());
        }
        if !in_store(&r) {
            push_unique(&mut writable, r);
        }
    }
    for var in &prof.writable_from_env {
        let Some(v) = sandbox::env_get(&ctx.env, var) else {
            continue;
        };
        let path = PathBuf::from(v);
        if !path.is_absolute() || path.components().any(|c| c == std::path::Component::ParentDir) {
            continue;
        }
        if let Some(r) = fs
            .resolve(&path)
            .filter(|r| !in_store(r) && fs.kind(r) == Kind::Dir)
        {
            if forbidden_writable(home, &r) {
                bail!(
                    "writable_from_env {var}={v:?} resolves to {}, which would expose the host",
                    r.display()
                );
            }
            push_unique(&mut writable, r);
        }
    }
    let mut prefixes: Vec<String> = Vec::new();
    for w in &prof.writable_prefix {
        // Normalised (no `.` components): `~/.` must not become `^/Users/u/\.`.
        let path: PathBuf = real(fs, &expand(home, w)?).components().collect();
        let name_ok = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.trim_start_matches('.').len() >= 2);
        let parent_ok = path
            .parent()
            .is_some_and(|p| p == home || !forbidden_writable(home, p));
        if !name_ok || !parent_ok || forbidden_writable(home, &path) {
            bail!("writable_prefix {w:?} resolves to {}, which would expose the host", path.display());
        }
        prefixes.push(format!("(regex {})", prefix_regex(&path)?));
    }
    let mut read_only: Vec<PathBuf> = Vec::new();
    for ro in cfg.read_only.iter().chain(&prof.read_only) {
        let path = expand(home, ro)?;
        if let Some(r) = fs.resolve(&path).filter(|r| !in_store(r)) {
            push_unique(&mut read_only, r);
        }
    }

    // Masks (minus the profile's unmask), even where nothing exists yet.
    let unmask: Vec<PathBuf> = prof
        .unmask
        .iter()
        .map(|u| expand(home, u))
        .collect::<Result<_>>()?;
    for u in &unmask {
        if sandbox::is_broker_sock(u) || BROKER_SOCK.iter().any(|b| u == Path::new(b)) {
            bail!("unmask of the full broker socket is not allowed");
        }
    }
    let mut masked: Vec<PathBuf> = Vec::new();
    for m in cfg.mask.iter().chain(&prof.extra_mask) {
        let path = expand(home, m)?;
        if unmask.contains(&path) {
            continue;
        }
        for sp in spellings(fs, &path) {
            // The store is world-readable and holds no secrets; an HM link
            // into it would otherwise hide part of every program.
            if !in_store(&sp) {
                push_unique(&mut masked, sp);
            }
        }
    }
    if !prof.ssh_agent {
        if let Some(sock) = sandbox::env_get(&ctx.env, "SSH_AUTH_SOCK") {
            for sp in spellings(fs, Path::new(sock)) {
                push_unique(&mut masked, sp);
            }
        }
    }
    let mut broker: Vec<String> = Vec::new();
    for b in BROKER_SOCK {
        broker.push(format!("(literal {})", lit(Path::new(b))?));
    }
    let audit: Vec<PathBuf> = AUDIT_DIR.iter().map(PathBuf::from).collect();

    let mut sb = String::from("(version 1)\n(allow default)\n");
    sb.push_str(";; writes: only the writable paths\n(deny file-write*)\n");
    let mut allow_w = subpaths(&writable)?;
    allow_w.extend(prefixes);
    rule(&mut sb, "allow file-write*", &allow_w);
    rule(&mut sb, "deny file-write*", &subpaths(&read_only)?);
    sb.push_str(";; masked: no read, write or unix-socket connect\n");
    let m = subpaths(&masked)?;
    rule(&mut sb, "deny file-read* file-write*", &m);
    rule(&mut sb, "deny network-outbound", &m);
    sb.push_str(";; secret-broker: full socket and audit log (agent.sock stays reachable)\n");
    rule(&mut sb, "deny file-read* file-write*", &broker);
    rule(&mut sb, "deny network-outbound", &broker);
    rule(&mut sb, "deny file-read* file-write*", &subpaths(&audit)?);
    if !prof.keychain {
        sb.push_str(";; no keychain (securityd)\n");
        let svc: Vec<String> = KEYCHAIN_SERVICES
            .iter()
            .map(|s| format!("(global-name \"{s}\")"))
            .collect();
        rule(&mut sb, "deny mach-lookup", &svc);
    }
    plan.profile = sb;

    let extra = vec![("TMPDIR".to_string(), format!("{}/", sandbox::s(&tmp)))];
    plan.env = sandbox::build_env(cfg, prof, name, ctx, extra)?;
    Ok(plan)
}

/// Whether this process already runs inside a Seatbelt sandbox.
#[cfg(target_os = "macos")]
pub fn is_sandboxed() -> bool {
    extern "C" {
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter: libc::c_int, ...) -> libc::c_int;
    }
    // SAFETY: libsystem_sandbox; a NULL operation with SANDBOX_FILTER_NONE (0)
    // only asks whether `pid` is sandboxed and reads no other arguments.
    unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) > 0 }
}

#[cfg(not(target_os = "macos"))]
pub fn is_sandboxed() -> bool {
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<PathBuf, (Kind, PathBuf)>);
    impl Probe for Fake {
        fn resolve(&self, p: &Path) -> Option<PathBuf> {
            self.0.get(p).map(|(_, r)| r.clone())
        }
        fn kind(&self, p: &Path) -> Kind {
            self.0
                .values()
                .find(|(_, r)| r == p)
                .map_or(Kind::Missing, |(k, _)| *k)
        }
    }

    fn fs() -> Fake {
        let mut m = HashMap::new();
        for (p, k) in [
            ("/Users/u", Kind::Dir),
            ("/Users/u/.gnupg", Kind::Dir),
            ("/Users/u/.config/gh", Kind::Dir),
            ("/Users/u/dev", Kind::Dir),
            ("/Users/u/Library/Caches", Kind::Dir),
            ("/Users/u/dev/repo/.git/hooks", Kind::Dir),
            ("/Users/u/.claude", Kind::Dir),
            ("/private/var/folders/xy/T", Kind::Dir),
        ] {
            m.insert(PathBuf::from(p), (k, PathBuf::from(p)));
        }
        m.insert("/tmp".into(), (Kind::Dir, "/private/tmp".into()));
        m.insert("/var/folders/xy/T".into(), (Kind::Dir, "/private/var/folders/xy/T".into()));
        m.insert("/Users/u/.netrc".into(), (Kind::Other, "/Users/u/dotfiles/netrc".into()));
        m.insert("/Users/u/.hm".into(), (Kind::Other, "/nix/store/abc-hm".into()));
        Fake(m)
    }

    fn cfg() -> Config {
        Config::parse(
            br#"{
            "bwrap": "/nix/store/x-bwrap/bin/bwrap",
            "sandbox_exec": "/usr/bin/sandbox-exec",
            "mask": [".gnupg", ".netrc", ".config/gh", ".config/glab-cli", ".hm", "/tmp/secret", ".claude"],
            "writable": ["dev", "Library/Caches", "Absent"],
            "read_only": ["dev/repo/.git/hooks"],
            "env_deny": ["*TOKEN*"],
            "env": {"SECRET_BROKER_SOCKET": "/var/run/secret-broker/agent.sock"},
            "profiles": {
              "default": {},
              "claude": {
                "unmask": [".claude"],
                "writable": [".claude", ".new-state"],
                "writable_prefix": [".claude.json"],
                "keychain": true,
                "ssh_agent": true
              }
            }}"#,
        )
        .unwrap()
    }

    fn ctx() -> Ctx {
        Ctx {
            home: "/Users/u".into(),
            runtime_dir: None,
            env: [
                ("PATH", "/bin"),
                ("TMPDIR", "/var/folders/xy/T/"),
                ("SSH_AUTH_SOCK", "/private/tmp/com.apple.launchd.x/Listeners"),
                ("GH_TOKEN", "t"),
                ("TERM", "xterm"),
            ]
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
            legacy_tiocsti: false,
        }
    }

    fn after(sb: &str, a: &str, b: &str) -> bool {
        sb.find(a).unwrap() < sb.rfind(b).unwrap()
    }

    #[test]
    fn default_profile_masks_credentials_and_confines_writes() {
        let p = plan(&cfg(), "default", &ctx(), &fs()).unwrap();
        let sb = &p.profile;
        assert!(sb.starts_with("(version 1)\n(allow default)\n"));
        assert!(sb.contains("(deny file-write*)\n"));
        for w in ["/dev", "/private/tmp", "/private/var/folders", "/Users/u/dev", "/Users/u/Library/Caches"] {
            assert!(sb.contains(&format!("(subpath \"{w}\")")), "{w}\n{sb}");
        }
        assert!(!sb.contains("/Users/u/Absent"));
        assert!(sb.contains("(subpath \"/private/var/folders/xy/T/ai-run/default\")"));
        assert_eq!(p.create_dirs, vec![PathBuf::from("/private/var/folders/xy/T/ai-run/default")]);
        // masks: existing, missing, symlinked (both spellings), absolute
        for m in [
            "/Users/u/.gnupg",
            "/Users/u/.config/gh",
            "/Users/u/.config/glab-cli",
            "/Users/u/.netrc",
            "/Users/u/dotfiles/netrc",
            "/tmp/secret",
            "/private/tmp/secret",
            "/Users/u/.claude",
            "/private/tmp/com.apple.launchd.x/Listeners",
        ] {
            assert!(sb.contains(&format!("(subpath \"{m}\")")), "{m}\n{sb}");
        }
        assert!(!sb.contains("/nix/store/abc-hm"));
        // masks win over the writable allows (last match wins)
        assert!(after(sb, "(allow file-write*", "(deny file-read* file-write*"));
        assert!(after(sb, "(allow file-write*", "(subpath \"/Users/u/dev/repo/.git/hooks\")"));
        assert!(sb.contains("(deny network-outbound\n  (subpath \"/Users/u/.gnupg\")"));
        assert!(sb.contains("(literal \"/private/var/run/secret-broker/broker.sock\")"));
        assert!(!sb.contains("agent.sock\""));
        assert!(sb.contains("(subpath \"/private/var/log/secret-broker\")"));
        assert!(sb.contains("(deny mach-lookup\n  (global-name \"com.apple.SecurityServer\")"));
        let env: HashMap<_, _> = p.env.iter().cloned().collect();
        assert_eq!(env["TMPDIR"], "/private/var/folders/xy/T/ai-run/default/");
        assert_eq!(env["AI_RUN_PROFILE"], "default");
        assert_eq!(env["SECRET_BROKER_SOCKET"], "/var/run/secret-broker/agent.sock");
        assert!(!env.contains_key("GH_TOKEN"));
        assert!(!env.contains_key("SSH_AUTH_SOCK"));
    }

    #[test]
    fn profile_unmask_writable_prefix_keychain_ssh() {
        let p = plan(&cfg(), "claude", &ctx(), &fs()).unwrap();
        let sb = &p.profile;
        let masked = sb.split(";; masked").nth(1).unwrap().split(";; secret-broker").next().unwrap();
        assert!(!masked.contains("/Users/u/.claude\""), "{masked}");
        assert!(!masked.contains("Listeners"));
        assert!(sb.contains("(regex #\"^/Users/u/\\.claude\\.json\")"), "{sb}");
        assert!(sb.contains("(subpath \"/Users/u/.new-state\")"));
        assert!(p.create_dirs.contains(&PathBuf::from("/Users/u/.new-state")));
        assert!(!sb.contains("mach-lookup"));
        assert!(p.env.iter().any(|(k, _)| k == "SSH_AUTH_SOCK"));
    }

    #[test]
    fn refuses_dangerous_config() {
        let mut c = cfg();
        c.profiles.get_mut("default").unwrap().writable = vec!["/private/var/run/secret-broker".into()];
        assert!(plan(&c, "default", &ctx(), &fs()).is_err());
        let mut c = cfg();
        c.profiles.get_mut("default").unwrap().writable = vec!["~".into()];
        assert!(plan(&c, "default", &ctx(), &fs()).is_err());
        let mut c = cfg();
        c.profiles.get_mut("default").unwrap().unmask = vec!["/var/run/secret-broker/broker.sock".into()];
        assert!(plan(&c, "default", &ctx(), &fs()).is_err());
        let mut c = cfg();
        c.profiles.get_mut("default").unwrap().extra_mask = vec!["/x\"y".into()];
        let sb = plan(&c, "default", &ctx(), &fs()).unwrap().profile;
        assert!(sb.contains(r#"(subpath "/x\"y")"#));
        let mut c = cfg();
        c.profiles.get_mut("default").unwrap().extra_mask = vec!["/x\ny".into()];
        assert!(plan(&c, "default", &ctx(), &fs()).is_err());
        for bad in ["~/.", ".", "~", "/", "/private/x", "~/.c"] {
            let mut c = cfg();
            c.profiles.get_mut("default").unwrap().writable_prefix = vec![bad.into()];
            assert!(plan(&c, "default", &ctx(), &fs()).is_err(), "{bad}");
        }
        assert!(plan(&cfg(), "nope", &ctx(), &fs()).is_err());
        assert!(Config::parse(br#"{"sandbox_exec":"sandbox-exec"}"#).is_err());
    }
}
