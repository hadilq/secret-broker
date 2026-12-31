# Launcher for one harness whose tool shell is `ai-effect`.
#
# The caller defines the prefix in bash (`prefix=(...)`) and may run a
# prepare script first (start a container, open a tunnel, mount a
# directory). This function writes the tool-shell script, starts
# `ai-effect supervise` with that prefix, and runs the harness inside
# `ai-effect launch`. The harness can see the project directory, its own
# binary, the store paths it needs to execute, and `~/.grok/auth.json`
# when that file exists. `binds` mounts more host paths. It cannot see
# the rest of the host. Prepare may
# set `project_mount` to a host directory that should appear at the
# project path. It may set `root_mount` when that directory should be the
# whole filesystem, and `container_project` when the workdir inside it is
# not the host project path. It may also replace `effect_cleanup`, which
# runs on the way out.
#
# `prefixScript` must leave a bash array named `prefix`. `@cwd` and `@tty`
# in that array are filled in per command. `shellVars` (default `SHELL` and
# `GROK_SHELL`) are set to the tool-shell script, which selects this
# project's socket. Shell commands still go through the prefix. The prefix
# is not jailed: it is the way into the place (podman, docker, ssh, or
# any other argv). `mkAiEffectLocalCommand` and `mkAiEffectRemoteCommand`
# build the usual container prefixes. A different place still passes its
# own `prefixScript`.
{ lib, pkgs }:
{
  package,
  name,
  projectDir,
  harness,
  commandName,
  prefixScript,
  prepare ? null,
  remoteShell ? "/bin/sh",
  shellVars ? [
    "SHELL"
    "GROK_SHELL"
  ],
  # Extra store paths to expose read-only, besides this package, bash,
  # the CA bundle, and the tool-shell script. A static harness binary is
  # bound on its own. A dynamic one needs its closure here.
  runtime ? [ ],
  # Host paths mounted in the jail. `src` and `dst` are absolute.
  # `readOnly` defaults to false. `create` runs `mkdir -p` on `src`
  # first; a `src` that is still missing is skipped.
  binds ? [ ],
}:
let
  safeName = builtins.match "[A-Za-z0-9._-]+" name;
  safeVar = var: builtins.match "[A-Za-z_][A-Za-z0-9_]*" var != null;
  # Absolute, not `/`, and one line. Spaces stay in the quoted word.
  bindPath = s: builtins.match "/.+" s != null && s != "/" && !lib.hasInfix "\n" s;
  bindOk = b: lib.isAttrs b && b ? src && b ? dst && bindPath b.src && bindPath b.dst;
  bin = "${package}/bin/ai-effect";
  # Grok 1.0.77 uses GROK_SHELL only when the path's final component is
  # exactly `zsh` or `bash`. A name that merely ends in those letters
  # (`ai-effect-<name>-zsh`) is ignored, and Grok then execs a real shell
  # in the jail. The file is still bash; it does not run the zsh package.
  # `sh` is presented as bash: Grok will not keep a path named `sh`, and
  # the script it sends is not valid when bash is invoked as sh.
  shellBase = builtins.baseNameOf remoteShell;
  toolName = if shellBase == "zsh" then "zsh" else "bash";
  interpreter = if shellBase == "sh" then "bash" else remoteShell;
  client = pkgs.writeTextFile {
    name = "ai-effect-${name}-${toolName}";
    destination = "/${toolName}";
    executable = true;
    text = ''
      #!${pkgs.bash}/bin/bash
      export AI_EFFECT_SOCKET=/run/ai-effect/${name}.sock
      exec ${bin} "$@"
    '';
  };
  toolShell = "${client}/${toolName}";
  closure = pkgs.closureInfo {
    rootPaths = [
      package
      client
      pkgs.bash
      pkgs.cacert
    ] ++ runtime;
  };
in
assert lib.assertMsg (safeName != null) "mkAiEffectCommand: name must be a single path segment";
assert lib.assertMsg (lib.all safeVar shellVars)
  "mkAiEffectCommand: shellVars must be environment variable names";
assert lib.assertMsg (
  lib.isList binds && lib.all bindOk binds
) "mkAiEffectCommand: each bind needs absolute src and dst paths other than /";
pkgs.writeShellScriptBin commandName ''
  set -euo pipefail
  effect_cleanup() {
    true
  }
  cleanup() {
    effect_cleanup || true
    if [ -n "''${sup:-}" ]; then
      kill -- -"$sup" 2>/dev/null || kill "$sup" 2>/dev/null || true
      wait "$sup" 2>/dev/null || true
    fi
  }
  trap cleanup EXIT INT TERM
  # -m keeps a path that exists only inside the place. /home/dev/src is not
  # on the host, and readlink -f would abort the launcher before prepare.
  project=$(readlink -m ${lib.escapeShellArg projectDir})
  ${lib.optionalString (prepare != null) prepare}
  if [ -n "''${container_project:-}" ]; then
    project="$container_project"
  fi
  sock="/run/user/$(id -u)/ai-effect-${name}.sock"
  set -m
  ${prefixScript}
  ${bin} supervise \
    --socket "$sock" \
    --project "$project" \
    --shell ${lib.escapeShellArg interpreter} \
    -- "''${prefix[@]}" &
  sup=$!
  i=0
  while [ "$i" -lt 100 ]; do
    if [ -S "$sock" ]; then
      break
    fi
    i=$((i + 1))
    sleep 0.05
  done
  if [ ! -S "$sock" ]; then
    echo "ai-effect: supervisor did not open $sock" >&2
    exit 1
  fi
  ${lib.concatMapStrings (var: "export ${var}=${toolShell}\n") shellVars}
  export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
  args=(launch --project "$project")
  if [ -n "''${root_mount:-}" ]; then
    args+=(--root "$root_mount")
  fi
  if [ -n "''${project_mount:-}" ]; then
    args+=(--mount "$project_mount")
  elif [ -z "''${root_mount:-}" ]; then
    args+=(--mount "$project")
  fi
  while IFS= read -r store_path; do
    if [ -n "$store_path" ]; then
      args+=(--ro-bind "$store_path" "$store_path")
    fi
  done < ${closure}/store-paths
  if [ -e /etc/resolv.conf ]; then
    args+=(--ro-bind /etc/resolv.conf /etc/resolv.conf)
  fi
  if [ -e /etc/ssl/certs/ca-certificates.crt ]; then
    args+=(--ro-bind /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt)
  fi
  host_token="''${HOME:-}/.grok/auth.json"
  if [ -n "''${root_mount:-}" ]; then
    # The container store and /home are not writable. The token directory
    # is created on the private /tmp, not inside the container.
    # A desktop session sets the XDG dirs to the host home. OpenCode
    # follows XDG_DATA_HOME and ignores HOME, then cannot create
    # ~/.local/share/opencode/log inside the container. Point the four
    # state dirs at the jail home, which is where `binds` are mounted.
    export HOME=/tmp/grok-home
    export XDG_CONFIG_HOME=/tmp/grok-home/.config
    export XDG_DATA_HOME=/tmp/grok-home/.local/share
    export XDG_STATE_HOME=/tmp/grok-home/.local/state
    export XDG_CACHE_HOME=/tmp/grok-home/.cache
  fi
  token="''${HOME:-}/.grok/auth.json"
  if [ -f "$host_token" ]; then
    args+=(--ro-bind "$host_token" "$token")
  fi
  ${lib.concatMapStrings (b: ''
    ${lib.optionalString (b.create or false) "mkdir -p ${lib.escapeShellArg b.src}"}
    if [ -e ${lib.escapeShellArg b.src} ]; then
      args+=(${
        if b.readOnly or false then "--ro-bind" else "--bind"
      } ${lib.escapeShellArg b.src} ${lib.escapeShellArg b.dst})
    fi
  '') binds}
  args+=(--bind "$sock" "/run/ai-effect/${name}.sock")
  args+=(-- ${harness} "$@")
  ${bin} "''${args[@]}"
''
