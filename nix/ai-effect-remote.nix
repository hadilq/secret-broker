# `<name>-grok` for a container that is already running on another machine.
#
# The shell prefix is `ssh <target> -t <runtime> exec -it <container>`,
# and `--shell` is the interpreter ai-effect appends inside the container.
# The container is not started or stopped.
#
# File tools see an sshfs of that container's root (`ai-effect launch
# --root`). sftp runs as `<runtime> exec -i <container> <sftpServer>`.
# `sftpServer` is the caller's path inside the container.
#
# The workdir is `directory` when that path exists in the container.
# Otherwise it is the single bind or volume destination reported by
# `<runtime> inspect`. Zero or several destinations is an error that
# lists them. No workdir is built into this function.
#
# OpenSSH joins the remote command into one string. `sshExec` quotes each
# argument for a bash, zsh, or fish login shell on the target, then execs
# ssh. A `-t` before `--` asks ssh for a tty.
{ lib, pkgs }:
{
  package,
  name,
  directory,
  harness,
  commandName,
  target,
  container,
  runtime,
  sftpServer,
  shell ? "/bin/sh",
  connectTimeout ? 10,
  shellVars ? [
    "SHELL"
    "GROK_SHELL"
  ],
  runtimePaths ? [ ],
}:
let
  mkAiEffectCommand = import ./ai-effect-command.nix { inherit lib pkgs; };
  word = s: builtins.match "[^ \t\n]+" s != null;
  # Quote one word for bash, zsh, and fish: 'it'\''s'
  quoteRemote = s: "'${lib.replaceStrings [ "'" ] [ "'\\''" ] s}'";
  sftpRemote = lib.concatMapStringsSep " " quoteRemote [
    runtime
    "exec"
    "-i"
    container
    sftpServer
  ];
  # Program of the prefix. Absolute, so supervise will exec it.
  sshExec = pkgs.writeShellScript "ai-effect-ssh-exec" ''
    set -euo pipefail
    force_tty=0
    ssh_opts=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --) shift; break ;;
        -t) force_tty=1; shift ;;
        *) ssh_opts+=("$1"); shift ;;
      esac
    done
    if [[ $# -eq 0 || ''${#ssh_opts[@]} -eq 0 ]]; then
      echo "ai-effect-ssh-exec: need a destination and a remote command" >&2
      exit 2
    fi
    quoted=
    for arg in "$@"; do
      quoted+=" $(printf "'%s'" "''${arg//\'/\'\\\'\'}")"
    done
    if [[ $force_tty -eq 1 ]]; then
      exec ssh -t "''${ssh_opts[@]}" "$quoted"
    else
      exec ssh -T "''${ssh_opts[@]}" "$quoted"
    fi
  '';
  timeout = toString connectTimeout;
  targetArg = lib.escapeShellArg target;
  containerArg = lib.escapeShellArg container;
  runtimeArg = lib.escapeShellArg runtime;
  directoryArg = lib.escapeShellArg directory;
in
assert lib.assertMsg (word target) "mkAiEffectRemoteCommand: target must be one word";
assert lib.assertMsg (word container) "mkAiEffectRemoteCommand: container must be one word";
assert lib.assertMsg (word runtime) "mkAiEffectRemoteCommand: runtime must be one command name or path";
assert lib.assertMsg (word shell) "mkAiEffectRemoteCommand: shell must be one word";
assert lib.assertMsg (word directory) "mkAiEffectRemoteCommand: directory must be one word";
assert lib.assertMsg (builtins.match ".*/.*" sftpServer != null && word sftpServer)
  "mkAiEffectRemoteCommand: sftpServer must be a path inside the container";
assert lib.assertMsg (lib.isInt connectTimeout && connectTimeout > 0)
  "mkAiEffectRemoteCommand: connectTimeout must be a positive integer";
mkAiEffectCommand {
  inherit
    package
    name
    harness
    commandName
    shellVars
    ;
  projectDir = directory;
  remoteShell = shell;
  runtime = runtimePaths;
  prepare = ''
    root_mount=$(mktemp -d)
    effect_cleanup() {
      ${pkgs.fuse3}/bin/fusermount3 -u "$root_mount" 2>/dev/null \
        || umount "$root_mount" 2>/dev/null \
        || true
      rmdir "$root_mount" 2>/dev/null || true
    }
    # sftp runs inside the container, so the mount is the container's
    # filesystem. sshfs turns a dead sftp process into
    # "remote host has disconnected", so ask the runtime first.
    if ! ${sshExec} -o ConnectTimeout=${timeout} ${targetArg} -- \
      ${runtimeArg} exec -i ${containerArg} \
      test -x ${lib.escapeShellArg sftpServer}
    then
      printf '%s\n' ${
        lib.escapeShellArg "ai-effect: ${container} on ${target} is not running, or it has no sftp-server"
      } >&2
      exit 1
    fi
    ${pkgs.sshfs}/bin/sshfs \
      -o reconnect \
      -o ServerAliveInterval=15 \
      -o ConnectTimeout=${timeout} \
      -o dir_cache=no \
      -o no_contain_symlinks \
      -o sftp_server=${lib.escapeShellArg sftpRemote} \
      ${lib.escapeShellArg "${target}:/"} \
      "$root_mount"
    # The configured directory is a path inside the container. It often
    # does not exist on this machine, so canonicalize missing components.
    host_project=$(readlink -m ${directoryArg})
    if [ -d "$root_mount$host_project" ]; then
      container_project="$host_project"
    else
      # Same Go template for podman and docker. Only bind and volume
      # destinations, and only when exactly one of them exists here.
      fmt='{{range .Mounts}}{{if or (eq .Type "bind") (eq .Type "volume")}}{{println .Destination}}{{end}}{{end}}'
      inspect_out=$(${sshExec} -o ConnectTimeout=${timeout} ${targetArg} -- \
        ${runtimeArg} inspect -f "$fmt" ${containerArg}) || {
        printf '%s\n' ${
          lib.escapeShellArg "ai-effect: ${runtime} inspect failed for ${container} on ${target}"
        } >&2
        exit 1
      }
      raw=()
      while IFS= read -r dest; do
        case "$dest" in
          /*) ;;
          *) continue ;;
        esac
        if [ "$dest" = / ]; then
          continue
        fi
        if [ -d "$root_mount$dest" ]; then
          raw+=("$dest")
        fi
      done <<< "$inspect_out"
      dests=()
      if [ "''${#raw[@]}" -gt 0 ]; then
        while IFS= read -r dest; do
          [ -n "$dest" ] || continue
          dests+=("$dest")
        done < <(printf '%s\n' "''${raw[@]}" | ${pkgs.coreutils}/bin/sort -u)
      fi
      if [ "''${#dests[@]}" -eq 1 ]; then
        container_project="''${dests[0]}"
      else
        printf 'ai-effect: %s is not a directory in %s.\n' "$host_project" ${containerArg} >&2
        if [ "''${#dests[@]}" -eq 0 ]; then
          echo "ai-effect: no bind or volume destination was found" >&2
        else
          echo "ai-effect: set directory to one of:" >&2
          printf '  %s\n' "''${dests[@]}" >&2
        fi
        exit 1
      fi
    fi
  '';
  prefixScript = ''
    # @tty -t is dropped when stdin is not a terminal. --shell is appended
    # by ai-effect and is not an element of this prefix.
    prefix=(
      ${sshExec}
      "@tty" -t
      ${targetArg}
      --
      ${runtimeArg} exec -i "@tty" -t
      -w "@cwd"
      ${containerArg}
      --
    )
  '';
}
