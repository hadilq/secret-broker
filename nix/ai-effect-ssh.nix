# `<name>-grok` for a directory on another machine, with no container.
#
# The shell prefix is `ssh <target> -t`, and `--shell` is the interpreter
# ai-effect appends. The command runs after `cd` to that command's working
# directory. Nothing is started on the target.
#
# File tools see an sshfs of `directory` only (`ai-effect launch --root`).
# The rest of the remote machine is not mounted. `directory` must exist on
# the target.
{ lib, pkgs }:
{
  package,
  name,
  directory,
  harness,
  commandName,
  target,
  shell ? "/bin/sh",
  connectTimeout ? 10,
  shellVars ? [
    "SHELL"
    "GROK_SHELL"
  ],
  runtimePaths ? [ ],
  binds ? [ ],
}:
let
  mkAiEffectCommand = import ./ai-effect-command.nix { inherit lib pkgs; };
  sshExec = import ./ai-effect-ssh-exec.nix { inherit pkgs; };
  word = s: builtins.match "[^ \t\n]+" s != null;
  timeout = toString connectTimeout;
  targetArg = lib.escapeShellArg target;
  directoryArg = lib.escapeShellArg directory;
in
assert lib.assertMsg (word target) "mkAiEffectSshCommand: target must be one word";
assert lib.assertMsg (word shell) "mkAiEffectSshCommand: shell must be one word";
assert lib.assertMsg (builtins.match "/.+" directory != null && word directory && directory != "/")
  "mkAiEffectSshCommand: directory must be an absolute path other than /";
assert lib.assertMsg (lib.isInt connectTimeout && connectTimeout > 0)
  "mkAiEffectSshCommand: connectTimeout must be a positive integer";
mkAiEffectCommand {
  inherit
    package
    name
    harness
    commandName
    shellVars
    binds
    ;
  projectDir = directory;
  remoteShell = shell;
  runtime = runtimePaths;
  prepare = ''
    root_mount=$(mktemp -d)
    # A path on the target. It does not need to exist on this machine.
    host_project=$(readlink -m ${directoryArg})
    mount_point="$root_mount$host_project"
    effect_cleanup() {
      ${pkgs.fuse3}/bin/fusermount3 -u "$mount_point" 2>/dev/null \
        || umount "$mount_point" 2>/dev/null \
        || true
      dir="$mount_point"
      while [ "$dir" != "$root_mount" ] && [ -n "$dir" ]; do
        rmdir "$dir" 2>/dev/null || break
        dir=$(dirname "$dir")
      done
      rmdir "$root_mount" 2>/dev/null || true
    }
    if ! ${sshExec} -o ConnectTimeout=${timeout} ${targetArg} -- \
      test -d "$host_project"
    then
      printf 'ai-effect: %s is not a directory on %s\n' "$host_project" ${targetArg} >&2
      exit 1
    fi
    mkdir -p "$mount_point"
    ${pkgs.sshfs}/bin/sshfs \
      -o reconnect \
      -o ServerAliveInterval=15 \
      -o ConnectTimeout=${timeout} \
      -o dir_cache=no \
      -o no_contain_symlinks \
      ${targetArg}:"$host_project" \
      "$mount_point"
    container_project="$host_project"
  '';
  prefixScript = ''
    # @tty -t is dropped when stdin is not a terminal. --cd @cwd is the
    # command's working directory on the target. --shell is appended by
    # ai-effect and is not an element of this prefix.
    prefix=(
      ${sshExec}
      --cd "@cwd"
      "@tty" -t
      ${targetArg}
      --
    )
  '';
}
