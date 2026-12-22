# `<name>-grok` for a container on this machine.
#
# The harness stays on the host. Shell commands are
# `<runtime> exec` (`podman`, `docker`, or another command with the same
# `exec -i -t -w -e --user` flags). `--shell` is the interpreter inside
# the container. It is not part of the prefix, and this function does not
# depend on bash, zsh, or fish as a package.
#
# The caller starts the container. `prepare` is inlined into the launcher
# (a store path is executed). Image name, volumes, and any daemon stay in
# that script. This function does not assume a workdir inside the
# container: the project directory is the host path grok was started in,
# which the caller's mount has to expose at that same path.
{ lib, pkgs }:
{
  package,
  name,
  projectDir,
  harness,
  commandName,
  runtime,
  container,
  prepare ? null,
  shell ? "/bin/sh",
  # Bash word inserted after --user. A caller can pass "$(id -u):$(id -g)"
  # including the double quotes, so the launcher expands it.
  user ? null,
  # Sets `-e HOME=...` when non-null. Omit it to leave HOME alone.
  home ? null,
  # Host environment variables copied with `-e` when they are set.
  forwardEnv ? [ ],
  shellVars ? [
    "SHELL"
    "GROK_SHELL"
  ],
  runtimePaths ? [ ],
}:
let
  mkAiEffectCommand = import ./ai-effect-command.nix { inherit lib pkgs; };
  word = s: builtins.match "[^ \t\n]+" s != null;
  envName = s: builtins.match "[A-Za-z_][A-Za-z0-9_]*" s != null;
  runtimeArg = lib.escapeShellArg runtime;
  containerArg = lib.escapeShellArg container;
in
assert lib.assertMsg (word runtime) "mkAiEffectLocalCommand: runtime must be one command name or path";
assert lib.assertMsg (word container) "mkAiEffectLocalCommand: container must be one word";
assert lib.assertMsg (word shell) "mkAiEffectLocalCommand: shell must be one word";
assert lib.assertMsg (lib.all envName forwardEnv)
  "mkAiEffectLocalCommand: forwardEnv entries must be environment variable names";
assert lib.assertMsg (home == null || word home) "mkAiEffectLocalCommand: home must be one word";
mkAiEffectCommand {
  inherit
    package
    name
    projectDir
    harness
    commandName
    prepare
    shellVars
    ;
  remoteShell = shell;
  runtime = runtimePaths;
  prefixScript = ''
    runtime_name=${runtimeArg}
    case "$runtime_name" in
      /*) runtime_bin=$runtime_name ;;
      *) runtime_bin=$(command -v "$runtime_name" || true) ;;
    esac
    case "$runtime_bin" in
      /*) ;;
      *)
        printf '%s\n' ${lib.escapeShellArg "ai-effect: ${commandName}: ${runtime} is not an absolute command on PATH"} >&2
        exit 1
        ;;
    esac
    # @cwd and @tty are filled in per command. --shell is the interpreter
    # on the far side of this prefix, so it is not an element here.
    prefix=(
      "$runtime_bin" exec -i "@tty" -t
    )
    ${lib.optionalString (user != null) "prefix+=(--user ${user})"}
    prefix+=(-w "@cwd")
    ${lib.optionalString (home != null) "prefix+=(-e ${lib.escapeShellArg "HOME=${home}"})"}
    ${lib.concatMapStrings (var: ''
      if [ -n "''${${var}:-}" ]; then
        prefix+=(-e "${var}=''${${var}}")
      fi
    '') forwardEnv}
    prefix+=(${containerArg} --)
  '';
}
