# `<name>-grok` for a container on this machine.
#
# Shell commands are `<runtime> exec` (`podman`, `docker`, or another
# command with the same `exec -i -t -w -e --user` flags). `--shell` is
# the interpreter inside the container. It is not part of the prefix,
# and this function does not depend on bash, zsh, or fish as a package.
#
# File tools see an sshfs of the container's root (`ai-effect launch
# --root`). sftp runs as `<runtime> exec -i <container> <sftpServer>`.
# `sftpServer` is the caller's path inside the container. The container
# is not started or stopped.
#
# The workdir is `directory` when that argument is set and the path
# exists in the container. Otherwise it is `projectDir` when that host
# path exists in the container (a same-path mount). Otherwise it is the
# bind or volume whose source is `projectDir`, and if that is missing,
# the single bind or volume destination `<runtime> inspect` reports.
# Zero or several destinations is an error that lists them.
{ lib, pkgs }:
{
  package,
  name,
  projectDir,
  harness,
  commandName,
  runtime,
  container,
  sftpServer,
  directory ? null,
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
  binds ? [ ],
}:
let
  mkAiEffectCommand = import ./ai-effect-command.nix { inherit lib pkgs; };
  word = s: builtins.match "[^ \t\n]+" s != null;
  envName = s: builtins.match "[A-Za-z_][A-Za-z0-9_]*" s != null;
  absPath = s: builtins.match "/.+" s != null && s != "/";
  runtimeArg = lib.escapeShellArg runtime;
  containerArg = lib.escapeShellArg container;
  sftpArg = lib.escapeShellArg sftpServer;
  userArg = lib.optionalString (user != null) "--user ${user}";
  explicitAssign =
    if directory == null then
      "explicit="
    else
      "explicit=${lib.escapeShellArg directory}";
  # sshfs execs this instead of ssh and appends ssh arguments. Those
  # arguments are ignored: the process speaks sftp on stdin and stdout.
  sftpClient = pkgs.writeShellScript "ai-effect-local-sftp" ''
    set -eu
    runtime_name=${runtimeArg}
    case "$runtime_name" in
      /*) runtime_bin=$runtime_name ;;
      *) runtime_bin=$(command -v "$runtime_name" || true) ;;
    esac
    case "$runtime_bin" in
      /*) ;;
      *)
        printf '%s\n' ${
          lib.escapeShellArg "ai-effect: ${commandName}: ${runtime} is not an absolute command on PATH"
        } >&2
        exit 1
        ;;
    esac
    exec "$runtime_bin" exec -i ${userArg} ${containerArg} ${sftpArg}
  '';
  mountPrepare = ''
    ${lib.optionalString (prepare != null) prepare}
    host_project=$project
    ${explicitAssign}
    root_mount=$(mktemp -d)
    eval "$(declare -f effect_cleanup | ${pkgs.gnused}/bin/sed '1s/^effect_cleanup/_effect_cleanup_caller/')"
    effect_cleanup() {
      if [ -n "''${root_mount:-}" ]; then
        ${pkgs.fuse3}/bin/fusermount3 -u "$root_mount" 2>/dev/null \
          || umount "$root_mount" 2>/dev/null \
          || true
        rmdir "$root_mount" 2>/dev/null || true
      fi
      _effect_cleanup_caller || true
    }
    runtime_name=${runtimeArg}
    case "$runtime_name" in
      /*) runtime_bin=$runtime_name ;;
      *) runtime_bin=$(command -v "$runtime_name" || true) ;;
    esac
    case "$runtime_bin" in
      /*) ;;
      *)
        printf '%s\n' ${
          lib.escapeShellArg "ai-effect: ${commandName}: ${runtime} is not an absolute command on PATH"
        } >&2
        exit 1
        ;;
    esac
    # sftp runs inside the container, so the mount is that container's
    # filesystem, including its bind mounts. A dead exec becomes
    # "remote host has disconnected", so ask the runtime first.
    if ! "$runtime_bin" exec -i ${userArg} ${containerArg} \
      /bin/sh -c ${lib.escapeShellArg "test -x ${sftpServer}"}
    then
      printf '%s\n' ${
        lib.escapeShellArg "ai-effect: ${container} is not running, or it has no sftp-server"
      } >&2
      exit 1
    fi
    ${pkgs.sshfs}/bin/sshfs \
      -o reconnect \
      -o dir_cache=no \
      -o no_contain_symlinks \
      -o ssh_command=${lib.escapeShellArg sftpClient} \
      -o sftp_server=${sftpArg} \
      dummy:/ \
      "$root_mount"
    # Same Go template for podman and docker. Source and destination of
    # each bind and volume, one per line.
    fmt='{{range .Mounts}}{{if or (eq .Type "bind") (eq .Type "volume")}}{{println .Source}}{{println .Destination}}{{end}}{{end}}'
    mount_lines() {
      "$runtime_bin" inspect -f "$fmt" ${containerArg}
    }
    print_dests() {
      local inspect_out src dest
      inspect_out=$(mount_lines) || return 0
      local -a dests=()
      while IFS= read -r src && IFS= read -r dest; do
        case "$dest" in
          /*) ;;
          *) continue ;;
        esac
        if [ "$dest" = / ]; then
          continue
        fi
        if [ -d "$root_mount$dest" ]; then
          dests+=("$dest")
        fi
      done <<< "$inspect_out"
      if [ "''${#dests[@]}" -eq 0 ]; then
        echo "ai-effect: no bind or volume destination was found" >&2
        return 0
      fi
      local -a unique=()
      while IFS= read -r dest; do
        [ -n "$dest" ] || continue
        unique+=("$dest")
      done < <(printf '%s\n' "''${dests[@]}" | ${pkgs.coreutils}/bin/sort -u)
      echo "ai-effect: set directory to one of:" >&2
      printf '  %s\n' "''${unique[@]}" >&2
    }
    if [ -n "$explicit" ]; then
      if [ -d "$root_mount$explicit" ]; then
        container_project=$explicit
      else
        printf 'ai-effect: %s is not a directory in %s.\n' "$explicit" ${containerArg} >&2
        print_dests
        exit 1
      fi
    elif [ -d "$root_mount$host_project" ]; then
      container_project=$host_project
    else
      inspect_out=$(mount_lines) || {
        printf '%s\n' ${
          lib.escapeShellArg "ai-effect: ${runtime} inspect failed for ${container}"
        } >&2
        exit 1
      }
      matched=()
      while IFS= read -r src && IFS= read -r dest; do
        case "$src" in
          /*) ;;
          *) continue ;;
        esac
        case "$dest" in
          /*) ;;
          *) continue ;;
        esac
        if [ "$(readlink -m "$src")" = "$host_project" ] && [ -d "$root_mount$dest" ]; then
          matched+=("$dest")
        fi
      done <<< "$inspect_out"
      unique=()
      if [ "''${#matched[@]}" -gt 0 ]; then
        while IFS= read -r dest; do
          [ -n "$dest" ] || continue
          unique+=("$dest")
        done < <(printf '%s\n' "''${matched[@]}" | ${pkgs.coreutils}/bin/sort -u)
      fi
      if [ "''${#unique[@]}" -eq 1 ]; then
        container_project="''${unique[0]}"
      elif [ "''${#unique[@]}" -gt 1 ]; then
        printf 'ai-effect: %s is mounted at more than one path in %s.\n' "$host_project" ${containerArg} >&2
        echo "ai-effect: set directory to one of:" >&2
        printf '  %s\n' "''${unique[@]}" >&2
        exit 1
      else
        raw=()
        while IFS= read -r src && IFS= read -r dest; do
          case "$dest" in
            /*) ;;
            *) continue ;;
          esac
          if [ "$dest" != / ] && [ -d "$root_mount$dest" ]; then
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
    fi
  '';
in
assert lib.assertMsg (word runtime) "mkAiEffectLocalCommand: runtime must be one command name or path";
assert lib.assertMsg (word container) "mkAiEffectLocalCommand: container must be one word";
assert lib.assertMsg (word shell) "mkAiEffectLocalCommand: shell must be one word";
assert lib.assertMsg (word sftpServer && absPath sftpServer)
  "mkAiEffectLocalCommand: sftpServer must be a path inside the container";
assert lib.assertMsg (directory == null || (word directory && absPath directory))
  "mkAiEffectLocalCommand: directory must be an absolute path other than /";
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
    shellVars
    binds
    ;
  prepare = mountPrepare;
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
        printf '%s\n' ${
          lib.escapeShellArg "ai-effect: ${commandName}: ${runtime} is not an absolute command on PATH"
        } >&2
        exit 1
        ;;
    esac
    # @cwd and @tty are filled in per command. --shell is the interpreter
    # on the far side of this prefix, so it is not an element here.
    # podman and docker stop reading options at the container name, so
    # a `--` after that name would be the program they try to run.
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
    prefix+=(${containerArg})
  '';
}
