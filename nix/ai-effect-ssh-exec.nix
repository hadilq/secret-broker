# Quote a remote command and exec ssh.
#
# OpenSSH joins the remote command into one string. Each argument is quoted
# for a bash, zsh, or fish login shell. `-t` before `--` asks ssh for a tty.
# `--cd DIR` runs the command after `cd DIR &&`. Other arguments before `--`
# are passed to ssh.
{ pkgs }:
pkgs.writeShellScript "ai-effect-ssh-exec" ''
  set -euo pipefail
  force_tty=0
  workdir=
  ssh_opts=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --) shift; break ;;
      -t) force_tty=1; shift ;;
      --cd)
        shift
        if [[ $# -eq 0 || "$1" == -- ]]; then
          echo "ai-effect-ssh-exec: --cd needs a directory" >&2
          exit 2
        fi
        workdir=$1
        shift
        ;;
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
  if [[ -n $workdir ]]; then
    quoted=" cd $(printf "'%s'" "''${workdir//\'/\'\\\'\'}") &&''${quoted}"
  fi
  if [[ $force_tty -eq 1 ]]; then
    exec ssh -t "''${ssh_opts[@]}" "$quoted"
  else
    exec ssh -T "''${ssh_opts[@]}" "$quoted"
  fi
''
