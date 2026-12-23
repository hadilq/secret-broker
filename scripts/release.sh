#!/usr/bin/env bash
# Cut a release: bump the crate version, commit, and tag.
#
#   nix run .#release -- 0.3.0
#   nix run .#release -- 0.3.0 --dry-run
#   nix run .#release -- 0.3.0 --push
#
# Both workspace crates share one version: secret-broker and
# secret-broker-dialog. The tag is v<version>. Nothing is pushed unless
# --push is given.
set -euo pipefail

die() {
  printf 'release: %s\n' "$1" >&2
  exit 1
}

version=
dry_run=0
do_push=0
message=

while [[ $# -gt 0 ]]; do
  case $1 in
    --dry-run)
      dry_run=1
      shift
      ;;
    --push)
      do_push=1
      shift
      ;;
    --message)
      shift
      if [[ $# -eq 0 ]]; then
        die "--message needs text"
      fi
      message=$1
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown flag $1"
      ;;
    *)
      if [[ -n $version ]]; then
        die "unexpected argument $1"
      fi
      version=$1
      shift
      ;;
  esac
done

if [[ -z $version ]]; then
  printf 'usage: nix run .#release -- <version> [--dry-run] [--push]\n' >&2
  exit 2
fi

if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?$ ]]; then
  die "invalid version $version (expected 0.3.0 or 0.3.0rc1)"
fi

root=$(git rev-parse --show-toplevel 2>/dev/null) || die "not a git checkout"
cd "$root"

[[ -f Cargo.toml && -f flake.nix ]] || die "Cargo.toml and flake.nix are not in $root"

pkg_name=$(sed -n 's/^name = "\([^"]*\)"$/\1/p' Cargo.toml | head -n 1)
[[ $pkg_name == secret-broker ]] || die "Cargo.toml package is ${pkg_name:-missing}, not secret-broker"

read_version() {
  local file=$1
  local found
  found=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$file" | head -n 1)
  [[ -n $found ]] || die "no package version in $file"
  printf '%s' "$found"
}

old=$(read_version Cargo.toml)
dialog_old=$(read_version dialog/Cargo.toml)
[[ $old == "$dialog_old" ]] || die "Cargo.toml is $old and dialog/Cargo.toml is $dialog_old; they must match"
[[ $old != "$version" ]] || die "already at $version"

tag=v$version
message=${message:-Release $version}

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  die "tag $tag already exists"
fi

printf 'release: %s → %s  (tag %s)\n' "$old" "$version" "$tag"

if [[ $dry_run -eq 1 ]]; then
  printf 'release: dry-run, not writing files or committing\n'
  printf '  would update Cargo.toml, dialog/Cargo.toml, Cargo.lock, dialog/src/main.rs\n'
  printf '  would commit: %s\n' "$message"
  printf '  would tag:    %s\n' "$tag"
  exit 0
fi

if [[ -n $(git status --porcelain) ]]; then
  die "working tree is not clean; commit or stash first"
fi

files=(
  Cargo.toml
  dialog/Cargo.toml
  Cargo.lock
  dialog/src/main.rs
)

restore() {
  git checkout -- "${files[@]}"
}
trap restore ERR

# Package version is the unindented line. Dependency versions stay indented.
rewrite_manifest() {
  local file=$1
  local tmp
  tmp=$(mktemp)
  awk -v old="$old" -v new="$version" '
    BEGIN { n = 0 }
    !done && $0 == "version = \"" old "\"" {
      print "version = \"" new "\""
      n = 1
      done = 1
      next
    }
    { print }
    END { if (n != 1) exit 2 }
  ' "$file" >"$tmp"
  mv "$tmp" "$file"
}

rewrite_manifest Cargo.toml
rewrite_manifest dialog/Cargo.toml

tmp=$(mktemp)
awk -v new="$version" '
  BEGIN { n = 0 }
  ($0 ~ /^version = /) && (prev == "name = \"secret-broker\"" || prev == "name = \"secret-broker-dialog\"") {
    print "version = \"" new "\""
    n++
    prev = $0
    next
  }
  { print; prev = $0 }
  END { if (n != 2) exit 2 }
' Cargo.lock >"$tmp"
mv "$tmp" Cargo.lock

if grep -q "secret-broker-${old}" dialog/src/main.rs; then
  sed -i "s/secret-broker-${old}/secret-broker-${version}/g" dialog/src/main.rs
fi

# Confirms the lock still matches the manifests. --no-deps does not fetch.
cargo metadata --offline --locked --no-deps --format-version 1 >/dev/null

git add -- "${files[@]}"
if git diff --cached --quiet; then
  die "nothing to commit"
fi

trap - ERR
git commit -m "$message"
git tag -a "$tag" -m "$message"

printf '\nrelease: committed and tagged %s\n\n' "$tag"
if [[ $do_push -eq 1 ]]; then
  branch=$(git rev-parse --abbrev-ref HEAD)
  git push origin "$branch"
  git push origin "$tag"
  printf 'release: pushed %s and %s\n' "$branch" "$tag"
else
  printf 'Next, when you want it on the remote:\n'
  printf '  git push origin HEAD\n'
  printf '  git push origin %s\n' "$tag"
fi
