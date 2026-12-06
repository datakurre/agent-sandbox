#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

latest_tag="$(
  git ls-remote --refs --tags https://github.com/anomalyco/opencode.git 'refs/tags/v[0-9]*' \
    | sed -nE 's#^[[:xdigit:]]+[[:space:]]+refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$#\1#p' \
    | sort -V \
    | tail -n 1
)"

if [[ -z "$latest_tag" ]]; then
  echo "Could not find a stable OpenCode release tag on GitHub." >&2
  exit 1
fi

mapfile -t current_tags < <(
  sed -nE 's#^[[:space:]]*url = "github:anomalyco/opencode/(v[0-9]+\.[0-9]+\.[0-9]+)";$#\1#p' flake.nix
)
if [[ "${#current_tags[@]}" -ne 1 ]]; then
  echo "Expected exactly one versioned OpenCode input in flake.nix." >&2
  exit 1
fi
current_tag="${current_tags[0]}"

backup_dir="$(mktemp -d)"
cp flake.nix "$backup_dir/flake.nix"
cp flake.lock "$backup_dir/flake.lock"
cleanup() {
  rm -f "$backup_dir/flake.nix" "$backup_dir/flake.lock" "$backup_dir/build.log"
  rmdir "$backup_dir"
}
trap cleanup EXIT

restore_flake() {
  cp "$backup_dir/flake.nix" flake.nix
  cp "$backup_dir/flake.lock" flake.lock
}

if [[ "$current_tag" == "$latest_tag" ]]; then
  echo "OpenCode is already pinned to $latest_tag; refreshing its lock entry."
else
  echo "Updating OpenCode from $current_tag to $latest_tag."
  sed -E -i \
    "s#(url = \"github:anomalyco/opencode/)v[0-9]+\\.[0-9]+\\.[0-9]+(\";)#\\1${latest_tag}\\2#" \
    flake.nix
fi

if ! nix flake lock --update-input opencode; then
  restore_flake
  echo "OpenCode upgrade failed; restored flake.nix and flake.lock." >&2
  exit 1
fi

build_log="$backup_dir/build.log"
if ! nix build --no-link .#opencode >"$build_log" 2>&1; then
  if grep -q 'hash mismatch in fixed-output derivation .*opencode-node_modules' "$build_log"; then
    actual_hash="$(
      sed -nE 's/^[[:space:]]*got:[[:space:]]*(sha256-[A-Za-z0-9+/=]+).*/\1/p' "$build_log" \
        | head -n 1
    )"
    if [[ -n "$actual_hash" ]]; then
      sed -E -i \
        "s#(hash = \")sha256-[^\"]+(\";)#\\1${actual_hash}\\2#" \
        flake.nix
      if grep -Fq "hash = \"$actual_hash\";" flake.nix \
        && nix build --no-link .#opencode >"$build_log" 2>&1; then
        echo "Updated the x86_64-linux OpenCode node_modules hash to $actual_hash."
      else
        cat "$build_log" >&2
        restore_flake
        echo "OpenCode upgrade failed; restored flake.nix and flake.lock." >&2
        exit 1
      fi
    else
      cat "$build_log" >&2
      restore_flake
      echo "Could not read the OpenCode node_modules hash; restored flake.nix and flake.lock." >&2
      exit 1
    fi
  else
    cat "$build_log" >&2
    restore_flake
    echo "OpenCode package build failed; restored flake.nix and flake.lock." >&2
    exit 1
  fi
fi

echo "OpenCode is now pinned to $latest_tag."
