#!/usr/bin/env bash
# Installs innship from its GitHub release for this runner, or builds it with cargo when there's no release to use.
set -euo pipefail

version="${1:-latest}"
repo="innatical/ship"
case "${RUNNER_OS:-}-${RUNNER_ARCH:-}" in
  Linux-X64) asset=innship-linux-x86_64 ;;
  Linux-ARM64) asset=innship-linux-aarch64 ;;
  macOS-*) asset=innship-macos-universal ;;
  Windows-X64) asset=innship-windows-x86_64.exe ;;
  *) asset="" ;;
esac
if [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
  tag=""
else
  tag="v${version#v}"
  base="https://github.com/$repo/releases/download/$tag"
fi

dir="${RUNNER_TEMP:-$(mktemp -d)}/innship-bin"
exe=innship
if [ "${RUNNER_OS:-}" = Windows ]; then
  exe=innship.exe
fi
mkdir -p "$dir"

downloaded=false
if [ -n "$asset" ] && curl -fsSL --retry 3 -o "$dir/$exe" "$base/$asset" && curl -fsSL --retry 3 -o "$dir/SHA256SUMS" "$base/SHA256SUMS"; then
  expected=$(awk -v name="$asset" '$2 == name || $2 == "*" name { print $1 }' "$dir/SHA256SUMS")
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$dir/$exe" | awk '{ print $1 }')
  else
    actual=$(shasum -a 256 "$dir/$exe" | awk '{ print $1 }')
  fi
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    echo "::error::$asset doesn't match the release's SHA256SUMS"
    exit 1
  fi
  chmod +x "$dir/$exe"
  downloaded=true
fi

if [ "$downloaded" = false ]; then
  echo "No innship release for this runner, so building it with cargo."
  root="$dir/cargo"
  if [ -n "$tag" ]; then
    cargo install --locked --git "https://github.com/$repo" --tag "$tag" --root "$root" innship
  else
    cargo install --locked --git "https://github.com/$repo" --root "$root" innship
  fi
  cp "$root/bin/$exe" "$dir/$exe"
fi

echo "$dir" >> "${GITHUB_PATH:-/dev/null}"
"$dir/$exe" --version
