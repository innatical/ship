#!/usr/bin/env bash
# Builds the universal macOS innship and puts it on a draft release for <tag>. Push the tag afterwards; the release
# workflow adds the other builds and SHA256SUMS, then publishes it.
#   scripts/release-macos.sh v1.2.3
set -euo pipefail
tag=${1:?usage: scripts/release-macos.sh <tag>}
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ "v$version" = "${tag%%-*}" ] || [ "v$version" = "$tag" ] || { echo "Cargo.toml says $version, not ${tag#v}" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "commit your changes first" >&2; exit 1; }
git fetch -q origin
[ "$(git rev-parse HEAD)" = "$(git rev-parse '@{u}')" ] || { echo "push HEAD first, so the tag points at what's built" >&2; exit 1; }

cargo test --locked --release
asset=innship-macos-universal
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --locked --release --bin innship --target "$target"
done
lipo -create -output "target/$asset" target/aarch64-apple-darwin/release/innship target/x86_64-apple-darwin/release/innship
"target/$asset" --version

prerelease=$(case "$tag" in *-*) echo --prerelease ;; esac)
if ! gh release view "$tag" >/dev/null 2>&1; then
    gh release create "$tag" --draft --target "$(git rev-parse HEAD)" --title "innship ${tag#v}" --generate-notes $prerelease
fi
gh release upload "$tag" --clobber "target/$asset"
echo "Now push the tag: git tag $tag && git push origin $tag"
