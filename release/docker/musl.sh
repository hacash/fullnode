#!/usr/bin/env bash
# Shared by the pinned image and non-container local builds.
set -euo pipefail
target=x86_64-unknown-linux-musl
cache=$1/20261001
mkdir -p "$cache"
if [[ ! -d "$cache/$target" ]]; then
  tmp=$(mktemp -d "$cache/.install.XXXXXXXX")
  trap 'rm -rf -- "$tmp"' EXIT
  curl -fsSL --retry 3 "https://github.com/cross-tools/musl-cross/releases/download/20261001/$target.tar.xz" -o "$tmp/musl.tar.xz"
  echo "faeaf3c7c377cb4351490988d9a1c8fed7d403a5b8066e5103af5d4dd96450fe  $tmp/musl.tar.xz" | sha256sum -c - >&2
  tar xf "$tmp/musl.tar.xz" -C "$tmp"
  chmod -R u+w "$tmp/$target"
  mv -T "$tmp/$target" "$cache/$target"
fi
echo "$cache/$target/bin"
