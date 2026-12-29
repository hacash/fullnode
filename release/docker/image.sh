#!/usr/bin/env bash
# Reuse the environment only when all of its build inputs match this checkout.
set -euo pipefail
cd "$(dirname "$0")"
profile=$1
case "$profile" in linux|musl|desktop|sdk) ;; *) exit 2 ;; esac
recipe=$(sha256sum Dockerfile install.sh musl.sh | sha256sum | cut -d' ' -f1)
name="ghcr.io/${GITHUB_REPOSITORY:-hacash/fullnode}/$profile-builder"
ref="${name,,}:$recipe"
if [[ ${2:-} == publish ]]; then
  docker buildx build --platform linux/amd64 --build-arg PROFILE="$profile" \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --push -t "$ref" .
elif docker pull --platform linux/amd64 "$ref" >&2; then
  # Resolve once and run the exact content, even if another build updates the tag.
  docker image inspect --format '{{index .RepoDigests 0}}' "$ref"
else
  # Fresh checkout, unpublished recipe or offline registry. Never publish from release.
  docker build --platform linux/amd64 --build-arg PROFILE="$profile" --quiet .
fi
