#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$2" in
  musl|sdk|desktop) profile=$2 ;;
  *) profile=linux ;;
esac
image=$(bash release/docker/image.sh "$profile")
echo "Building $2 with $image" >&2
# Mount only the sibling workspaces. Keep the runner's credentials and toolchains outside.
mounts=()
if [[ -n ${HACASH_PACKAGE:-} ]]; then
  # Use the writable workspace, never the runner's Cargo or npm credentials.
  cache=/work/fullnode/target/docker-cache
  mounts+=(-e CARGO_HOME="$cache/cargo" -e npm_config_cache="$cache/npm")
fi
for repo in base protocol kit hvm mainnet fitshc sdk explorer hascan desktop fullnode; do
  [[ -d ../$repo ]] || continue
  mode=ro
  if [[ $repo == fullnode || ($repo == sdk && $profile == sdk) ]]; then mode=rw; fi
  mounts+=(-v "$PWD/../$repo:/work/$repo:$mode")
done
docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" "${mounts[@]}" \
  -e HOME=/tmp -e CARGO_TARGET_DIR="/work/fullnode/target/docker/$profile" \
  -e SOURCE_DATE_EPOCH -e OPENCL -e CARGO_BUILD_JOBS -e GITHUB_ACTIONS -e GITHUB_SHA \
  -e GITHUB_RUN_ID -e GITHUB_RUN_ATTEMPT -e GITHUB_REPOSITORY -e HACASH_PACKAGE \
  -e HACASH_BUILD_IMAGE="$image" \
  -e npm_config_replace_registry_host=always -e SDK_NO_MODULES_DIR=/work/fullnode/dist/bridge \
  "$image" bash -euc '
    ./release.sh "$@"
    if [[ $2 == sdk && $1 == pack && ${GITHUB_ACTIONS:-} == true ]]; then
      node ../explorer/tests/sdk-bridge.mjs "$SDK_NO_MODULES_DIR"
      cd ../explorer
      SDK_WASM_PATH="$SDK_NO_MODULES_DIR/hacashsdk_bg.wasm" cargo test --locked -p explorer --lib views::sdk::tests -- --include-ignored
    fi
  ' -- "$@"
