#!/usr/bin/env bash
set -euo pipefail

# Pass Cargo options shared by test and tree, such as --offline.

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

test_workspace() (
    local workspace="$1"
    shift
    cd -- "$repo_root/$workspace"
    printf '\nTesting %s\n' "$workspace"
    case "$workspace" in
        base|protocol|hvm|kit)
            cargo check --workspace --locked "$@"
            python3 "$repo_root/fullnodetest/scripts/test-workspace.py" "$workspace" test --workspace --locked "$@"
            ;;
        *) cargo test --workspace --locked "$@" ;;
    esac
)

test_workspace base "$@"
test_workspace protocol --all-features "$@"
bash "$repo_root/fullnodetest/scripts/check-action-derive.sh" "$@"
test_workspace mainnet --all-features "$@"
test_workspace hvm --all-features "$@"
test_workspace kit "$@"
test_workspace fullnode "$@"

bash "$repo_root/fullnodetest/scripts/test-fullnode.sh" "$@"

printf '\nChecking normal dependencies of node and mainnet\n'
node_tree="$(cd -- "$repo_root/kit" &&
    cargo tree --locked -p node --features execute -e normal --prefix none --format '{p}' "$@")"
if grep -Eq '^(hvm|hvm-api|vmwire|hacash-params|hvm-codegen|rv64) v' <<< "$node_tree"; then
    printf '%s\n' 'node with execute unexpectedly depends on HVM or chain parameters' >&2
    exit 1
fi

mainnet_tree="$(cd -- "$repo_root/fullnode" &&
    cargo tree --locked -p mainnet --features execute -e normal --prefix none --format '{p}' "$@")"
if ! grep -q '^hvm v' <<< "$mainnet_tree"; then
    printf '%s\n' 'mainnet with execute must depend on hvm' >&2
    exit 1
fi
