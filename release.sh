#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if [ "${1:-}" = release ] && [ -z "${PKG_CONFIG_SYSROOT_DIR:-}" ] && [ -r ../../p2-env/env.sh ]; then
    . ../../p2-env/env.sh
fi
exec python3 -B release/main.py "$@"
