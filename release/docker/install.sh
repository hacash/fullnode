#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
packages=(ca-certificates git curl xz-utils build-essential cmake pkg-config)
case "$1" in
  linux) ;;
  musl) packages+=(python3) ;;
  desktop) packages+=(libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev librsvg2-dev libssl-dev libgl1-mesa-dev) ;;
  sdk) packages+=(python3 wabt) ;;
  *) exit 2 ;;
esac
if [[ $1 != linux ]]; then
  # shellcheck source=/dev/null
  source /etc/os-release
  rm -f /etc/apt/sources.list.d/*
  for suite in "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security"; do
    echo "deb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/20261215T000000Z/ $suite main universe restricted"
  done >/etc/apt/sources.list
fi
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends "${packages[@]}"
rm -rf /var/lib/apt/lists/*

cd /tmp
case "$1" in
  musl)
    rustup target add x86_64-unknown-linux-musl
    ln -s "$(bash /opt/setup/musl.sh /opt/musl)" /opt/musl/bin
    x86_64-unknown-linux-musl-g++ --version
    ;;
  desktop)
    # Jammy's system Python lacks tomllib and hashlib.file_digest.
    curl -fsSL --retry 3 https://github.com/astral-sh/python-build-standalone/releases/download/20260325/cpython-3.12.13%2B20260325-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz -o python.tgz
    echo 'c77b4e1c6aa94fa73ce8d7e6cabce0f14635b6520a3564939b70b2490cfe3eff  python.tgz' | sha256sum -c -
    tar xzf python.tgz -C /opt
    rm python.tgz
    pkg-config --modversion webkit2gtk-4.1
    ;;
  sdk)
    rustup target add wasm32-unknown-unknown
    npm install --global esbuild@0.25.12 --no-audit --no-fund
    curl -fsSL --retry 3 https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.100/wasm-bindgen-0.2.100-x86_64-unknown-linux-musl.tar.gz -o bindgen.tgz
    curl -fsSL --retry 3 https://github.com/WebAssembly/binaryen/releases/download/version_116/binaryen-version_116-x86_64-linux.tar.gz -o binaryen.tgz
    echo '63d6a38deb65bd7023c02bdf382ab66b0d2c0241c8582fd3413b5a808b8aeb5b  bindgen.tgz' | sha256sum -c -
    echo 'c55b74f3109cdae97490faf089b0286d3bba926bb6ea5ed00c8c784fc53718fd  binaryen.tgz' | sha256sum -c -
    tar xzf bindgen.tgz --strip-components=1 -C /usr/local/bin wasm-bindgen-0.2.100-x86_64-unknown-linux-musl/wasm-bindgen
    tar xzf binaryen.tgz --strip-components=2 -C /usr/local/bin binaryen-version_116/bin/wasm-opt
    rm bindgen.tgz binaryen.tgz
    wasm-bindgen --version
    wasm-opt --version
    ;;
esac
python3 -c 'import hashlib, tomllib; assert hashlib.file_digest'
cargo --version
rustc --version
if [[ $1 == desktop || $1 == sdk ]]; then node --version; npm --version; fi
