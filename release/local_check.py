"""Check release inputs in a disposable checkout and optionally build them."""
import argparse
import os
import subprocess
import sys

import build
import desktop
import repos


def run(ver, *, retry, build_local):
    if retry:
        repos.check()
        repos.verify_remote(repos.pins())
        repos.preflight()
    else:
        repos.prepare(ver, announce=False)
    inputs = {p: p.read_bytes() for p in (repos.MANIFEST, repos.CARGO_LOCK, repos.LOCK)}
    if build_local:
        build_and_test()
    else:
        repos.check_rust()
    repos.check()
    if build.version() != ver or any(p.read_bytes() != data for p, data in inputs.items()):
        raise SystemExit("Version or lock files changed during local checks")


def build_and_test():
    root = build.ROOT
    bridge = build.DIST / "bridge"
    explorer = root.parent / "explorer"
    # Use the same stable, optimized SDK as the Linux release.
    for key in ("HACASH_PACKAGE", "HACASH_DOCKER", "HACASH_MACOS_TARGET"):
        os.environ.pop(key, None)
    os.environ.update(SDK_WASM_MODE="stable", SDK_WASM_OPT="1", SDK_VM_VIEW="1",
                      SDK_NO_MODULES_DIR=str(bridge), OPENCL="1")
    build.pack("sdk")
    subprocess.run(["cargo", "test", "--locked", "--workspace"], cwd=build.SDK, check=True)
    subprocess.run(["node", "tests/sdk-bridge.mjs", bridge], cwd=explorer, check=True)
    subprocess.run(["cargo", "test", "--locked", "-p", "explorer", "--lib",
                    "views::sdk::tests", "--", "--include-ignored"], cwd=explorer, check=True,
                   env=dict(os.environ, SDK_WASM_PATH=str(bridge / "hacashsdk_bg.wasm")))

    subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "release"],
                   cwd=root, check=True)
    repos.ci(workspace_tests=True)
    build.pack("native")
    if build.LINUX_X64:
        build.pack("musl")
    desktop.pack(local_bridge=bridge)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--retry", action="store_true")
    parser.add_argument("--build", action="store_true")
    args = parser.parse_args()
    try:
        run(args.version, retry=args.retry, build_local=args.build)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
