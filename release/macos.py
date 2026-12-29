"""One deployment target for Cargo, Tauri and the installed binaries."""
from pathlib import Path
import os
import platform
import plistlib
import re
import subprocess
import sys

MINIMUM = "12.0"
ARCHES = {"macos-x64": "x86_64", "macos-arm64": "arm64"}


def target():
    requested = os.getenv("HACASH_MACOS_TARGET")
    if sys.platform != "darwin":
        if requested:
            raise SystemExit("HACASH_MACOS_TARGET requires a macOS host")
        return None
    triple = requested or ("aarch64-apple-darwin" if platform.machine() == "arm64"
                           else "x86_64-apple-darwin")
    if triple not in ("x86_64-apple-darwin", "aarch64-apple-darwin"):
        raise SystemExit(f"Unsupported macOS target: {triple}")
    return triple


def check_binary(path, label):
    arch = subprocess.check_output(["lipo", "-archs", path], text=True).strip()
    if arch != ARCHES[label]:
        raise SystemExit(f"{path}: expected {ARCHES[label]}, got {arch}")
    commands = subprocess.check_output(["otool", "-l", path], text=True)
    minimum = re.search(r"(?m)^\s*minos ([\d.]+)", commands)
    if not minimum or tuple(map(int, minimum[1].split("."))) > (*map(int, MINIMUM.split(".")), 0):
        raise SystemExit(f"{path}: missing or incompatible macOS deployment target (max {MINIMUM})")


def check_app(app, label):
    with (app / "Contents/Info.plist").open("rb") as f:
        info = plistlib.load(f)
    if info.get("LSMinimumSystemVersion") != MINIMUM:
        raise SystemExit("Desktop Info.plist does not match the macOS deployment target")
    check_binary(app / "Contents/MacOS" / info["CFBundleExecutable"], label.removeprefix("desktop-"))


if __name__ == "__main__":
    check_app(Path(sys.argv[1]), sys.argv[2])
