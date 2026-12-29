"""Build the embedded-node Desktop in an isolated sibling workspace."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib

from build import DIST, EXE, ROOT, TARGET, WINDOWS, platform_name, version
from repos import REPOS, set_version

FORMATS = {"linux-x64": "deb", "windows-x64": "exe", "macos-x64": "dmg", "macos-arm64": "dmg"}


def workspace(parent, ver):
    # Copy sources only. npm ci and the resource generators replace entire directories.
    for name in (*REPOS, "fullnode"):
        src = ROOT if name == "fullnode" else ROOT.parent / name
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=src)
        for rel in paths.decode("utf8").split("\0"):
            if not rel or not (src / rel).is_file():
                continue
            if name == "explorer" and rel.startswith(("assets/generated/", "assets/static/jscss/")):
                continue  # Regenerate the browser assets, including after a page is removed.
            dest = parent / name / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / rel, dest)

    root = parent / "desktop"
    manifest = root / "Cargo.toml"
    manifest.write_text(set_version(manifest.read_text("utf8"), ver), encoding="utf8")
    # Only change versions inherited from the two release workspaces. Keep
    # registry packages, other path crates and dependency resolution locked.
    names = set()
    for repo in (root, parent / "fullnode"):
        members = tomllib.loads((repo / "Cargo.toml").read_text("utf8"))["workspace"]["members"]
        for member in [".", *members]:
            pkg = tomllib.loads((repo / member / "Cargo.toml").read_text("utf8"))["package"]
            if pkg["version"] == {"workspace": True}:
                names.add(pkg["name"])
    lock = root / "Cargo.lock"
    parts = lock.read_text("utf8").split("[[package]]")
    for i, part in enumerate(parts):
        match = re.match(r'\s*name = "([^"]+)"\nversion = "([^"]+)"', part)
        if match and match[1] in names and '\nsource = ' not in part:
            parts[i] = part[:match.start(2)] + ver + part[match.end(2):]
    lock.write_text("[[package]]".join(parts), encoding="utf8")
    for path in ("app/tauri.conf.json", "ui/package.json", "ui/package-lock.json"):
        file = root / path
        data = json.loads(file.read_text("utf8"))
        data["version"] = ver
        if path == "app/tauri.conf.json" and platform_name("native").startswith("macos-"):
            data["bundle"]["icon"] = ["icons/icon.icns"]
        if path == "ui/package-lock.json":
            data["packages"][""]["version"] = ver
        file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    return root


def npm(directory, *args):
    subprocess.run(["npm.cmd" if WINDOWS else "npm", *args], cwd=directory, check=True)


def install(directory):
    npm(directory, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline")


def compile_app(root, binary):
    assets = root.parent / "explorer/tools/assets"
    install(assets)
    npm(assets, "run", "build")
    npm(root / "ui", "run", "build")
    target = TARGET / "desktop"
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "hacash-desktop",
                    "--features", "custom-protocol"], cwd=root, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    binary.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(target / "release" / binary.name, binary)


def run(command):
    label = platform_name("native")
    if label not in FORMATS:
        raise SystemExit(f"Unsupported Desktop target: {label}")
    ver = version()
    ext = FORMATS[label]
    dest = DIST / f"desktop-v{ver}-{label}.{ext}"
    binary = DIST / "build" / ("desktop-" + label) / ver / ("hacash-desktop" + EXE)
    if command == "pack" and not binary.is_file():
        raise SystemExit(f"Missing {binary}. Run build desktop first.")
    # Windows TEMP may use an 8.3 alias. Vite compares its cwd with real paths.
    with tempfile.TemporaryDirectory(dir=os.getenv("RUNNER_TEMP")) as tmp:
        folder = Path(tmp).resolve()
        if command != "pack" or ext != "deb":
            root = workspace(folder, ver)
            install(root / "ui")
            if ext != "deb":
                cli = root / "ui/node_modules/@tauri-apps/cli/tauri.js"
                # Build both the executable icon and installer icon from the same PNG.
                subprocess.run(["node", cli, "icon", "icons/icon.png", "-o", folder / "icons"],
                               cwd=root / "app", check=True)
                icon = "icon.ico" if WINDOWS else "icon.icns"
                shutil.copyfile(folder / "icons" / icon, root / "app/icons" / icon)
        if command != "pack":
            compile_app(root, binary)
        if command == "build":
            return
        if ext == "deb":
            script = ROOT.parent / "desktop/scripts/linux-package.sh"
            subprocess.run(["bash", script, "build", binary, folder / "out", ver], check=True)
            package = folder / "out/hacash-desktop.deb"
        else:
            # Bundle a private copy: Tauri can patch the executable in place.
            out = folder / "out/release"
            out.mkdir(parents=True)
            shutil.copy2(binary, out)
            fmt = "nsis" if WINDOWS else "dmg"
            # Preserve the macOS linker's ad-hoc signature on Apple Silicon.
            flags = [] if WINDOWS else ["--no-binary-patching"]
            subprocess.run(["node", cli, "bundle", "--ci", "--no-sign", *flags, "--bundles", fmt,
                            "--features", "custom-protocol"], cwd=root / "app", check=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=str(out.parent)))
            packages = list((out / "bundle" / fmt).glob("*." + ext))
            if len(packages) != 1:
                raise SystemExit(f"Expected one {fmt} installer, found {packages}")
            package = packages[0]
        shutil.copyfile(package, dest)
    print(dest)
    return dest
