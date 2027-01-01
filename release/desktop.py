"""Build the embedded-node Desktop in an isolated sibling workspace."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile

import macos
from build import DIST, EXE, ROOT, TARGET, WINDOWS, compile_command, platform_name, version
from repos import REPOS, copy_sources, host_workspace, set_version, version_lock

FORMATS = {"linux-x64": "deb", "windows-x64": "exe", "macos-x64": "dmg", "macos-arm64": "dmg"}


def workspace(parent, ver):
    copy_sources(parent, REPOS, regenerate_assets=True)
    root = parent / "desktop"
    manifest = root / "Cargo.toml"
    manifest.write_text(set_version(manifest.read_text("utf8"), ver), encoding="utf8")
    version_lock(root / "Cargo.lock", ver, root, parent / "fullnode")
    for path in ("app/tauri.conf.json", "ui/package.json", "ui/package-lock.json"):
        file = root / path
        data = json.loads(file.read_text("utf8"))
        data["version"] = ver
        if path == "app/tauri.conf.json" and macos.target():
            data["bundle"]["icon"] = ["icons/icon.icns"]
            data["bundle"].setdefault("macOS", {})["minimumSystemVersion"] = macos.MINIMUM
        if path == "ui/package-lock.json":
            data["packages"][""]["version"] = ver
        file.write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    return root


def npm(directory, *args):
    subprocess.run(["npm.cmd" if WINDOWS else "npm", *args], cwd=directory, check=True)


def install(directory):
    npm(directory, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline")


def compile_app(root, binary, triple=None):
    npm(root / "ui", "run", "build")
    target = TARGET / "desktop"
    options = ["--target", triple] if triple else []
    compile_command(["cargo", "build", "--locked", "--release", *options, "-p", "hacash-desktop",
                     "--features", "custom-protocol"], root, dict(os.environ, CARGO_TARGET_DIR=str(target)))
    binary.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(target / (triple or "") / "release" / binary.name, binary)


def local(out):
    # Use the checked-in Explorer assets. Regenerating them in place would change source files.
    with host_workspace(ROOT.parent / "desktop", "desktop") as root:
        if not (root / "ui/node_modules").is_dir():
            install(root / "ui")
        compile_app(root, out / ("hacash-desktop" + EXE))


def embed_sdk(folder):
    import candidate

    source = ROOT / "target/sdk-input"
    data = json.loads((source / "build-info.json").read_bytes())
    bridge = source / "bridge"
    hashes = candidate.bridge_hashes(bridge)
    if (data["source"] != candidate.identity(os.environ["GITHUB_RUN_ID"])
            or data["package"]["label"] != "sdk" or data["package"]["bridge"] != hashes):
        raise SystemExit("Explorer bridge is not from this candidate SDK")
    install_bridge(folder, bridge)


def install_bridge(folder, bridge):
    import candidate

    dest = folder / "explorer/assets/static/sdk"
    wrapper = dest / "hacash_sdk.js"
    marker = b"globalThis.hacash_sdk = function"
    original = wrapper.read_bytes()
    footer = original[original.index(marker):]
    wrapper.write_bytes((bridge / "hacashsdk.js").read_bytes() + b"\n" + footer)
    wasm = dest / "hacash_sdk.wasm"
    shutil.copyfile(bridge / "hacashsdk_bg.wasm", wasm)
    loader = dest / "sdk-bridge.js"
    text = loader.read_text("utf8")
    for name, file in (("WRAPPER", wrapper), ("WASM", wasm)):
        field = name + "_SHA256"
        text, count = re.subn(field + " = '[a-f0-9]+'", f"{field} = '{candidate.sha(file)}'", text)
        if count != 1:
            raise SystemExit(f"Expected a single Explorer {field} pin")
    loader.write_text(text, encoding="utf8")
    subprocess.run(["node", "tests/sdk-bridge.mjs"], cwd=folder / "explorer", check=True)


def pack(*, local_bridge=None):
    label = platform_name("native")
    target = macos.target()
    if label not in FORMATS:
        raise SystemExit(f"Unsupported Desktop target: {label}")
    ver = version()
    ext = FORMATS[label]
    dest = DIST / f"desktop-v{ver}-{label}.{ext}"
    binary = DIST / "build" / ("desktop-" + label) / ver / ("hacash-desktop" + EXE)
    # Windows TEMP may use an 8.3 alias. Vite compares its cwd with real paths.
    with tempfile.TemporaryDirectory(dir=os.getenv("RUNNER_TEMP")) as tmp:
        folder = Path(tmp).resolve()
        root = workspace(folder, ver)
        if os.getenv("HACASH_PACKAGE"):
            embed_sdk(folder)
        elif local_bridge is not None:
            install_bridge(folder, local_bridge)
        install(root / "ui")
        if ext != "deb":
            cli = root / "ui/node_modules/@tauri-apps/cli/tauri.js"
            subprocess.run(["node", cli, "icon", "icons/icon.png", "-o", folder / "icons"],
                           cwd=root / "app", check=True)
            icon = "icon.ico" if WINDOWS else "icon.icns"
            shutil.copyfile(folder / "icons" / icon, root / "app/icons" / icon)
        assets = folder / "explorer/tools/assets"
        install(assets)
        npm(assets, "run", "build")
        compile_app(root, binary, target)
        if target:
            macos.check_binary(binary, label)
        if ext == "deb":
            script = ROOT.parent / "desktop/scripts/linux-package.sh"
            subprocess.run(["bash", script, "build", binary, folder / "out", ver], check=True)
            package = folder / "out/hacash-desktop.deb"
        else:
            # Bundle a private copy: Tauri can patch the executable in place.
            out = folder / "out" / (target or "") / "release"
            out.mkdir(parents=True)
            shutil.copy2(binary, out)
            fmt = "nsis" if WINDOWS else "dmg"
            # Preserve the macOS linker's ad-hoc signature on Apple Silicon.
            flags = [] if WINDOWS else ["--target", target, "--no-binary-patching"]
            subprocess.run(["node", cli, "bundle", "--ci", "--no-sign", *flags, "--bundles", fmt,
                            "--features", "custom-protocol"], cwd=root / "app", check=True,
                           env=dict(os.environ, CARGO_TARGET_DIR=str(folder / "out")))
            packages = list((out / "bundle" / fmt).glob("*." + ext))
            if len(packages) != 1:
                raise SystemExit(f"Expected one {fmt} installer, found {packages}")
            package = packages[0]
        shutil.copyfile(package, dest)
    print(dest)
    return dest
