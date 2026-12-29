"""Local and CI packaging for native tools, SDK and Desktop."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT.parent / "sdk"
FITSHC = ROOT.parent / "fitshc"
DIST = ROOT / "dist"
WINDOWS = sys.platform == "win32"
LINUX_X64 = sys.platform == "linux" and platform.machine() == "x86_64"
MUSL = "x86_64-unknown-linux-musl"
EXE = ".exe" if WINDOWS else ""
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
CONFIGS = ("hacash", "poworker", "diaworker")
PROGRAMS = ("fullnode", "poworker", "diaworker", "fitshc")


def version(root=ROOT):
    with (root / "Cargo.toml").open("rb") as f:
        return tomllib.load(f)["workspace"]["package"]["version"]


def platform_name(kind):
    if kind == "sdk":
        return "sdk"
    if kind == "musl":
        if not LINUX_X64:
            raise SystemExit("musl requires Linux x86_64")
        return "linux-musl-x64"
    host = {"win32": "windows", "darwin": "macos", "linux": "linux"}[sys.platform]
    arch = platform.machine().lower()
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}.get(arch, arch)
    return f"{host}-{arch}"


def archive_name(label, ver):
    if label == "sdk":
        return f"hacash-sdk-v{ver}.zip"
    ext = "zip" if label.startswith("windows-") else "tar.gz"
    return f"hacash-v{ver}-{label}.{ext}"


def checksums(files, dest):
    with dest.open("w", encoding="ascii", newline="\n") as out:
        for file in sorted(files):
            with file.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            out.write(f"{digest}  {file.name}\n")


def compile_native(kind, stage, component):
    stage.mkdir(parents=True, exist_ok=True)
    musl = kind == "musl"
    target = ["--target", MUSL] if musl else []
    binaries = (TARGET / MUSL if musl else TARGET) / "release"

    def cargo(*args, cwd=ROOT):
        subprocess.run(["cargo", "build", "--locked", "--release", *target, *args],
                       cwd=cwd, check=True)

    def install(name, suffix=""):
        dest = stage / (name + suffix + EXE)
        shutil.copy2(binaries / (name + EXE), dest)

    if component in (None, "fullnode"):
        if musl:
            cargo("-p", "fullnode", "--no-default-features", "--features", "tokio-host,redb,http-api,mining")
        else:
            cargo("-p", "fullnode", "--features", "leveldb")
        install("fullnode")
    if component in (None, "worker", "poworker", "diaworker"):
        workers = ("poworker", "diaworker") if component in (None, "worker") else (component,)
        args = ["-p", "worker"]
        for exe in workers:
            args.extend(["--bin", exe])
        features = [] if musl or WINDOWS else ["cx16rs"]
        for gpu in (False, True):
            if gpu and (musl or os.getenv("OPENCL") == "0"):
                continue
            selected = features + (["opencl"] if gpu else [])
            flags = ["--features", ",".join(selected)] if selected else []
            cargo(*args, *flags)
            for name in workers:
                install(name, "_opencl" if gpu else "")
    if component in (None, "fitshc"):
        cargo("-p", "fitshc", "--bin", "fitshc", cwd=FITSHC)
        install("fitshc")


def check_sdk_version(directory):
    package = json.loads((directory / "package.json").read_text(encoding="utf8"))
    if package["version"] != version(SDK):
        raise SystemExit("SDK Cargo and JavaScript versions differ")


def sdk_manifest(stage):
    # Ask the built binding for its actual capabilities, including in lean builds.
    probe = """const sdk = require('./nodejs/hacashsdk.js')
        console.log(JSON.stringify({
            host_version: sdk.sdk_host_version(),
            transport_version: sdk.sdk_transport_version(),
            vm_view: sdk.sdk_has_vm_view()
        }))"""
    data = json.loads(subprocess.check_output(["node", "-e", probe], cwd=stage))
    data["version"] = version(SDK)
    data["cargo_lock_sha256"] = hashlib.sha256((SDK / "Cargo.lock").read_bytes()).hexdigest()
    # Only the release workflow checks out the exact revisions in dependencies.toml.
    if os.getenv("GITHUB_ACTIONS") == "true":
        with (ROOT / "release" / "dependencies.toml").open("rb") as f:
            data["commits"] = dict(tomllib.load(f), fullnode=os.environ["GITHUB_SHA"])
    data["sha256"] = {
        p.relative_to(stage).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in stage.rglob("*") if p.is_file() and p != stage / "js/manifest.json"
    }
    (stage / "js/manifest.json").write_text(
        json.dumps(data, sort_keys=True, indent=2) + chr(10), encoding="utf8"
    )


def compile_sdk():
    check_sdk_version(SDK / "js")
    # pack.sh also runs the SDK's checks against the actual minified package.
    os.environ.setdefault("SDK_WASM_MODE", "stable")
    subprocess.run(["bash", "pack.sh", "--release"], cwd=SDK, check=True)
    sdk_manifest(SDK / "dist")


def verify_program(path, name):
    if name == "fitshc":
        subprocess.run([path, "--help"], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        return
    banner = subprocess.check_output([path, "--version"], text=True).strip()
    print(banner)
    if not banner.startswith(f"{name.removesuffix('_opencl')} v{version()} "):
        raise SystemExit(f"Unexpected version: {path}")
    if "worker" in name and f"opencl={str(name.endswith('_opencl')).lower()}" not in banner:
        raise SystemExit(f"Incorrect OpenCL variant: {path}")


def package(kind, stage):
    label = platform_name(kind)
    dest = DIST / archive_name(label, version())
    if kind == "sdk":
        check_sdk_version(stage)
        for file in ("js/hacashsdk.mjs", "js/hacashsdk.d.mts", "js/operations.mjs",
                     "nodejs/hacashsdk.js", "nodejs/hacashsdk_bg.wasm",
                     "web/hacashsdk.js", "web/hacashsdk_bg.wasm", "page/hacash_sdk.js"):
            if not (stage / file).is_file():
                raise SystemExit(f"SDK output missing: {file}")
        files = [p for p in stage.rglob("*") if p.is_file()]
    else:
        names = list(PROGRAMS)
        if kind != "musl" and os.getenv("OPENCL") != "0":
            names += ["poworker_opencl", "diaworker_opencl"]
        files = [stage / (name + EXE) for name in names]
        for name, path in zip(names, files):
            verify_program(path, name)
    # Keep host usernames, local file dates and the build directory out of releases.
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        archive = Path(tmp) / dest.name
        if kind != "sdk":
            # Only ship repository templates, never a local node's credentials.
            for name in CONFIGS:
                config = Path(tmp) / f"{name}.config.ini"
                shutil.copyfile(ROOT / "doc" / f"{config.name}.example", config)
                files.append(config)
            node = Path(tmp) / ("fullnode" + EXE)
            shutil.copy2(stage / node.name, node)
            subprocess.run([node, "--check-config"], cwd=tmp, check=True)
            sums = Path(tmp) / "SHA256SUMS"
            checksums(files, sums)
            files.append(sums)
        if dest.suffix == ".zip":
            with zipfile.ZipFile(archive, "w") as z:
                for p in sorted(files):
                    rel = "dist/" + p.relative_to(stage).as_posix() if kind == "sdk" else p.name
                    entry = zipfile.ZipInfo(rel,
                                            time.gmtime(max(epoch, 315532800))[:6])
                    entry.external_attr = 0o100644 << 16
                    z.writestr(entry, p.read_bytes(), zipfile.ZIP_DEFLATED, compresslevel=9)
            with zipfile.ZipFile(archive) as z:
                if z.testzip() is not None:
                    raise SystemExit("ZIP verification failed")
        else:
            with gzip.GzipFile(archive, "wb", mtime=epoch) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
                for p in sorted(files):
                    entry = tarfile.TarInfo(p.name)
                    entry.size = p.stat().st_size
                    entry.mtime = epoch
                    entry.mode = 0o755 if os.access(p, os.X_OK) else 0o644
                    with p.open("rb") as src:
                        tar.addfile(entry, src)
        archive.replace(dest)
    print(dest)
    return dest


def run(command, item):
    os.environ.setdefault("SOURCE_DATE_EPOCH", str(int(time.time())))
    os.environ["CARGO_TARGET_DIR"] = str(TARGET)
    DIST.mkdir(exist_ok=True)
    if item == "all":
        kinds = ["native", "sdk", "desktop"]
        if LINUX_X64 and os.getenv("MUSL") != "0":
            kinds.insert(1, "musl")
    else:
        kinds = [item]
    archives = []
    for kind in kinds:
        if kind == "desktop":
            import desktop
            package_path = desktop.run(command)
            if package_path:
                archives.append(package_path)
            continue
        if kind not in ("native", "musl", "sdk"):
            compile_native("native", DIST / "build" / platform_name("native"), kind)
            continue
        stage = SDK / "dist" if kind == "sdk" else DIST / "build" / platform_name(kind)
        if command != "pack":
            if kind == "sdk":
                compile_sdk()
            else:
                compile_native(kind, stage, None)
        if command != "build":
            archives.append(package(kind, stage))
    if archives:
        checksums(archives, DIST / "SHA256SUMS")
