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

import macos
from runtime import PROGRAMS, programs, verify_program

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT.parent / "sdk"
FITSHC = ROOT.parent / "fitshc"
HASCAN = ROOT.parent / "hascan"
DIST = ROOT / "dist"
WINDOWS = sys.platform == "win32"
LINUX_X64 = sys.platform == "linux" and platform.machine() == "x86_64"
MUSL = "x86_64-unknown-linux-musl"
EXE = ".exe" if WINDOWS else ""
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
CONFIGS = {"fullnode": "hacash", "hascan": "hascan", "poworker": "poworker", "diaworker": "diaworker"}
BUILD_COMMANDS = []


def compile_command(args, cwd, env):
    """Record only build inputs, never the process environment or credentials."""
    BUILD_COMMANDS.append(dict(argv=list(args), rustflags={
        k: v for k, v in env.items() if k in (
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
        )
    }))
    subprocess.run(args, cwd=cwd, env=env, check=True)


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
    target = macos.target()
    arch = target.split("-")[0] if target else platform.machine().lower()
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


def musl_toolchain(env):
    # LevelDB needs a musl C++ compiler and static C++ runtime, not just musl-gcc.
    cxx = env.setdefault("CXX_x86_64_unknown_linux_musl", MUSL + "-g++")
    cc = env.setdefault("CC_x86_64_unknown_linux_musl", MUSL + "-gcc")
    if cxx == MUSL + "-g++" and not shutil.which(cxx):
        tools = subprocess.check_output(
            ["bash", ROOT / "release/docker/musl.sh", TARGET / "musl-cross"], text=True).strip()
        env["PATH"] = tools + os.pathsep + env["PATH"]
    env.setdefault("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER", cc)
    archive = Path(subprocess.check_output([cxx, "-print-file-name=libstdc++.a"], env=env, text=True).strip())
    if not archive.is_file():
        raise SystemExit("Missing musl libstdc++.a")
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS"] = "-Lnative=" + str(archive.parent)


def compile_native(kind, stage, component=None):
    stage.mkdir(parents=True, exist_ok=True)
    local = kind == "local"
    musl = kind == "musl"
    target = None if local else MUSL if musl else macos.target()
    env = os.environ.copy()
    if WINDOWS and not local:
        target = "x86_64-pc-windows-msvc"
        env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"] = "-C target-feature=+crt-static"

    def cargo(*args, cwd=ROOT, static_node=False):
        triple = target
        flags = env
        command = "build"
        if static_node and LINUX_X64 and kind == "native":
            # Keep dlopen available to the separate native OpenCL workers.
            triple = "x86_64-unknown-linux-gnu"
            flags = dict(env, CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-feature=+crt-static")
            # Before glibc 2.34, libstdc++'s weak references alone cannot pull
            # LevelDB's condition variables into the static executable.
            command = "rustc"
            args = (*args, "--", "-l", "static:+whole-archive=pthread")
        options = ["--target", triple] if triple else []
        compile_command(["cargo", command, "--locked", "--release", *options, *args], cwd, flags)
        return (TARGET / triple if triple else TARGET) / "release"

    def install(binaries, name, suffix=""):
        dest = stage / (name + suffix + EXE)
        shutil.copy2(binaries / (name + EXE), dest)

    def node(storage, suffix=""):
        binaries = cargo("-p", "fullnode", "--bin", "fullnode", "--no-default-features", "--features",
                         f"tokio-host,{storage},http-api,mining", static_node=True)
        install(binaries, "fullnode", suffix)

    if musl:
        # Build the Rust-only variant before adding the C++ linker and library path.
        node("redb", "_redb")
        musl_toolchain(env)
    if component in (None, "fullnode"):
        if local:
            install(cargo("-p", "fullnode", "--bin", "fullnode"), "fullnode")
        else:
            node("leveldb,redb" if WINDOWS or sys.platform == "darwin" else "leveldb")
    if component in (None, "hascan"):
        from repos import host_workspace
        with host_workspace(HASCAN / "adapters/fullnode", "native") as host:
            binaries = cargo("--bin", "hascan", "--no-default-features", "--features",
                             "leveldb,redb", cwd=host, static_node=True)
        install(binaries, "hascan")
    if component in (None, "worker", "poworker", "diaworker"):
        workers = ("poworker", "diaworker") if component in (None, "worker") else (component,)
        args = ["-p", "worker"]
        for exe in workers:
            args.extend(["--bin", exe])
        for gpu in (False, True):
            if gpu and (musl or os.getenv("OPENCL") == "0"):
                continue
            binaries = cargo(*args, "--features", "cx16rs,opencl" if gpu else "cx16rs")
            for name in workers:
                install(binaries, name, "_opencl" if gpu else "")
    if component in (None, "fitshc"):
        binaries = cargo("-p", "fitshc", "--bin", "fitshc", cwd=FITSHC)
        install(binaries, "fitshc")


def config_file(program, directory):
    dest = directory / (CONFIGS[program] + ".config.ini")
    reference = directory / (dest.name + ".example")
    source = HASCAN if program == "hascan" else ROOT / "doc"
    # Only refresh the reference. Local configurations may contain credentials.
    if not dest.exists():
        minimal = source / "config" if program == "hascan" else source
        shutil.copyfile(minimal / dest.name, dest)
    shutil.copyfile(source / reference.name, reference)
    return [dest, reference]


def local(item):
    out = DIST / "local"
    out.mkdir(parents=True, exist_ok=True)
    os.environ["CARGO_TARGET_DIR"] = str(TARGET)
    os.environ.setdefault("CARGO_INCREMENTAL", "1")
    if item not in ("desktop", "sdk"):
        component = None if item in ("all", "native") else item
        compile_native("local", out, component)
        for name in CONFIGS:
            if component in (None, name) or (component == "worker" and name.endswith("worker")):
                config_file(name, out)
    if item in ("all", "sdk"):
        subprocess.run(["bash", "pack.sh", "--local", (out / "sdk").as_posix()], cwd=SDK, check=True,
                       env=dict(os.environ, SDK_WASM_OPT=os.getenv("SDK_WASM_OPT", "0")))
    if item in ("all", "desktop"):
        import desktop
        desktop.local(out)
    print(out)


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
    compile_command(["bash", "pack.sh", "--release"], SDK, os.environ)
    sdk_manifest(SDK / "dist")


def package(kind, stage):
    label = platform_name(kind)
    # A cross build must not require Rosetta. The runtime job executes the archive.
    mac_target = macos.target()
    cross = mac_target and kind == "native" and platform.machine() != macos.ARCHES[label]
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
        names = programs(label, opencl=os.getenv("OPENCL") != "0")
        files = [stage / (name + EXE) for name in names]
        for name, path in zip(names, files):
            if mac_target:
                macos.check_binary(path, label)
            if not cross:
                verify_program(path, name, version(), label)
    # Keep host usernames, local file dates and the build directory out of releases.
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        archive = Path(tmp) / dest.name
        if kind != "sdk":
            # Only ship repository templates, never a local node's credentials.
            for name in CONFIGS:
                files.extend(config_file(name, Path(tmp)))
            if not cross:
                for name in names:
                    program = name.removesuffix("_redb").removesuffix("_opencl")
                    if program in CONFIGS:
                        for suffix in (".config.ini", ".config.ini.example"):
                            subprocess.run([stage / (name + EXE), "--check-config", "--config",
                                            Path(tmp) / (CONFIGS[program] + suffix)], cwd=tmp, check=True)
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


def pack(item):
    if macos.target():
        os.environ["MACOSX_DEPLOYMENT_TARGET"] = macos.MINIMUM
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
        BUILD_COMMANDS.clear()
        if LINUX_X64 and os.getenv("HACASH_DOCKER") == "1":
            subprocess.run(["bash", ROOT / "release/docker/run.sh", "pack", kind], check=True)
            # Each container packages a single target. Rebuild the joint manifest for all.
            _, filename = (DIST / "SHA256SUMS").read_text("ascii").strip().split("  ")
            archives.append(DIST / filename)
            continue
        if kind == "desktop":
            import desktop
            archives.append(desktop.pack())
            continue
        stage = SDK / "dist" if kind == "sdk" else DIST / "build" / platform_name(kind)
        if kind == "sdk":
            compile_sdk()
        else:
            compile_native(kind, stage)
        archives.append(package(kind, stage))
    checksums(archives, DIST / "SHA256SUMS")
    if os.getenv("HACASH_PACKAGE") and os.getenv("HACASH_DOCKER") != "1":
        import candidate
        candidate.record(os.environ["HACASH_PACKAGE"], archives[0], BUILD_COMMANDS)
