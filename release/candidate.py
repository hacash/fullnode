"""Collect metadata inside the actual build environment and seal verified archives."""
import hashlib
import json
import os
import platform
import tomllib
from pathlib import Path
import re
import shutil
import subprocess
import sys

import build
import desktop
import macos
import repos

# Each entry defines both the Actions matrix and the expected release inventory.
LINUX = "ubuntu-latest"
WINDOWS = "windows-2022"
MAC = "macos-26"
TARGETS = {
    "linux-x64": (LINUX, "native", ""),
    "linux-musl-x64": (LINUX, "musl", ""),
    "windows-x64": (WINDOWS, "native", ""),
    "macos-x64": (MAC, "native", "x86_64-apple-darwin"),
    "macos-arm64": (MAC, "native", "aarch64-apple-darwin"),
    "sdk": (LINUX, "sdk", ""),
    "desktop-linux-x64": (LINUX, "desktop", ""),
    "desktop-windows-x64": (WINDOWS, "desktop", ""),
    "desktop-macos-x64": (MAC, "desktop", "x86_64-apple-darwin"),
    "desktop-macos-arm64": (MAC, "desktop", "aarch64-apple-darwin"),
}
MANIFEST = "release-manifest.json"


def matrix(group="all"):
    return {"include": [dict(label=label, runner=runner, target=kind, triple=triple)
                        for label, (runner, kind, triple) in TARGETS.items()
                        if group == "all" or group == ("native" if kind == "musl" else kind)]}


def filename(label, version=None):
    version = version or build.version()
    if label.startswith("desktop-"):
        platform = label.removeprefix("desktop-")
        return f"desktop-v{version}-{platform}.{desktop.FORMATS[platform]}"
    return build.archive_name(label, version)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def identity(run_id, commit=None):
    # Promotion runs the trusted main tools. Read only data from the candidate's commit.
    def read(path):
        if not commit:
            return path.read_bytes()
        return subprocess.check_output(["git", "show", f"{commit}:{path.relative_to(build.ROOT).as_posix()}"],
                                       cwd=build.ROOT)

    version = tomllib.loads(read(repos.MANIFEST).decode("utf8"))["workspace"]["package"]["version"]
    if not re.fullmatch(repos.VERSION, version):
        raise SystemExit("Expected a stable x.y.z version")
    lock = read(repos.LOCK)
    return dict(schema=2, version=version, repository=os.environ["GITHUB_REPOSITORY"],
                commit=commit or os.environ["GITHUB_SHA"], run_id=int(run_id), dependencies=repos.parse_pins(lock),
                cargo_lock_sha256=repos.lock_hash(read(repos.CARGO_LOCK)), dependency_lock_sha256=repos.lock_hash(lock))


def constant(source, name):
    text = (build.ROOT.parent / source).read_text("utf8")
    match = re.search(rf"\bconst {name}: u\d+\s*=\s*(\d+);", text)
    if not match:
        raise SystemExit(f"Missing {name} in {source}")
    return int(match[1])


def formats():
    return {
        "redb": repos.REDB,
        "protocol_crate": build.version(build.ROOT.parent / "protocol"),
        "chain_id": constant("mainnet/params/src/lib.rs", "MAINNET_CHAIN_ID"),
        "block": constant("protocol/base/src/types/header.rs", "BLOCK_VERSION"),
        "state_db": constant("fullnode/mainnet/src/lib.rs", "STATE_DB_VERSION"),
        "receipt_db": constant("kit/db/src/persistent/mod.rs", "RECEIPT_DB_VERSION"),
        "receipt_encoding": constant("kit/engine/src/receipts.rs", "FORMAT_VERSION"),
    }


def output(*args):
    return subprocess.check_output(args, text=True).strip().splitlines()[0]


def tools(kind):
    result = {"rustc": output("rustc", "-V"), "cargo": output("cargo", "-V")}
    if sys.platform == "win32":
        vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
        vs = output(vswhere, "-latest", "-products", "*", "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath")
        result["msvc"] = (Path(vs) / "VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt").read_text().strip()
    else:
        result["cc"] = output("cc", "--version")
    if macos.target():
        result["xcode"] = output("xcodebuild", "-version")
    if kind == "musl":
        result["musl_cxx"] = output(build.MUSL + "-g++", "--version")
    if kind in ("sdk", "desktop"):
        result["node"] = output("node", "--version")
        result["npm"] = output("npm.cmd" if build.WINDOWS else "npm", "--version")
    if kind == "sdk":
        for tool in ("wasm-bindgen", "wasm-opt", "esbuild"):
            result[tool] = output(tool, "--version")
    return result


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf8", newline="\n")


def bridge_hashes(directory):
    return {name: sha(directory / name) for name in ("hacashsdk.js", "hacashsdk_bg.wasm")}


def record(label, path, commands):
    runner, kind, triple = TARGETS[label]
    if path.name != filename(label):
        raise SystemExit(f"Unexpected archive for {label}: {path.name}")
    info = dict(label=label, filename=path.name, bytes=path.stat().st_size, sha256=sha(path),
                build_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), runner=runner,
                tools=tools(kind), commands=commands, locks=repos.lock_hashes())
    if kind == "sdk":
        shutil.copytree(build.SDK / "tests", build.DIST / "sdk-tests", dirs_exist_ok=True)
        info["bridge"] = bridge_hashes(build.DIST / "bridge")
    if kind == "desktop":
        info["bridge"] = bridge_hashes(build.ROOT / "target/sdk-input/bridge")
    if runner == LINUX:
        info["docker_image"] = os.environ["HACASH_BUILD_IMAGE"]
    if kind in ("native", "musl"):
        info["fitshc_version"] = build.version(build.FITSHC)
        info["programs"] = list(build.programs(label))
    if triple:
        info.update(target=triple, macos_minimum=macos.MINIMUM)
    elif kind == "sdk":
        sdk = json.loads((build.SDK / "dist/js/manifest.json").read_text("utf8"))
        info["sdk"] = {k: sdk[k] for k in ("version", "host_version", "transport_version", "vm_view")}
    elif runner == WINDOWS:
        info["runtime"] = "Windows x64 + WebView2" if kind == "desktop" else "Windows x64, static CRT"
    else:
        info["runtime"] = {"native": "static node, glibc 2.31 tools", "musl": "static musl",
                           "desktop": "Ubuntu 22.04, WebKitGTK 4.1"}[kind]
    write_json(build.DIST / "build-info.json", dict(source=identity(os.environ["GITHUB_RUN_ID"]),
                                                  formats=formats(), package=info))


def check_file(directory, label, info, version=None):
    path = directory / filename(label, version)
    if (info["label"] != label or info["filename"] != path.name or not path.is_file()
            or info["bytes"] != path.stat().st_size or info["bytes"] <= 0 or info["sha256"] != sha(path)):
        raise SystemExit(f"Candidate mismatch for {label}")
    if TARGETS[label][0] == LINUX and not re.fullmatch(
            r"(?:[^\s@]+@)?sha256:[0-9a-f]{64}", info.get("docker_image", "")):
        raise SystemExit(f"Missing Docker digest for {label}")
    return path


def checks(label):
    if label == "sdk":
        return ["compatibility", "packaged", "node-web", "vm-view"]
    if label.startswith("desktop-"):
        result = ["install", "embedded-redb", "online-ui", "offline-ui"]
        if label == "desktop-linux-x64":
            result.append("host-webkit")
        return result
    return ["programs", "linkage", "storage", "p2p", "node-api", "hascan-api"]


def accept(label):
    folder = Path("package")
    data = json.loads((folder / "build-info.json").read_bytes())
    info = data["package"]
    if data["source"] != identity(os.environ["GITHUB_RUN_ID"]):
        raise SystemExit("Runtime source mismatch")
    check_file(folder, label, info)
    if os.environ.get("PASSED_LABEL") != label:
        raise SystemExit("Runtime checks did not complete")
    proof = dict(label=label, sha256=info["sha256"], build_attempt=info["build_attempt"],
                 attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), checks=checks(label),
                 build_info_sha256=sha(folder / "build-info.json"),
                 runner=platform.platform(), arch=platform.machine(),
                 image=os.getenv("TEST_IMAGE") or os.getenv("ImageVersion", "self-hosted"))
    write_json(Path("acceptance.json"), proof)


def latest(directory, prefix, label):
    names = directory.glob(f"{prefix}-{label}-*")
    matches = [(int(p.name.rsplit("-", 1)[1]), p) for p in names
               if re.fullmatch(f"{prefix}-{label}-[0-9]+", p.name)]
    if not matches:
        raise SystemExit(f"Missing {prefix} for {label}. Retry its build or runtime job.")
    return max(matches)


def assemble(packages, assets):
    source = identity(os.environ["GITHUB_RUN_ID"])
    manifest = dict(source, attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), packages={})
    assets.mkdir()
    for label in TARGETS:
        build_attempt, folder = latest(packages, "package", label)
        accepted_attempt, passed = latest(packages, "passed", label)
        proof = json.loads((passed / "acceptance.json").read_bytes())
        metadata = folder / "build-info.json"
        data = json.loads(metadata.read_bytes())
        if (proof["build_info_sha256"] != sha(metadata) or proof["attempt"] != accepted_attempt
                or data["package"]["build_attempt"] != build_attempt):
            raise SystemExit(f"Runtime checked a different build for {label}")
        if data["source"] != source or data["formats"] != manifest.setdefault("formats", data["formats"]):
            raise SystemExit(f"Source or protocol mismatch for {label}")
        info = data["package"]
        path = check_file(folder, label, info)
        if (folder / "SHA256SUMS").read_text("ascii") != f"{info['sha256']}  {path.name}\n":
            raise SystemExit(f"Invalid checksum list for {label}")
        manifest["packages"][label] = dict(info, acceptance=proof)
        shutil.copyfile(path, assets / path.name)
    write_json(assets / MANIFEST, manifest)
    build.checksums(list(assets.iterdir()), assets / "SHA256SUMS")
    verify(assets, source, manifest["attempt"])


def verify(assets, source, attempt):
    manifest = json.loads((assets / MANIFEST).read_bytes())
    expected = dict(source, attempt=int(attempt))
    if any(manifest.get(key) != value for key, value in expected.items()):
        raise SystemExit("Candidate commit, run, attempt, version or dependency lock mismatch")
    packages = manifest["packages"]
    if set(packages) != set(TARGETS) or not manifest.get("formats"):
        raise SystemExit("Incomplete candidate")
    locks = {"fullnode/Cargo.lock": source["cargo_lock_sha256"]}
    paths = []
    for label, info in packages.items():
        proof = info["acceptance"]
        if (not 1 <= info["build_attempt"] <= proof["attempt"] <= int(attempt)
                or proof["build_attempt"] != info["build_attempt"] or proof["label"] != label
                or proof["sha256"] != info["sha256"] or proof["checks"] != checks(label)
                or not proof["runner"] or not proof["arch"] or not info["commands"] or not info["tools"]):
            raise SystemExit(f"Invalid acceptance or provenance for {label}")
        if label.startswith("desktop-") and info["bridge"] != packages["sdk"]["bridge"]:
            raise SystemExit(f"Different embedded SDK in {label}")
        for name, digest in info["locks"].items():
            if locks.setdefault(name, digest) != digest:
                raise SystemExit(f"Different lockfile for {label}: {name}")
        paths.append(check_file(assets, label, info, source["version"]))
    if set(locks) != set(repos.LOCKFILES):
        raise SystemExit("Incomplete dependency lock inventory")
    paths.append(assets / MANIFEST)
    sums = assets / "SHA256SUMS"
    if set(assets.iterdir()) != {*paths, sums}:
        raise SystemExit("Unexpected candidate files")
    if sums.read_text("ascii") != "".join(f"{sha(p)}  {p.name}\n" for p in sorted(paths)):
        raise SystemExit("Candidate SHA256SUMS mismatch")
    print(f"Verified {len(TARGETS)} packages for v{source['version']} at {source['commit']}")
    return [*paths, sums]


if __name__ == "__main__":
    if sys.argv[1] == "matrix":
        repos.pins()
        print(json.dumps(matrix(*sys.argv[2:])))
    elif sys.argv[1] == "assemble":
        assemble(Path("packages"), Path("assets"))
    elif sys.argv[1] == "accept":
        accept(sys.argv[2])
    else:
        raise SystemExit("Expected matrix, accept or assemble")
