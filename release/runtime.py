"""Check an extracted native release without a source checkout or build environment."""
from pathlib import Path
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request


def check_links(path):
    if sys.platform == "win32":
        imports = subprocess.check_output(["llvm-readobj", "--coff-imports", path], text=True)
        if re.search(r"Name: (?:OpenCL|MSVCP\d|VCRUNTIME|libgcc|libstdc\+\+)", imports, re.I):
            raise SystemExit(f"Unexpected DLL dependency for {path}: {imports}")
    elif sys.platform == "darwin":
        for line in subprocess.check_output(["otool", "-L", path], text=True).splitlines()[1:]:
            lib = line.strip().split(" (")[0]
            if not lib.startswith(("/usr/lib/", "/System/Library/")) or "OpenCL.framework" in lib:
                raise SystemExit(f"Unexpected dependency for {path}: {lib}")


PROGRAMS = ("fullnode", "hascan", "poworker", "diaworker", "fitshc")


def programs(label, opencl=True):
    if label == "linux-musl-x64":
        return (*PROGRAMS, "fullnode_redb")
    return (*PROGRAMS, "poworker_opencl", "diaworker_opencl") if opencl else PROGRAMS


def default_backend(label, name):
    if name == "hascan":
        return "leveldb"
    return "redb" if name == "fullnode_redb" or label.startswith("macos-") else "leveldb"


def dual_backend(label, name):
    return name == "hascan" or label.startswith(("windows-", "macos-"))


def verify_program(path, name, version, label):
    if name == "fitshc":
        subprocess.run([path, "--help"], check=True, timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    banner = subprocess.check_output([path, "--version"], text=True, timeout=20).strip()
    print(banner)
    program = name.removesuffix("_opencl").removesuffix("_redb")
    if not banner.startswith(f"{program} v{version} "):
        raise SystemExit(f"Unexpected version: {path}")
    if program in ("fullnode", "hascan"):
        backend = default_backend(label, name)
        available = "leveldb,redb" if dual_backend(label, name) else backend
        if not {f"backend={backend}", f"available={available}"}.issubset(banner.split()):
            raise SystemExit(f"Incorrect database build for {label}: {banner}")
    if "worker" in name and f"opencl={str(name.endswith('_opencl')).lower()}" not in banner:
        raise SystemExit(f"Incorrect OpenCL variant: {path}")


def run(label, version):
    exe = ".exe" if os.name == "nt" else ""
    for prefix in ("hacash", "hascan", "poworker", "diaworker"):
        for suffix in (".config.ini", ".config.ini.example"):
            if not Path(prefix + suffix).read_bytes():
                raise SystemExit(f"Empty configuration: {prefix}{suffix}")
    for name in programs(label):
        path = Path.cwd() / (name + exe)
        check_links(path)
        if sys.platform == "darwin":
            import macos
            macos.check_binary(path, label)
        verify_program(path, name, version, label)
        worker = name.removesuffix("_opencl")
        if worker in ("poworker", "diaworker"):
            for suffix in (".config.ini", ".config.ini.example"):
                subprocess.run([path, "--check-config", "--config", worker + suffix], check=True, timeout=20)
        if name in ("fullnode", "fullnode_redb", "hascan"):
            verify_node(path, label)
    if label == "linux-x64":
        # The clean Linux image has no OpenCL ICD. Only GPU mode should require one.
        Path("gpu.ini").write_text("[gpu]\nenable = true\n")
        for name in ("poworker_opencl", "diaworker_opencl"):
            result = subprocess.run([Path.cwd() / name, "--config", "gpu.ini"], timeout=20,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if result.returncode == 0 or "OpenCL unavailable" not in result.stdout:
                raise SystemExit(f"Missing OpenCL diagnostic: {result.stdout}")


def verify_node(node, label):
    root = Path(node.stem + "_data")
    check = subprocess.check_output([node, "--check-config", "--data-dir", root], text=True, timeout=20)
    backend = default_backend(label, node.stem)
    if f"Storage: {backend}" not in check:
        raise SystemExit(check)
    effective = subprocess.check_output([node, "--print-config", "--data-dir", root], text=True, timeout=20)
    if "sync = false" not in effective.split("[runtime]")[0].splitlines():
        raise SystemExit("Expected asynchronous database writes")
    # Only talk to loopback. Leave the packaged defaults untouched on disk.
    # Templates may omit keys, so insert sanitized values when a line is absent.
    config = Path("hascan.config.ini" if node.stem == "hascan" else "hacash.config.ini").read_text()
    config = re.sub(r"(?m)^boot_nodes = .*", 'boot_nodes = ""', config)
    if "\nlisten_ip" not in config:
        config = config.replace("[p2p]\n", "[p2p]\nlisten_ip = 127.0.0.1\n", 1)
    config = config.replace("listen_ip = 0.0.0.0", "listen_ip = 127.0.0.1")
    if "\ndisable_discovery" not in config:
        config = config.replace("[p2p]\n", "[p2p]\ndisable_discovery = true\n", 1)
    config = config.replace("disable_discovery = false", "disable_discovery = true")
    start_node(node, config, backend, root)
    other = "leveldb" if backend == "redb" else "redb"
    explicit = config.replace("backend = auto", f"backend = {other}")
    if "\nbackend" not in explicit:
        explicit = config.replace("[database]\n", f"[database]\nbackend = {other}\n", 1)
    if dual_backend(label, node.stem):
        # Create the non-default format explicitly, then reopen it using auto.
        alternate = Path(node.stem + "_alternate")
        start_node(node, explicit, other, alternate)
        start_node(node, config, other, alternate)
    else:
        Path("unsupported.ini").write_text(explicit)
        result = subprocess.run([node, "--check-config", "--config", "unsupported.ini"],
                                text=True, capture_output=True, timeout=20)
        if result.returncode == 0 or f"backend {other} is unavailable" not in result.stderr:
            raise SystemExit(f"Expected rejection of {other}: {result.stderr}")


def start_node(node, config, backend, root):
    hascan = node.stem == "hascan"
    p2p, http = (3338, 8082) if hascan else (3337, 8081)
    if hascan:
        config = config.replace("./hacash_scan_data", f"./{root}/scan")
    Path("runtime.ini").write_text(config)
    with subprocess.Popen([node, "--config", "runtime.ini", "--data-dir", root]) as proc:
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    raise SystemExit(f"Node exited with {proc.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", p2p), timeout=1):
                        pass
                    with urllib.request.urlopen(f"http://127.0.0.1:{http}/latest", timeout=2) as reply:
                        status = json.load(reply)
                    if hascan:
                        with urllib.request.urlopen("http://127.0.0.1:18082/v1/status", timeout=2) as reply:
                            if not json.load(reply).get("ok"):
                                raise SystemExit("Hascan index API is unavailable")
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                raise SystemExit("P2P or API did not start")
            if status.get("ret") != 0 or "height" not in status:
                raise SystemExit(f"Unexpected /latest: {status}")
            filename = "CURRENT" if backend == "leveldb" else "data.redb"
            if not (root / "block" / filename).is_file():
                raise SystemExit(f"Missing {backend} archive in {root}")
            print(backend, "P2P and API ready", status)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        # A static LevelDB link can also fail when its C++ objects are destroyed.
        if os.name == "posix" and proc.returncode != 0:
            raise SystemExit(f"Node shutdown failed with {proc.returncode}")


def desktop(app):
    subprocess.run([app, "--check-node"], timeout=90, check=True)
    for flags in ([], ["--offline"]):
        result = subprocess.run([app, "--check-ui", *flags], timeout=60)
        if result.returncode != 42:
            raise SystemExit(f"Desktop did not render {flags}: {result.returncode}")


if __name__ == "__main__":
    if sys.argv[1] == "desktop":
        desktop(sys.argv[2])
    else:
        run(sys.argv[1], sys.argv[2])
