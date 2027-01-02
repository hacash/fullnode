"""Bind the sibling workspaces to the release commit, independently of their branches."""
import hashlib
import os
from contextlib import contextmanager
import shutil
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from build import HASCAN, ROOT, version

REPOS = ("base", "protocol", "kit", "hvm", "mainnet", "fitshc", "sdk", "explorer", "hascan", "desktop")
LOCK = ROOT / "release" / "dependencies.toml"
MANIFEST = ROOT / "Cargo.toml"
CARGO_LOCK = ROOT / "Cargo.lock"
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def git(*args, cwd=ROOT):
    return subprocess.check_output(["git", *args], cwd=cwd, encoding="utf8").strip()


def pins():
    if not LOCK.exists():
        raise SystemExit("Missing release/dependencies.toml. Run release.sh prepare and commit it.")
    return parse_pins(LOCK.read_bytes())


def parse_pins(raw):
    data = tomllib.loads(raw.decode("utf8"))
    if set(data) != set(REPOS) or not all(
        isinstance(sha, str) and re.fullmatch("[0-9a-f]{40}", sha) for sha in data.values()
    ):
        raise SystemExit("Invalid dependency lock. Run release.sh prepare.")
    return data


def local_heads():
    heads = {}
    issues = []
    for name in REPOS:
        repo = ROOT.parent / name
        if not (repo / ".git").exists():
            issues.append(f"{name}: missing sibling Git checkout")
        elif git("status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none", cwd=repo):
            issues.append(f"{name}: uncommitted changes")
        else:
            heads[name] = git("rev-parse", "HEAD", cwd=repo)
    if issues:
        raise SystemExit("Cannot lock dependencies:\n  " + "\n  ".join(issues))
    return heads


def check():
    locked = pins()
    changed = [name for name, sha in local_heads().items() if locked[name] != sha]
    if changed:
        raise SystemExit("Dependency HEAD differs from lock: " + ", ".join(changed))


def fetch_commit(directory, name, sha):
    print(f"Fetching hacash/{name} at {sha}", flush=True)
    git("init", "-q", cwd=directory)
    auth = []
    if os.getenv("GH_TOKEN"):
        auth = ["-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"]
    git(*auth, "fetch", "-q", "--no-tags", "--depth=1",
        f"https://github.com/hacash/{name}.git", sha, cwd=directory)
    if git("rev-parse", "FETCH_HEAD^{commit}", cwd=directory) != sha:
        raise SystemExit(f"{name}: fetched commit differs from lock")


def verify_remote(heads):
    # A SHA may be fetchable even after a force push removed it from every branch.
    issues = []
    for name, sha in heads.items():
        url = f"https://github.com/hacash/{name}.git"
        print(f"Checking hacash/{name} at {sha}", flush=True)
        try:
            refs = git("ls-remote", "--heads", url)
            if any(line.split()[0] == sha for line in refs.splitlines()):
                continue
            # A checkout behind a published branch is also reproducible.
            with tempfile.TemporaryDirectory() as tmp:
                git("init", "-q", cwd=tmp)
                git("fetch", "-q", "--no-tags", "--filter=blob:none", url,
                    "+refs/heads/*:refs/remotes/origin/*", cwd=tmp)
                if sha not in git("rev-list", "--remotes", cwd=tmp).splitlines():
                    issues.append(f"{name}: unpushed HEAD {sha} (not on any GitHub branch)")
        except subprocess.CalledProcessError:
            issues.append(f"{name}: could not verify GitHub branches")
    if issues:
        raise SystemExit("Cannot verify dependencies:\n  " + "\n  ".join(issues))


def dependencies(target):
    if target in ("native", "musl"):
        return tuple(name for name in REPOS if name not in ("sdk", "explorer", "desktop"))
    if target == "sdk":
        return tuple(name for name in REPOS if name not in ("hascan", "desktop"))
    return REPOS


def fetch(target):
    # A clean Actions workspace contains only fullnode before this step.
    locked = pins()
    if os.getenv("GITHUB_REF_TYPE") == "tag":
        if not re.fullmatch(VERSION, version()) or os.environ["GITHUB_REF_NAME"] != "v" + version():
            raise SystemExit("Git tag does not match a stable version in Cargo.toml")
    for name in dependencies(target):
        repo = ROOT.parent / name
        repo.mkdir()  # Never reset an existing checkout.
        sha = locked[name]
        fetch_commit(repo, name, sha)
        git("-c", "core.autocrlf=false", "checkout", "-q", "--detach", sha, cwd=repo)


def set_version(content, ver):
    head, sep, rest = content.partition("[workspace.package]")
    if not sep:
        raise SystemExit("Missing [workspace.package] in Cargo.toml")
    rest, count = re.subn(r'(?m)^version = "[^"]+"', f'version = "{ver}"', rest, count=1)
    if count != 1:
        raise SystemExit("Expected workspace version entry")
    return head + sep + rest


def release_changes():
    files = ("Cargo.toml", "Cargo.lock", "release/dependencies.toml")
    status = git("status", "--porcelain", "--untracked-files=all")
    if not status:
        return []
    for line in status.splitlines():
        change, path = line.split(maxsplit=1)
        if change not in ("M", "A", "??") or path not in files:
            raise SystemExit("Commit unrelated fullnode changes before preparing or pushing a preview.")
    before = git("show", "HEAD:Cargo.toml")
    current = MANIFEST.read_text(encoding="utf8").strip()
    if set_version(before, version()) != current:
        raise SystemExit("Cargo.toml has unrelated changes")
    old = tomllib.loads(before)["workspace"]["package"]["version"]
    allowed = {f'-version = "{old}"', f'+version = "{version()}"'}
    for line in git("diff", "HEAD", "-U0", "--", "Cargo.lock").splitlines():
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---")) and line not in allowed:
            raise SystemExit("Commit dependency changes to Cargo.lock before releasing")
    return files


def copy_sources(parent, names, *, regenerate_assets=False):
    # Copy sources only. npm ci and the resource generators replace entire directories.
    for name in (*names, "fullnode"):
        src = ROOT if name == "fullnode" else ROOT.parent / name
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=src)
        for rel in paths.decode("utf8").split("\0"):
            if not rel or not (src / rel).is_file():
                continue
            if regenerate_assets and name == "explorer" and rel.startswith(("assets/generated/", "assets/static/jscss/")):
                continue  # Regenerate the browser assets, including after a page is removed.
            dest = parent / name / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / rel, dest)


def version_lock(lock, ver, *workspaces):
    # Only change versions inherited from the release workspaces. Keep
    # registry packages, other path crates and dependency resolution locked.
    names = set()
    for repo in workspaces:
        members = tomllib.loads((repo / "Cargo.toml").read_text("utf8"))["workspace"]["members"]
        for member in [".", *members]:
            pkg = tomllib.loads((repo / member / "Cargo.toml").read_text("utf8"))["package"]
            if pkg["version"] == {"workspace": True}:
                names.add(pkg["name"])
    parts = lock.read_text("utf8").split("[[package]]")
    for i, part in enumerate(parts):
        match = re.match(r'\s*name = "([^"]+)"\nversion = "([^"]+)"', part)
        if match and match[1] in names and '\nsource = ' not in part:
            parts[i] = part[:match.start(2)] + ver + part[match.end(2):]
    lock.write_text("[[package]]".join(parts), encoding="utf8")


@contextmanager
def host_workspace(host, target):
    ver = version()
    lock = tomllib.loads((host / "Cargo.lock").read_text("utf8"))
    if any(p["name"] == "fullnode" and p["version"] == ver for p in lock["package"]):
        yield host
        return
    # Update inherited fullnode versions only in a disposable copy of the consumer.
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp).resolve()
        copy_sources(parent, dependencies(target))
        host = parent / host.relative_to(ROOT.parent)
        version_lock(host / "Cargo.lock", ver, parent / "fullnode")
        yield host


REDB = "5.0.1"
REDB_LOCKS = (
    "fullnode/Cargo.lock", "kit/Cargo.lock", "desktop/Cargo.lock", "hascan/adapters/fullnode/Cargo.lock",
)
LOCKFILES = (
    *REDB_LOCKS,
    "mainnet/Cargo.lock", "fitshc/Cargo.lock", "sdk/Cargo.lock", "explorer/Cargo.lock",
    "desktop/ui/package-lock.json", "explorer/tools/assets/package-lock.json",
)
RESOURCES = (
    "hascan/config/hascan.config.ini", "hascan/hascan.config.ini.example", "desktop/app/icons/icon.png", "desktop/scripts/linux-package.sh",
    "explorer/tests/sdk-bridge.mjs", "explorer/assets/static/sdk/hacash_sdk.js",
    "explorer/assets/static/sdk/hacash_sdk.wasm", "explorer/assets/static/sdk/sdk-bridge.js",
    "sdk/pack.sh", "sdk/build.sh", "sdk/tests/packaged.mjs", "sdk/tests/compare-targets.mjs",
)


def lock_hash(raw):
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def lock_hashes():
    return {name: lock_hash((ROOT.parent / name).read_bytes())
            for name in LOCKFILES if (ROOT.parent / name).is_file()}


def check_inputs():
    from build import CONFIGS, check_sdk_version, SDK
    from candidate import formats

    templates = [f"fullnode/doc/{v}.config.ini" for k, v in CONFIGS.items() if k != "hascan"]
    files = [*LOCKFILES, *RESOURCES,
             *(f"{name}.example" for name in templates), *templates]
    errors = []
    for name in files:
        path = ROOT.parent / name
        if not path.is_file() or not path.stat().st_size:
            errors.append(f"Missing release input: {name}")
        elif name in REDB_LOCKS:
            packages = tomllib.loads(path.read_text("utf8"))["package"]
            if [p["version"] for p in packages if p["name"] == "redb"] != [REDB]:
                errors.append(f"{name} must resolve redb {REDB}")
    db = tomllib.loads((ROOT.parent / "kit/db/Cargo.toml").read_text("utf8"))
    if db["dependencies"]["redb"]["version"] != "=" + REDB:
        errors.append(f"kit/db must pin redb ={REDB}")
    app = (ROOT.parent / "desktop/app/src/main.rs").read_text("utf8")
    for flag in ("--check-node", "--check-ui"):
        if flag not in app:
            errors.append(f"Desktop is missing {flag}")
    if errors:
        raise SystemExit("\n".join(errors))
    if not re.fullmatch(VERSION, version()):
        raise SystemExit("Expected a stable x.y.z release version")
    check_sdk_version(SDK / "js")
    formats()


CHECK_FEATURES = "leveldb,worker/opencl,worker/cx16rs"


def check_rust():
    subprocess.run(["cargo", "check", "--workspace", "--locked", "--all-targets", "--features",
                    CHECK_FEATURES], cwd=ROOT, check=True)


def ci(*, workspace_tests=False):
    check_rust()
    tests = (["--workspace", "--features", CHECK_FEATURES] if workspace_tests
             else ["-p", "runtime-tokio", "--test", "adapter"])
    subprocess.run(["cargo", "test", "--locked", *tests], cwd=ROOT, check=True)


def preflight(update=False):
    check_inputs()
    check_cargo(update)


def check_cargo(update=False):
    import desktop

    for repo in (ROOT, ROOT.parent / "mainnet", ROOT.parent / "fitshc", ROOT.parent / "sdk", ROOT.parent / "explorer"):
        args = [] if update and repo == ROOT else ["--locked"]
        subprocess.run(["cargo", "tree", "--workspace", *args], cwd=repo,
                       stdout=subprocess.DEVNULL, check=True)
    with host_workspace(HASCAN / "adapters/fullnode", "native") as host:
        subprocess.run(["cargo", "tree", "--locked", "--features", "leveldb,redb"], cwd=host,
                       stdout=subprocess.DEVNULL, check=True)
    # Check the same versioned path dependencies that the CI build will use.
    with tempfile.TemporaryDirectory() as tmp:
        root = desktop.workspace(Path(tmp), version())
        subprocess.run(["cargo", "tree", "--locked", "-p", "hacash-desktop", "--features",
                        "custom-protocol"], cwd=root, stdout=subprocess.DEVNULL, check=True)


def prepare(ver, *, announce=True):
    if not re.fullmatch(VERSION, ver):
        raise SystemExit("Expected a version such as 1.5.1")
    heads = local_heads()
    release_changes()
    check_inputs()
    for name in (*LOCKFILES, *RESOURCES):
        repo, path = name.split("/", 1)
        git("ls-files", "--error-unmatch", path, cwd=ROOT.parent / repo)
    verify_remote(heads)
    original = {p: p.read_bytes() if p.exists() else None for p in (MANIFEST, CARGO_LOCK, LOCK)}
    try:
        if ver != version():
            MANIFEST.write_text(set_version(MANIFEST.read_text(encoding="utf8"), ver), encoding="utf8")
        check_cargo(update=True)
        LOCK.write_text("".join(f'{name} = "{sha}"\n' for name, sha in heads.items()),
                        encoding="ascii", newline="\n")
        check()
        files = release_changes()
    except BaseException:
        for path, content in original.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        raise
    if announce:
        print(f"Prepared v{ver}. Review Cargo.toml, Cargo.lock and {LOCK.relative_to(ROOT)} before preview --push.")
    return files


def tested_release(ver, head, *, retry, build_local):
    """Only copy version files back after the exact release sources pass locally."""
    heads = local_heads()
    release_changes()
    original = {p: p.read_bytes() for p in (MANIFEST, CARGO_LOCK, LOCK)}
    action = "Checking and building" if build_local else "Checking"
    print(f"{action} v{ver} locally before commit and push", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp).resolve()
        for name, sha in {**heads, "fullnode": head}.items():
            src = ROOT if name == "fullnode" else ROOT.parent / name
            git("clone", "-q", "--shared", "--no-checkout", str(src), str(parent / name))
            git("-c", "core.autocrlf=false", "checkout", "-q", "--detach", sha, cwd=parent / name)
        root = parent / "fullnode"
        for path, data in original.items():
            (root / path.relative_to(ROOT)).write_bytes(data)
        env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target"))
        env.setdefault("CMAKE_POLICY_VERSION_MINIMUM", "3.5")
        command = [sys.executable, "-B", "release/local_check.py", ver]
        if build_local:
            command.append("--build")
            for directory in ("sdk", "desktop/ui"):
                tool = ROOT.parent / directory / "node_modules/.bin/esbuild"
                if tool.is_file():
                    env.setdefault("SDK_MINIFIER", str(tool))
                    break
        if retry:
            command.append("--retry")
        if subprocess.run(command, cwd=root, env=env).returncode:
            raise SystemExit("Local release checks failed. No commit or push was made.")
        verify_remote(heads)
        if local_heads() != heads:
            raise SystemExit("Dependency commits changed during local tests")
        if (git("branch", "--show-current") != "main" or git("rev-parse", "HEAD") != head
                or any(path.read_bytes() != data for path, data in original.items())):
            raise SystemExit("Fullnode changed during local tests")
        release_changes()
        if not retry:
            for path in original:
                shutil.copyfile(root / path.relative_to(ROOT), path)
        check()
        return release_changes()


def release(ver, *, build_local=False):
    """Push the release marker to start the candidate build on main."""
    if not re.fullmatch(VERSION, ver):
        raise SystemExit("Expected a stable version such as 1.5.1")
    if git("branch", "--show-current") != "main":
        raise SystemExit("Release requires main")
    remote = git("ls-remote", "origin", "refs/heads/main", f"refs/tags/v{ver}")
    refs = {ref: sha for sha, ref in (line.split() for line in remote.splitlines())}
    if f"refs/tags/v{ver}" in refs:
        raise SystemExit(f"Tag v{ver} already exists")
    message = f"Release candidate v{ver}"
    head = git("rev-parse", "HEAD")
    marked = git("log", "-1", "--format=%B") == message
    # Recover a failed push without creating another candidate commit.
    base = git("rev-parse", "HEAD^") if marked else head
    if refs.get("refs/heads/main") not in (head, base):
        raise SystemExit("Sync main first. Release only pushes the generated release commit.")
    if marked:
        if version() != ver or git("status", "--porcelain"):
            raise SystemExit("Review the existing candidate commit first")
        check()
        if refs["refs/heads/main"] == head:
            print("Candidate already pushed. Check Actions for the build and draft upload.")
            return
    files = tested_release(ver, head, retry=marked, build_local=build_local)
    if not marked:
        subprocess.run(["git", "commit", "--allow-empty", "--only", "-m", message, "--", *files],
                       cwd=ROOT, check=True)
    if git("log", "-1", "--format=%B") != message or version() != ver:
        raise SystemExit("Release marker or version changed during commit. Review HEAD before pushing.")
    check()
    push_main()
    print(f"Candidate v{ver} pushed. Actions will build and upload a draft. Review it under Releases before publishing.")


def push_main():
    if git("status", "--porcelain"):
        raise SystemExit("Worktree changed while preparing the preview")
    subprocess.run(["git", "push", "--no-follow-tags", "origin", "HEAD:refs/heads/main"],
                   cwd=ROOT, check=True)


def push_preview():
    """Explicitly push only the reviewed release files and branch, never a version tag."""
    if git("branch", "--show-current") != "main":
        raise SystemExit("preview --push requires main")
    check()
    files = release_changes()
    preflight()
    verify_remote(pins())
    if files:
        subprocess.run(["git", "commit", "--only", "-m", f"Prepare v{version()}", "--", *files],
                       cwd=ROOT, check=True)
    push_main()
