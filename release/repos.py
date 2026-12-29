"""Bind the sibling workspaces to the release commit, independently of their branches."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

from build import ROOT, version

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
    with LOCK.open("rb") as f:
        data = tomllib.load(f)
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
        elif git("status", "--porcelain", "--untracked-files=normal", cwd=repo):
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
    for name, sha in heads.items():
        with tempfile.TemporaryDirectory() as tmp:
            fetch_commit(tmp, name, sha)


def fetch(target):
    # A clean Actions workspace contains only fullnode before this step.
    locked = pins()
    if os.getenv("GITHUB_REF_TYPE") == "tag":
        if not re.fullmatch(VERSION, version()) or os.environ["GITHUB_REF_NAME"] != "v" + version():
            raise SystemExit("Git tag does not match a stable version in Cargo.toml")
    for name in REPOS:
        if target in ("native", "musl", "sdk") and name in ("hascan", "desktop"):
            continue
        if target in ("native", "musl") and name in ("sdk", "explorer"):
            continue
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
            raise SystemExit("Commit unrelated fullnode changes before preparing or publishing.")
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


def check_cargo(update=False):
    import desktop

    for repo in (ROOT, ROOT.parent / "mainnet", ROOT.parent / "fitshc", ROOT.parent / "sdk"):
        args = [] if update and repo == ROOT else ["--locked"]
        subprocess.run(["cargo", "tree", "--workspace", *args], cwd=repo,
                       stdout=subprocess.DEVNULL, check=True)
    # Check the same versioned path dependencies that the CI build will use.
    with tempfile.TemporaryDirectory() as tmp:
        root = desktop.workspace(Path(tmp), version())
        subprocess.run(["cargo", "tree", "--locked", "-p", "hacash-desktop", "--features",
                        "custom-protocol"], cwd=root, stdout=subprocess.DEVNULL, check=True)


def prepare(ver):
    if not re.fullmatch(VERSION, ver):
        raise SystemExit("Expected a version such as 1.5.1")
    heads = local_heads()
    release_changes()
    for name in ("mainnet", "fitshc", "sdk", "desktop"):
        git("ls-files", "--error-unmatch", "Cargo.lock", cwd=ROOT.parent / name)
    for name, lock in (("desktop", "ui/package-lock.json"), ("explorer", "tools/assets/package-lock.json")):
        git("ls-files", "--error-unmatch", lock, cwd=ROOT.parent / name)
    verify_remote(heads)
    original = {p: p.read_bytes() if p.exists() else None for p in (MANIFEST, CARGO_LOCK, LOCK)}
    try:
        if ver != version():
            MANIFEST.write_text(set_version(MANIFEST.read_text(encoding="utf8"), ver), encoding="utf8")
        check_cargo(update=True)
        LOCK.write_text("".join(f'{name} = "{sha}"\n' for name, sha in heads.items()),
                        encoding="ascii", newline="\n")
        check()
        release_changes()
    except BaseException:
        for path, content in original.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        raise
    print(f"Prepared v{ver}. Review Cargo.toml, Cargo.lock and {LOCK.relative_to(ROOT)} before publish.")


def publish():
    check()
    check_cargo()
    ver = version()
    if not re.fullmatch(VERSION, ver):
        raise SystemExit("Expected a stable x.y.z version")
    tag = "v" + ver
    branch = git("symbolic-ref", "--short", "HEAD")
    files = release_changes()
    if git("ls-remote", "--tags", "origin", f"refs/tags/{tag}"):
        raise SystemExit(f"Remote tag {tag} already exists")
    verify_remote(pins())
    if files:
        subprocess.run(["git", "add", "--", *files], check=True)
        subprocess.run(["git", "commit", "-m", f"Release {tag}", "--", *files], check=True)
    if git("status", "--porcelain"):
        raise SystemExit("Worktree changed during release")
    # Create the remote tag and update the branch in a single non-forced push.
    subprocess.run(["git", "push", "--atomic", "origin", f"HEAD:refs/heads/{branch}",
                    f"HEAD:refs/tags/{tag}"], check=True)
