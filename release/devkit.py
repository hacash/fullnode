#!/usr/bin/env python3
"""Freeze, subset and install one source identity for a Hacash development release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

# Components are entry packages. Dependencies are discovered recursively from
# the actual manifests, including optional local packages needed at resolution.
PRODUCTS = {
    "sdk": ["sdk", "sdk/wasm"],
    "compiler": ["fitshc/compiler"],
    "hvm": ["hvm"],
    "devchain": ["fitshc/devchain"],
    "node": ["kit/app", "kit/node", "kit/api", "kit/db", "protocol/protocol"],
    "hacash": ["fullnode", "fullnode/mainnet", "fullnode/miner"],
}
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def read(path):
    return tomllib.loads(path.read_text())


def files(root):
    for file in sorted(root.rglob("*")):
        require(not file.is_symlink(), f"unexpected symlink in source: {file}")
        if file.is_file():
            yield file


def inline(value):
    if isinstance(value, dict):
        return "{ " + ", ".join(f'{json.dumps(k)} = {inline(v)}' for k, v in value.items()) + " }"
    return json.dumps(value)


def source_manifest(root, name):
    """Materialize inherited values. Keep ordinary, target and build dependencies
    with their original relative paths. Test-only trees stay in the source repos.
    """
    data = read(root / name / "Cargo.toml")
    repo = name.split("/")[0]
    workspace = read(root / repo / "Cargo.toml").get("workspace", {})
    package = data["package"]
    for key, value in package.items():
        if isinstance(value, dict) and value.get("workspace"):
            package[key] = workspace["package"][key]
    local = set()
    text = []
    for section, entries in data.items():
        if section in ("workspace", "profile", "example", "test", "bench", "dev-dependencies"):
            continue
        if section == "target":
            entries = {cond: {k:v for k,v in d.items() if k != "dev-dependencies"}
                       for cond, d in entries.items()}
        if section == "bin":
            # A dependency release ships libraries, not command entry points.
            continue
        def dependencies(deps):
            for alias, dep in deps.items():
                if not isinstance(dep, dict):
                    continue
                if dep.pop("workspace", False):
                    shared = workspace["dependencies"][alias]
                    shared = {"version": shared} if isinstance(shared, str) else shared.copy()
                    if "path" in shared:
                        shared["path"] = os.path.relpath(root / repo / shared["path"], root / name)
                    shared.update(dep)
                    deps[alias] = dep = shared
                if "path" in dep:
                    path = (root / name / dep["path"]).resolve().relative_to(root)
                    local.add(str(path))
        if section in ("dependencies", "build-dependencies"):
            dependencies(entries)
        if section == "target":
            for cond in entries.values():
                dependencies(cond.get("dependencies", {}))
                dependencies(cond.get("build-dependencies", {}))
        text.append(f"[{section}]")
        text.extend(f'{json.dumps(k)} = {inline(v)}' for k,v in entries.items())
        text.append("")
    manifest = "\n".join(text)
    tomllib.loads(manifest)
    return manifest, sorted(local), package


def source_files(root, name):
    src = root / name
    yield from files(src / "src")
    for extra in ["build.rs", "README.md"]:
        if (src / extra).is_file():
            yield src / extra
    if name == "fitshc/devchain":
        yield root / "fitshc/shared/posjson.rs"


def freeze(root, out, version, working):
    require(VERSION.fullmatch(version), "invalid version")
    require(not out.exists(), f"refusing to replace {out}")
    plan = {"version":version, "format":1, "components":PRODUCTS,
            "repos":{}, "packages":{}, "files":{}, "mode":"snapshot" if working else "release"}
    # Build an immutable snapshot first, so interrupted releases are never visible.
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / "kit"
        (stage / "locks").mkdir(parents=True)
        shutil.copy2(__file__, stage / "devkit.py")
        plan["installer"] = digest(stage / "devkit.py")
        todo = set(sum(PRODUCTS.values(), []))
        while todo:
            name = min(todo)
            todo.remove(name)
            if name in plan["packages"]:
                continue
            repo = name.split("/")[0]
            if repo not in plan["repos"]:
                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=root/repo, text=True).strip()
                clean = not git("status", "--porcelain", "--untracked-files=normal")
                require(clean or working, f"{repo}: commit source or explicitly request --working-tree")
                lock = stage / "locks" / f"{repo}.lock"
                shutil.copyfile(root / repo / "Cargo.lock", lock)
                head = subprocess.run(["git", "rev-parse", "--quiet", "--verify", "HEAD"],
                                      cwd=root/repo, text=True, stdout=subprocess.PIPE)
                require(head.returncode == 0 or working, f"{repo}: no pinned commit")
                plan["repos"][repo] = {"commit":head.stdout.strip() or None, "clean":clean,
                                       "lock":digest(lock)}
            manifest, deps, package = source_manifest(root, name)
            todo.update(deps)
            package_dir = stage / "source" / name
            package_dir.mkdir(parents=True, exist_ok=True)
            cargo = package_dir / "Cargo.toml"
            cargo.write_text(manifest)
            paths = [str(cargo.relative_to(stage/"source"))]
            for file in source_files(root, name):
                rel = file.relative_to(root)
                dest = stage / "source" / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, dest)
                paths.append(str(rel))
            plan["packages"][name] = {"dependencies":deps, "name":package["name"],
                                       "version":package["version"], "files":paths}
        for file in files(stage / "source"):
            plan["files"][str(file.relative_to(stage/"source"))] = digest(file)
        write_json(stage / "edition.json", plan)
        stage.rename(out)


def load(bundle):
    plan = json.loads((bundle / "edition.json").read_text())
    require(plan["format"] == 1 and VERSION.fullmatch(plan["version"]), "invalid edition")
    require(digest(bundle / "devkit.py") == plan["installer"], "installer differs from manifest")
    for name, repo in plan["repos"].items():
        require(VERSION.fullmatch(name) and digest(bundle / "locks" / f"{name}.lock") == repo["lock"],
                f"invalid source lock for {name}")
    return plan


def selection(plan, components):
    unknown = set(components) - plan["components"].keys()
    require(not unknown, f"unknown components: {sorted(unknown)}")
    todo = [p for c in components for p in plan["components"][c]]
    packages = set()
    while todo:
        p = todo.pop()
        if p in packages:
            continue
        packages.add(p)
        todo.extend(plan["packages"][p]["dependencies"])
    return {file:plan["files"][file] for p in packages for file in plan["packages"][p]["files"]}


def checked(path, rel):
    require(not Path(rel).is_absolute() and ".." not in Path(rel).parts, f"invalid source path: {rel}")
    result = path / rel
    require(result.resolve() == path.resolve() / rel, f"source symlink: {rel}")
    return result


def copy_set(bundle, dest, chosen):
    for rel, sha in sorted(chosen.items()):
        src = checked(bundle / "source", rel)
        require(src.is_file() and digest(src) == sha, f"missing or modified source: {rel}")
        dst = checked(dest, rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as f:
            f.write(src.read_bytes())


def subset(bundle, out, components):
    plan = load(bundle)
    require(not out.exists(), f"refusing to replace {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / "kit"
        copy_set(bundle, stage/"source", selection(plan, components))
        for file in ("devkit.py", "edition.json"):
            shutil.copyfile(bundle/file, stage/file)
        shutil.copytree(bundle/"locks", stage/"locks")
        stage.rename(out)


def install(bundle, root, components, previous):
    """Never edit user manifests or replace files. New selections reuse files
    from a verified edition via links. The active link flips only after staging.
    """
    plan = load(bundle)
    identity = digest(bundle/"edition.json")
    version = plan["version"]
    root.mkdir(parents=True, exist_ok=True)
    active = root / "current"
    releases = root / ".editions"
    require(not releases.is_symlink(), "invalid managed edition directory")
    require(all(x in (active, releases) for x in root.iterdir()), "destination contains unmanaged files")
    releases.mkdir(exist_ok=True)
    selected = set(components)
    def inspect(path):
        require(path.is_dir() and not path.is_symlink() and path.resolve().parent == releases.resolve(),
                "unmanaged target")
        record = json.loads(checked(path, ".release.json").read_text())
        actual = {str(f.relative_to(path)):digest(f) for f in files(path) if f.name != ".release.json"}
        require(record["files"] == actual, f"managed sources changed, refusing to switch {path}")
        return record
    reuse = {}
    if active.is_symlink():
        old = active.resolve()
        record = inspect(old)
        require(not previous or previous == record["version"], "unexpected current version")
        if record["id"] != identity:
            require(record["version"] != version, f"source conflict for {version}")
            require(previous == record["version"], f"use --switch-from {record['version']} to change versions")
        else:
            reuse = record["files"]
        selected.update(record["components"])
    else:
        require(not active.exists() and not previous, "destination is not a managed installation")
    chosen = selection(plan, selected)
    label = version + "-" + identity[:12] + "-" + "-".join(sorted(selected))
    dest = releases / label
    entries = {plan["packages"][p]["name"]: p for component in selected
               for p in plan["components"][component]}
    record = {"version":version, "id":identity, "components":sorted(selected),
              "entries":entries, "files":chosen}
    if dest.exists():
        require(inspect(dest) == record, f"existing edition differs: {dest}")
    else:
        with tempfile.TemporaryDirectory(dir=releases) as temp:
            stage = Path(temp) / "tree"
            for rel, sha in reuse.items():
                require(chosen.get(rel) == sha, f"source conflict for {rel}")
                dst = checked(stage, rel)
                dst.parent.mkdir(parents=True, exist_ok=True)
                os.link(checked(old, rel), dst)
            copy_set(bundle, stage, {k:v for k,v in chosen.items() if k not in reuse})
            write_json(stage/".release.json", record)
            stage.rename(dest)
    with tempfile.TemporaryDirectory(dir=root) as temp:
        link = Path(temp) / "current"
        link.symlink_to(dest.relative_to(root), target_is_directory=True)
        link.replace(active)
    # A consumer can select rows from this TOML fragment. The installer never
    # edits a project or opts the consumer into all default features.
    print(f"# {version} ({identity}) " + " ".join(sorted(selected)))
    print("[workspace.dependencies]")
    for name, path in sorted(entries.items()):
        print(f"{name} = " + inline({"path": os.path.relpath(active/path)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="cmd", required=True)
    make = commands.add_parser("freeze")
    make.add_argument("version")
    make.add_argument("output", type=Path)
    make.add_argument("--working-tree", action="store_true")
    for name in ("install", "subset"):
        command = commands.add_parser(name)
        command.add_argument("output", type=Path)
        command.add_argument("components", nargs="+")
        if name == "install":
            command.add_argument("--switch-from")
    args = parser.parse_args()
    bundle = Path(__file__).resolve().parent
    if args.cmd == "freeze":
        freeze(bundle.parent.parent, args.output, args.version, args.working_tree)
    elif args.cmd == "subset":
        subset(bundle, args.output, args.components)
    else:
        install(bundle, args.output, args.components, args.switch_from)


if __name__ == "__main__":
    main()
