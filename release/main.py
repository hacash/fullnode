"""Local builds, dependency pinning and tag-driven GitHub releases."""
import argparse
import os
import subprocess
import sys

if sys.version_info < (3, 11):
    sys.exit("Release tooling requires Python 3.11 or newer")

import build
import repos


def main():
    os.chdir(build.ROOT)
    parser = argparse.ArgumentParser(
        prog="release.sh" if not build.WINDOWS else "release.bat",
        description=__doc__,
        epilog="OPENCL=0 disables GPU workers. MUSL=0 skips the extra Linux x64 build in all. "
               "SDK builds require the sibling SDK's Bash and WASM toolchain.",
    )
    commands = parser.add_subparsers(dest="command")
    targets = ("all", "native", "musl", "sdk", "desktop")
    for name, summary in [
        ("build", "Build into dist/build or sdk/dist without archiving"),
        ("pack", "Package existing build outputs"),
        ("local", "Build, verify and package locally; no commits or pushes"),
    ]:
        choices = targets + build.PROGRAMS + ("worker",) if name == "build" else targets
        commands.add_parser(name, help=summary).add_argument(
            "target", nargs="?", choices=choices, default="all")
    commands.add_parser("prepare", help="Pin clean, published dependencies and update Cargo versions").add_argument(
        "version", nargs="?", default=build.version(), metavar="X.Y.Z")
    commands.add_parser("check", help="Check clean sibling checkouts against the release lock")
    commands.add_parser("preview", help="Build a remote branch or tag in Actions without a release (requires gh)").add_argument(
        "ref", nargs="?", help="Defaults to GitHub's default branch")
    commands.add_parser("publish", help="Commit release files and push branch + vX.Y.Z tag atomically")
    commands.add_parser("status", help="Show GitHub release workflow runs (requires gh)")
    commands.add_parser("fetch", help="CI: check out locked siblings into empty paths").add_argument(
        "target", nargs="?", choices=targets, default="all")
    args = parser.parse_args()
    if args.command in ("build", "pack", "local"):
        build.run(args.command, args.target)
    elif args.command == "prepare":
        repos.prepare(args.version)
    elif args.command == "check":
        repos.check()
    elif args.command == "preview":
        ref = ["--ref", args.ref] if args.ref else []
        subprocess.run(["gh", "workflow", "run", "release.yml", *ref], check=True)
    elif args.command == "publish":
        repos.publish()
    elif args.command == "status":
        subprocess.run(["gh", "run", "list", "--workflow", "release.yml", "--limit", "5"], check=True)
    elif args.command == "fetch":
        repos.fetch(args.target)
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
