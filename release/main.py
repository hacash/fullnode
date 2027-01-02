"""Local builds, verified release candidates and GitHub drafts."""
import argparse
import os
import shutil
import subprocess
import sys

if sys.version_info < (3, 11):
    sys.exit("Release tooling requires Python 3.11 or newer")

import build
import github
import repos


def main():
    os.chdir(build.ROOT)
    parser = argparse.ArgumentParser(
        prog="release.sh" if not build.WINDOWS else "release.bat",
        description=__doc__,
        epilog="OPENCL=0 disables GPU workers. For pack only, MUSL=0 skips the extra Linux x64 "
               "archive, HACASH_DOCKER=1 uses the Linux release images, and "
               "HACASH_MACOS_TARGET selects x86_64-apple-darwin or aarch64-apple-darwin on macOS.",
    )
    commands = parser.add_subparsers(dest="command")
    targets = ("all", "native", "musl", "sdk", "desktop")
    commands.add_parser("local", help="Compile for this host into dist/local without packaging").add_argument(
        "target", nargs="?", choices=("all", "native", "sdk", "desktop", "worker", *build.PROGRAMS),
        default="all")
    commands.add_parser("pack", help="Build, verify and package release artifacts without publishing").add_argument(
        "target", nargs="?", choices=targets, default="all")
    release = commands.add_parser("release", help="Check locally, then push a version commit for a GitHub draft",
                                  description="Verify dependencies, run cargo check and push the candidate to main for a GitHub draft.")
    release.add_argument("version", metavar="X.Y.Z")
    release.add_argument("--build", action="store_true",
                         help="Also build, test and package the release locally before pushing")
    commands.add_parser("prepare", help="Pin clean, published dependencies and update Cargo versions").add_argument(
        "version", nargs="?", default=build.version(), metavar="X.Y.Z")
    commands.add_parser("check", help="Check clean sibling checkouts against the release lock")
    preview = commands.add_parser("preview", help="Build and accept the current main commit in Actions (requires gh)")
    preview.add_argument("--push", action="store_true",
                         help="First commit prepared version/lock files and push main without tags")
    preview.add_argument("--force", action="store_true", help="Create a separate candidate even if one exists")
    retry = commands.add_parser("retry", help="Rerun failures, one platform, or the failed draft (never publish)")
    retry.add_argument("target", nargs="?", help="Platform label, draft or run ID")
    retry.add_argument("--run", type=int, help="Specific run ID")
    retry.add_argument("--job", type=int, help="Specific failed GitHub job ID")
    commands.add_parser("draft", help="Create or resume a draft without a tag or rebuild").add_argument(
        "candidate", nargs="?", help="RUN_ID[.ATTEMPT], defaults to current HEAD preview")
    commands.add_parser("publish", help="Reverify a draft, publish it and create the version tag").add_argument(
        "version", nargs="?", help="X.Y.Z, optional if there is only one draft")
    commands.add_parser("status", help="Show recent previews and drafts, or the jobs of one run").add_argument(
        "run_id", nargs="?", type=int)
    commands.add_parser("fetch", help="CI: check out locked siblings into empty paths").add_argument(
        "target", nargs="?", choices=targets, default="all")
    args = parser.parse_args()
    if args.command in ("preview", "retry", "draft", "publish", "status") and not shutil.which("gh"):
        parser.error("This command needs GitHub CLI. You can also run workflows in GitHub Actions.")
    if args.command == "local":
        build.local(args.target)
    elif args.command == "pack":
        build.pack(args.target)
    elif args.command == "release":
        repos.release(args.version, build_local=args.build)
    elif args.command == "prepare":
        repos.prepare(args.version)
    elif args.command == "check":
        repos.check()
        repos.preflight()
    elif args.command == "preview":
        github.preview(args.push, args.force)
    elif args.command == "retry":
        github.retry(args.target, args.run, args.job)
    elif args.command == "draft":
        github.dispatch("draft", args.candidate)
    elif args.command == "publish":
        github.dispatch("publish", args.version)
    elif args.command == "status":
        github.status(args.run_id)
    elif args.command == "fetch":
        repos.fetch(args.target)
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
