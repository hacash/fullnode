"""Select immutable Actions candidates and promote verified files without rebuilding."""
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import candidate
import repos


def gh(*args):
    subprocess.run(["gh", *map(str, args)], check=True)


def api(path, *args):
    return json.loads(subprocess.check_output(
        ["gh", "api", "repos/{owner}/{repo}/" + path, *args], encoding="utf8"))


def pages(path):
    return [item for page in api(path, "--paginate", "--slurp") for item in page]


def latest(sha, workflow="release", event=None):
    query = f"actions/workflows/{workflow}.yml/runs?branch=main&head_sha={sha}"
    if event:
        query += f"&event={event}"
    runs = api(query + "&per_page=10")["workflow_runs"]
    return next((r for r in runs if r["conclusion"] != "skipped"), None)


def require_ci():
    # Manual previews normally reuse the independent CI run. Release pushes
    # run CI in plan itself, so their standalone CI workflow has no check job.
    deadline = time.monotonic() + 35 * 60
    missing = 0
    while time.monotonic() < deadline:
        ci = latest(os.environ["GITHUB_SHA"], "ci", "push")
        if ci and (ci.get("head_commit") or {}).get("message", "").startswith("Release candidate v"):
            ci = None
        if ci:
            missing = 0
            if ci["conclusion"] == "success":
                print("Using successful CI", ci["html_url"])
                return
            if ci["status"] == "completed":
                raise SystemExit(f"CI {ci['conclusion']}: {ci['html_url']}. Fix or rerun CI first.")
        elif os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
            missing += 1
            if missing >= 4:
                os.environ.pop("GH_TOKEN", None)
                repos.ci()
                return
        time.sleep(10)
    raise SystemExit("Timed out waiting for push CI. Retry the candidate after CI succeeds.")


def preview(push, force):
    if push:
        gh("auth", "status", "--active", "--hostname", "github.com")
        repos.push_preview()
    if repos.git("status", "--porcelain"):
        raise SystemExit("Review changes first. Use preview --push for prepared release files.")
    head = repos.git("rev-parse", "HEAD")
    if api("commits/main")["sha"] != head:
        raise SystemExit("Local HEAD differs from remote main. Push the intended commit first.")
    previous = latest(head)
    if previous and not force:
        key = reference(previous)
        if previous["status"] != "completed":
            print(f"Preview {key} in progress: {previous['html_url']}")
        elif previous["conclusion"] == "success":
            artifact(previous)
            print(f"Already verified. Run release.sh draft {key}")
        else:
            print(f"Run release.sh retry --run {previous['id']} or preview --force")
        return
    gh("workflow", "run", "release.yml", "--ref", "main", "-f", f"expected_sha={head}")


def reference(run):
    return f"{run['id']}.{run['run_attempt']}"


def select(key=None):
    if key:
        if not re.fullmatch(r"[1-9]\d*(?:\.[1-9]\d*)?", str(key)):
            raise SystemExit("Expected RUN_ID or RUN_ID.ATTEMPT")
        run_id, _, attempt = str(key).partition(".")
        run = api(f"actions/runs/{run_id}" + (f"/attempts/{attempt}" if attempt else ""))
        if attempt and reference(run) != str(key):
            raise SystemExit("GitHub returned a different attempt")
    else:
        run = latest(repos.git("rev-parse", "HEAD"))
        if not run:
            raise SystemExit("No preview for HEAD. Specify RUN_ID.ATTEMPT or run preview.")
    workflow, _, ref = run["path"].partition("@")
    if (workflow != ".github/workflows/release.yml" or ref not in ("", "main", "refs/heads/main", run["head_sha"])
            or run["event"] not in ("workflow_dispatch", "push")
            or run["head_branch"] != "main" or not re.fullmatch("[0-9a-f]{40}", run["head_sha"])
            or run["head_repository"]["full_name"] != run["repository"]["full_name"]):
        raise SystemExit("Expected a release preview from this repository's main branch")
    if run["status"] != "completed":
        raise SystemExit(f"Run {run['id']} is still {run['status']}")
    return run


def artifact(run):
    name = f"candidate-{run['id']}-{run['run_attempt']}"
    items = api(f"actions/runs/{run['id']}/artifacts?name={name}")["artifacts"]
    if len(items) != 1 or items[0]["name"] != name or items[0]["expired"] or not items[0].get("digest"):
        raise SystemExit(f"{name} missing, expired or ambiguous. Do not substitute a different build.")
    return items[0]


def retry(target, run_id, job_id):
    if target == "draft":
        runs = api("actions/workflows/draft.yml/runs?branch=main&per_page=50")
        run = next((r for r in runs["workflow_runs"] if r["display_title"].startswith("Draft ")
                    and r["conclusion"] != "skipped"
                    and (not run_id or r["id"] == run_id)), None)
        if not run or run["conclusion"] not in ("failure", "timed_out", "cancelled"):
            raise SystemExit("No failed draft selected. Publishing must be requested explicitly.")
        gh("run", "rerun", run["id"])
        return
    if target and target.isdigit():
        run_id, target = int(target), None
    run = select(run_id)
    rid = run["id"]
    if run["conclusion"] == "success":
        raise SystemExit("Candidate sealed. Use preview --force for a new run.")
    if target or job_id:
        jobs = api(f"actions/runs/{rid}/jobs?filter=latest&per_page=100")["jobs"]
        if job_id:
            jobs = [j for j in jobs if j["id"] == job_id]
        else:
            jobs = [j for j in jobs if j["name"].split(" / ")[0] == target]
        failed = [j for j in jobs if j["conclusion"] in ("failure", "timed_out", "cancelled")]
        # An expired or missing upload can fail aggregation after both jobs succeeded.
        if not failed and target in candidate.TARGETS:
            failed = [j for j in jobs if j["name"].endswith(" / build") and j["conclusion"] == "success"]
        if not failed:
            raise SystemExit("No matching job. Use status RUN_ID to inspect jobs.")
        gh("run", "rerun", "--job", failed[0]["id"])
    elif run["conclusion"] in ("failure", "cancelled", "timed_out"):
        gh("run", "rerun", rid, "--failed")
    else:
        raise SystemExit("No failed jobs to rerun")


def status(run_id):
    if run_id:
        gh("run", "view", run_id)
        for a in artifacts(run_id):
            print(a["name"], "expired" if a["expired"] else "expires " + a["expires_at"])
    else:
        for workflow in ("release", "draft"):
            runs = api(f"actions/workflows/{workflow}.yml/runs?branch=main&per_page=5")
            for run in runs["workflow_runs"]:
                print(reference(run), run["conclusion"] or run["status"], run["display_title"], run["html_url"])


def artifacts(run_id):
    result = api(f"actions/runs/{run_id}/artifacts?per_page=100", "--paginate", "--slurp")
    return [item for page in result for item in page["artifacts"]]


def accepted_ids():
    by_name = {a["name"]: a for a in artifacts(os.environ["GITHUB_RUN_ID"])}
    for label in candidate.TARGETS:
        for kind in ("package", "passed"):
            prefix = f"{kind}-{label}-"
            attempts = [int(n[len(prefix):]) for n in by_name
                        if n.startswith(prefix) and n[len(prefix):].isdigit()]
            if not attempts:
                raise SystemExit(f"Missing {kind} artifact for {label}")
            item = by_name[prefix + str(max(attempts))]
            if item["expired"]:
                raise SystemExit(f"Expired {item['name']}. Create a new preview.")
            yield str(item["id"])


def dispatch(operation, key):
    options = []
    if operation == "publish":
        drafts = [r for r in releases() if r["draft"] and re.fullmatch("v" + repos.VERSION, r["tag_name"])]
        if key:
            drafts = [r for r in drafts if r["tag_name"] == "v" + key.removeprefix("v")]
        if len(drafts) != 1:
            raise SystemExit("Specify the existing draft version: release.sh publish X.Y.Z")
        draft = drafts[0]
        manifest = next((a for a in draft["assets"] if a["name"] == candidate.MANIFEST), None)
        if not manifest:
            raise SystemExit("Incomplete draft. Resume draft first.")
        data = api(f"releases/assets/{manifest['id']}", "-H", "Accept: application/octet-stream")
        key = f"{data['run_id']}.{data['attempt']}"
        if draft["tag_name"] != "v" + data["version"] or draft["target_commitish"] != data["commit"]:
            raise SystemExit("Draft target differs from its manifest")
        options = ["-f", f"release_id={draft['id']}"]
    run = select(key)
    if run["conclusion"] != "success":
        raise SystemExit("Select a successful preview attempt")
    asset = artifact(run)
    print(f"{operation} {reference(run)} at {run['head_sha']} · expires {asset['expires_at']}", flush=True)
    gh("workflow", "run", "draft.yml", "--ref", "main", "-f", "operation=" + operation,
       "-f", f"run_id={run['id']}", "-f", f"attempt={run['run_attempt']}", *options)


def approved():
    run = select(os.environ["CANDIDATE_RUN"] + "." + os.environ["CANDIDATE_ATTEMPT"])
    if (os.environ["GITHUB_REF"] != "refs/heads/main" or run["conclusion"] != "success"
            or run["repository"]["full_name"] != os.environ["GITHUB_REPOSITORY"]):
        raise SystemExit("Only a successful main candidate can be promoted")
    subprocess.run(["git", "merge-base", "--is-ancestor", run["head_sha"], "HEAD"], cwd=repos.ROOT, check=True)
    if os.getenv("GITHUB_EVENT_NAME") == "workflow_run" and (
            run["event"] != "push" or os.environ["OPERATION"] != "draft"):
        raise SystemExit("Automatic promotion only creates drafts from release pushes")
    if run["event"] == "push":
        message = repos.git("log", "-1", "--format=%B", run["head_sha"])
        if not re.fullmatch("Release candidate v" + repos.VERSION, message):
            raise SystemExit("Not a release candidate push")
    return run, artifact(run)


def releases():
    return pages("releases?per_page=100")


def check_tag(tag):
    if any(r["ref"] == "refs/tags/" + tag for r in api(f"git/matching-refs/tags/{tag}")):
        raise SystemExit(f"Tag {tag} already exists. Refusing to reuse or move it.")


def check_draft(draft, tag, sha):
    if (not draft["draft"] or draft["tag_name"] != tag or draft["target_commitish"] != sha
            or draft["prerelease"]):
        raise SystemExit("Expected an unpublished stable draft targeting this exact commit")


def check_assets(release, expected):
    if ({a["name"]: a.get("digest") for a in release["assets"]} != expected
            or any(a["state"] != "uploaded" for a in release["assets"])):
        raise SystemExit("Remote assets differ from the verified candidate. Resume or review the draft.")


def upload(draft, path):
    url = draft["upload_url"].split("{")[0]
    host = "uploads.github.com"
    prefix = "https://" + host
    if not url.startswith(prefix + "/"):
        raise SystemExit("Unexpected GitHub upload endpoint")
    conn = http.client.HTTPSConnection(host, timeout=180)
    try:
        with path.open("rb") as body:
            conn.request("POST", url[len(prefix):] + "?name=" + path.name, body=body, headers={
                "Authorization": "Bearer " + os.environ["GH_TOKEN"], "User-Agent": "hacash-release",
                "Content-Type": "application/octet-stream", "Content-Length": str(path.stat().st_size),
            })
            response = conn.getresponse()
            if response.status != 201:
                raise SystemExit(f"Upload {path.name} returned {response.status}. Retry the draft.")
    finally:
        conn.close()


def resume(draft, paths, expected):
    existing = set()
    interrupted = []
    for item in draft["assets"]:
        name = item["name"]
        if name in expected and item["state"] == "starter" and item["size"] == 0:
            interrupted.append(item["id"])
        elif name in expected and item.get("digest") == expected[name]:
            existing.add(name)
        else:
            raise SystemExit("Draft contains different assets. Resume the original RUN_ID.ATTEMPT.")
    for asset_id in interrupted:
        gh("api", "--method", "DELETE", f"repos/{{owner}}/{{repo}}/releases/assets/{asset_id}")
    # Upload by release ID; never look up a second draft by tag during recovery.
    for path in sorted(paths, key=lambda p: p.name != candidate.MANIFEST):
        if path.name in existing:
            continue
        current = api(f"releases/{draft['id']}")
        check_draft(current, draft["tag_name"], draft["target_commitish"])
        upload(current, path)


def promote():
    run, asset = approved()
    if str(asset["id"]) != os.environ["CANDIDATE_ID"]:
        raise SystemExit("Candidate artifact changed during download")
    sha = run["head_sha"]
    source = candidate.identity(run["id"], sha)
    paths = candidate.verify(Path("assets"), source, run["run_attempt"])
    expected = {p.name: "sha256:" + candidate.sha(p) for p in paths}
    tag = "v" + source["version"]
    check_tag(tag)
    matches = [r for r in releases() if r["tag_name"] == tag]
    if len(matches) > 1:
        raise SystemExit(f"Multiple releases for {tag}")
    draft = matches[0] if matches else None
    operation = os.environ["OPERATION"]
    if operation == "draft" and not draft:
        draft = api("releases", "-f", "tag_name=" + tag, "-f", "target_commitish=" + sha,
                    "-f", f"name=Hacash {tag}", "-F", "draft=true", "-F", "generate_release_notes=true")
    if not draft:
        raise SystemExit("Create a draft before publishing")
    check_draft(draft, tag, sha)
    if operation == "draft":
        resume(draft, paths, expected)
    elif operation != "publish" or str(draft["id"]) != os.environ["RELEASE_ID"]:
        raise SystemExit("Explicit publish requires the matching release ID")
    current = api(f"releases/{draft['id']}")
    check_draft(current, tag, sha)
    check_assets(current, expected)
    check_tag(tag)
    if operation == "publish":
        # GitHub creates the tag from this exact target when publishing the draft.
        current = api(f"releases/{draft['id']}", "--method", "PATCH", "-F", "draft=false",
                      "-f", "target_commitish=" + sha)
        if current["draft"] or current["tag_name"] != tag or api(f"git/ref/tags/{tag}")["object"]["sha"] != sha:
            raise SystemExit("Release was published but its tag needs manual review")
        check_assets(current, expected)
    print(current["html_url"])
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as summary:
        print(f"[{tag}]({current['html_url']}) · {reference(run)} · {sha}", file=summary)


if __name__ == "__main__":
    if sys.argv[1:] == ["select"]:
        print(approved()[1]["id"])
    elif sys.argv[1:] == ["promote"]:
        promote()
    elif sys.argv[1:] == ["artifacts"]:
        print(",".join(accepted_ids()))
    elif sys.argv[1:] == ["ci"]:
        require_ci()
    else:
        raise SystemExit("Expected select, promote or ci")
