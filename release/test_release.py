"""Run with python3 -B -m unittest discover -s release."""
import configparser
from contextlib import chdir
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build
import candidate
import github
import local_check
import main
import repos


class ReleaseGateTests(unittest.TestCase):
    def test_build_flag_is_opt_in(self):
        for options in ([], ["--build"]):
            with self.subTest(options=options), chdir(build.ROOT), patch("repos.release") as release, \
                    patch("sys.argv", ["release.sh", "release", "1.5.1", *options]):
                main.main()
                release.assert_called_once_with("1.5.1", build_local=bool(options))

    def test_default_release_checks_without_packaging(self):
        with patch("repos.prepare") as prepare, patch("repos.check") as check, \
                patch("repos.verify_remote") as remote, patch("repos.preflight") as preflight, \
                patch("local_check.build_and_test") as full, patch("repos.check_rust") as rust:
            ver = build.version()
            local_check.run(ver, retry=False, build_local=False)
            prepare.assert_called_once_with(ver, announce=False)
            rust.assert_called_once_with()
            rust.reset_mock()
            local_check.run(ver, retry=True, build_local=False)
            check.assert_called()
            remote.assert_called_once_with(repos.pins())
            preflight.assert_called_once_with()
            rust.assert_called_once_with()
            full.assert_not_called()
            local_check.run(ver, retry=False, build_local=True)
            full.assert_called_once_with()

    def test_dependency_status_and_published_history(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        repo = parent / "sdk"
        repo.mkdir()
        self.enterContext(patch.object(repos, "ROOT", parent / "fullnode"))
        self.enterContext(patch.object(repos, "REPOS", ("sdk",)))

        def git(*args):
            return repos.git(*args, cwd=repo)

        git("init", "-q", "-b", "main")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.org")
        git("config", "commit.gpgsign", "false")
        source = repo / "source.rs"
        source.write_text("first")
        for stage in (False, True):
            if stage:
                git("add", source.name)
            with self.assertRaisesRegex(SystemExit, "sdk: uncommitted"):
                repos.local_heads()
        git("commit", "-qm", "first")
        first = repos.local_heads()
        source.write_text("second")
        with self.assertRaisesRegex(SystemExit, "sdk: uncommitted"):
            repos.local_heads()
        git("commit", "-qam", "second")
        second = repos.local_heads()
        remote = parent / "published.git"
        git("clone", "-q", "--bare", str(repo), str(remote))
        git("commit", "-qm", "local only", "--allow-empty")
        unpublished = repos.local_heads()
        # Exercise real Git history without contacting GitHub.
        with patch.dict(os.environ, GIT_CONFIG_COUNT="1",
                        GIT_CONFIG_KEY_0=f"url.{remote.as_uri()}.insteadOf",
                        GIT_CONFIG_VALUE_0="https://github.com/hacash/sdk.git"):
            repos.verify_remote(first)
            repos.verify_remote(second)
            with self.assertRaisesRegex(SystemExit, "sdk: unpushed"):
                repos.verify_remote(unpublished)

    def test_build_failure_blocks_commit_and_push_including_retry(self):
        for retry in (False, True):
            history = ["main", "base\trefs/heads/main", "local" if retry else "base",
                       "Release candidate v1.5.1" if retry else "ordinary"]
            if retry:
                history.extend(["base", ""])
            with self.subTest(retry=retry), patch("repos.git", side_effect=history), \
                    patch("repos.version", return_value="1.5.1"), patch("repos.check"), \
                    patch("repos.tested_release", side_effect=SystemExit("build failed")) as gate, \
                    patch("repos.subprocess.run") as command, patch("repos.push_main") as push:
                with self.assertRaisesRegex(SystemExit, "build failed"):
                    repos.release("1.5.1", build_local=True)
                gate.assert_called_once_with("1.5.1", "local" if retry else "base", retry=retry, build_local=True)
                command.assert_not_called()
                push.assert_not_called()


@patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
            GITHUB_REPOSITORY="hacash/fullnode", OPERATION="draft",
            CANDIDATE_RUN="123", CANDIDATE_ATTEMPT="2", CANDIDATE_ID="777",
            GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", GITHUB_SHA="a" * 40)
class DraftTests(unittest.TestCase):
    def setUp(self):
        repo = dict(full_name="hacash/fullnode")
        self.run_data = dict(id=123, run_attempt=2, path=".github/workflows/release.yml",
                             event="workflow_dispatch", head_branch="main", head_sha="a" * 40,
                             head_repository=repo, repository=repo, status="completed",
                             conclusion="success")
        self.artifact = dict(id=777, name="candidate-123-2", expired=False, digest="sha256:test")
        self.drafts = []
        self.enterContext(patch("github.api", side_effect=self.api))
        self.enterContext(patch("github.repos.git", return_value="Release candidate v" + build.version()))
        self.enterContext(patch("github.subprocess.run"))

    def api(self, path, *args):
        if path == "actions/runs/123/attempts/2":
            return self.run_data
        if path == "actions/runs/123/artifacts?name=candidate-123-2":
            return dict(artifacts=[self.artifact])
        if path.startswith("git/matching-refs/"):
            return []
        if path == "releases?per_page=100":
            return [self.drafts]
        if path == "releases":
            self.assertIn("draft=true", args)
            self.assertIn("target_commitish=" + "a" * 40, args)
            self.assertIn("generate_release_notes=true", args)
            self.drafts.append(dict(id=42, draft=True, prerelease=False, tag_name="v" + build.version(),
                                    target_commitish="a" * 40, assets=[], html_url="draft-url"))
        elif path != "releases/42":
            self.fail(f"Unexpected API call {path} {args}")
        return self.drafts[0]

    def test_preview_only_dispatches_candidate(self):
        sha = self.run_data["head_sha"]
        with patch("github.repos.git", side_effect=["", sha]), patch("github.gh") as gh, \
                patch("github.api", side_effect=[{"sha": sha}, {"workflow_runs": []}]):
            github.preview(push=False, force=False)
            gh.assert_called_once_with("workflow", "run", "release.yml", "--ref", "main",
                                       "-f", f"expected_sha={sha}")

    def test_dispatch_draft_for_exact_attempt(self):
        self.artifact["expires_at"] = "later"
        with patch("github.gh") as gh:
            github.dispatch("draft", "123.2")
            gh.assert_called_once_with("workflow", "run", "draft.yml", "--ref", "main",
                                       "-f", "operation=draft", "-f", "run_id=123", "-f", "attempt=2")

    def test_manual_promotion_guards(self):
        github.approved()
        for key, value in [("head_branch", "feature"), ("conclusion", "failure"),
                           ("event", "pull_request"), ("run_attempt", 3)]:
            with self.subTest(key=key), patch.dict(self.run_data, {key: value}), self.assertRaises(SystemExit):
                github.approved()
        with patch.dict(self.run_data, event="push"):
            github.approved()
            with patch("repos.git", return_value="ordinary commit"), self.assertRaises(SystemExit):
                github.approved()
        self.artifact["expired"] = True
        with self.assertRaises(SystemExit):
            github.approved()

    @patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_run")
    def test_automatic_draft_requires_successful_push_and_cannot_publish(self):
        with self.assertRaises(SystemExit):
            github.approved()  # Manual preview
        with patch.dict(self.run_data, event="push"):
            github.approved()
            with patch.dict(os.environ, OPERATION="publish"), self.assertRaises(SystemExit):
                github.approved()
            with patch.dict(self.run_data, conclusion="failure"), self.assertRaises(SystemExit):
                github.approved()
            with patch("repos.git", return_value="ordinary commit"), self.assertRaises(SystemExit):
                github.approved()

    @patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_run")
    def test_assemble_and_resume_draft(self):
        self.run_data["event"] = "push"
        # Simulate a runtime-only rerun with all ten packages from attempt one.
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        os.environ["GITHUB_STEP_SUMMARY"] = "summary"
        source = candidate.identity(123)
        locks = dict.fromkeys(repos.LOCKFILES, "test")
        locks["fullnode/Cargo.lock"] = source["cargo_lock_sha256"]
        packages = Path("packages")
        for label in candidate.TARGETS:
            attempt = 2 if label == "sdk" else 1
            folder = Path("package")
            folder.mkdir()
            file = folder / candidate.filename(label)
            file.write_bytes(label.encode())
            info = dict(label=label, filename=file.name, sha256=candidate.sha(file),
                        bytes=file.stat().st_size, build_attempt=1, tools=["cargo"], commands=["build"],
                        bridge={"sdk": "test"}, locks=locks, docker_image="sha256:" + "b" * 64)
            candidate.write_json(folder / "build-info.json", dict(source=source, formats={"chain_id": 0},
                                                                  package=info))
            build.checksums([file], folder / "SHA256SUMS")
            with patch.dict(os.environ, PASSED_LABEL=label, GITHUB_RUN_ATTEMPT=str(attempt)):
                candidate.accept(label)
            proof = packages / f"passed-{label}-{attempt}"
            proof.mkdir(parents=True)
            Path("acceptance.json").rename(proof / "acceptance.json")
            folder.rename(packages / f"package-{label}-1")
        inventory = [dict(name=p.name, id=i, expired=False) for i, p in enumerate(packages.iterdir(), 1)]
        with patch("github.artifacts", return_value=inventory):
            self.assertEqual(len(set(github.accepted_ids())), 20)
            inventory.pop()
            with self.assertRaises(SystemExit):
                list(github.accepted_ids())
        candidate.assemble(packages, Path("assets"))

        def upload(draft, path):
            draft["assets"].append(dict(name=path.name, state="uploaded", digest="sha256:" + candidate.sha(path)))
            if len(draft["assets"]) == 3:
                raise OSError("interrupted")

        with patch("candidate.identity", return_value=source), patch("github.upload", side_effect=upload) as send:
            with self.assertRaises(OSError):
                github.promote()
            github.promote()
            github.promote()
            self.assertEqual(send.call_count, 12)
            self.assertEqual(len(self.drafts), 1)
            self.assertEqual(len(self.drafts[0]["assets"]), 12)
            self.assertIn("draft-url", Path("summary").read_text())
            Path("assets/SHA256SUMS").write_text("invalid")
            with self.assertRaises(SystemExit):
                github.promote()


class ConfigurationTests(unittest.TestCase):
    def test_local_build_preserves_operator_settings_and_installs_reference(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for program, stem in build.CONFIGS.items():
                config = folder / (stem + ".config.ini")
                config.write_text("operator settings")
                active, reference = build.config_file(program, folder)
                self.assertEqual(active.read_text(), "operator settings")
                self.assertEqual(reference.name, config.name + ".example")
                self.assertTrue(reference.read_bytes())

    @patch.dict(os.environ, SOURCE_DATE_EPOCH="1700000000")
    def test_native_archives_contain_both_templates_and_checksums(self):
        with TemporaryDirectory() as tmp, patch.object(build, "DIST", Path(tmp)), \
                patch.object(build, "programs", return_value=()), \
                patch.object(build.macos, "target", return_value=None):
            expected = {stem + suffix for stem in build.CONFIGS.values()
                        for suffix in (".config.ini", ".config.ini.example")}
            for label in ("linux-x64", "windows-x64"):
                with patch.object(build, "platform_name", return_value=label):
                    archive = build.package("native", Path(tmp))
                if archive.suffix == ".zip":
                    with build.zipfile.ZipFile(archive) as z:
                        files = {name: z.read(name) for name in z.namelist()}
                else:
                    with build.tarfile.open(archive) as tar:
                        files = {name: tar.extractfile(name).read() for name in tar.getnames()}
                sums = files.pop("SHA256SUMS").decode("ascii")
                self.assertEqual(set(files), expected)
                for name, data in files.items():
                    self.assertIn(f"{build.hashlib.sha256(data).hexdigest()}  {name}\n", sums)
                    parsed = configparser.ConfigParser(interpolation=None)
                    parsed.read_string(data.decode("utf8"))
                    if "worker.config.ini" in name:
                        self.assertIn("connect", parsed["worker"])
                        self.assertIn("threads", parsed["worker"])
                        if name.endswith(".example"):
                            self.assertIn("notice_wait_secs", parsed["worker"])
                            self.assertEqual(parsed["gpu"]["enable"], "false")
                    if name.startswith("hascan."):
                        self.assertIn("hascan.server", parsed)
                    for section in parsed.sections():
                        for key, value in parsed.items(section):
                            if (name, section, key) == ("hascan.config.ini", "database", "small_machine"):
                                self.assertEqual(value, "false")
                            elif value in ("true", "false"):
                                self.assertEqual(value, "true" if name.endswith(".ini") else "false",
                                                 f"{name} [{section}] {key}")
