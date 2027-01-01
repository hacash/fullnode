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
import repos


@patch.dict(os.environ, GITHUB_SHA="a" * 40, GITHUB_EVENT_NAME="workflow_dispatch")
@patch("github.time.sleep")
@patch("github.repos.ci")
@patch("github.latest")
class CiTests(unittest.TestCase):
    def test_release_marker_does_not_reuse_empty_standalone_ci(self, latest, compile_ci, sleep):
        latest.return_value = dict(conclusion="success", head_commit=dict(message="Release candidate v1.5.1"))
        github.require_ci()
        compile_ci.assert_called_once_with()

    def test_wait_for_push(self, latest, compile_ci, sleep):
        latest.side_effect = [None, dict(status="queued", conclusion=None),
                              dict(conclusion="success", html_url="CI")]
        github.require_ci()
        self.assertEqual(sleep.call_count, 2)
        compile_ci.assert_not_called()

    def test_failure_stops_release(self, latest, compile_ci, sleep):
        latest.return_value = dict(status="completed", conclusion="failure", html_url="CI")
        with self.assertRaisesRegex(SystemExit, "CI failure"):
            github.require_ci()
        compile_ci.assert_not_called()

    def test_manual_without_push_ci(self, latest, compile_ci, sleep):
        latest.return_value = None
        github.require_ci()
        compile_ci.assert_called_once_with()


@patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_run", GITHUB_REF="refs/heads/main",
            GITHUB_REPOSITORY="hacash/fullnode", OPERATION="draft",
            CANDIDATE_RUN="123", CANDIDATE_ATTEMPT="2", CANDIDATE_ID="777",
            GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", GITHUB_SHA="a" * 40)
class DraftTests(unittest.TestCase):
    def setUp(self):
        repo = dict(full_name="hacash/fullnode")
        self.run_data = dict(id=123, run_attempt=2, path=".github/workflows/release.yml",
                             event="push", head_branch="main", head_sha="a" * 40,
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

    def test_automatic_guards(self):
        github.approved()
        for key, value in [("head_branch", "feature"), ("conclusion", "failure"),
                           ("event", "workflow_dispatch"), ("run_attempt", 3)]:
            with self.subTest(key=key), patch.dict(self.run_data, {key: value}), self.assertRaises(SystemExit):
                github.approved()
        with patch.dict(os.environ, OPERATION="publish"), self.assertRaises(SystemExit):
            github.approved()
        with patch("repos.git", return_value="ordinary commit"), self.assertRaises(SystemExit):
            github.approved()
        self.artifact["expired"] = True
        with self.assertRaises(SystemExit):
            github.approved()

    def test_assemble_and_resume_draft(self):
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
                            if value in ("true", "false"):
                                self.assertEqual(value, "true" if name.endswith(".ini") else "false",
                                                 f"{name} [{section}] {key}")
