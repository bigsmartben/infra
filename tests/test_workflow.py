import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import workflow


class Engineering(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = self.root / "receipt.json"
        self.sha = "a" * 40

    def test_local_uses_dirty_tree_without_origin_or_private_resources(self):
        def run(*args):
            return subprocess.check_output(args, cwd=self.root, text=True).strip()
        run("git", "init", "-q", "-b", "work")
        (self.root / "scripts").mkdir()
        (self.root / "scripts/build.py").write_text(
            'from pathlib import Path\nprint(Path("input").read_text())')
        (self.root / "input").write_text("before")
        run("git", "add", ".")
        run("git", "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base")
        (self.root / "input").write_text("uncommitted")
        with patch.object(workflow.adapters, "gh", side_effect=AssertionError):
            info = workflow.inspect(self.root)
            self.assertIn("scripts/build.py", info["files"])
            self.assertEqual(info["branch"], "work")
            self.assertTrue(info["dirty"])
            self.assertEqual(run(sys.executable, "scripts/build.py"), "uncommitted")
            self.assertEqual(run("git", "status", "--porcelain"), "M input")
            self.assertEqual(info, workflow.inspect(self.root))

    def test_cli_local_plan_first_build_recovery_and_incremental(self):
        workspace = self.root/"business"
        sub = workspace/"desktop"
        sub.mkdir(parents=True)
        (workspace/"AGENTS.md").write_text("Use the existing entry")
        (sub/"package.py").write_text(
            "import os\nfrom pathlib import Path\n"
            "assert 'GH_TOKEN' not in os.environ\n"
            "p=Path('counter')\np.write_text(p.read_text()+'x' if p.exists() else 'x')\n"
            "Path('demo.bin').write_bytes(Path('source').read_bytes())\n")
        (sub/"source").write_text("base")
        git = ["git", "-C", str(workspace)]
        subprocess.run(git+["init", "-b", "work", "-q"], check=True)
        subprocess.run(git+["add", "."], check=True)
        subprocess.run(git+["-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base"],
                       check=True)
        (sub/"source").write_text("uncommitted")
        env = dict(os.environ, GH_TOKEN="must not be passed")
        for key in ("GITHUB_ACTIONS", "RUNNER_NAME", "RUNNER_ENVIRONMENT"):
            env.pop(key, None)
        def cli(*args, ok=True):
            p = subprocess.run([sys.executable, str(ROOT/"scripts/workflow.py"), *args],
                               cwd=sub, capture_output=True, env=env)
            self.assertEqual(p.returncode == 0, ok, p.stderr)
            return json.loads(p.stdout) if ok else p.stderr
        info = cli("inspect")
        self.assertIn("desktop/package.py", info["files"])
        self.assertIn("AGENTS.md", info["files"])
        build = ["local", "--artifact", "demo.bin", "--state", self.state]
        command = ["--", sys.executable, "package.py"]
        self.assertFalse(cli(*build, "--plan-only", *command)["dispatched"])
        self.assertFalse(self.state.exists())
        self.assertFalse((sub/"counter").exists())
        with patch.dict(env, RUNNER_NAME="infra-demo"):
            self.assertIn(b"Runner adapter", cli(*build, *command, ok=False))
        receipt = cli(*build, *command)
        self.assertEqual(receipt["branch"], "work")
        self.assertTrue(receipt["dirty"])
        self.assertEqual(list(receipt["files"].values()), [hashlib.sha256(b"uncommitted").hexdigest()])
        self.assertEqual(cli("recover", self.state)["files"], receipt["files"])
        cli(*build, *command, ok=False)
        (workspace/"mobile").mkdir()
        (workspace/"mobile/build.gradle").touch()
        self.assertIn("mobile/build.gradle", cli("inspect")["files"])
        self.assertEqual(cli("recover", self.state)["files"], receipt["files"])
        (sub/"demo.bin").write_text("tampered")
        cli("recover", self.state, ok=False)
        self.assertEqual((sub/"counter").read_text(), "x")
        self.assertEqual((sub/"source").read_text(), "uncommitted")
        self.assertFalse((workspace/".infra").exists())

    def test_local_state_path_validation(self):
        workspace = self.root / "business"
        sub = workspace / "desktop"
        sub.mkdir(parents=True)
        subprocess.run(["git", "-C", str(workspace), "init", "-b", "work", "-q"], check=True)
        env = dict(os.environ)
        for key in ("GITHUB_ACTIONS", "RUNNER_NAME", "RUNNER_ENVIRONMENT"):
            env.pop(key, None)

        def cli(artifact, state, ok=True):
            cmd = [sys.executable, str(ROOT / "scripts/workflow.py"), "local",
                   "--artifact", artifact, "--state", str(state), "--",
                   sys.executable, "-c", f"from pathlib import Path; Path({artifact!r}).write_bytes(b'ok')"]
            p = subprocess.run(cmd, cwd=sub, capture_output=True, env=env)
            self.assertEqual(p.returncode == 0, ok, p.stderr)
            return json.loads(p.stdout) if ok else p.stderr

        cli("out-rel.bin", "../../receipt-rel.json")
        self.assertTrue((self.root / "receipt-rel.json").is_file())
        if os.name == "nt":
            import ctypes
            long_dir = self.root / "very_long_directory_name_for_83"
            long_dir.mkdir()
            buf = ctypes.create_unicode_buffer(1024)
            if ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buf, 1024):
                short_dir = Path(buf.value)
                if short_dir != long_dir.resolve():
                    cli("out-short.bin", short_dir / "receipt-short.json")
                    self.assertTrue((long_dir / "receipt-short.json").is_file())
        self.assertIn(b"outside the workspace", cli("out-in.bin", workspace / "inside.json", ok=False))
        self.assertFalse((sub / "out-in.bin").exists())
        link_state = self.root / "receipt-link.json"
        try:
            link_state.symlink_to(self.root / "receipt-rel.json")
        except OSError:
            pass
        else:
            self.assertIn(b"outside the workspace", cli("out-link.bin", link_state, ok=False))
            self.assertFalse((sub / "out-link.bin").exists())

    def test_private_discovery_requires_positive_identity_and_live_main(self):
        r = workflow.runtime
        record = json.loads((ROOT/"contracts/examples.json").read_bytes())["project"]
        routes = {"projects": {}}
        with (patch.object(r, "_git_out", return_value="git@github.com:example/demo.git"),
              patch.object(r, "bound_main", return_value=({"repository": "example/fleet"}, self.sha)),
              patch.object(r, "_gh", return_value=json.dumps(dict(id=123, full_name="example/demo"))),
              patch.object(r, "remote_json", return_value=routes) as read):
            def discover():
                return workflow.private_status(self.root)
            self.assertEqual(discover()["status"], "unregistered")
            read.assert_called_once_with("example/fleet", self.sha, "inventory.json")
            routes["projects"]["demo"] = {}
            self.assertEqual(discover()["status"], "review_legacy")
            routes["projects"]["demo"] = record
            self.assertEqual(discover()["grants"][0]["entry"], record["grants"][0]["entry"])
            record["status"] = "revoked"
            self.assertEqual(discover()["status"], "revoked")
            self.assertFalse(discover()["grants"])
            record["repo_id"] += 1
            with self.assertRaisesRegex(ValueError, "identity"):
                discover()
            read.side_effect = PermissionError("forbidden")
            with self.assertRaises(PermissionError):
                discover()

    def test_business_workflow_separate_from_cmdb(self):
        args = workflow.parser().parse_args(["ci", "ci.yml", "--ref", "work", "--sha", self.sha,
                                             "--require", "build", "--step", "build::package",
                                             "--state", str(self.state)])
        calls = []
        step = dict(name="package", conclusion="success")
        event = "workflow_dispatch"
        def api(path):
            if path == "user":
                return {"id": 8}
            self.assertTrue(path.startswith("repos/example/app"))
            if path.endswith("example/app"):
                return dict(id=21, full_name="example/app")
            if path.endswith("/workflows/ci.yml"):
                return dict(state="active", path=".github/workflows/ci.yml")
            if path.endswith("/commits/work"):
                return dict(sha=self.sha)
            if "/runs?" in path:
                return {"workflow_runs": []}
            if path.endswith("/runs/56/attempts/2"):
                return api("repos/example/app/actions/runs/56")
            if path.endswith("/runs/56"):
                return dict(id=56, path=".github/workflows/ci.yml", repository=dict(id=21),
                            event=event, head_branch="work", head_sha=self.sha,
                            actor=dict(id=8), triggering_actor=dict(id=8), run_attempt=2,
                            status="completed", conclusion="success", html_url="https://example.org")
            if "/attempts/2/jobs?" in path:
                return dict(jobs=[dict(name="build", conclusion="success", steps=[step])])
            self.fail(path)
        def call(*command):
            calls.append(command)
            return "https://github.com/example/app/actions/runs/56"
        with patch.object(workflow.runtime, "_git_out", return_value="https://github.com/example/app.git"):
            self.assertFalse(workflow.ci(args, api, call)["dispatched"])
            self.assertFalse(self.state.exists())
            self.assertFalse(calls)
            args.dispatch = True
            self.assertEqual(workflow.ci(args, api, call)["attempt"], 2)
            args.dispatch, args.rebuild = False, True
            with self.assertRaisesRegex(ValueError, "fresh receipt"):
                workflow.ci(args, api, call)
            args.rebuild, args.run = False, 56
            self.assertEqual(workflow.ci(args, api, call)["run"], 56)
            args.attempt, args.download, args.artifact_id = 2, self.root/"history", 9
            with patch.object(workflow.adapters, "download", return_value={"artifact": 9}) as download:
                self.assertEqual(workflow.ci(args, api, call)["artifact"]["artifact"], 9)
                self.assertEqual(download.call_args.kwargs["artifact_id"], 9)
            args.attempt, args.download, args.artifact_id = None, None, None
            args.event = event = "push"
            with self.assertRaisesRegex(ValueError, "differs from receipt"):
                workflow.ci(args, api, call)
            args.state = None
            self.assertFalse(workflow.ci(args, api, call)["dispatched"])
            args.run = None
            with self.assertRaisesRegex(ValueError, "existing push"):
                workflow.ci(args, api, call)
            args.run = 56
            step["conclusion"] = "skipped"
            with self.assertRaisesRegex(ValueError, "Required step"):
                workflow.ci(args, api, call)
            args.sha = "b"*40
            with self.assertRaisesRegex(ValueError, "Run does not match"):
                workflow.ci(args, api, call)
            self.assertEqual(calls, [("workflow", "run", "ci.yml", "-R", "example/app", "--ref", "work")])
