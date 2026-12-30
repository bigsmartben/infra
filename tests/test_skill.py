import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bootstrap as b
from infra_skill.installer import install


class SkillTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.user = {"login": "example", "id": 111}
        self.repo = dict(full_name="example/fleet", owner=self.user, id=222, private=True,
                         default_branch="main", permissions={"admin": True})
        self.instance = b.identity(self.user, self.repo)

    def test_read_only_discovery(self):
        path = "skills/infra/SKILL.md"
        body = (ROOT / path).read_text(encoding="utf-8")
        self.assertTrue(body.startswith("---\nname: infra\ndescription: "))
        for name in ("README.md", "AGENTS.md"):
            self.assertIn(path, (ROOT / name).read_text(encoding="utf-8"))
        self.assertIn("commits/main", body)
        self.assertIn("?ref=$sha", body)
        with patch.object(b, "BINDING", self.path / "absent"), patch.object(b, "api", return_value=self.user), \
                patch.object(b, "run", return_value="") as run, patch.object(sys, "argv", ["helper", "discover"]):
            b.main()
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[:2], ("gh", "api"))
            self.assertFalse(b.BINDING.exists())

    def test_user_journeys_and_packaged_manuals(self):
        cases = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "features").glob("*.feature"))
        skill = (ROOT / "skills/infra/SKILL.md").read_text(encoding="utf-8")
        for prompt in ("完成本机接入", "升级私有 CMDB", "接入当前项目", "构建当前项目",
                       "把刚才的包安装到手机"):
            self.assertIn(prompt, cases)
            self.assertIn(prompt, skill)
        for prompt in ("在指定设备上构建/部署/启动/停止/重启/探活当前项目", "跑一下完整 CI"):
            self.assertIn(prompt, skill)
        for manual in ("runbooks/bootstrap.md", "runbooks/upgrade.md", "runbooks/ops.md", "docs/project.md",
                       "vault/README.md", "inventory/README.md", "policies/operations.md"):
            self.assertIn(manual, b.CORE)
        for ref in ("runbooks/bootstrap.md", "runbooks/upgrade.md", "runbooks/ops.md", "docs/project.md",
                    "vault/README.md", "inventory/README.md", "policies/operations.md"):
            self.assertIn(ref, skill)
        self.assertNotIn("gh workflow run", skill)

    def test_nondefault_discovery_read_only_and_access_failure(self):
        marker = json.dumps(dict(identity=self.instance))
        rows = json.dumps(dict(nameWithOwner="example/fleet", object=dict(text=marker)))
        with patch.object(b, "run", return_value=rows), patch.object(b, "api", return_value=self.repo):
            self.assertEqual(b.candidates(self.user), ["example/fleet"])
        with patch.object(b, "run", side_effect=PermissionError), self.assertRaises(PermissionError):
            b.candidates(self.user)

    def test_pinned_inventory_not_installed_seed(self):
        import runtime
        import topology
        import cmdb
        sha = "a"*40
        facts = cmdb.load(ROOT)
        facts["devices"]["demo"] = dict(platform="linux", targets=[])
        data = {"user": self.user, "repos/example/fleet": self.repo}
        prefix = "repos/example/fleet/"
        data[prefix+"git/trees/"+sha+"?recursive=1"] = dict(truncated=False, tree=[
            dict(path="inventory/devices/demo.json", type="blob", mode="100644")])
        for path, row in {".infra.json": dict(identity=self.instance), cmdb.INDEX: cmdb.shared(facts),
                          "inventory/devices/demo.json": dict(schema=3, id="demo", data=facts["devices"]["demo"]),
                          topology.PATH: topology.build(facts), "inventory.json": dict(devices={}, projects={})}.items():
            data[prefix+"contents/"+path+"?ref="+sha] = row

        def gh(*args):
            if args[1] == "graphql":
                self.assertIn(sha+":inventory/devices/demo.json", args[3])
                record = data[prefix+"contents/inventory/devices/demo.json?ref="+sha]
                return json.dumps(dict(data=dict(repository=dict(r0=dict(text=json.dumps(record), isTruncated=False)))))
            if args[1] == prefix+"commits/main":
                return sha
            return json.dumps(data[args[-1]])
        with patch.object(runtime, "_gh", side_effect=gh):
            meta, assets, _ = runtime.inventory_source(self.path, binding=self.instance)
            self.assertEqual(meta["commit"], sha)
            self.assertEqual(assets, facts)
            with self.assertRaises(ValueError):
                runtime.inventory_source(self.path, binding=dict(self.instance, repo_id=11))
            data[prefix+"git/trees/"+sha+"?recursive=1"]["truncated"] = True
            with self.assertRaises(ValueError):
                runtime.inventory_source(self.path, binding=self.instance)

    def test_discovered_instance_disappearing_cannot_create_a_new_one(self):
        with patch.object(b, "BINDING", self.path/"missing"), patch.object(b, "api", return_value=self.user), \
             patch.object(b, "candidates", return_value=["example/fleet"]), patch.object(b, "run", return_value="") as run, \
             patch.object(sys, "argv", ["bootstrap", "init"]), self.assertRaisesRegex(ValueError, "Access changed"):
            b.main()
        self.assertEqual(run.call_count, 1)
        self.assertFalse((self.path/"missing").exists())

    def test_identity(self):
        for change in (dict(private=False), dict(owner=dict(id=1)), dict(default_branch="test"),
                       dict(permissions=dict(admin=False)), dict(fork=True), dict(archived=True),
                       dict(full_name="example/unsafe'"), dict(full_name="another/fleet")):
            with self.assertRaises(ValueError):
                b.identity(self.user, dict(self.repo, **change))

    def test_init_then_resume_without_duplicate_create_or_actions(self):
        import base64
        encoded = base64.b64encode(json.dumps({"identity": self.instance}).encode()).decode()
        responses = [self.user, self.repo, [], {"sha": "a"*40}, {"content": encoded},
                     self.user, self.repo, {"sha": "a"*40}, {"content": encoded}]
        calls = []

        def record(*args, cwd=None):
            calls.append(args)
            if args[:2] == ("gh", "api"):
                return "example/fleet" if b.BINDING.exists() else ""
            if "push" in args:
                self.assertTrue((cwd / ".github/workflows/runner-check.yml").is_file())
                self.assertTrue((cwd / b.MARKER).exists())
            return ""

        with patch.object(b, "BINDING", self.path / "binding"), patch.object(b, "api", side_effect=responses), \
                patch.object(b, "run", side_effect=record), \
                patch.object(sys, "argv", ["helper", "init", "--repo", "example/fleet"]):
            b.main()
            b.main()
        self.assertEqual(calls.count(("gh", "repo", "create", "example/fleet", "--private")), 1)
        self.assertEqual(sum("push" in c for c in calls), 1)
        self.assertFalse(any("workflow" in c for c in calls))

    def test_four_scenarios_and_installation_contract(self):
        skill = (ROOT / "skills/infra/SKILL.md").read_text(encoding="utf-8")
        for heading in ("1. Bootstrap（设施接入与换机）", "2. Upgrade（实例更新与同步）",
                        "3. Ops（设备互联与日常运维）", "4. Project（项目接入与全生命周期执行）"):
            self.assertIn("## " + heading, skill)
        self.assertEqual(len(list((ROOT / "skills").glob("*/SKILL.md"))), 1)
        import tomllib
        package = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(list(package["project"]["scripts"]), ["install-skill"])
        self.assertIn("features", package["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"])

    def test_empty_instance_and_fixed_jobs(self):
        b.render(self.path, self.instance)
        b.check(self.path)
        for name in b.SEEDS:
            self.assertFalse(any(v for k,v in json.loads((self.path / name).read_text()).items() if k != "schema"))
        for name, data in b.payload(self.instance).items():
            self.assertNotRegex(
                data,
                rb"@[A-Z_]+@|tail[0-9a-f]{4,}\.ts\.net|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AGE-SECRET-KEY-1[A-Z0-9]+",
            )
        self.assertEqual(len(list((self.path / ".github/workflows").iterdir())), 6)
        self.assertTrue((self.path / "topology/physical.json").is_file())
        self.assertTrue((self.path / "scripts/execute.py").is_file())
        self.assertTrue((self.path / "scripts/windows/bridge-job.ps1").is_file())
        self.assertTrue((self.path / "scripts/windows/bridge-owner.py").is_file())
        b.render(self.path, self.instance, upgrade=True)
        self.assertEqual(len(list((self.path / ".github/workflows").iterdir())), 6)
        b.check(self.path)
        gate = (self.path / ".github/workflows/consistency.yml").read_text(encoding="utf-8")
        for guard in ("github.repository_id == '222'", "ubuntu-24.04", "cmdb/candidate/**", "topology.py verify",
                      "persist-credentials: false", "name: consistency"):
            self.assertIn(guard, gate)
        for job in ("device-access", "runner-check"):
            content = (self.path / f".github/workflows/{job}.yml").read_text(encoding="utf-8")
            self.assertIn("github.repository_id == '222'", content)
            self.assertIn("github.actor_id == '111'", content)
            self.assertIn("DevInfra-222", content)
            self.assertNotIn("actions/checkout", content)
        self.assertIn("actions.runner.example-fleet.", (self.path / "scripts/windows/prepare.ps1").read_text())

    def test_local_validation_failure_is_not_a_github_permission_error(self):
        import subprocess
        failure = subprocess.CompletedProcess([], 1, b"", b"test failed line 403: synthetic-401")
        with patch.object(b.subprocess, "run", return_value=failure):
            with self.assertRaisesRegex(RuntimeError, "Local instance validation"):
                b.run(sys.executable, "-m", "unittest")
            with self.assertRaises(ValueError):
                b.run("gh", "api", "user")
            failure.stderr = b"gh: Forbidden (HTTP 403)"
            with self.assertRaises(PermissionError):
                b.run("gh", "api", "user")

    def test_opt_in_adapter_survives_a_normal_upgrade(self):
        self.path = self.path/"synthetic-403"
        self.path.mkdir()
        image = "localhost/example@sha256:" + "a"*64
        b.render(self.path, self.instance)
        b.render(self.path, self.instance, upgrade=True, build_image=image)
        b.render(self.path, self.instance, upgrade=True)
        self.assertIn(image, (self.path/"scripts/execute.py").read_text())
        self.assertEqual(json.loads((self.path/".infra.json").read_bytes())["build_image"], image)
        b.check(self.path)

    def test_non_destructive_upgrade(self):
        b.render(self.path, self.instance)
        records = self.path / "inventory.json"
        records.write_text('{"projects":{"demo":{}},"devices":{}}')
        marker = json.loads((self.path / b.MARKER).read_text(encoding="utf-8"))
        marker["custom"] = ["scripts/execute.py", ".github/workflows/deploy.yml"]
        (self.path / b.MARKER).write_text(json.dumps(marker))
        script = self.path / "scripts/execute.py"
        script.write_text("# private adapter")
        deploy = self.path / ".github/workflows/deploy.yml"
        deploy.write_text("# custom")
        report = b.render(self.path, self.instance, upgrade=True)
        self.assertEqual(report["projects_pending_review"], ["demo"])
        self.assertEqual(script.read_text(), "# private adapter")
        self.assertEqual(deploy.read_text(), "# custom")
        with self.assertRaisesRegex(ValueError, "Existing private adapter"):
            b.render(self.path, self.instance, upgrade=True, build_image="localhost/demo@sha256:"+"a"*64)
        self.assertEqual(deploy.read_text(), "# custom")
        self.assertEqual(script.read_text(), "# private adapter")
        self.assertIn("demo", records.read_text())
        with self.assertRaises(ValueError):
            b.render(self.path, self.instance)
        (self.path / "scripts/onboard.py").write_text("# manual edit")
        with self.assertRaises(ValueError):
            b.render(self.path, self.instance, upgrade=True)
        with self.assertRaises(ValueError):
            b.render(self.path, dict(self.instance, repo_id=3), upgrade=True)

    def test_upgrade_adopts_unmanaged_legacy_adapter_and_cleans_retired_docs(self):
        b.render(self.path, self.instance)
        marker = json.loads((self.path / b.MARKER).read_text(encoding="utf-8"))
        marker["managed"].pop("scripts/execute.py", None)
        marker["managed"].pop(".github/workflows/deploy.yml", None)
        (self.path / b.MARKER).write_text(json.dumps(marker))
        (self.path / "scripts/execute.py").write_text("# legacy unmanaged adapter")
        (self.path / ".github/workflows/deploy.yml").write_text("# legacy unmanaged workflow")
        (self.path / "runbooks/onboard.md").write_text("# old onboard")
        (self.path / "docs/deploy.md").write_text("# old deploy")
        (self.path / "scripts/windows/client-job.ps1").write_text("# old client")
        report = b.render(self.path, self.instance, upgrade=True)
        self.assertEqual(report["adopted_managed"], [".github/workflows/deploy.yml", "scripts/execute.py"])
        self.assertFalse((self.path / "runbooks/onboard.md").exists())
        self.assertFalse((self.path / "docs/deploy.md").exists())
        self.assertFalse((self.path / "scripts/windows/client-job.ps1").exists())
        self.assertIn("Execute lifecycle operation", (self.path / ".github/workflows/deploy.yml").read_text(encoding="utf-8"))
        self.assertNotIn("# legacy unmanaged", (self.path / "scripts/execute.py").read_text(encoding="utf-8"))

    def test_binding_requires_remote_marker(self):
        import base64
        record = {"identity": self.instance}
        encoded = base64.b64encode(json.dumps(record).encode()).decode()
        def pinned(path):
            if path.endswith("/commits/main"):
                return {"sha": "a"*40}
            self.assertTrue(path.endswith("?ref="+"a"*40))
            return {"content": encoded}
        with patch.object(b, "BINDING", self.path / "binding"), patch.object(b, "api", side_effect=pinned):
            b.bind(self.instance)
            b.bind(self.instance)
            with self.assertRaises(ValueError):
                b.bind(dict(self.instance, repo_id=42), replace=True)
            self.assertEqual(json.loads(b.BINDING.read_text()), self.instance)

    def test_installer_idempotent_protects_local_edits(self):
        src = self.path / "source"
        dest = self.path / "user/infra"
        (src / "scripts").mkdir(parents=True)
        (src / "scripts/bootstrap.py").write_text("")
        (src / "SKILL.md").write_text("v1")
        install(src, dest)
        install(src, dest)
        (src / "SKILL.md").write_text("v2")
        install(src, dest)
        self.assertEqual((dest / "SKILL.md").read_text(), "v2")
        (dest / "SKILL.md").write_text("edited")
        with self.assertRaises(ValueError):
            install(src, dest)
