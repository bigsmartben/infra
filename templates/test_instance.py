import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InstanceTests(unittest.TestCase):
    def test_inventory(self):
        subprocess.run([sys.executable, "scripts/infra.py", "check"], check=True, cwd=ROOT)

    def test_topology_is_generated_from_these_facts(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import topology
        self.assertTrue(topology.verify(ROOT))
        document = topology.load(ROOT / topology.PATH)
        for link in document["connections"].values():
            self.assertIn(link["to"], document["endpoints"])
            self.assertTrue(link["operations"])

    def test_consistency_gate(self):
        gate = (ROOT / ".github/workflows/consistency.yml").read_text(encoding="utf-8")
        for guard in ("ubuntu-24.04", "cmdb/candidate/**", "topology.py verify", "persist-credentials: false",
                      "name: consistency", "contents: read", "scripts/infra.py check --schema"):
            self.assertIn(guard, gate)
        for forbidden in ("self-hosted", "secrets.", "pull_request_target"):
            self.assertNotIn(forbidden, gate)

    def test_optional_build_adapter(self):
        record = json.loads((ROOT / ".infra.json").read_text(encoding="utf-8"))
        workflow = (ROOT / ".github/workflows/deploy.yml").read_text(encoding="utf-8")
        for value in ("format('infra-{0}', inputs.executor || inputs.target)", "Authorize private operation",
                      "Execute lifecycle operation", "scripts/execute.py", "steps.lifecycle.outputs.receipt",
                      "contents: read", "actions: read", "deploy", "start", "stop", "restart", "status"):
            self.assertIn(value, workflow)
        self.assertNotIn("ubuntu-24.04", workflow)
        self.assertNotIn("windows-latest", workflow)
        self.assertIn("receipt.json", (ROOT / "scripts/execute.py").read_text(encoding="utf-8"))
        self.assertNotIn("workflow run", workflow)
        self.assertNotIn("client-job.ps1", workflow.lower())
        self.assertNotIn("store portable build", workflow.lower())
        if record.get("build_image"):
            self.assertIn(record["build_image"], (ROOT / "scripts/execute.py").read_text(encoding="utf-8"))

    def test_fixed_jobs(self):
        record = json.loads((ROOT / ".infra.json").read_text())
        self.assertTrue(record["infrastructure"])
        identity = record["identity"]
        for name in ("runner-check", "device-access"):
            job = (ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8")
            for key in ("owner", "owner_id", "repository", "repo_id"):
                self.assertIn("'" + str(identity[key]) + "'", job)
            for guard in ("refs/heads/main", "github.triggering_actor", "contents: read",
                          "Unregistered runner", "GITHUB_SHA", "job.ps1"):
                self.assertIn(guard, job)
            self.assertNotIn("actions/checkout", job)
