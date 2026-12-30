"""Synthetic acceptance tests for #14: two-layer contract, generated topology, atomic gated writes, adapters."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import adapters
import cmdb
import migrate
import runtime
import topology
import transaction

A = "SHA256:" + "A" * 43
B = "SHA256:" + "B" * 43
C = "SHA256:" + "C" * 43
SSH = ["sftp.get", "sftp.list", "sftp.put", "ssh.exec"]


def fleet():
    """Synthetic facts: two formal nodes, an admin client, a USB phone, GitHub as external node."""
    a = {k: {} for k in cmdb.SHARED + cmdb.GROUPS}
    a["hosted_targets"] = []
    dev = a["devices"]
    dev["win-a"] = dict(platform="windows", hostname="win-a", targets=[])
    dev["linux-b"] = dict(platform="linux", hostname="linux-b", targets=[])
    dev["mac-c"] = dict(platform="macOS", hostname="mac-c", targets=[])
    dev["phone"] = dict(platform="android", hostname="phone", targets=[], via="win-a")
    dev["github.com"] = dict(platform="external", hostname="github.com", targets=[])
    for i, name in enumerate(("win-a", "linux-b", "mac-c")):
        a["tailscale"][name] = dict(node_id="n" + name.replace("-", ""), node=name, fqdn=name + ".tail.invalid",
                                    address=f"100.64.0.{i + 1}")
    a["tailscale"]["win-a"]["host_fingerprint"] = A
    a["tailscale"]["linux-b"]["host_fingerprint"] = B
    svc = a["services"]
    tcp = lambda port, features, interface="tailscale": dict(protocol="ssh", transport="tcp", port=port,
                                                             interface=interface, features=features)
    svc["sshd-win-a"] = dict(device="win-a", name="sshd", endpoint=tcp(22, ["exec", "sftp"]))
    svc["sshd-linux-b"] = dict(device="linux-b", name="ssh", endpoint=tcp(22, ["exec", "sftp"]))
    svc["ssh-agent-win-a"] = dict(device="win-a", name="ssh-agent",
                                  endpoint=dict(protocol="ssh-agent", transport="named-pipe", features=["sign"]))
    svc["adb-phone"] = dict(device="phone", name="adb",
                            endpoint=dict(protocol="adb", transport="usb", features=["install", "shell"]))
    svc["actions-github.com"] = dict(device="github.com", name="actions", endpoint=dict(
        protocol="https", transport="tcp", port=443, interface="public", features=["actions"]))
    a["runners"]["infra-win-a"] = dict(device="win-a")
    links = a["connections"]
    links["exchange"] = {"from": "win-a", "to": "linux-b", "service": "sshd-linux-b", "route": "tailscale",
                         "operations": ["sftp.get", "sftp.list", "sftp.put"], "paths": ["/srv/exchange"],
                         "user": "exchange", "client_fingerprint": C, "host_fingerprint": B,
                         "identity": "~/.ssh/exchange/id_ed25519", "verified_on": "2026-01-02"}
    links["admin"] = {"from": "mac-c", "to": "linux-b", "service": "sshd-linux-b", "route": "tailscale",
                      "operations": SSH, "user": "ops", "client_fingerprint": A, "host_fingerprint": B}
    links["agent-win-a"] = {"from": "win-a", "to": "win-a", "service": "ssh-agent-win-a", "route": "local",
                            "operations": ["ssh-agent.sign"]}
    links["usb-phone"] = {"from": "win-a", "to": "phone", "service": "adb-phone", "route": "usb",
                          "operations": ["adb.install", "adb.shell"]}
    links["outbound-infra-win-a"] = {"from": "win-a", "to": "github.com", "service": "actions-github.com",
                                     "route": "outbound", "operations": ["actions.pull"]}
    return a


def reviewed():
    return json.loads((ROOT/"contracts/examples.json").read_text(encoding="utf-8"))["project"]


def shuffled(value, rng):
    if isinstance(value, dict):
        keys = list(value)
        rng.shuffle(keys)
        return {k: shuffled(value[k], rng) for k in keys}
    if isinstance(value, list):
        return [shuffled(v, rng) for v in value]
    return value


class FactContract(unittest.TestCase):
    def git_facts(self):
        a = fleet()
        a["services"]["git"] = dict(device="github.com", endpoint=dict(
            protocol="ssh", transport="tcp", port=22, interface="public", features=["git"]))
        a["connections"]["git"] = dict(a["connections"]["admin"], to="github.com", service="git",
                                        route="git", check="git-auth", host_key_type="ssh-rsa",
                                        operations=["git.fetch", "git.push"])
        return a

    def test_git_key_metadata_is_not_a_device_key_policy(self):
        a = self.git_facts()
        topology.check_facts(a)
        topology.validate(topology.build(a))
        for name, change in (("admin", dict(host_key_type="ssh-rsa")), ("git", dict(check="hostname")),
                             ("git", dict(host_key_type="other")), ("git", dict(operations=["ssh.exec"])),
                             ("exchange", dict(verified_on="2026-02-29")), ("admin", dict(extra=True))):
            with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                bad = copy.deepcopy(a)
                bad["connections"][name].update(change)
                topology.check_facts(bad)

    @unittest.skipUnless(importlib.util.find_spec("jsonschema"), "requires jsonschema")
    def test_draft_validation_checks_files_and_nested_definitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cmdb.write(root, self.git_facts())
            topology.write(root)
            cmdb.check_schema(root)
            for path, field, invalid in (
                ("inventory/devices/win-a.json", (), {"schema": 2}),
                ("inventory/services/git.json", ("data", "endpoint"), {"port": 0}),
                ("inventory/connections/git.json", ("data",), {"check": "hostname"}),
                ("inventory/connections/admin.json", ("data",), {"host_key_type": "ssh-rsa"}),
                ("inventory/connections/admin.json", ("data",), {"verified_on": "2026-02-29"}),
                (topology.PATH, ("nodes", "win-a"), {"lifecycle": "retired"}),
            ):
                with self.subTest(path=path, field=field):
                    file = root / path
                    original = file.read_bytes()
                    row = value = json.loads(original)
                    for key in field:
                        value = value[key]
                    value.update(invalid)
                    file.write_bytes(json.dumps(row).encode())
                    with self.assertRaisesRegex(ValueError, "schema failed"):
                        cmdb.check_schema(root)
                    file.write_bytes(original)

    def test_valid_fleet_and_rejected_facts(self):
        a = fleet()
        topology.check_facts(a)
        cases = [
            ("services", "sshd-linux-b", dict(endpoint=dict(protocol="ssh", transport="named-pipe", port=22,
                                                            features=["exec"]))),
            ("services", "adb-phone", dict(endpoint=dict(protocol="adb", transport="usb", features=["root"]))),
            ("connections", "exchange", dict(operations=["ssh.exec"])),
            ("connections", "exchange", dict(service="missing")),
            ("connections", "exchange", dict(host_fingerprint="SHA256:short")),
            ("connections", "admin", dict(paths=["/srv"], operations=["ssh.exec"])),
            ("connections", "usb-phone", dict(**{"from": "mac-c"})),
            ("connections", "agent-win-a", dict(**{"from": "linux-b"})),
            ("connections", "outbound-infra-win-a", dict(route="tailscale")),
            ("connections", "exchange", dict(host_fingerprint=A)),
            ("connections", "exchange", dict(paths=["relative/dir"])),
            ("connections", "exchange", dict(operations=[])),
            ("devices", "github.com", dict(targets=["x"])),
        ]
        for group, name, change in cases:
            broken = copy.deepcopy(a)
            broken[group][name].update(change)
            with self.subTest(group=group, name=name, change=change), self.assertRaises((ValueError, KeyError)):
                topology.check_facts(broken)
        broken = copy.deepcopy(a)
        broken["connections"]["admin-copy"] = copy.deepcopy(a["connections"]["admin"])
        with self.assertRaises(ValueError):
            topology.check_facts(broken)
        broken["connections"]["admin-copy"]["status"] = "revoked"
        topology.check_facts(broken)
        broken = copy.deepcopy(a)
        broken["connections"]["exchange"]["credential"] = "unknown"
        with self.assertRaises(ValueError):
            topology.check_facts(broken, {"entries": {}})
        broken = copy.deepcopy(a)
        broken["services"]["sshd-linux-b"]["allow_from"] = ["mac-c"]
        with self.assertRaises(ValueError):
            topology.check_facts(broken)

    def test_network_visibility_never_authorizes(self):
        a = fleet()
        document = topology.build(a)
        self.assertNotIn("mac-c", {link["from"] for link in document["connections"].values()} - {"mac-c"})
        self.assertFalse([k for k, link in document["connections"].items()
                          if link["from"] == "linux-b"])


class Builder(unittest.TestCase):
    def test_three_object_types_and_operations_intersection(self):
        document = topology.validate(topology.build(fleet()))
        self.assertEqual(set(document), {"schema", "generator", "inputs", "nodes", "endpoints", "connections"})
        self.assertEqual(document["nodes"]["github.com"]["kind"], "external")
        conns = document["connections"]
        self.assertEqual(conns["exchange"]["operations"], ["sftp.get", "sftp.list", "sftp.put"])
        self.assertEqual(conns["admin"]["operations"], SSH)
        self.assertEqual(conns["exchange"]["to"], conns["admin"]["to"])
        self.assertNotIn("port", document["endpoints"]["ssh-agent-win-a"])
        self.assertNotIn("port", document["endpoints"]["adb-phone"])
        self.assertFalse([e for e in document["endpoints"].values() if e["node"] == "win-a"
                          and e["protocol"] == "https"])
        self.assertEqual(conns["outbound-infra-win-a"]["route"], "outbound")
        # Endpoint features narrow the grant: disable SFTP, keep exec. The fact check also refuses such a grant.
        a = fleet()
        a["services"]["sshd-linux-b"]["endpoint"]["features"] = ["exec"]
        with self.assertRaises(ValueError):
            topology.check_facts(a)
        document = topology.build(a)
        self.assertEqual(document["connections"]["admin"]["operations"], ["ssh.exec"])
        self.assertNotIn("exchange", document["connections"])
        a["connections"]["admin"]["status"] = "revoked"
        self.assertNotIn("admin", topology.build(a)["connections"])

    def test_deterministic_bytes_and_digest(self):
        a = fleet()
        first = topology.encode(topology.build(a))
        rng = random.Random(14)
        for _ in range(20):
            self.assertEqual(topology.encode(topology.build(shuffled(copy.deepcopy(a), rng))), first)
        code = ("import json,sys;sys.path.insert(0,sys.argv[1]);import topology;"
                "sys.stdout.buffer.write(topology.encode(topology.build(json.load(sys.stdin))))")
        other = subprocess.run([sys.executable, "-c", code, str(ROOT / "scripts")], input=json.dumps(a).encode(),
                               capture_output=True, check=True).stdout
        self.assertEqual(other, first)
        self.assertTrue(first.endswith(b"\n") and b"\r\n" not in first)
        a["connections"]["exchange"]["verified_on"] = "2026-01-03"
        self.assertNotEqual(topology.encode(topology.build(a)), first)

    def test_change_types_move_with_facts(self):
        base = fleet()
        before = topology.build(base)
        changes = {
            "add device": lambda a: (a["devices"].__setitem__("linux-d", dict(platform="linux", hostname="d",
                                                                              targets=[])),),
            "install service": lambda a: a["services"].__setitem__("sshd-mac-c", dict(device="mac-c", name="sshd",
                                       endpoint=dict(protocol="ssh", transport="tcp", port=22, interface="tailscale",
                                                     features=["exec"]))),
            "change port": lambda a: a["services"]["sshd-linux-b"]["endpoint"].__setitem__("port", 2222),
            "revoke grant": lambda a: a["connections"]["admin"].__setitem__("status", "revoked"),
            "rotate credential reference": lambda a: a["connections"]["exchange"].__setitem__("client_fingerprint", A),
            "retire node": lambda a: a["devices"]["linux-b"].__setitem__("status", "retired"),
        }
        for label, change in changes.items():
            a = copy.deepcopy(base)
            change(a)
            topology.check_facts(a)
            after = topology.build(a)
            with self.subTest(label):
                self.assertNotEqual(after["inputs"], before["inputs"])
                self.assertNotEqual(topology.encode(after), topology.encode(before))
        a = copy.deepcopy(base)
        changes["change port"](a)
        self.assertEqual(topology.build(a)["endpoints"]["sshd-linux-b"]["port"], 2222)
        a = copy.deepcopy(base)
        changes["revoke grant"](a)
        self.assertNotIn("admin", topology.build(a)["connections"])
        a = copy.deepcopy(base)
        changes["retire node"](a)
        retired = topology.build(a)
        self.assertNotIn("linux-b", retired["nodes"])
        self.assertNotIn("sshd-linux-b", retired["endpoints"])
        self.assertFalse({"exchange", "admin"} & set(retired["connections"]))
        self.assertIn("linux-b", a["devices"])

    def test_new_device_reuses_adapters(self):
        a = fleet()
        a["devices"]["linux-e"] = dict(platform="linux", hostname="linux-e", targets=[])
        a["tailscale"]["linux-e"] = dict(node_id="nlinuxe", node="linux-e", fqdn="linux-e.tail.invalid",
                                         address="100.64.0.9", host_fingerprint=C)
        a["services"]["sshd-linux-e"] = copy.deepcopy(a["services"]["sshd-linux-b"])
        a["services"]["sshd-linux-e"]["device"] = "linux-e"
        a["connections"]["admin-e"] = dict(a["connections"]["admin"], to="linux-e", service="sshd-linux-e",
                                           host_fingerprint=C)
        topology.check_facts(a)
        old, new = topology.build(fleet()), topology.build(a)
        self.assertEqual(set(new["nodes"]) - set(old["nodes"]), {"linux-e"})
        self.assertEqual(new["connections"]["admin-e"]["operations"], SSH)

    def test_tampered_documents_rejected(self):
        document = topology.build(fleet())
        for change in (dict(schema=2), dict(generator="manual"), dict(extra=1)):
            with self.assertRaises(ValueError):
                topology.validate(dict(document, **change))
        broken = copy.deepcopy(document)
        broken["connections"]["exchange"]["to"] = "missing"
        with self.assertRaises(ValueError):
            topology.validate(broken)
        for group, key, change in (
            ("nodes", "win-a", dict(lifecycle="retired")),
            ("nodes", "linux-b", dict(kind="external")),
            ("nodes", "phone", dict(via="mac-c")),
            ("endpoints", "sshd-win-a", dict(port=0)),
            ("endpoints", "sshd-linux-b", dict(features=["sftp"])),
            ("endpoints", "sshd-linux-b", dict(host_fingerprint=A)),
            ("endpoints", "adb-phone", dict(port=22)),
            ("connections", "exchange", dict(operations=["ssh.exec"])),
            ("connections", "admin", dict(route="local")),
            ("connections", "admin", dict(status="revoked")),
            ("connections", "exchange", dict(verified_on="2026-13-01")),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                broken = copy.deepcopy(document)
                broken[group][key].update(change)
                topology.validate(broken)

    def test_mermaid_is_rendered_from_json(self):
        document = topology.build(fleet())
        view = topology.mermaid(document)
        self.assertTrue(view.startswith("%% Generated read-only view"))
        self.assertIn("flowchart LR", view)
        self.assertIn("-.->", view)
        self.assertEqual(view, topology.mermaid(json.loads(topology.encode(document))))


class Migration(unittest.TestCase):
    def test_v2_to_v3_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            inv = root / "inventory"
            shared = dict(windows_policy={}, hosted_targets=[], cloud={}, domains={})
            (inv).mkdir()
            (root / cmdb.INDEX).write_text(json.dumps(dict(schema=2, **shared, devices={}, windows={},
                                                           tailscale={}, runners={})))
            records = {
                "devices": {"win-a": dict(platform="windows", hostname="win-a", targets=[]),
                            "srv": dict(platform="linux", hostname="srv", targets=[]),
                            "phone": dict(platform="android", hostname="p", targets=[], via="win-a")},
                "tailscale": {"win-a": dict(node_id="na", address="100.64.0.1", fqdn="win-a.t.invalid"),
                              "srv": dict(node_id="ns", address="100.64.0.2", fqdn="srv.t.invalid")},
                "windows": {}, "runners": {"infra-win-a": dict(device="win-a")},
                "services": {
                    "ssh-srv": dict(device="srv", name="ssh.service", port=2200),
                    "ssh-agent-win-a": dict(device="win-a", name="ssh-agent"),
                    "pg-srv": dict(device="srv", name="PostgreSQL", port=5432, verified_on="2026-01-01",
                                   agent_credentials={"win-a": "pg-win-a"}),
                    "docker-srv": dict(device="srv", name="docker.service")},
                "ssh_connections": {
                    "srv": {"from": "win-a", "to": "srv", "route": "tailscale", "user": "u", "port": 2200,
                            "client_fingerprint": A, "host_fingerprint": B, "check": "hostname",
                            "expected_hostname": "srv"},
                    "github.com": {"from": "win-a", "to": None, "route": "git", "user": "git", "port": 22,
                                   "client_fingerprint": A, "host_fingerprint": C, "check": "git-auth"}},
            }
            for group, rows in records.items():
                (inv / group).mkdir()
                for name, data in rows.items():
                    (inv / group / f"{name}.json").write_text(json.dumps(dict(schema=2, id=name, data=data)))
            report = migrate.upgrade(root)
            self.assertFalse((inv / "ssh_connections").exists())
            a = cmdb.load(root)
            self.assertEqual(set(json.loads((root / cmdb.INDEX).read_text())), {"schema", *cmdb.SHARED})
            self.assertEqual(report["coverage"]["ssh_connections"], 2)
            self.assertEqual(a["connections"]["srv"]["service"], "ssh-srv")
            self.assertNotIn("port", a["connections"]["srv"])
            self.assertEqual(a["services"]["ssh-srv"]["endpoint"]["port"], 2200)
            self.assertNotIn("agent_credentials", a["services"]["pg-srv"])
            self.assertEqual(a["connections"]["win-a--pg-srv"]["credential"], "pg-win-a")
            self.assertEqual(a["devices"]["github.com"]["platform"], "external")
            self.assertNotIn("endpoint", a["services"]["docker-srv"])
            self.assertIn("usb-phone", a["connections"])
            self.assertIn("outbound-infra-win-a", a["connections"])
            topology.check_facts(a)
            self.assertIsNone(migrate.upgrade(root))


class FakeRemote:
    """Bare origin plus a simulated hosted check and main ruleset. The check really rebuilds the topology."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.bare = self.folder / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.bare)], check=True)
        self.fail = set()
        self.pushed_main = []

    def main(self):
        return subprocess.run(["git", "--git-dir", str(self.bare), "rev-parse", "main"], capture_output=True,
                              text=True).stdout.strip()

    def check(self, sha):
        if sha in self.fail:
            return "failure"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ci"
            subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(self.bare), str(target)], check=True)
            subprocess.run(["git", "-C", str(target), "checkout", "-q", sha], check=True)
            try:
                topology.verify(target)
                return "success"
            except (ValueError, OSError):
                return "failure"


class FakeRun(transaction.Git):
    def __init__(self, root, remote):
        super().__init__(root)
        self.remote = remote
        self.calls = []

    def api(self, path):
        if path.endswith("/commits/main"):
            return {"sha": self.remote.main()}
        if "/check-runs" in path:
            sha = path.split("/commits/")[1].split("/")[0]
            return {"check_runs": [dict(status="completed", conclusion=self.remote.check(sha),
                                        completed_at="2026-01-01T00:00:00Z", html_url="https://ci/" + sha[:7])]}
        raise AssertionError(path)

    def __call__(self, *args, check=True, timeout=180):
        self.calls.append(args)
        if args[:2] == ("git", "push") and any(a.endswith(":refs/heads/main") for a in args):
            sha = [a for a in args if a.endswith(":refs/heads/main")][0].split(":")[0]
            if self.remote.check(sha) != "success":
                return subprocess.CompletedProcess(args, 1, b"", b"protected branch: required check")
            self.remote.pushed_main.append(sha)
        return super().__call__(*args, check=check, timeout=timeout)


class Transactions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name).resolve()
        self.remote = FakeRemote(folder)
        seed = folder / "seed"
        seed.mkdir()
        a = fleet()
        (seed / "inventory").mkdir()
        cmdb.write(seed, a)
        (seed / "inventory.json").write_text(json.dumps({"projects": {}, "devices": {}}))
        (seed / ".github/workflows").mkdir(parents=True)
        (seed / ".github/workflows/deploy.yml").write_bytes(b"# reviewed fixture\n")
        (seed / "scripts").mkdir()
        (seed / "scripts/execute.py").write_bytes(b"# reviewed fixture\n")
        (seed / "vault").mkdir()
        (seed / "vault/index.json").write_text(json.dumps({"entries": {}, "recipients": {}}))
        (seed / ".infra.json").write_text(json.dumps({"identity": dict(repository="example/fleet", repo_id=2,
                                                                         owner="example", owner_id=1, schema=1)}))
        (seed / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8", newline="\n")
        topology.write(seed)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
        subprocess.run([*git, "-C", str(seed), "add", "-A"], check=True)
        subprocess.run([*git, "-C", str(seed), "commit", "-q", "-m", "seed"], check=True)
        subprocess.run(["git", "-C", str(seed), "push", "-q", str(self.remote.bare), "main"], check=True)
        self.clones = [self.clone(folder / f"clone{i}") for i in range(2)]

    def clone(self, path):
        subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(self.remote.bare), str(path)], check=True)
        return path

    def tx(self, root):
        t = transaction.Transaction(root, run=FakeRun(root, self.remote), tests=False, sleep=lambda s: None)
        t.clean_main = lambda: None
        return t

    def test_checkout_reads_only_committed_identity_topology_and_routes(self):
        root = self.clones[0]
        before = runtime.topology_source(root)
        (root / topology.PATH).write_text("{}")
        (root / ".infra.json").write_text("{}")
        (root / "inventory.json").write_text("{}")
        self.assertEqual(runtime.topology_source(root), before)
        self.assertEqual(runtime._committed_json(root, before["commit"], "inventory.json"),
                         dict(projects={}, devices={}))

    def test_backup_is_gated_and_failed_candidates_leave_no_changes(self):
        import hashlib
        root = self.clones[0]
        tx = self.tx(root)
        base = self.remote.main()
        graph = (root / topology.PATH).read_bytes()
        cert, cipher = b"synthetic certificate", b"age-encryption.org/v1\nsynthetic"
        item = json.loads((ROOT / "contracts/examples.json").read_text(encoding="utf-8"))["credential"]
        item["restore"][0]["device"] = "mac-c"
        item.update(fingerprint=hashlib.sha256(cert).hexdigest(), cipher_sha256=hashlib.sha256(cipher).hexdigest())
        index = dict(entries={"developer-v1": item}, recipients={"github-recovery-v1": "age1synthetic"})
        with patch("infra.check_public"):
            with self.assertRaisesRegex(ValueError, "Corrupt ciphertext"):
                tx.publish_backup(base, "developer-v1", index, cert, cipher + b"changed")
            self.assertEqual(tx.run("git", "status", "--porcelain"), "")
            with patch.object(self.remote, "check", return_value="failure"), self.assertRaises(PermissionError):
                tx.publish_backup(base, "developer-v1", index, cert, cipher)
            self.assertEqual(self.remote.main(), base)
            self.assertEqual(tx.run("git", "status", "--porcelain"), "")
            result = tx.publish_backup(base, "developer-v1", index, cert, cipher)
        self.assertEqual(result["commit"], self.remote.main())
        self.assertIn("check", result)
        self.assertEqual(set(tx.run("git", "diff", "--name-only", base, "HEAD").splitlines()),
                         {"vault/public/developer-v1.cer", "vault/encrypted/developer-v1.age", "vault/index.json"})
        self.assertEqual((root / topology.PATH).read_bytes(), graph)

    def test_upgrade_resumes_from_entry_point_before_rendering(self):
        import bootstrap
        root = self.clones[0]
        tx = self.tx(root)
        user = dict(login="example", id=1)
        info = dict(full_name="example/fleet", id=2, owner=user, default_branch="main", private=True,
                    permissions=dict(admin=True))
        (root / "managed.txt").write_text("upgraded")
        argv = ["bootstrap.py", "upgrade", "--repo", "example/fleet", "--checkout", str(root), "--publish"]
        with patch.object(sys, "argv", argv):
            with patch.object(transaction, "wait_check", side_effect=TimeoutError), self.assertRaises(TimeoutError):
                tx.publish_tree("upgrade")
            candidate = tx.run("git", "rev-parse", "HEAD")
            with patch.object(sys, "argv", ["onboard.py", "--apply"]), self.assertRaises(ValueError):
                tx.resume("upgrade")
            binding = root.parent / "binding.json"
            binding.write_text(json.dumps(tx.ident))
            with patch.object(bootstrap, "BINDING", binding), patch.object(bootstrap, "api",
                    side_effect=[user, info]), patch.object(bootstrap, "run", return_value="example/fleet"), \
                    patch.object(transaction, "Transaction", return_value=tx), patch.object(bootstrap, "render") as render:
                bootstrap.main()
            render.assert_not_called()
        self.assertEqual(self.remote.main(), candidate)
        self.assertFalse(tx.state.exists())

    def test_incremental_android_grant_preserves_windows_and_retries(self):
        record = reviewed()
        windows = copy.deepcopy(record["grants"][0])
        android = dict(operation="install", target="phone", component="app", revision="d"*40,
                       entry="gradlew", artifact="demo.apk", package="com.example.demo")
        updated = transaction.append_grant(record, android)
        self.assertEqual(record["grants"], [windows])
        self.assertEqual(updated["grants"], [windows, android])
        self.assertEqual(transaction.append_grant(updated, android), updated)
        with self.assertRaises(ValueError):
            transaction.append_grant(updated, dict(android, package="other.test"))
        with self.assertRaises(ValueError):
            transaction.append_grant(dict(record, status="revoked"), android)
        nodes = fleet()["devices"]
        routes = dict(projects=dict(demo=updated))
        self.assertEqual(cmdb.authorize(routes, nodes, "demo", "build", "host", "d"*40), windows)
        self.assertEqual(cmdb.authorize(routes, nodes, "demo", "install", "app", "d"*40), android)

    def test_complete_existing_usb_identity_without_install_or_new_grants(self):
        import onboard
        root = self.clones[0]
        tx = self.tx(root)
        base = self.remote.main()
        facts = cmdb.load(root)
        before = copy.deepcopy(facts)
        def tool(*argv):
            self.assertEqual(argv[:3], ("adb", "-s", "USB-1"))
            return {"get-state": "device", "get-devpath": "usb:1", "shell getprop ro.serialno": "USB-1"}[
                " ".join(argv[3:])]
        with (patch.object(onboard.transaction, "Transaction", return_value=tx),
              patch.object(onboard, "clean_main"), patch.object(runtime, "self_node", return_value="win-a") as host,
              patch.object(runtime, "android_command", side_effect=tool) as adb):
            with self.assertRaises(ValueError):
                onboard.verify_phone(facts, "phone", None, base, True)
            host.return_value = "linux-b"
            with self.assertRaises(ValueError):
                onboard.verify_phone(facts, "phone", "USB-1", base, True)
            host.return_value = "win-a"
            with patch.dict(facts["connections"]["usb-phone"], operations=["adb.install"]), self.assertRaises(PermissionError):
                onboard.verify_phone(facts, "phone", "USB-1", base, True)
            adb.assert_not_called()
            proof = onboard.verify_phone(facts, "phone", "USB-1", base)
            self.assertTrue(proof["usb_verified"])
            self.assertFalse(proof["serial_registered"])
            self.assertNotIn("USB-1", str(proof))
            self.assertEqual(self.remote.main(), base)
            self.assertEqual(facts, before)
            proof = onboard.verify_phone(facts, "phone", "USB-1", base, True)
            self.assertTrue(proof["main_synced"])
            after = cmdb.load(root)
            before["devices"]["phone"]["adb_serial"] = "USB-1"
            self.assertEqual(before, after)
            self.assertTrue(topology.verify(root))
            new = self.remote.main()
            onboard.verify_phone(after, "phone", None, new, True)
            self.assertEqual(self.remote.main(), new)
            with self.assertRaisesRegex(ValueError, "Never replace"):
                onboard.verify_phone(after, "phone", "OTHER", new, True)
            self.assertEqual(self.remote.main(), new)

    def test_project_only_preserves_topology_and_gates_rollback(self):
        root = self.clones[0]
        tx = self.tx(root)
        before = (root / topology.PATH).read_bytes()
        base = self.remote.main()
        record = reviewed()
        with self.assertRaisesRegex(ValueError, "Adapter digest"):
            tx.publish_project(base, "demo", record)
        record["grants"][0]["adapter"].update(workflow=tx.run("git", "rev-parse", "HEAD:.github/workflows/deploy.yml"),
                                               executor=tx.run("git", "rev-parse", "HEAD:scripts/execute.py"))
        result = tx.publish_project(base, "demo", record)
        self.assertTrue(result["merged"])
        self.assertEqual(before, (root / topology.PATH).read_bytes())
        self.assertEqual(tx.run("git", "diff", "--name-only", base, "HEAD"), "inventory.json")
        self.assertIsNone(tx.publish_project(result["commit"], "demo", record))
        with self.assertRaises(ValueError):
            tx.publish_project(base, "demo", dict(record, status="revoked"))
        tx.publish_project(result["commit"], "demo", dict(record, status="revoked"))
        self.assertEqual(before, (root / topology.PATH).read_bytes())
        self.assertEqual(len(self.remote.pushed_main), 2)

    def test_single_commit_with_both_layers_and_no_op(self):
        before = self.remote.main()
        t = self.tx(self.clones[0])
        result = t.publish("Revoke admin", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"))
        sha = result["commit"]
        self.assertEqual(self.remote.main(), sha)
        files = subprocess.run(["git", "-C", str(self.clones[0]), "show", "--name-only", "--format=", sha],
                               capture_output=True, text=True).stdout.split()
        self.assertEqual(sorted(files), ["inventory/connections/admin.json", topology.PATH])
        self.assertEqual(subprocess.run(["git", "-C", str(self.clones[0]), "rev-list", "--count",
                                         f"{before}..{sha}"], capture_output=True, text=True).stdout.strip(), "1")
        self.assertNotIn("admin", topology.load(self.clones[0] / topology.PATH)["connections"])
        branches = subprocess.run(["git", "--git-dir", str(self.remote.bare), "branch", "--list", "cmdb/*"],
                                  capture_output=True, text=True).stdout
        self.assertEqual(branches.strip(), "")
        self.assertIsNone(t.publish("No change", lambda a: None))
        self.assertEqual(self.remote.main(), sha)

    def test_local_failures_never_reach_candidate_or_main(self):
        before = self.remote.main()
        t = self.tx(self.clones[0])
        bad = [
            ("invalid facts", lambda a: a["connections"]["exchange"].__setitem__("operations", ["ssh.exec"]), None),
            ("generator failure", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"),
             patch.object(topology, "build", side_effect=ValueError("generator failed"))),
            ("topology validation failure", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"),
             patch.object(topology, "verify", side_effect=ValueError("validation failed"))),
        ]
        for label, change, context in bad:
            with self.subTest(label):
                with (context or patch.object(transaction, "CHECK", transaction.CHECK)):
                    with self.assertRaises(ValueError):
                        t.publish(label, change)
                self.assertEqual(self.remote.main(), before)
                self.assertEqual(subprocess.run(["git", "-C", str(self.clones[0]), "status", "--porcelain"],
                                                capture_output=True, text=True).stdout, "")
                self.assertFalse([c for c in t.run.calls if c[:2] == ("git", "push")])

    def test_hosted_check_and_ruleset_reject_drift(self):
        root = self.clones[1]
        before = self.remote.main()
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(root)]
        cases = {
            "facts without topology": lambda: (root / "inventory/connections/admin.json").write_text(
                json.dumps(dict(schema=3, id="admin", data=dict(fleet()["connections"]["admin"], status="revoked")),
                           indent=2) + "\n"),
            "hand-edited topology": lambda: (root / topology.PATH).write_text(
                (root / topology.PATH).read_text().replace('"ssh.exec"', '"ssh.exec", "sftp.put"', 1)),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                subprocess.run([*git, "reset", "-q", "--hard", before], check=True)
                edit()
                with self.assertRaises(ValueError):
                    topology.verify(root)
                subprocess.run([*git, "commit", "-qam", label], check=True)
                sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
                subprocess.run([*git, "push", "-q", "origin",
                                f"{sha}:refs/heads/cmdb/candidate/{label.replace(' ', '-')}"], check=True)
                self.assertEqual(self.remote.check(sha), "failure")
                run = FakeRun(root, self.remote)
                self.assertEqual(run("git", "push", "origin", f"{sha}:refs/heads/main", check=False).returncode, 1)
                self.assertEqual(self.remote.main(), before)
        # A check failure after a correct local build discards the candidate and keeps main.
        subprocess.run([*git, "reset", "-q", "--hard", before], check=True)
        t = self.tx(root)
        original = self.remote.check
        self.remote.check = lambda sha: "failure"
        try:
            with self.assertRaises(PermissionError):
                t.publish("Gate fails", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"))
        finally:
            self.remote.check = original
        self.assertEqual(self.remote.main(), before)
        self.assertFalse((root / ".git" / transaction.STATE).exists())

    def race(self, loser, winner_change, winner_root):
        """Let another writer land on main after the loser has started its transaction."""
        original = loser.candidate
        fired = []

        def candidate(*args):
            if not fired:
                fired.append(1)
                self.tx(winner_root).publish("Winner", winner_change)
            return original(*args)
        loser.candidate = candidate

    def test_concurrent_writers_merge_facts_and_rebuild(self):
        second = self.tx(self.clones[1])
        self.race(second, lambda a: a["services"]["sshd-linux-b"]["endpoint"].__setitem__("port", 2222),
                  self.clones[0])
        result = second.publish("Revoke", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"))
        document = topology.load(self.clones[1] / topology.PATH)
        self.assertEqual(document["endpoints"]["sshd-linux-b"]["port"], 2222)
        self.assertNotIn("admin", document["connections"])
        self.assertTrue(topology.verify(self.clones[1]))
        self.assertEqual(self.remote.main(), result["commit"])
        # Same record edited on both sides: stop, never merge the derived file by hand.
        third = self.tx(self.clone(Path(self.tmp.name) / "clone3"))
        self.race(third, lambda a: a["connections"]["exchange"].__setitem__("verified_on", "2026-02-01"),
                  self.clone(Path(self.tmp.name) / "clone4"))
        latest = self.remote.main()
        with self.assertRaises(ValueError):
            third.publish("Exchange B", lambda a: a["connections"]["exchange"].__setitem__("verified_on", "2026-03-01"))
        self.assertNotEqual(self.remote.main(), latest)
        self.assertEqual(topology.load(Path(self.tmp.name) / "clone4" / topology.PATH)["connections"]["exchange"]
                         ["verified_on"], "2026-02-01")

    def test_explicit_deletion_is_one_gated_commit(self):
        root = self.clones[0]
        result = self.tx(root).publish("Remove duplicate", lambda a: a["connections"].pop("admin"))
        files = subprocess.run(["git", "-C", str(root), "show", "--name-status", "--format=", result["commit"]],
                               capture_output=True, text=True).stdout.split("\n")
        self.assertIn("D\tinventory/connections/admin.json", files)
        self.assertNotIn("admin", topology.load(root / topology.PATH)["connections"])
        with self.assertRaises(ValueError):
            cmdb.write(root, cmdb.load(root), [("connections", "exchange")])

    def test_revert_restores_both_layers(self):
        root = self.clones[0]
        t = self.tx(root)
        before = (root / topology.PATH).read_bytes()
        sha = t.publish("Revoke", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"))["commit"]
        t.publish("Restore", lambda a: a["connections"]["admin"].pop("status"))
        self.assertEqual((root / topology.PATH).read_bytes(), before)
        self.assertNotEqual(self.remote.main(), sha)

    def test_resume_after_timeout_without_recommitting(self):
        root = self.clones[0]
        t = self.tx(root)
        with patch.object(transaction, "wait_check", side_effect=TimeoutError("pending")):
            with self.assertRaises(TimeoutError):
                t.publish("Revoke", lambda a: a["connections"]["admin"].__setitem__("status", "revoked"))
        state = json.loads((root / ".git" / transaction.STATE).read_text())
        result = t.publish("ignored on resume", lambda a: self.fail("must not mutate again"))
        self.assertEqual(result["commit"], state["sha"])
        self.assertEqual(self.remote.main(), state["sha"])


class Runtime(unittest.TestCase):
    def source(self, kind="checkout"):
        return dict(kind=kind, repository="example/fleet", commit="a" * 40, topology=topology.build(fleet()))

    def test_capabilities_report_paths_operations_and_gaps(self):
        report = runtime.capabilities(self.source(), "linux-b")
        inbound = {r["connection"]: r for r in report["inbound"]}
        self.assertEqual(inbound["exchange"]["operations"], ["sftp.get", "sftp.list", "sftp.put"])
        self.assertEqual(inbound["exchange"]["verified_on"], "2026-01-02")
        self.assertIn("unverified: admin", report["missing"])
        self.assertEqual(report["source"]["commit"], "a" * 40)
        with self.assertRaises(ValueError):
            runtime.capabilities(self.source("offline"), "linux-b", live=True)

    def test_resolve_reports_blockers_without_widening(self):
        source = self.source()
        chosen = runtime.resolve(source, "linux-b", "sftp.get", "win-a")
        self.assertEqual(chosen["connection"], "exchange")
        with self.assertRaises(PermissionError) as error:
            runtime.resolve(source, "linux-b", "ssh.exec", "win-a")
        self.assertIn("exchange", str(error.exception))
        with self.assertRaises(PermissionError):
            runtime.resolve(source, "win-a", "ssh.exec", "linux-b")
        state = {"Self": {"ID": "nmacc"}}
        self.assertEqual(runtime.resolve(source, "linux-b", "ssh.exec", state=state)["connection"], "admin")

    def test_offline_is_read_only(self):
        args = types.SimpleNamespace(action="get", target="linux-b", source="win-a", remote="/srv/exchange/a",
                                     local="x")
        with self.assertRaises(ValueError):
            runtime.execute(self.source("offline"), args)

    def test_execute_binds_live_source_and_agent_key_before_connecting(self):
        source = self.source()
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43
        args = types.SimpleNamespace(action="exec", target="linux-b", source="win-a", command="hostname")
        state = dict(BackendState="Running", Self=dict(ID="nmacc", Online=True, DNSName="mac-c.tail.invalid.",
                                                       TailscaleIPs=["100.64.0.3"]))
        with patch.object(adapters, "pinned_host_key") as host, patch.object(adapters, "run", return_value=key) as agent:
            with self.assertRaisesRegex(ValueError, "current device"):
                runtime.execute(source, args, state)
            agent.assert_not_called()
            args.source = None
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                runtime.execute(source, args, state)
            source["topology"]["connections"]["admin"]["client_fingerprint"] = adapters.fingerprint(key)
            agent.side_effect = [key, RuntimeError("signing failed")]
            with self.assertRaisesRegex(RuntimeError, "signing failed"):
                runtime.execute(source, args, state)
            host.assert_not_called()
            agent.side_effect = [key, ""]
            def execute(plan, host_key, identity, command):
                self.assertEqual(identity.read_text().strip(), key)
                self.assertEqual(agent.call_args.args[0], ["ssh-add", "-T", str(identity)])
                return "linux-b"
            with patch.object(adapters, "ssh_exec", side_effect=execute):
                self.assertEqual(runtime.execute(source, args, state)["output"], "linux-b")
            state["Self"]["Expired"] = True
            with self.assertRaisesRegex(ValueError, "identity changed"):
                runtime.execute(source, args, state)

    def test_put_checks_expected_local_digest_before_network(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(adapters, "pinned_host_key") as host:
            local = Path(tmp) / "payload"
            local.write_bytes(b"test")
            args = types.SimpleNamespace(local=local, expect_sha256="0" * 64)
            with self.assertRaisesRegex(ValueError, "Upload source"):
                runtime._execute_plan(self.source(), args, types.SimpleNamespace(operation="sftp.put"), {}, None)
            host.assert_not_called()

    def test_runner_requires_unique_label_and_complete_listing(self):
        row = dict(name="infra-win-a", status="online", busy=False, labels=[])
        def observe(items):
            return runtime._runner_live("example/fleet", row["name"],
                                        lambda path: dict(runners=items, total_count=len(items)))["state"]
        self.assertEqual(observe([row]), "unknown")
        row["labels"] = [{"name": "infra-win-a"}]
        self.assertEqual(observe([row]), "online")
        self.assertEqual(observe([row, dict(row, name="another")]), "unknown")
        with self.assertRaisesRegex(ValueError, "Partial"):
            runtime._runner_live("example/fleet", row["name"], lambda _: dict(runners=[row], total_count=2))

    def test_resolve_explicit_connection(self):
        a = fleet()
        a["connections"]["admin-alt"] = dict(a["connections"]["admin"], user="alt")
        source = dict(kind="checkout", repository="example/fleet", commit="a" * 40, topology=topology.build(a))
        with self.assertRaises(ValueError):
            runtime.resolve(source, "linux-b", "ssh.exec", "mac-c")
        self.assertEqual(runtime.resolve(source, "linux-b", "ssh.exec", "mac-c", connection="admin-alt")["connection"],
                         "admin-alt")
        with self.assertRaises(PermissionError):
            runtime.resolve(source, "linux-b", "ssh.exec", "win-a", connection="exchange")
        with self.assertRaises(PermissionError):
            runtime.resolve(source, "linux-b", "ssh.exec", "mac-c", connection="missing")

    def test_optional_runner_from_rendered_files_to_verified_bundle(self):
        import bootstrap
        import bundles
        import guard
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            project = root/"business"
            project.mkdir()
            def git(path, *args):
                return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                                                *args], cwd=path, text=True).strip()
            def commit(path):
                git(path, "init", "-b", "main", "-q")
                git(path, "add", ".")
                git(path, "commit", "-qm", "fixture")
                return git(path, "rev-parse", "HEAD")
            (project/"build.py").write_text("from pathlib import Path\nPath('app.bin').write_bytes(b'product')")
            revision = commit(project)
            git(project, "remote", "add", "origin", "https://github.com/example/demo.git")
            (project/"build.py").write_text("raise RuntimeError('dirty checkout used')")
            (project/"not-source.txt").write_text("not part of this build")
            host = root/"instance"
            host.mkdir()
            owner = dict(owner="example", owner_id=1, repo_id=2, repository="example/fleet", schema=1)
            bootstrap.render(host, owner)
            image = "localhost/toolchain@sha256:" + "a"*64
            bootstrap.render(host, owner, upgrade=True, build_image=image)
            deploy = host/".github/workflows/deploy.yml"
            script = host/"scripts/execute.py"
            self.assertIn("scripts/guard.py --prepare", deploy.read_text())
            self.assertNotIn("workflow run", deploy.read_text())
            self.assertIn("scripts/execute.py", deploy.read_text())
            self.assertIn("format('infra-{0}', inputs.executor || inputs.target)", deploy.read_text())
            self.assertNotIn("ubuntu-24.04", deploy.read_text())
            self.assertIn("bridge-job.ps1", deploy.read_text())
            assets = fleet()
            assets["runners"]["infra-linux-b"] = dict(device="linux-b", service_verified=True)
            assets["connections"]["outbound-infra-linux-b"] = dict(
                assets["connections"]["outbound-infra-win-a"], **{"from": "linux-b"})
            cmdb.write(host, assets)
            topology.write(host)
            git(host, "init", "-q", "-b", "main")
            record = reviewed()
            grant = record["grants"][0]
            grant.update(entry="build.py", artifact="app.bin", target="linux-b", revision=revision)
            grant["adapter"].update(workflow=git(host, "hash-object", ".github/workflows/deploy.yml"),
                                    executor=git(host, "hash-object", "scripts/execute.py"))
            routes = dict(projects=dict(demo=record), devices={})
            (host/"inventory.json").write_text(json.dumps(routes))
            cmdb.check_adapters(host, routes)
            for bad in (dict(target="win-a"), dict(entry="build.cmd"), dict(adapter=dict(grant["adapter"], step="x"))):
                with patch.dict(grant, bad), self.assertRaisesRegex(ValueError, "incompatible"):
                    cmdb.check_adapters(host, routes)
            git(host, "add", ".")
            git(host, "commit", "-qm", "reviewed")
            sha = git(host, "rev-parse", "HEAD")
            env = dict(GITHUB_SHA=sha, GITHUB_REPOSITORY="example/fleet", GITHUB_REPOSITORY_ID="2",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main", GITHUB_ACTOR_ID="1",
                       GITHUB_ACTOR="example", GITHUB_TRIGGERING_ACTOR="example", RUNNER_NAME="infra-linux-b",
                       GITHUB_WORKFLOW_REF="example/fleet/.github/workflows/deploy.yml@refs/heads/main")
            fields = dict(project="demo", component="host", target="linux-b", version=revision,
                          operation="build", launch="false", source="source")
            api = lambda path: {"sha": sha}
            approved = guard.authorize(host, env, fields, api, select=True)
            self.assertEqual(approved["runner"], env["RUNNER_NAME"])
            with patch.object(runtime, "self_node", return_value="linux-b"), \
                    patch.object(guard.socket, "gethostname", return_value="linux-b"):
                self.assertEqual(guard.authorize(host, env, fields, api), approved)
            spec = importlib.util.spec_from_file_location("private_adapter", script)
            adapter = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(adapter)
            run = subprocess.run
            def simulate_container(argv, **kwargs):
                if argv[0] != "podman":
                    return run(argv, **kwargs)
                self.assertIn("--network=none", argv)
                self.assertIn("--pull=never", argv)
                self.assertEqual(argv[-2:], [image, "./build.py"])
                self.assertLessEqual(set(kwargs["env"]), {"PATH", "HOME", "XDG_RUNTIME_DIR"})
                self.assertEqual({p.name for p in kwargs["cwd"].iterdir()}, {"build.py"})
                return run([sys.executable, argv[-1]], cwd=kwargs["cwd"], check=True)
            output = host/"handoff"
            with patch.object(adapter.os, "geteuid", create=True, return_value=1001), \
                    patch.object(adapter.subprocess, "run", side_effect=simulate_container):
                adapter.build_container(project, output, fields, approved)
            manifest = bundles.inspect_manifest(output/"bundle.zip", dict(project="demo", entry="app.bin",
                                                repository="example/demo", platform="linux", commit=revision))
            self.assertEqual(set(manifest["files"]), {"app.bin"})
            script.write_text("# changed")
            with self.assertRaisesRegex(ValueError, "digest"):
                cmdb.check_adapters(host, routes)

    def test_project_lifecycle_and_recovery_and_status_cli(self):
        import io
        import contextlib
        import re
        import shutil
        import zipfile
        import bundles
        import infra
        rev = "d" * 40
        sha = "a" * 40
        wf_blob = "b" * 40
        ex_blob = "c" * 40
        phone = dict(platform="android", via="win-a", hostname="phone-1", targets=["phone-a"])
        assets = fleet()
        assets["devices"]["phone-a"] = phone
        assets["services"]["adb-phone-a"] = dict(device="phone-a", name="adb",
                                                 endpoint=dict(protocol="adb", transport="usb", features=["install", "shell"]))
        assets["connections"]["usb-phone-a"] = {"from": "win-a", "to": "phone-a", "service": "adb-phone-a",
                                                "route": "usb", "operations": ["adb.install", "adb.shell"]}
        assets["runners"]["infra-win-a"]["service_verified"] = True
        graph = topology.build(assets)

        def make_grant(op, component, target, kind, artifact=None, package=None, activity=None):
            g = dict(operation=op, kind=kind, component=component, target=target, revision=rev,
                     entry="scripts/entry.py",
                     adapter=dict(workflow=wf_blob, executor=ex_blob, job="execute", step="Execute lifecycle operation"))
            if artifact:
                g["artifact"] = artifact
            if package:
                g["package"] = package
            if activity:
                g["activity"] = activity
            return g

        grants = [
            make_grant("build", "mobile", "win-a", "mobile", artifact="app.apk"),
            make_grant("deploy", "mobile", "phone-a", "mobile", artifact="app.apk", package="org.example.app", activity=".MainActivity"),
            make_grant("start", "mobile", "phone-a", "mobile", package="org.example.app", activity=".MainActivity"),
            make_grant("stop", "mobile", "phone-a", "mobile", package="org.example.app"),
            make_grant("restart", "mobile", "phone-a", "mobile", package="org.example.app", activity=".MainActivity"),
            make_grant("status", "mobile", "phone-a", "mobile", package="org.example.app"),
        ]
        routes = dict(projects={"demo": dict(schema=1, repository="example/demo", repo_id=9, status="active", grants=grants)},
                      devices={"win-a": dict(platform="windows", arch="x64")})
        source = dict(kind="main", repository="example/fleet", commit=sha, read_only=False,
                      identity=dict(owner="example", owner_id=1, repo_id=2, repository="example/fleet"),
                      topology=graph)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo_dir = root / "demo"
            repo_dir.mkdir()
            def git_init(path):
                subprocess.run(["git", "init", "-q", "-b", "main"], cwd=path, check=True)
                subprocess.run(["git", "config", "user.name", "T"], cwd=path, check=True)
                subprocess.run(["git", "config", "user.email", "t@example.org"], cwd=path, check=True)
                subprocess.run(["git", "remote", "add", "origin", "https://github.com/example/demo.git"], cwd=path, check=True)
            git_init(repo_dir)
            apk_src = root / "app.apk"
            apk_src.write_bytes(b"fake-apk")
            bundle_zip = root / "bundle.zip"
            bundle_ident = dict(project="demo", repository="example/demo", component="mobile",
                                platform="windows", arch="x64", entry="app.apk")
            bundles.pack(bundle_zip, bundle_ident, rev, root, {"app.apk": bundles.digest(apk_src)})
            bundle_art = root / "bundle-art.zip"
            with zipfile.ZipFile(bundle_art, "w") as z:
                z.write(bundle_zip, "bundle.zip")
            bundle_digest = "sha256:" + adapters.sha256_file(bundle_art)

            receipt_by_run = {}
            art_by_run = {}
            runs_db = {}
            next_run = [100]

            def call_gh(*args):
                if args[:2] == ("api", "-H"):
                    return json.dumps(routes)
                self.assertEqual(args[:2], ("workflow", "run"))
                fields = {}
                i = 0
                while i < len(args):
                    if args[i] == "-f":
                        k, v = args[i + 1].split("=", 1)
                        fields[k] = v
                        i += 2
                    else:
                        i += 1
                rid = next_run[0]
                next_run[0] += 1
                op = fields["operation"]
                runs_db[rid] = dict(id=rid, run_attempt=1, path=".github/workflows/deploy.yml",
                                    head_sha=sha, head_branch="main", event="workflow_dispatch",
                                    actor={"id": 1}, triggering_actor={"id": 1}, repository={"id": 2},
                                    status="completed", conclusion="success", html_url=f"https://ci/{rid}",
                                    inputs=fields, created_at="2999-01-01T00:00:00Z")
                rcpt = dict(schema=1, project="demo", repository="example/demo", operation=op,
                            component="mobile", kind="mobile", target=fields["target"],
                            executor_node="win-a", runner="infra-win-a", source_commit=rev,
                            cmdb_commit=sha, run=rid, attempt=1, conclusion="success",
                            alive=(op in ("deploy", "start", "restart", "status")),
                            healthy=(op in ("deploy", "start", "restart", "status")),
                            bundle_sha256=bundles.digest(bundle_zip) if op in ("build", "deploy") else None,
                            bundle_files={"app.apk": bundles.digest(apk_src)} if op in ("build", "deploy") else None,
                            probe=dict(package="org.example.app", pids=["123"] if op in ("deploy", "start", "restart", "status") else []))
                rcpt_zip = root / f"rcpt-{rid}.zip"
                with zipfile.ZipFile(rcpt_zip, "w") as z:
                    z.writestr("receipt.json", json.dumps(rcpt))
                rcpt_digest = "sha256:" + adapters.sha256_file(rcpt_zip)
                receipt_by_run[rid] = rcpt_zip
                arts = [dict(id=rid * 10 + 1, name=f"receipt-{rid}-1", expired=False, digest=rcpt_digest)]
                if op == "build":
                    arts.append(dict(id=rid * 10 + 2, name=f"demo-mobile-windows-{rid}-1", expired=False, digest=bundle_digest))
                    art_by_run[rid * 10 + 2] = bundle_art
                art_by_run[rid * 10 + 1] = rcpt_zip
                runs_db[rid]["_arts"] = arts
                return f"https://github.com/example/fleet/actions/runs/{rid}"

            def api(path):
                if path == "user":
                    return {"id": 1}
                if path == "repos/example/fleet":
                    return {"id": 2}
                if path == "repos/example/demo":
                    return {"id": 9, "full_name": "example/demo", "archived": False}
                if path == f"repos/example/demo/commits/{rev}":
                    return {"sha": rev}
                if path.startswith("repos/example/demo/contents/scripts/entry.py"):
                    return {"type": "file", "path": "scripts/entry.py"}
                if path.startswith("repos/example/fleet/contents/.github/workflows/deploy.yml"):
                    return {"type": "file", "path": ".github/workflows/deploy.yml", "sha": wf_blob}
                if path.startswith("repos/example/fleet/contents/scripts/execute.py"):
                    return {"type": "file", "path": "scripts/execute.py", "sha": ex_blob}
                if path == "repos/example/fleet/commits/main":
                    return {"sha": sha}
                if path == "repos/example/fleet/actions/workflows/deploy.yml":
                    return {"state": "active", "path": ".github/workflows/deploy.yml"}
                if "/actions/runners?" in path:
                    return [dict(total_count=1, runners=[dict(name="infra-win-a", status="online", busy=False,
                                 labels=[dict(name="infra-win-a")])])]
                if "/actions/workflows/deploy.yml/runs?" in path:
                    return {"workflow_runs": list(runs_db.values())}
                m = re.fullmatch(r"repos/example/fleet/actions/runs/(\d+)/attempts/(\d+)/jobs\?.*", path)
                if m:
                    return dict(total_count=1, jobs=[dict(name="execute", runner_name="infra-win-a", conclusion="success",
                                steps=[dict(name="Authorize private operation", conclusion="success"),
                                       dict(name="Execute lifecycle operation", conclusion="success")])])
                m = re.fullmatch(r"repos/example/fleet/actions/runs/(\d+)/artifacts\?.*", path)
                if m:
                    arts = runs_db[int(m.group(1))]["_arts"]
                    return dict(total_count=len(arts), artifacts=arts)
                m = re.fullmatch(r"repos/example/fleet/actions/runs/(\d+)(?:/attempts/\d+)?", path)
                if m:
                    return runs_db[int(m.group(1))]
                raise AssertionError("Unexpected api path: " + path)

            def fetch(repo, aid, dest):
                shutil.copyfile(art_by_run[aid], dest)

            # 1) Build mobile on win-a
            build_state = root / "state-build.json"
            build_args = type("Args", (), dict(action="build", target="win-a", component="mobile",
                              repo_dir=str(repo_dir), revision=rev, state=str(build_state),
                              download=str(root / "dl-build"), plan_only=False, rebuild=False))()
            b_rcpt = runtime.project_lifecycle(source, build_args, operation="build", call_gh=call_gh,
                                               api=api, fetch=fetch, poll_interval=0)
            self.assertTrue(b_rcpt["package_verified"])
            self.assertEqual(b_rcpt["executor_node"], "win-a")

            # 2) Deploy using dispatch state file (--from-build)
            saved_build_receipt = root / "build-receipt.json"
            saved_build_receipt.write_text(json.dumps(b_rcpt), encoding="utf-8")
            dep_state_1 = root / "state-deploy-1.json"
            dep_args_1 = type("Args", (), dict(action="deploy", target="phone-a", component="mobile",
                              repo_dir=str(repo_dir), revision=rev, state=str(dep_state_1),
                              from_build=str(build_state), artifact_id=None, launch=True,
                              download=None, plan_only=False, rebuild=False))()
            d1 = runtime.project_lifecycle(source, dep_args_1, operation="deploy", call_gh=call_gh,
                                           api=api, fetch=fetch, poll_interval=0)
            self.assertEqual(d1["executor_node"], "win-a")
            self.assertTrue(d1["alive"] and d1["healthy"])

            # 3) Deploy using saved infra.py build stdout receipt JSON (--from-build)
            dep_state_2 = root / "state-deploy-2.json"
            dep_args_2 = type("Args", (), dict(action="deploy", target="phone-a", component="mobile",
                              repo_dir=str(repo_dir), revision=rev, state=str(dep_state_2),
                              from_build=str(saved_build_receipt), artifact_id=None, launch=False,
                              download=None, plan_only=False, rebuild=False))()
            d2 = runtime.project_lifecycle(source, dep_args_2, operation="deploy", call_gh=call_gh,
                                           api=api, fetch=fetch, poll_interval=0)
            self.assertEqual(d2["target"], "phone-a")

            # 4) start / restart / status / stop
            for op, expected_alive in (("start", True), ("restart", True), ("status", True), ("stop", False)):
                st = root / f"state-{op}.json"
                args = type("Args", (), dict(action=op, target="phone-a", component="mobile",
                            repo_dir=str(repo_dir), revision=rev, state=str(st),
                            plan_only=False, rebuild=False))()
                res = runtime.project_lifecycle(source, args, operation=op, call_gh=call_gh,
                                                api=api, fetch=fetch, poll_interval=0)
                self.assertEqual(res["alive"], expected_alive)
                if op == "status":
                    # Recover lifecycle state with receipt.json verification
                    with patch.object(runtime, "bound_main", return_value=(source["identity"], sha)):
                        rec = adapters.recover(st, api=api, fetch=fetch)
                    self.assertEqual(rec["operation"], "status")
                    self.assertEqual(rec["receipt"]["target"], "phone-a")
                    self.assertTrue(rec["receipt"]["alive"])

            # 5) infra.py status CLI routing: Ops mode vs Project mode vs mixed flags
            with patch.object(sys, "argv", ["infra.py", "status", "--source", "tailscale", "--component", "mobile"]), \
                    patch.object(runtime, "topology_source", return_value=source):
                with self.assertRaisesRegex(ValueError, "Do not combine --component"):
                    infra.main()
            with patch.object(sys, "argv", ["infra.py", "status", "phone-a", "--component", "mobile"]), \
                    patch.object(runtime, "topology_source", return_value=source), \
                    patch.object(runtime, "project_lifecycle", return_value={"operation": "status", "alive": True}) as mock_lc, \
                    contextlib.redirect_stdout(io.StringIO()):
                infra.main()
                self.assertEqual(mock_lc.call_args.kwargs["operation"], "status")
            with patch.object(sys, "argv", ["infra.py", "status", "--source", "agent"]), \
                    patch.object(runtime, "inventory_source", return_value=({"source": "main", "repository": "example/fleet"}, assets, routes)), \
                    patch.object(runtime, "query", return_value=[{"state": "ready"}]) as mock_q, \
                    contextlib.redirect_stdout(io.StringIO()):
                infra.main()
                mock_q.assert_called_once()
            with patch.object(sys, "argv", ["infra.py", "status", "win-a"]), \
                    patch.object(runtime, "inventory_source", return_value=({"source": "main", "repository": "example/fleet"}, assets, routes)):
                with self.assertRaisesRegex(ValueError, "require --component"):
                    infra.main()

    def test_runner_checks_context_and_rejects_arbitrary_fields(self):
        import guard
        assets = fleet()
        assets["runners"]["infra-win-a"]["service_verified"] = True
        graph = topology.build(assets)
        sha = "a" * 40
        routes = dict(projects={"demo": reviewed()}, devices={})
        docs = {"inventory.json": routes, topology.PATH: graph,
                "inventory/runners/infra-win-a.json": dict(schema=3, id="infra-win-a", data=assets["runners"]["infra-win-a"]),
                ".infra.json": dict(identity=dict(owner="example", owner_id=1, repo_id=2, repository="example/fleet"))}
        inputs = dict(project="demo", component="host", target="win-a", version="d"*40,
                      operation="build", launch="false", source="source")
        env = dict(GITHUB_SHA=sha, GITHUB_REPOSITORY="example/fleet", GITHUB_REPOSITORY_ID="2",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main", GITHUB_ACTOR_ID="1",
                   GITHUB_ACTOR="example", GITHUB_TRIGGERING_ACTOR="example", RUNNER_NAME="infra-win-a",
                   GITHUB_WORKFLOW_REF="example/fleet/.github/workflows/deploy.yml@refs/heads/main")
        def git(root, cmd, path):
            return sha if path == "HEAD" else ("b" if path.endswith("yml") else "c")*40
        def check(data, context=env):
            return guard.authorize(ROOT, context, data, lambda path: {"sha": sha})
        with patch.object(runtime, "_committed_json", side_effect=lambda r, rev, p: docs[p]), \
                patch.object(runtime, "_git_out", side_effect=git), patch.object(runtime, "self_node", return_value="win-a"), \
                patch.object(guard.socket, "gethostname", return_value="WIN-A"):
            self.assertEqual(check(inputs)["entry"], "scripts/build.py")
            for changes in (dict(command="run"), dict(address="example.invalid"), dict(version="a"*40),
                            dict(launch="true"), dict(target="linux-b"), dict(component="other")):
                with self.assertRaises((ValueError, PermissionError)):
                    check(dict(inputs, **changes))
            for changes in (dict(GITHUB_ACTOR_ID="2"), dict(RUNNER_NAME="wrong"), dict(GITHUB_SHA="x"*40)):
                with self.assertRaises(ValueError):
                    check(inputs, dict(env, **changes))
            routes["projects"]["demo"]["status"] = "revoked"
            with self.assertRaises(PermissionError):
                check(inputs)

    def test_generic_lifecycle_three_component_kinds_and_bridge_auth(self):
        import bootstrap
        import bundles
        import guard
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            host = root / "instance"
            host.mkdir()
            owner = dict(owner="example", owner_id=1, repo_id=2, repository="example/fleet", schema=1)
            bootstrap.render(host, owner)
            assets = fleet()
            assets["runners"]["infra-win-a"]["service_verified"] = True
            assets["devices"]["phone"]["adb_serial"] = "USB-999"
            cmdb.write(host, assets)
            topology.write(host)
            def git(*args):
                return subprocess.check_output(["git", "-c", "user.name=t", "-c", "user.email=t@invalid", *args],
                                               cwd=host, text=True).strip()
            git("init", "-q", "-b", "main")
            wf_sha = git("hash-object", ".github/workflows/deploy.yml")
            ex_sha = git("hash-object", "scripts/execute.py")
            adapter_ref = dict(workflow=wf_sha, executor=ex_sha, job="execute", step="Execute lifecycle operation")
            rev = "d" * 40
            grants = []
            for comp, kind, art in (("svc", "service", "svc.bin"), ("app", "desktop", "app.bin")):
                for op in ("build", "deploy", "start", "stop", "restart", "status"):
                    g = dict(operation=op, kind=kind, component=comp, target="win-a", revision=rev,
                             entry="entry.py", adapter=adapter_ref)
                    if op in ("build", "deploy"):
                        g["artifact"] = art
                    grants.append(g)
            for op in ("deploy", "start", "stop", "restart", "status"):
                g = dict(operation=op, kind="mobile", component="mob", target="phone", revision=rev,
                         entry="gradlew", package="org.example.mob", activity="org.example.mob.MainActivity",
                         adapter=adapter_ref)
                if op == "deploy":
                    g["artifact"] = "mob.apk"
                grants.append(g)
            routes = dict(projects=dict(demo=dict(schema=1, repository="example/demo", repo_id=123,
                                                  status="active", grants=grants)), devices={})
            (host / "inventory.json").write_text(json.dumps(routes))
            cmdb.projects(routes, assets["devices"])
            cmdb.check_adapters(host, routes)
            git("add", ".")
            git("commit", "-qm", "seed")
            sha = git("rev-parse", "HEAD")

            spec = importlib.util.spec_from_file_location("generic_exec", host / "scripts/execute.py")
            executor = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(executor)
            env = dict(GITHUB_SHA=sha, GITHUB_REPOSITORY="example/fleet", GITHUB_REPOSITORY_ID="2",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main", GITHUB_ACTOR_ID="1",
                       GITHUB_ACTOR="example", GITHUB_TRIGGERING_ACTOR="example", RUNNER_NAME="infra-win-a",
                       GITHUB_WORKFLOW_REF="example/fleet/.github/workflows/deploy.yml@refs/heads/main",
                       GITHUB_RUN_ID="55", GITHUB_RUN_ATTEMPT="1")
            src_dir = root / "src"
            src_dir.mkdir()
            (src_dir / "entry.py").write_text(
                "import json, os; from pathlib import Path\n"
                "op = os.environ['INFRA_OPERATION']; st = Path(os.environ['INFRA_STATE_DIR'])\n"
                "pid_file = st / 'running'\n"
                "if op == 'build':\n"
                "    out = Path(os.environ['INFRA_OUTPUT_DIR']) / os.environ['INFRA_ARTIFACT']\n"
                "    out.write_bytes(b'payload-' + os.environ['INFRA_COMPONENT'].encode())\n"
                "elif op == 'deploy':\n"
                "    src = Path(os.environ['INFRA_BUNDLE_DIR']) / os.environ['INFRA_ARTIFACT']\n"
                "    (Path(os.environ['INFRA_DEPLOY_DIR']) / os.environ['INFRA_ARTIFACT']).write_bytes(src.read_bytes())\n"
                "    Path(os.environ['INFRA_RESULT_FILE']).write_text(json.dumps({'alive': False, 'healthy': False, 'probe': 'deployed'}))\n"
                "elif op in ('start', 'restart'):\n"
                "    pid_file.write_text('1')\n"
                "    Path(os.environ['INFRA_RESULT_FILE']).write_text(json.dumps({'alive': True, 'healthy': True, 'probe': 'ok'}))\n"
                "elif op == 'stop':\n"
                "    pid_file.unlink(missing_ok=True)\n"
                "    Path(os.environ['INFRA_RESULT_FILE']).write_text(json.dumps({'alive': False, 'healthy': False, 'probe': 'stopped'}))\n"
                "elif op == 'status':\n"
                "    up = pid_file.exists()\n"
                "    Path(os.environ['INFRA_RESULT_FILE']).write_text(json.dumps({'alive': up, 'healthy': up, 'probe': 'up' if up else 'down'}))\n",
                encoding="utf-8",
            )
            api = lambda path: {"sha": sha}
            with (patch.object(runtime, "self_node", return_value="win-a"),
                  patch.object(guard.socket, "gethostname", return_value="WIN-A")):
                for comp in ("svc", "app"):
                    d_dir, s_dir = root / (comp + "-deploy"), root / (comp + "-state")
                    d_dir.mkdir()
                    s_dir.mkdir()
                    b_out = root / (comp + "-build-out")
                    rcpt, _, bzip, _ = executor.run_lifecycle(
                        host, env, dict(project="demo", component=comp, target="win-a", version=rev,
                                        operation="build", source="source", launch=False, artifact_id=""),
                        b_out, source_dir=src_dir, api=api, deploy_dir=d_dir, state_dir=s_dir)
                    self.assertEqual(rcpt["conclusion"], "success")
                    self.assertTrue(bzip.is_file())
                    for op, want_alive in (("deploy", True), ("status", True), ("restart", True),
                                           ("stop", False), ("status", False)):
                        rcpt, _, _, _ = executor.run_lifecycle(
                            host, env, dict(project="demo", component=comp, target="win-a", version=rev,
                                            operation=op, source="artifact" if op == "deploy" else "none",
                                            launch=(op == "deploy"), artifact_id="10" if op == "deploy" else ""),
                            root / f"{comp}-{op}", source_dir=src_dir, bundle_path=bzip if op == "deploy" else None,
                            api=api, deploy_dir=d_dir, state_dir=s_dir)
                        self.assertEqual(rcpt["alive"], want_alive)
                        self.assertEqual(rcpt["healthy"], want_alive)
                # Mobile lifecycle routed to host win-a via USB.
                apk_path = root / "mob.apk"
                apk_path.write_bytes(b"synthetic-apk")
                mob_bundle = root / "mob-bundle.zip"
                bundles.pack(mob_bundle, dict(project="demo", repository="example/demo", component="mob", entry="mob.apk"),
                             rev, root, {"mob.apk": bundles.digest(apk_path)})
                mob_state = {"running": False}
                def fake_adb(*argv):
                    if argv[0] == "aapt":
                        return "package: name='org.example.mob' versionCode='7' versionName='1.0.7'"
                    cmd_str = " ".join(argv[3:])
                    if cmd_str == "get-state":
                        return "device"
                    if cmd_str == "get-devpath":
                        return "usb:1-1"
                    if cmd_str == "shell getprop ro.serialno":
                        return "USB-999"
                    if argv[3] == "install":
                        return "Success"
                    if cmd_str.startswith("shell am start"):
                        mob_state["running"] = True
                        return "Status: ok"
                    if cmd_str.startswith("shell am force-stop"):
                        mob_state["running"] = False
                        return ""
                    if cmd_str.startswith("shell pidof"):
                        return "4321" if mob_state["running"] else ""
                    if cmd_str.startswith("shell dumpsys package"):
                        return "Package [org.example.mob]\n versionCode=7 minSdk=26\n versionName=1.0.7"
                    raise AssertionError(argv)
                for op, want_alive in (("deploy", True), ("status", True), ("stop", False),
                                       ("start", True), ("restart", True)):
                    rcpt, _, _, _ = executor.run_lifecycle(
                        host, env, dict(project="demo", component="mob", target="phone", version=rev,
                                        operation=op, source="artifact" if op == "deploy" else "none",
                                        launch=(op == "deploy"), artifact_id="11" if op == "deploy" else ""),
                        root / f"mob-{op}", bundle_path=mob_bundle if op == "deploy" else None,
                        api=api, android_tool=fake_adb)
                    self.assertEqual(rcpt["executor_node"], "win-a")
                    self.assertEqual(rcpt["alive"], want_alive)
                    self.assertEqual(rcpt["healthy"], want_alive)

                # Bridge worker authentication checks (zero hardcoded project names).
                bspec = importlib.util.spec_from_file_location("bridge_owner", host / "scripts/windows/bridge-owner.py")
                bridge = importlib.util.module_from_spec(bspec)
                bspec.loader.exec_module(bridge)
                req = dict(nonce="a"*32, sha=sha, version=rev, run="55", attempt="1", project="demo",
                           component="svc", target="win-a", operation="status", source="none",
                           artifact_id="", launch="false")
                me = dict(id="win-a", machine="WIN-A", user="owner")
                run_obj = dict(id=55, run_attempt=1, event="workflow_dispatch", path=".github/workflows/deploy.yml",
                               head_branch="main", head_sha=sha, status="in_progress",
                               actor={"id": 1}, triggering_actor={"id": 1},
                               display_title=f"status · demo/svc → win-a · {rev} · none · launch=false")
                job_obj = dict(name="execute", runner_name="infra-win-a", status="in_progress",
                               steps=[dict(name="Authorize private operation", conclusion="success")])
                with (patch.dict(os.environ, COMPUTERNAME="WIN-A", USERNAME="owner"),
                      patch.object(bridge, "api", side_effect=[{"id": 1}, {"sha": sha}, run_obj, {"jobs": [job_obj]}])):
                    bridge.authorize(req, me)
                with (patch.dict(os.environ, COMPUTERNAME="WIN-A", USERNAME="owner"),
                      patch.object(bridge, "api", side_effect=[{"id": 1}, {"sha": sha}, dict(run_obj, display_title="bad"), {"jobs": [job_obj]}]),
                      self.assertRaisesRegex(ValueError, "title")):
                    bridge.authorize(req, me)

    def test_android_sdk_defaults_to_latest_stable_tool(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(runtime.os, "environ", dict(os.environ, ANDROID_HOME=tmp)):
            name = "aapt.exe" if os.name == "nt" else "aapt"
            for version in ("9.0.0", "36.0.0", "37-rc1"):
                tool = Path(tmp)/"build-tools"/version/name
                tool.parent.mkdir(parents=True)
                tool.touch()
            self.assertEqual(Path(runtime.android_tool("aapt")).parent.name, "36.0.0")

    def test_install_exact_apk_only_on_verified_host(self):
        source = dict(self.source("main"), read_only=False)
        project = reviewed()
        project["grants"].append(dict(operation="install", target="phone", component="app", revision="d"*40,
                                      entry="gradlew", artifact="demo.apk", package="org.example.demo"))
        routes = dict(projects={"demo": project})
        phone = dict(schema=3, id="phone", data=dict(via="win-a", adb_serial="USB-123"))
        def read(path):
            return {"inventory.json": routes, "inventory/devices/phone.json": phone}[path]
        with tempfile.TemporaryDirectory() as tmp, patch.object(runtime, "self_node", return_value="win-a"), \
             patch.object(runtime, "_gh", return_value=json.dumps(dict(id=123, full_name="example/demo"))):
            apk = Path(tmp)/"demo.apk"
            apk.write_bytes(b"synthetic package")
            args = types.SimpleNamespace(project="demo", component="app", revision="d"*40, target="phone",
                                         via="win-a", apk=apk, sha256=adapters.sha256_file(apk), replace=False)
            calls = []
            replies = {"get-state": "device", "get-devpath": "usb:1-1", "shell getprop ro.serialno": "USB-123",
                       "shell pm list packages org.example.demo": "",
                       "shell dumpsys package org.example.demo":
                       "Package [org.example.demo] (abc)\n versionCode=2 minSdk=26\n versionName=1.2"}
            def run(*argv):
                calls.append(argv)
                if argv[0] == "aapt":
                    return "package: name='org.example.demo' versionCode='2' versionName='1.2'"
                self.assertEqual(argv[:3], ("adb", "-s", "USB-123"))
                if argv[3] == "install":
                    return "Success"
                return replies[" ".join(argv[3:])]
            result = runtime.install_apk(source, args, read=read, run=run)
            self.assertFalse(result["launched"])
            self.assertEqual(result["version"], "1.2")
            self.assertEqual(sum("install" in c for c in calls), 1)
            calls.clear()
            import bundles
            root = Path(tmp)
            bundle = root/"bundle.zip"
            identity = dict(project="demo", repository="example/demo", component="app", platform="linux", entry="demo.apk")
            bundles.pack(bundle, identity, args.revision, root, {"demo.apk": args.sha256})
            def options(**changes):
                return types.SimpleNamespace(**{**vars(args), "apk": bundle, "via": None, **changes})
            check = runtime.install_apk(source, options(verify_only=True), read=read, run=run)
            self.assertEqual((check["operation"], check["via"]), ("verify", "win-a"))
            self.assertFalse(any("install" in c for c in calls))
            if os.name == "nt":
                import ctypes
                long_dir = root / "very_long_directory_name_for_83"
                long_dir.mkdir()
                shutil.copyfile(apk, long_dir / apk.name)
                buf = ctypes.create_unicode_buffer(1024)
                if ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buf, 1024):
                    short_dir = Path(buf.value)
                    if short_dir != long_dir.resolve():
                        short_check = runtime.install_apk(source, options(apk=short_dir / apk.name, verify_only=True),
                                                          read=read, run=run)
                        self.assertEqual(short_check["operation"], "verify")
            link_dir = root / "link_dir"
            link_dir.mkdir()
            link_apk = link_dir / apk.name
            try:
                link_apk.symlink_to(apk)
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(ValueError, "Expected exact APK and SHA-256"):
                    runtime.install_apk(source, options(apk=link_apk, verify_only=True), read=read, run=run)
            with self.assertRaisesRegex(ValueError, "CMDB changed"):
                runtime.install_apk(source, options(expected_main="b"*40), read=read, run=run)

            graph = source["topology"]
            graph["connections"]["upload"] = dict(graph["connections"]["admin"], to="sshd-win-a",
                                                    host_fingerprint=A, paths=["/C:/stage"])
            received = root/"host"/apk.name
            received.parent.mkdir()
            sftp = adapters.sftp_transfer
            def upload(plan, key, identity, remote, staged, **kwargs):
                def transport(argv, timeout):
                    lines = Path(argv[argv.index("-b")+1]).read_text(encoding="utf8").splitlines()
                    self.assertEqual(len(lines), 2)
                    self.assertRegex(lines[0], r'^mkdir "/C:/stage/infra-[0-9a-f]{32}"$')
                    self.assertTrue(lines[1].endswith(' "'+remote+'"'))
                    self.assertEqual(plan.endpoint["node"], "win-a")
                    shutil.copyfile(staged, received)
                return sftp(plan, key, identity, remote, staged, runner=transport, **kwargs)
            def execute(plan, key, identity, command):
                self.assertEqual(plan.operation, "ssh.exec")
                self.assertIn("--via win-a", command)
                self.assertIn("--expected-main "+source["commit"], command)
                self.assertNotIn("--replace", command)
                host_args = options(apk=received, via="win-a", expected_main=source["commit"])
                with patch.object(runtime, "self_node", return_value="win-a"):
                    return json.dumps(runtime.install_apk(source, host_args, read=read, run=run))
            with (patch.object(runtime, "self_node", return_value="mac-c"),
                  patch.object(adapters, "client_identity"),
                  patch.object(adapters, "pinned_host_key", return_value="ssh-ed25519 "+"A"*68),
                  patch.object(adapters, "sftp_transfer", side_effect=upload) as put,
                  patch.object(adapters, "ssh_exec", side_effect=execute) as ssh):
                remote = options(remote_dir="/C:/stage")
                with self.assertRaises(PermissionError):
                    runtime.install_apk(source, options(remote_dir="/C:/other"), read=read, run=run)
                with patch.dict(graph["connections"]["upload"], operations=["sftp.put"]), self.assertRaises(ValueError):
                    runtime.install_apk(source, remote, read=read, run=run)
                with self.assertRaises(ValueError):
                    runtime.install_apk(source, options(verify_only=True, remote_dir="/C:/stage"), read=read, run=run)
                put.assert_not_called()
                forwarded = runtime.install_apk(source, remote, read=read, run=run)
                self.assertEqual(forwarded["path"], "sftp-ssh-usb-adb")
                self.assertEqual(forwarded["sha256"], args.sha256)
                put.assert_called_once()
                ssh.assert_called_once()
                self.assertEqual(sum("install" in c for c in calls), 1)
                calls.clear()
                ssh.side_effect = RuntimeError("connection lost")
                with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
                    runtime.install_apk(source, remote, read=read, run=run)
                self.assertEqual(ssh.call_count, 2)
            bundle.unlink()
            bundles.pack(bundle, identity, "e"*40, root, {"demo.apk": args.sha256})
            with self.assertRaisesRegex(ValueError, "revision"):
                runtime.install_apk(source, options(), read=read, run=run)
            for key, value in (("get-state", "offline"), ("get-devpath", "tcp:123"),
                               ("shell getprop ro.serialno", "OTHER"),
                               ("shell pm list packages org.example.demo", "package:org.example.demo")):
                with patch.dict(replies, {key: value}), self.assertRaises(ValueError):
                    runtime.install_apk(source, args, read=read, run=run)
            for changes in (dict(via="linux-b"), dict(sha256="0"*64), dict(revision="b"*40)):
                with self.assertRaises((ValueError, PermissionError)):
                    runtime.install_apk(source, types.SimpleNamespace(**{**vars(args), **changes}), read=read, run=run)
            self.assertFalse(any("install" in c for c in calls))
            replies["shell dumpsys package org.example.demo"] = "Package [org.example.demo]\n versionCode=3"
            with self.assertRaisesRegex(ValueError, "Installed version"):
                runtime.install_apk(source, args, read=read, run=run)
            self.assertEqual(sum("install" in c for c in calls), 1)

    def test_project_build_lifecycle_and_blockers(self):
        import hashlib
        import zipfile
        head = "d" * 40
        cmdb_sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "app"
            repo_dir.mkdir()
            cmdb_dir = root / "cmdb"
            cmdb_dir.mkdir()
            routes = {
                "projects": {"demo": copy.deepcopy(reviewed())},
                "devices": {"win-a": {"runner": "infra-win-a", "machine": "win-a", "platform": "windows"}},
            }
            routes["projects"]["demo"]["grants"][0]["adapter"].update(job="build", step="package")
            source = self.source()
            # Create a real bundle.zip artifact
            payload = b"binary-host"
            payload_sha = hashlib.sha256(payload).hexdigest()
            dl_ok = root / "dl-ok"
            dl_ok.mkdir()
            def write_bundle(folder):
                with zipfile.ZipFile(folder / "bundle.zip", "w") as z:
                    z.writestr("manifest.json", json.dumps(dict(project="demo", repository="example/demo",
                               component="host", platform="windows", entry="demo-host.exe", commit=head,
                               files={"demo-host.exe": payload_sha}, toolchain="rustc 1.0")))
                    z.writestr("bin/demo-host.exe", payload)
            write_bundle(root)
            archive = root/"archive.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.write(root/"bundle.zip", "bundle.zip")
            def fetch(repo, artifact_id, path):
                self.assertEqual(artifact_id, 501)
                shutil.copyfile(archive, path)
            def fake_git(rdir, *gargs):
                if gargs == ("show", cmdb_sha + ":inventory.json"):
                    return json.dumps(routes)
                if gargs == ("show", cmdb_sha + ":.infra.json"):
                    return json.dumps(dict(identity=dict(owner_id=1, repository="example/fleet")))
                if gargs[:2] == ("remote", "get-url"):
                    return "git@github.com:example/demo.git"
                if gargs[:2] == ("status", "--porcelain"):
                    return ""
                if gargs[:2] == ("rev-parse", "HEAD"):
                    return head
                raise AssertionError(gargs)
            def make_api(remote_ok=True, runner_state="online"):
                def api(path):
                    if path == "user":
                        return {"id": 1}
                    if path == "repos/example/demo":
                        return dict(id=123, full_name="example/demo")
                    if "/contents/" in path:
                        filename = path.split("/contents/")[1].split("?")[0]
                        return dict(type="file", path=filename, sha=("b" if filename.endswith("yml") else "c") * 40)
                    if path == f"repos/example/demo/commits/{head}":
                        if not remote_ok:
                            raise RuntimeError("404")
                        return {"sha": head}
                    if "actions/runners" in path:
                        return {"total_count": 1, "runners": [
                            {"name": "infra-win-a", "status": runner_state, "busy": False,
                             "labels": [{"name": "infra-win-a"}]}]}
                    if path.endswith("commits/main"):
                        return {"sha": cmdb_sha}
                    if path.endswith("workflows/deploy.yml"):
                        return dict(state="active", path=".github/workflows/deploy.yml")
                    if "workflows/deploy.yml/runs" in path:
                        return {"workflow_runs": [dict(id=88, head_sha=cmdb_sha, created_at="2999-01-01T00:00:00Z",
                                                       actor={"id": 1})] if dispatched else []}
                    if path.endswith("/runs/88/attempts/1"):
                        return api("repos/example/fleet/actions/runs/88")
                    if path.endswith(("/runs/88", "/runs/89")):
                        return dict(id=int(path.split("/")[-1]), path=".github/workflows/deploy.yml",
                                    head_sha=cmdb_sha, head_branch="main", event="workflow_dispatch",
                                    inputs=dict(project="demo", component="host", target="win-a", source="source",
                                                version=head, operation="build", launch="false"),
                                    actor={"id": 1}, triggering_actor={"id": 1}, run_attempt=1,
                                    html_url="https://ci/88", status="completed", conclusion="success")
                    if "/attempts/1/jobs?" in path:
                        return {"jobs": [dict(name="build", runner_name="infra-win-a", conclusion="success",
                                             steps=[dict(name="Authorize private build", conclusion="success"),
                                                    dict(name="package", conclusion="success")])]}
                    if "/runs/88/artifacts?" in path:
                        return {"artifacts": [dict(id=501, name="demo-host-windows-88-1", expired=False,
                                                   digest="sha256:" + adapters.sha256_file(archive))]}
                    raise AssertionError(path)
                return api
            dispatched = []
            def fake_gh(*gargs, **kwargs):
                if gargs[:2] == ("workflow", "run"):
                    dispatched.append(gargs)
                    if len(dispatched) == 1:
                        return ""  # simulate lost receipt
                    run = 89 if "operation=plan" in gargs else 88
                    return f"https://github.com/example/fleet/actions/runs/{run}"
                raise AssertionError(gargs)
            state_file = root / "state.json"
            base_args = dict(target="win-a", component="host", repo_dir=str(repo_dir), workflow="deploy.yml",
                             state=str(state_file), download=str(dl_ok), plan_only=False)
            with patch.object(runtime, "_git_out", side_effect=fake_git):
                # Happy path (also exercises lost-receipt lookup inside dispatch)
                rec = runtime.project_build(source, types.SimpleNamespace(**base_args), root=cmdb_dir,
                                            call_gh=fake_gh, fetch=fetch, api=make_api(), poll_interval=0)
                self.assertEqual(rec["run"], 88)
                self.assertEqual(rec["artifact"]["artifact"], 501)
                self.assertEqual(rec["bundle_files"], {"demo-host.exe": payload_sha})
                self.assertEqual(rec["toolchains"], "rustc 1.0")
                self.assertEqual(len(dispatched), 1)
                # Lost-receipt resume with "run" stripped must NOT re-dispatch
                lost = json.loads(state_file.read_text())
                lost.pop("run")
                lost_file = root / "lost.json"
                lost_file.write_text(json.dumps(lost))
                dl_retry = root / "dl-retry"
                dl_retry.mkdir()
                rec2 = runtime.project_build(source, types.SimpleNamespace(**{**base_args, "state": str(lost_file),
                                             "download": str(dl_retry)}), root=cmdb_dir,
                                             call_gh=fake_gh, fetch=fetch, api=make_api(), poll_interval=0)
                self.assertEqual(rec2["run"], 88)
                self.assertEqual(len(dispatched), 1)
                # Historical recovery uses the existing attempt and artifact. No build path involved.
                with patch.object(adapters, "dispatch", side_effect=AssertionError), \
                        patch.object(runtime, "bound_main", return_value=(dict(repository="example/fleet",
                                                                               owner_id=1), "b"*40)):
                    historical = adapters.recover(lost_file, api=make_api(), attempt=1, artifact_id=501,
                                                  download_dir=root/"history", fetch=fetch)
                    self.assertEqual(historical["bundle_files"], rec["bundle_files"])
                    self.assertFalse(historical["dispatched"])
                    self.assertTrue(historical["artifact"]["archive_verified"])
                    with self.assertRaisesRegex(ValueError, "digest"):
                        adapters.recover(state_file, api=make_api(), download_dir=root/"bad", artifact_id=501,
                                         fetch=lambda repo, aid, path: path.write_bytes(b"tampered"))
                    self.assertFalse((root/"bad").exists())
                    with self.assertRaisesRegex(ValueError, "Missing receipt"):
                        adapters.recover(root/"absent", api=make_api())
                    with self.assertRaisesRegex(ValueError, "missing, expired"):
                        adapters.recover(state_file, api=make_api(), artifact_id=999,
                                         download_dir=root/"wrong", fetch=fetch)
                # No receipt at all: historical proof comes from the original private run and its immutable files.
                binding = dict(repository="example/fleet", owner_id=1, repo_id=2)
                def query(path):
                    if path == "repos/example/fleet":
                        return dict(id=2)
                    row = make_api()(path)
                    if "/runs/88/attempts/1" in path and "/jobs?" not in path:
                        row.update(repository=dict(id=2))
                    return row
                def historical_read(repo, revision, name):
                    self.assertEqual((repo, revision), ("example/fleet", cmdb_sha))
                    return {".infra.json": dict(identity=binding), "inventory.json": routes,
                            topology.PATH: source["topology"]}[name]
                request = types.SimpleNamespace(run=88, attempt=1, artifact_id=501, project="demo", component="host",
                                                revision=head, target="win-a", download=root/"no-receipt")
                with (patch.object(adapters, "dispatch", side_effect=AssertionError),
                      patch.object(runtime, "bound_main", return_value=(binding, "b"*40)),
                      patch.object(runtime, "remote_json", side_effect=historical_read)):
                    history = runtime.fetch_build(request, api=query, fetch=fetch)
                    self.assertEqual(history["bundle_files"], rec["bundle_files"])
                    self.assertEqual(history["cmdb_commit"], cmdb_sha)
                    self.assertFalse(history["dispatched"])
                    request.revision = "a"*40
                    with self.assertRaises(PermissionError):
                        runtime.fetch_build(request, api=query, fetch=fetch)
                # Unpushed commit blocker
                with self.assertRaises(PermissionError) as err:
                    runtime.project_build(source, types.SimpleNamespace(**base_args), root=cmdb_dir,
                                          call_gh=fake_gh, fetch=fetch, api=make_api(remote_ok=False), poll_interval=0)
                self.assertIn("Cannot verify remote commit", str(err.exception))
                # Offline runner blocker
                with self.assertRaises(PermissionError) as err:
                    args = dict(base_args, state=str(root / "new.json"), download=str(root / "offline"))
                    runtime.project_build(source, types.SimpleNamespace(**args), root=cmdb_dir,
                                          call_gh=fake_gh, fetch=fetch, api=make_api(runner_state="offline"), poll_interval=0)
                self.assertIn("not ready", str(err.exception))
                # Unregistered component blocker
                with self.assertRaises(PermissionError) as err:
                    runtime.project_build(source, types.SimpleNamespace(**{**base_args, "component": "mobile"}),
                                          root=cmdb_dir, call_gh=fake_gh, fetch=fetch, api=make_api(), poll_interval=0)
                self.assertIn("ambiguous authorization", str(err.exception))
                # Planning must not create a dispatch or a state file.
                with patch.object(runtime, "CACHE", root):
                    for plan, expected in ((True, None), (False, 88)):
                        args = dict(base_args, plan_only=plan, target=None, state=None, download=str(root / "new-build"))
                        Path(args["download"]).mkdir(exist_ok=True)
                        receipt = runtime.project_build(source, types.SimpleNamespace(**args), root=cmdb_dir,
                                                        call_gh=fake_gh, fetch=fetch, api=make_api(), poll_interval=0)
                        self.assertEqual(receipt.get("run"), expected)
                        if plan:
                            self.assertFalse(receipt["dispatched"])
                            self.assertEqual(len(dispatched), 1)
                self.assertEqual(len(dispatched), 2)
                with patch.object(runtime.tempfile, "gettempdir", return_value=str(root)):
                    saved = json.loads(state_file.read_text())
                    key = cmdb.checksum(["example/fleet", 1, cmdb_sha, "deploy.yml", saved["inputs"]])
                    (root/f"infra-build-{key}.json").write_text("{}")
                    args = dict(base_args, state=None, download=str(root/"old"))
                    with self.assertRaisesRegex(ValueError, "Earlier receipt"):
                        runtime.project_build(source, types.SimpleNamespace(**args), root=cmdb_dir,
                                              call_gh=fake_gh, api=make_api())
                self.assertEqual(len(dispatched), 2)


class Adapters(unittest.TestCase):
    def plan(self, connection, operation):
        return adapters.Plan(topology.build(fleet()), "win-a" if connection == "exchange" else "mac-c",
                             connection, operation)

    def test_sftp_only_rejects_exec_and_paths_outside_scope(self):
        with self.assertRaises(PermissionError):
            self.plan("exchange", "ssh.exec")
        plan = self.plan("exchange", "sftp.get")
        for path in ("/srv/other/a", "/srv/exchange/../x", "relative", "/srv/exchange//a"):
            with self.assertRaises((PermissionError, ValueError)):
                adapters.allowed_path(path, plan.connection["paths"])
        self.assertEqual(adapters.allowed_path("/srv/exchange/a.txt", ["/srv/exchange"]), "/srv/exchange/a.txt")

    def test_transfer_uses_strict_options_and_digest(self):
        plan = self.plan("exchange", "sftp.get")
        seen = []
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.bin"

            def runner(args, timeout=0):
                seen.append(args)
                batch = Path(args[args.index("-b") + 1]).read_text()
                Path(batch.split('"')[3]).write_bytes(b"payload")
                return ""
            key = "ssh-ed25519 " + "A" * 68
            result = adapters.sftp_transfer(plan, key, None, "/srv/exchange/out.bin", target, runner)
            self.assertEqual(result["sha256"], adapters.sha256_file(target))
            self.assertIn("StrictHostKeyChecking=yes", seen[0])
            self.assertIn("BatchMode=yes", seen[0])
            with self.assertRaises(ValueError):
                adapters.sftp_transfer(plan, key, None, "/srv/exchange/out.bin", target, runner)

    def test_host_key_must_match_registered_fingerprint(self):
        plan = self.plan("admin", "ssh.exec")
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43
        wrong = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "C" * 43
        with self.assertRaises(PermissionError):
            adapters.pinned_host_key(plan, runner=lambda args: "100.64.0.2 " + key + "\n")
        plan.connection = dict(plan.connection, host_fingerprint=adapters.fingerprint(key))
        self.assertEqual(adapters.pinned_host_key(plan, runner=lambda args: "100.64.0.2 " + key + "\n"), key)
        # Fallback when primary ssh-keyscan fails with unsupported KEX (e.g. Windows OpenSSH 9.5p2 -> Ubuntu 24.04)
        def fake_run(args, timeout=0):
            if args[0] == "ssh-keyscan":
                raise RuntimeError("choose_kex: unsupported KEX method sntrup761x25519-sha512@openssh.com")
            return "100.64.0.2 " + key + "\n"
        def fake_probe(args, **kwargs):
            kh = [a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile=")][0]
            Path(kh).write_text("100.64.0.2 " + wrong + "\n", encoding="ascii")
            return subprocess.CompletedProcess(args, 255, b"", b"")
        with patch.object(adapters, "run", side_effect=fake_run), patch.object(adapters.shutil, "which", return_value=None), \
                patch.object(adapters.subprocess, "run", side_effect=fake_probe):
            with self.assertRaises(PermissionError):
                adapters.pinned_host_key(plan)
        def good_probe(args, **kwargs):
            kh = [a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile=")][0]
            Path(kh).write_text("100.64.0.2 " + key + "\n", encoding="ascii")
            return subprocess.CompletedProcess(args, 255, b"", b"")
        with patch.object(adapters, "run", side_effect=fake_run), patch.object(adapters.shutil, "which", return_value=None), \
                patch.object(adapters.subprocess, "run", side_effect=good_probe):
            self.assertEqual(adapters.pinned_host_key(plan), key)

    def test_exec_runs_one_fixed_command(self):
        plan = self.plan("admin", "ssh.exec")
        seen = []
        out = adapters.ssh_exec(plan, "ssh-ed25519 " + "A" * 68, None, "hostname",
                                runner=lambda args, timeout=0: seen.append(args) or "linux-b\n")
        self.assertEqual(out, "linux-b")
        self.assertEqual(seen[0][-1], "hostname")
        with self.assertRaises(ValueError):
            adapters.ssh_exec(plan, "ssh-ed25519 " + "A" * 68, None, "a\nb", runner=lambda *a, **k: "")

    def test_dispatch_never_resends_and_recovers_lost_receipt(self):
        sha = "c" * 40
        calls = []
        inputs = {"version": sha}
        def api(path):
            if path.endswith("commits/main"):
                return {"sha": sha}
            if path.endswith("workflows/build.yml"):
                return dict(state="active", path=".github/workflows/build.yml")
            row = dict(id=77, head_sha=sha, created_at="2999-01-01T00:00:00Z", actor={"id": 1},
                       event="workflow_dispatch", head_branch="main", path=".github/workflows/build.yml",
                       inputs=inputs)
            return {"workflow_runs": [row] if calls else []}
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "dispatch.json"
            run_id = adapters.dispatch("example/fleet", "build.yml", {"version": sha}, sha, 1, state, api=api,
                                       call=lambda *a: calls.append(a) or "")
            self.assertEqual(run_id, 77)
            self.assertEqual(adapters.dispatch("example/fleet", "build.yml", inputs, sha, 1, state, api=api,
                                               call=lambda *a: self.fail("resent")), 77)
            for repo, workflow, data, actor in (("example/other", "build.yml", inputs, 1),
                    ("example/fleet", "plan.yml", inputs, 1), ("example/fleet", "build.yml", {}, 1),
                    ("example/fleet", "build.yml", inputs, 2)):
                with self.assertRaisesRegex(ValueError, "different request"):
                    adapters.dispatch(repo, workflow, data, sha, actor, state, api=api,
                                      call=lambda *a: self.fail("resent"))
            self.assertEqual(len(calls), 1)
            saved = json.loads(state.read_text())
            saved.pop("run")
            state.write_text(json.dumps(saved))
            row = api("runs")["workflow_runs"][0]
            def ambiguous(path):
                return {"id": 1} if path == "user" else {"workflow_runs": [row, dict(row, id=78)]}
            with patch.object(runtime, "bound_main", return_value=(dict(repository="example/fleet", owner_id=1), sha)), \
                    self.assertRaisesRegex(ValueError, "uniquely verified"):
                adapters.recover(state, api=ambiguous)
            self.assertEqual(len(calls), 1)
            with self.assertRaises(ValueError):
                adapters.dispatch("example/fleet", "build.yml", {}, "d" * 40, 1, Path(tmp) / "x.json", api=api,
                                  call=lambda *a: "")

    def test_redaction(self):
        text = "token ghp_" + "a" * 36 + " end"
        self.assertNotIn("ghp_", adapters.redact(text))
        with self.assertRaises(ValueError):
            cmdb.safe({"note": "ghp_" + "a" * 36})


class Observations(unittest.TestCase):
    def test_collector_states(self):
        with patch("runtime.subprocess.run", return_value=subprocess.CompletedProcess([], 2, b"", b"error")):
            self.assertEqual(runtime.agent_status("agent")["state"], "offline")
        with patch("runtime.subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"256 SHA256:x", b"")):
            self.assertEqual(runtime.agent_status("agent")["state"], "ready")
        with patch("runtime.subprocess.run", side_effect=OSError):
            self.assertEqual(runtime.agent_status("agent")["reason"], "unavailable")
        row = runtime.observation("x", "agent", "ready")
        from datetime import timedelta
        self.assertEqual(runtime.current(row, runtime.now() + timedelta(seconds=61)), "expired")


if __name__ == "__main__":
    unittest.main()
