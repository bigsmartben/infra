import base64
import contextlib
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import infra
import vault


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.assets = infra.read("inventory/assets.json")
        self.routes = infra.read("inventory.json")
        self.index = infra.read("vault/index.json")

    def test_current_inventory(self):
        infra.check(self.routes, self.assets, self.index)

    def test_relative_links(self):
        paths = sorted(p.relative_to(infra.ROOT).as_posix()
                       for p in infra.ROOT.rglob("*.md") if ".git" not in p.parts)
        self.assertIn("docs/architecture.md", paths)
        for name in paths:
            path = infra.ROOT / name
            base = infra.ROOT if name == "templates/instance.md" else path.parent
            for link in re.findall(r"\]\((?!https?://)([^)]+)\)", path.read_text(encoding="utf-8")):
                target, _, anchor = link.partition("#")
                doc = base / target if target else path
                self.assertTrue(doc.is_file(), f"{name}: {link}")
                if anchor:
                    headings = re.findall(r"^#+ (.+)$", doc.read_text(encoding="utf-8"), re.M)
                    self.assertIn(anchor, [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                                           for h in headings], f"{name}: {link}")

    def test_doc_ssot(self):
        import bootstrap
        self.assertIn("docs/architecture.md", bootstrap.CORE)
        for entry in ("README.md", "AGENTS.md", "templates/instance.md"):
            text = (infra.ROOT / entry).read_text(encoding="utf-8")
            self.assertIn("docs/architecture.md", text, entry)
            self.assertIn("contracts/README.md", text, entry)
            self.assertNotIn("## 数据与身份", text, entry)


class TestVault(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.root = self.folder / "repo"
        self.store = self.root / "vault" / "encrypted"
        self.store.mkdir(parents=True)
        self.source = self.folder / "source"
        self.source.write_bytes(b"test data\x00\xff")
        self.target = self.folder / "restored"
        self.identity = self.folder / "identity"
        for module, attr, value in [(vault, "ROOT", self.root), (infra, "ROOT", self.root),
                                    (vault, "STORE", self.store)]:
            mock = patch.object(module, attr, value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_refuse_unsafe_destinations(self):
        with patch.object(vault, "run_age") as age:
            for path in [self.source, self.root / "plain"]:
                with self.assertRaises(ValueError):
                    vault.main(["restore", "demo", str(path), "-i", str(self.identity)])
            with self.assertRaises(ValueError):
                vault.main(["seal", "../other", str(self.source), "-r", "age1example"])
            age.assert_not_called()
        with self.assertRaises(FileExistsError):
            vault.write_new(self.source, b"changed")
        self.assertEqual(self.source.read_bytes(), b"test data\x00\xff")

    def test_seal_verify_restore(self):
        data = self.source.read_bytes()
        output = io.StringIO()
        sealed = b"age-encryption.org/v1\nmock only"
        with contextlib.redirect_stdout(output), patch.object(vault, "run_age") as age:
            age.return_value = sealed
            vault.main(["seal", "demo", str(self.source), "-r", "age1example", "-r", "age1recovery"])
            age.assert_called_once_with("--encrypt", "-r", "age1example", "-r", "age1recovery", str(self.source))
            with self.assertRaises(ValueError):
                vault.main(["seal", "demo", str(self.source), "-r", "age1example"])
            age.return_value = data
            vault.main(["verify", "demo", str(self.source), "-i", str(self.identity)])
            vault.main(["restore", "demo", str(self.target), "-i", str(self.identity)])
            self.assertEqual(self.target.read_bytes(), data)
            age.return_value = b"mismatch"
            with self.assertRaises(ValueError):
                vault.main(["verify", "demo", str(self.source), "-i", str(self.identity)])
        self.assertNotIn("test data", output.getvalue())
        index = {"recipients": {"device": "age1example"}, "entries": {
            "demo": {"kind": "ssh", "purpose": "test", "public": None,
                     "recipients": ["device"], "encrypted": True}}}
        infra.check_vault(index)
        (self.store / "demo.age").write_bytes(b"not encrypted")
        with self.assertRaises(ValueError):
            infra.check_vault(index)

    def test_failure_never_writes_unverified_data(self):
        with patch.object(vault.shutil, "which", return_value="age"), \
             patch.object(vault.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 1, b"partial")
            with self.assertRaises(ValueError):
                vault.main(["restore", "demo", str(self.target), "-i", str(self.identity)])
            self.assertFalse(self.target.exists())
            run.return_value = subprocess.CompletedProcess([], 0, b"unexpected plaintext")
            with self.assertRaises(ValueError):
                vault.main(["seal", "demo", str(self.source), "-r", "age1example"])
            self.assertFalse((self.store / "demo.age").exists())

    def test_refuse_mislabeled_public_files(self):
        for filename, data in [("id.pub", b"test fixture PRIVATE KEY"),
                               ("id.pub", b"AGE-SECRET-KEY-example"),
                               ("id.pub", b"ssh-ed25519 YWJj"),
                               ("signing.cer", b"this is not a certificate")]:
            with self.subTest(filename=filename), self.assertRaises((ValueError, OSError)):
                path = self.folder / filename
                path.write_bytes(data)
                infra.check_public(path)

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "age CLI unavailable")
    def test_real_age_round_trip(self):
        subprocess.run(["age-keygen", "-o", self.identity], check=True, capture_output=True)
        public = subprocess.check_output(["age-keygen", "-y", self.identity], text=True).strip()
        vault.main(["seal", "demo", str(self.source), "-r", public])
        vault.main(["restore", "demo", str(self.target), "-i", str(self.identity)])
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())
