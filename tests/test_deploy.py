import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from bundles import digest, inspect_bundle, pack, windows_installer
from runtime import _verify_bundle

SHA = "a" * 40


class TestBundles(unittest.TestCase):
    def test_runtime_rejects_missing_empty_incomplete_or_unrelated_bundle(self):
        ident = dict(project="demo", repository="example/demo", component="host", platform="windows",
                     entry="demo.exe", commit=SHA)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "readme.txt").write_text("not a bundle")
            with self.assertRaisesRegex(ValueError, "Missing"):
                _verify_bundle(root, ident)
            for change in (dict(files={}), dict(component="other"), dict(commit="b" * 40),
                           dict(files={"other.exe": "b" * 64}), dict(files={"demo.exe": "c" * 64})):
                with self.subTest(change=change):
                    manifest = dict(ident, files={"demo.exe": "a" * 64})
                    manifest.update(change)
                    with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
                        archive.writestr("manifest.json", json.dumps(manifest))
                        archive.writestr("bin/demo.exe", b"test")
                    with self.assertRaises(ValueError):
                        _verify_bundle(root, ident)

    def test_bundle_roundtrip_and_wrong_identity(self):
        ident = dict(project="demo", repository="owner/demo", platform="windows",
                     arch="x64", component="desktop", entry="demo.exe")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = root / ident["entry"]
            exe.write_bytes(b"test only")
            archive = root / "package.zip"
            pack(archive, ident, SHA, root, {exe.name: digest(exe)})
            self.assertEqual(inspect_bundle(archive, ident, root / "out"), SHA)
            self.assertEqual((root / "out" / exe.name).read_bytes(), exe.read_bytes())
            with self.assertRaises(ValueError):
                inspect_bundle(archive, dict(ident, component="host"))

    def test_installer_requires_packaging_and_original_version(self):
        import base64
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            exe = Path(temp)/"demo.exe"
            exe.write_bytes(b"MZ")
            with self.assertRaisesRegex(ValueError, "EXE"):
                windows_installer(exe, "demo", "1.0.0.0")
            msi = exe.with_suffix(".msi")
            msi.write_bytes(b"fixture")
            with patch("bundles.msi_info", return_value=("demo", "2.0.0")):
                with self.assertRaisesRegex(ValueError, "version"):
                    windows_installer(msi, "demo", "1.0.0")
            app = exe.with_suffix(".msix")
            payload = {"AppxManifest.xml": b'<Package xmlns="urn:test"><Identity Name="demo" Version="1.0.0.0"/>'
                       b'<Applications><Application Executable="app.exe"/></Applications></Package>',
                       "app.exe": b"demo payload"}
            blocks = '<BlockMap HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">'
            for name, data in payload.items():
                sha = base64.b64encode(hashlib.sha256(data).digest()).decode()
                blocks += f'<File Name="{name}" Size="{len(data)}"><Block Hash="{sha}"/></File>'
            def write():
                with zipfile.ZipFile(app, "w") as z:
                    z.writestr("[Content_Types].xml", b"")
                    z.writestr("AppxBlockMap.xml", blocks+"</BlockMap>")
                    for name, data in payload.items():
                        z.writestr(name, data)
            write()
            self.assertTrue(windows_installer(app, "demo", "1.0.0.0")["package_verified"])
            (Path(temp) / "sub").mkdir()
            self.assertTrue(windows_installer(app.parent / "sub" / ".." / app.name, "demo", "1.0.0.0")["package_verified"])
            import os
            if os.name == "nt":
                import ctypes
                long_dir = Path(temp) / "very_long_directory_name_for_83"
                long_dir.mkdir()
                (long_dir / app.name).write_bytes(app.read_bytes())
                buf = ctypes.create_unicode_buffer(1024)
                if ctypes.windll.kernel32.GetShortPathNameW(str(long_dir), buf, 1024):
                    short_dir = Path(buf.value)
                    if short_dir != long_dir.resolve():
                        self.assertTrue(windows_installer(short_dir / app.name, "demo", "1.0.0.0")["package_verified"])
            link = Path(temp) / "link.msix"
            try:
                link.symlink_to(app)
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(ValueError, "Missing installer or identity"):
                    windows_installer(link, "demo", "1.0.0.0")
            payload["app.exe"] = b"fake payload"
            write()
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                windows_installer(app, "demo", "1.0.0.0")

    def test_corruption_or_bad_member(self):
        ident = dict(project="demo", repository="owner/demo", platform="windows",
                     arch="x64", component="desktop", entry="demo.exe")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.zip"
            for name in ("../../outside", "a\\bad", "con.txt", "C:/x", "file:ads", "bad. ", "ok"):
                with zipfile.ZipFile(path, "w") as z:
                    files = {ident["entry"]: "bad", name: "bad"}
                    z.writestr("manifest.json", json.dumps(dict(ident, files=files, commit=SHA)))
                    for entry in files:
                        z.writestr("bin/" + entry, b"broken")
                with self.assertRaises(ValueError):
                    inspect_bundle(path, ident)
