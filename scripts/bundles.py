"""Portable build format used by Source, Artifact and Release."""
import hashlib
import json
import ntpath
import re
import zipfile
from pathlib import Path, PureWindowsPath


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reserved(part):
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def safe_name(name):
    parts = name.split("/")
    require(name and len(name) < 500 and "\\" not in name and ":" not in name
            and all(p not in ("", ".", "..") and not p.endswith((" ", "."))
                    and not reserved(p) for p in parts),
            "Unsafe bundle member")


def pack(dest, identity, commit, root, files):
    data = dict(identity, commit=commit, files=files)
    with zipfile.ZipFile(dest, "x", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(data, sort_keys=True))
        for name, expected in files.items():
            safe_name(name)
            src = root / name
            require(src.resolve().is_relative_to(root.resolve()) and digest(src) == expected,
                    "Build file escaped output directory or changed")
            z.write(src, "bin/" + name)


def inspect_bundle(path, identity, dest=None):
    return inspect_manifest(path, identity, dest)["commit"]


def inspect_manifest(path, identity, dest=None):
    """Return the exact manifest whose members and identity passed verification."""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(n.casefold() for n in names))
                and len(names) <= 25000 and sum(i.file_size for i in z.infolist()) <= 2**31,
                "Duplicate or oversized bundle")
        require(z.getinfo("manifest.json").file_size <= 4_000_000, "Manifest too large")
        data = json.loads(z.read("manifest.json"))
        require(isinstance(data, dict) and all(data.get(k) == v for k, v in identity.items()),
                "Wrong project, component, platform or revision")
        require(re.fullmatch("[a-f0-9]{40}", data.get("commit", "")), "Missing full source SHA")
        files = data.get("files")
        require(isinstance(files, dict) and identity["entry"] in files and set(names) ==
                {"manifest.json", *("bin/" + n for n in files)}, "Unexpected package contents")
        for n in files:
            safe_name(n)
        for n, sha in files.items():
            with z.open("bin/" + n) as src:
                out = None
                if dest is not None:
                    p = Path(dest) / n
                    p.parent.mkdir(parents=True, exist_ok=True)
                    out = p.open("xb")
                h = hashlib.sha256()
                try:
                    while block := src.read(1024 * 1024):
                        h.update(block)
                        if out:
                            out.write(block)
                finally:
                    if out:
                        out.close()
                require(h.hexdigest() == sha, "Package hash mismatch")
    return data


def windows_installer(path, product, version):
    """Verify packaging and version without running an installer or claiming signed delivery."""
    raw = Path(path)
    path = raw.parent.resolve() / raw.name
    require(raw.name not in ("", ".", "..") and not raw.is_symlink()
            and path.resolve() == path and path.is_file() and product and version, "Missing installer or identity")
    sha = digest(path)
    kind = path.suffix.lower()
    if kind == ".msi":
        actual = msi_info(path)
    elif kind in (".msix", ".appx"):
        actual = appx_info(path)
    else:
        raise ValueError("Expected MSI/MSIX/AppX. An EXE needs separate installer-specific evidence")
    require(actual == (product, version), "Wrong installer product or version")
    require(digest(path) == sha, "Installer changed during verification")
    return dict(artifact=path.name, sha256=sha, product=product, version=version, format=kind[1:],
                package_verified=True, pending=["signature", "installation"])


def msi_info(path):
    import os
    import subprocess
    require(os.name == "nt", "MSI inspection requires Windows Installer")
    script = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($env:INFRA_MSI, 0)
function Read-InstallerField([string]$query) {
    $view = $db.OpenView($query)
    $null = $view.Execute()
    $row = $view.Fetch()
    if (!$row) { throw 'Required installer record missing' }
    $row.StringData(1)
    $null = $view.Close()
}
$name = Read-InstallerField "SELECT Value FROM Property WHERE Property = 'ProductName'"
$version = Read-InstallerField "SELECT Value FROM Property WHERE Property = 'ProductVersion'"
$null = Read-InstallerField "SELECT Value FROM Property WHERE Property = 'ProductCode'"
$null = Read-InstallerField "SELECT FileName FROM File"
$null = Read-InstallerField "SELECT Action FROM InstallExecuteSequence WHERE Action = 'InstallFiles'"
ConvertTo-Json -Compress -InputObject @($name, $version)
"""
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            env=dict(os.environ, INFRA_MSI=str(path)), capture_output=True, timeout=30)
    require(result.returncode == 0, "Invalid MSI database or missing installation records")
    return tuple(json.loads(result.stdout))


def appx_info(path):
    import base64
    import xml.etree.ElementTree as xml
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        require(len(names) == len(set(n.casefold() for n in names)) and len(names) < 25000
                and sum(i.file_size for i in z.infolist()) <= 2**31, "Duplicate or oversized package")
        for name in names:
            safe_name(name)
        def parse(name):
            require(name in names and z.getinfo(name).file_size < 4_000_000, "Missing package metadata")
            data = z.read(name)
            require(b"<!DOCTYPE" not in data.upper(), "Unexpected DTD")
            try:
                return xml.fromstring(data)
            except xml.ParseError:
                raise ValueError("Invalid package metadata") from None
        manifest = parse("AppxManifest.xml")
        identity = manifest.find("{*}Identity")
        require(identity is not None and manifest.tag.endswith("}Package") and "[Content_Types].xml" in names,
                "Missing package identity")
        executable = [n.get("Executable", "").replace(chr(92), "/")
                      for n in manifest.findall("{*}Applications/{*}Application")]
        require(executable and all(n in names and z.getinfo(n).file_size for n in executable), "Missing app payload")
        blockmap = parse("AppxBlockMap.xml")
        require(blockmap.get("HashMethod") == "http://www.w3.org/2001/04/xmlenc#sha256", "Expected SHA-256")
        verified = set()
        for member in blockmap.findall("{*}File"):
            name = member.get("Name", "").replace(chr(92), "/")
            require(name in names and name not in verified and int(member.get("Size", "-1")) == z.getinfo(name).file_size,
                    "Block map member mismatch")
            with z.open(name) as stream:
                for block in member.findall("{*}Block"):
                    chunk = stream.read(65536)
                    require(chunk and hashlib.sha256(chunk).digest() == base64.b64decode(block.get("Hash", ""), validate=True),
                            "Block hash mismatch")
                require(not stream.read(1), "Incomplete block map")
            verified.add(name)
        require(set(names) - verified <= {"[Content_Types].xml", "AppxSignature.p7x", "AppxBlockMap.xml",
                                          "AppxMetadata/CodeIntegrity.cat"}, "Unverified payload")
        return identity.get("Name"), identity.get("Version")
