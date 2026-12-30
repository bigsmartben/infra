"""Install only the selected Skill. Never create repositories or edit credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile


def manifest(directory):
    hashes = {}
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("Unexpected symlink")
        if path.is_file() and path.name != ".installed.json" and "__pycache__" not in path.parts:
            hashes[path.relative_to(directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def install(source, dest):
    expected = manifest(source)
    if "SKILL.md" not in expected or "scripts/bootstrap.py" not in expected:
        raise ValueError("Incomplete skill package")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError("Refusing linked installation")
    if dest.exists():
        current = manifest(dest)
        if current == expected:
            return
        record = dest / ".installed.json"
        if not record.exists() or current != json.loads(record.read_text()):
            raise ValueError("Preserve local Skill edits before upgrading")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        tree = Path(tmp) / "new"
        backup = Path(tmp) / "previous"
        shutil.copytree(source, tree, ignore=shutil.ignore_patterns("__pycache__"))
        if manifest(tree) != expected:
            raise ValueError("Copy verification failed")
        (tree / ".installed.json").write_text(json.dumps(expected, sort_keys=True))
        if dest.exists():
            dest.rename(backup)
        try:
            tree.rename(dest)
        except OSError:
            if backup.exists():
                backup.rename(dest)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    dest = Path.home() / ".agents" / "skills/infra"
    install(Path(__file__).parent / "skill", dest)
    print(dest / "SKILL.md")
