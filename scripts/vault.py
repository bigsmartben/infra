"""Seal or recover one explicitly selected credential using the age CLI."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "vault" / "encrypted"


def external(path):
    path = Path(path).expanduser().resolve()
    if path == ROOT or ROOT in path.parents or any(
        (p / ".git").exists() for p in path.parents
    ):
        raise ValueError("Use a protected path outside Git worktrees")
    return path


def run_age(*args):
    exe = shutil.which("age")
    if not exe:
        raise ValueError("Install age and make it available on PATH")
    result = subprocess.run([exe, *args], stdout=subprocess.PIPE)
    if result.returncode or not result.stdout:
        raise ValueError("age failed or produced an empty file")
    return result.stdout


def write_new(path, data):
    # Exclusive creation protects existing keys even if another writer races us.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
    except OSError:
        path.unlink()
        raise


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="action", required=True)
    seal = actions.add_parser("seal")
    seal.add_argument("--recipient", "-r", action="append", required=True, help="Trusted age public key, repeatable")
    restore = actions.add_parser("restore")
    verify = actions.add_parser("verify")
    for action in (seal, restore, verify):
        action.add_argument("name", help="Vault entry ID without .age")
        action.add_argument("path", type=Path, help="External original or new restore destination")
    for action in (restore, verify):
        action.add_argument("--identity", "-i", required=True, type=Path, help="External age identity file")
    args = cli.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", args.name):
        raise ValueError("Invalid entry ID")
    index = ROOT / "vault/index.json"
    if index.exists() and json.loads(index.read_text(encoding="utf-8"))["entries"].get(args.name, {}).get("schema"):
        raise ValueError("Use the scoped credential procedure for versioned entries")
    if args.action == "seal" and args.path.suffix.lower() in (".p12", ".pfx"):
        raise ValueError("Use the dedicated PKCS#12 backup procedure")
    encrypted = STORE / (args.name + ".age")
    if encrypted.resolve() != encrypted:
        raise ValueError("Refusing a redirected vault path")
    path = external(args.path)
    if args.action == "seal":
        if encrypted.exists():
            raise ValueError("Entry exists. Choose a new versioned ID")
        if not path.is_file() or not path.stat().st_size:
            raise ValueError("Expected a non-empty source file")
        options = []
        for key in args.recipient:
            if not re.fullmatch(r"age1[a-z0-9]+", key):
                raise ValueError("Expected an age recipient public key")
            options.extend(["-r", key])
        data = run_age("--encrypt", *options, str(path))
        if not data.startswith(b"age-encryption.org/v1\n"):
            raise ValueError("Unexpected age output")
        STORE.mkdir(parents=True, exist_ok=True)
        write_new(encrypted, data)
    else:
        if args.action == "restore" and (args.path.is_symlink() or path.exists()):
            raise ValueError("Restore requires a new file")
        data = run_age("--decrypt", "-i", str(external(args.identity)), str(encrypted))
        if args.action == "verify":
            if data != path.read_bytes():
                raise ValueError("Decrypted bytes differ from original")
        else:
            write_new(path, data)
    print(f"{args.action} OK: {args.name}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
