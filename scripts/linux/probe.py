"""Read-only local facts for Linux onboarding. Prints one JSON object. Never prints secrets."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
try:
    import pwd
except ImportError:
    pwd = None
import shutil
import socket
import subprocess
import sys

REPO_ID = "@REPO_ID@"
HOME = Path.home()
DEVICE_KEY = HOME / ".ssh" / "infra-device" / "id_ed25519.pub"
RUNTIME = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid() if hasattr(os, 'getuid') else 0}")
AGENT = RUNTIME / "infra-agent.sock"


def run(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def public(path):
    try:
        parts = Path(path).read_text(encoding="ascii").split()
        return " ".join(parts[:2]) if parts[0] == "ssh-ed25519" else None
    except (OSError, IndexError):
        return None


def fingerprint(key):
    blob = base64.b64decode(key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def active(unit, user=False):
    return run("systemctl", *(["--user"] if user else []), "is-active", unit)[1] == "active"


def main():
    systemd = Path("/run/systemd/system").is_dir()
    code, listing = run("env", f"SSH_AUTH_SOCK={AGENT}", "ssh-add", "-l", "-E", "sha256")
    keys = [w for w in listing.split() if w.startswith("SHA256:")] if code == 0 else []
    _, units = run("systemctl", "list-units", "actions.runner.*", "--all", "--plain", "--no-legend")
    services = []
    for line in units.splitlines():
        name = line.split()[0]
        _, props = run("systemctl", "show", name, "-p", "User", "-p", "ActiveState", "-p", "UnitFileState",
                       "-p", "WorkingDirectory")
        info = dict(p.split("=", 1) for p in props.splitlines() if "=" in p)
        services.append(dict(name=name, user=info.get("User"), state=info.get("ActiveState"),
                             enabled=info.get("UnitFileState") == "enabled", directory=info.get("WorkingDirectory")))
    _, ps_out = run("ps", "-eo", "pid=,uid=,tty=,comm=")
    foreground = []
    for row in ps_out.splitlines():
        cols = row.split(None, 3)
        if len(cols) == 4 and cols[3] == "Runner.Listener":
            pid, uid_text, tty, _ = cols
            try:
                proc_user = pwd.getpwuid(int(uid_text)).pw_name if pwd is not None else uid_text
            except (ValueError, KeyError):
                proc_user = uid_text
            if tty not in ("?", "??") or proc_user != "infra-runner":
                exe_dir = None
                try:
                    exe_dir = str(Path(f"/proc/{pid}/exe").resolve().parents[1])
                except OSError:
                    pass
                foreground.append(dict(pid=int(pid), user=proc_user, tty=tty, directory=exe_dir))
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    client, host = public(DEVICE_KEY), public("/etc/ssh/ssh_host_ed25519_key.pub")
    repo_id = os.environ.get("INFRA_REPO_ID", "") if REPO_ID.startswith("@") else REPO_ID
    helper_dir = Path(f"/opt/infra-{repo_id}") if repo_id else None
    helper = bool(helper_dir and (helper_dir / "self.json").is_file())
    here = Path(__file__).resolve().parent
    version_ok = bool(helper and all(
        (helper_dir / f).is_file()
        and hashlib.sha256((helper_dir / f).read_bytes()).hexdigest()
        == hashlib.sha256((here / f).read_bytes()).hexdigest()
        for f in ("job.sh", "owner.sh", "verify.py")))
    signature = None
    if "--verify-key" in sys.argv:
        signature = bool(client and fingerprint(client) in keys and
                         run("env", f"SSH_AUTH_SOCK={AGENT}", "ssh-add", "-T", str(DEVICE_KEY))[0] == 0)
    print(json.dumps(dict(
        signatureVerified=signature, hostname=socket.gethostname(), user=os.environ.get("USER") or os.getlogin(), uid=os.getuid(),
        arch=platform.machine(), os=release.get("PRETTY_NAME", "").strip('"'),
        wsl=os.environ.get("WSL_DISTRO_NAME"), systemd=systemd,
        sshd=active("ssh.socket") or active("ssh"),
        agent=AGENT.is_socket() and active("infra-agent", True), keys=keys,
        clientKey=client, clientFingerprint=fingerprint(client) if client else None,
        hostKey=host, hostFingerprint=fingerprint(host) if host else None, services=services,
        foregroundRunners=foreground, helper=helper, versionOk=version_ok,
        tools=[t for t in ("git", "gh", "python3", "ssh", "tailscale", "uv", "uvx") if shutil.which(t)])))


if __name__ == "__main__":
    main()
