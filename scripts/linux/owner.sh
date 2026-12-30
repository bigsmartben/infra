#!/usr/bin/env bash
# Owner service: one fixed operation per request. Signs only with the device key in the owner's agent,
# pins peer host keys from root-owned files, runs nothing but hostname on the peer.
set -uo pipefail
STATE='/var/lib/infra-@REPO_ID@'
pub="$HOME/.ssh/infra-device/id_ed25519.pub"
python3 - "$STATE" "$pub" <<'PY'
import base64, hashlib, json, os, re, socket, subprocess, sys, tempfile
state, pub = sys.argv[1:]
def fp(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key.split()[1])).digest()).decode().rstrip("=")
out = {}
try:
    req = json.load(open(os.path.join(state, "request.json")))
    out = dict(nonce=req["nonce"], mode=req["mode"])
    assert re.fullmatch(r"[0-9a-f-]{36}", req["nonce"]) and re.fullmatch(r"[0-9a-f]{40}", req["sha"])
    key = " ".join(open(pub).read().split()[:2])
    out.update(owner=os.environ.get("USER") or os.getlogin(), fingerprint=fp(key))
    subprocess.run(["ssh-add", "-T", pub], check=True, capture_output=True, timeout=15)
    if req["mode"] == "check":
        peer = json.load(open(os.path.join(state, "peers", req["peer"] + ".json")))
        with tempfile.TemporaryDirectory() as tmp:
            known = os.path.join(tmp, "known_hosts")
            open(known, "w").write(peer["address"] + " " + peer["host_key"] + "\n")
            result = subprocess.run(["ssh", "-n", "-T", "-F", "/dev/null", "-i", pub, "-o", "IdentitiesOnly=yes",
                "-o", "UserKnownHostsFile=" + known, "-o", "GlobalKnownHostsFile=none", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
                "-o", "ConnectTimeout=10", "-o", "PreferredAuthentications=publickey",
                peer["user"] + "@" + peer["address"], "hostname"], capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, "ssh exit %d" % result.returncode
        out.update(peer=peer["id"], hostname=result.stdout.strip(), hostFingerprint=fp(peer["host_key"]))
    elif req["mode"] == "self":
        out["hostname"] = socket.gethostname()
except Exception as error:  # report the class only, never key material or remote output
    out["error"] = type(error).__name__ + (": " + str(error) if isinstance(error, AssertionError) else "")
with open(os.path.join(state, "result.json"), "w") as stream:
    stream.write(json.dumps(out) + "\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
