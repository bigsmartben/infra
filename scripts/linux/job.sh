#!/usr/bin/env bash
# Runs inside the fixed workflow as the unprivileged runner account. No personal credentials here:
# it only asks the owner service for one fixed operation and prints a checked receipt.
set -euo pipefail
HELPER='/opt/infra-@REPO_ID@'
STATE='/var/lib/infra-@REPO_ID@'
fail() { echo "job: $*" >&2; exit 1; }
[[ "${TARGET:-}" =~ ^[a-z][a-z0-9-]{0,39}$ ]] || fail "invalid target"
[[ "$(id -un)" == infra-runner && "${RUNNER_NAME:-}" == "infra-${TARGET}" ]] || fail "wrong runner identity"
read -r me_id me_machine < <(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(s["id"], s["machine"])' "$HELPER/self.json")
[[ "$me_id" == "$TARGET" && "$me_machine" == "$(hostname)" ]] || fail "wrong machine"
case "${OPERATION:-}" in
  inspect) mode=inspect; peer="" ;;
  self) mode=self; peer="" ;;
  check) mode=check; peer="${PEER:-}"; [[ "$peer" =~ ^[a-z][a-z0-9-]{0,39}$ && "$peer" != "$TARGET" ]] || fail "invalid peer" ;;
  *) fail "unexpected operation" ;;
esac
nonce=$(cat /proc/sys/kernel/random/uuid)
if [[ "$mode" != inspect ]]; then
  printf '{"mode":"%s","peer":"%s","nonce":"%s","sha":"%s"}\n' "$mode" "$peer" "$nonce" "$GITHUB_SHA" > "$STATE/request.json"
  python3 - "$STATE/result.json" "$nonce" <<'PY' || fail "owner check timed out"
import json, sys, time
path, nonce = sys.argv[1:]
deadline = time.monotonic() + 60
while time.monotonic() < deadline:
    try:
        with open(path, "r", encoding="utf-8") as stream:
            data = json.load(stream)
        if data.get("nonce") == nonce:
            sys.exit(0)
    except (OSError, ValueError):
        pass
    time.sleep(0.5)
sys.exit(1)
PY
fi
python3 - "$STATE/result.json" "$mode" "$nonce" "$peer" <<'PY'
import hashlib, json, os, subprocess, sys
path, mode, nonce, peer = sys.argv[1:]
record = dict(target=os.environ["TARGET"], runner=os.environ["RUNNER_NAME"], run=os.environ["GITHUB_RUN_ID"],
              commit=os.environ["GITHUB_SHA"], operation=os.environ["OPERATION"], machine=os.uname().nodename,
              service="infra-runner", session="systemd")
node = json.loads(subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True).stdout)["Self"]["ID"]
record["node"] = node
if mode != "inspect":
    result = json.load(open(path))
    if result.get("nonce") != nonce or result.get("mode") != mode or result.get("error"):
        sys.exit("job: owner check failed: " + str(result.get("error", "mismatch")))
    for key in ("owner", "fingerprint", "hostname", "hostFingerprint", "remote", "peer"):
        if key in result:
            record[key] = result[key]
line = json.dumps(record, separators=(",", ":"), sort_keys=True)
print("DEVICE " + line)
print("SHA256 " + hashlib.sha256(line.encode()).hexdigest())
PY
