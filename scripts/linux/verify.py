"""First workflow step on a Linux runner: private repository, exact main commit, registered device facts."""
import base64
import json
import os
import re
import socket
import sys
import urllib.request

REPO = "@REPOSITORY@"


def get(path):
    request = urllib.request.Request("https://api.github.com/repos/" + REPO + path, headers={
        "Authorization": "Bearer " + os.environ["JOB_TOKEN"], "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def record(group, name):
    data = get(f"/contents/inventory/{group}/{name}.json?ref={os.environ['GITHUB_SHA']}")
    row = json.loads(base64.b64decode(data["content"]))
    if row.get("schema") != 3 or row.get("id") != name:
        sys.exit("Invalid inventory record")
    return row["data"]


def main():
    sha, target = os.environ["GITHUB_SHA"], os.environ["TARGET"]
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", target) or not get("")["private"]:
        sys.exit("Expected private repository and valid target")
    if get("/commits/main")["sha"] != sha or get("/commits/" + sha)["sha"] != sha:
        sys.exit("Stale main")
    device, runner = record("devices", target), record("runners", "infra-" + target)
    if (device.get("platform") != "linux" or device.get("status", "active") != "active"
            or runner.get("device") != target or os.environ["RUNNER_NAME"] != "infra-" + target
            or device.get("hostname", "").casefold() != socket.gethostname().casefold()):
        sys.exit("Unregistered runner")
    peer = os.environ.get("PEER")
    if os.environ.get("OPERATION") == "check":
        if not peer or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", peer) or peer == target:
            sys.exit("Unregistered peer")
        links = [c for c in (record("connections", f"{target}--{peer}"),) if c.get("status", "active") == "active"]
        if not links or links[0]["from"] != target or links[0]["to"] != peer:
            sys.exit("Direction not registered")
    print("Checked private infra " + sha)


if __name__ == "__main__":
    main()
