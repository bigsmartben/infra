"""Pinned GitHub-hosted job. No checkout, no imports from the repository, one envelope."""
import base64
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

LABEL = "github-recovery-v1"


def require(test):
    if not test:
        raise ValueError("Recovery precondition failed")


def age(*args, data):
    p = subprocess.run(args, input=data, capture_output=True, env={"PATH":os.environ["PATH"]}, timeout=60)
    require(p.returncode == 0 and p.stdout)
    return p.stdout


def eligible(item, owner, device, project=None):
    today = datetime.now(timezone.utc).date()
    if not project:
        correct_class = item.get("class") == "development" and item.get("certificate_type") == "Apple Development"
    else:
        correct_class = item.get("class") == "release" and item.get("certificate_type") == "Apple Distribution"
    return (item.get("schema") == 1 and item["kind"] == "apple-signing"
            and correct_class
            and item["owner"] == owner and item["status"] == "active" and item["storage"] == "age"
            and item["signing"] == "keychain" and item.get("format") == "infra-apple-v1"
            and item["recipients"] == [LABEL] and item["encrypted"] is True
            and date.fromisoformat(item["valid_from"]) <= today < date.fromisoformat(item["expires"])
            and any(g["account"] == owner and g["scope"] == "restore" and g.get("project") == project
                    and (g.get("device") == device or (not project and not g.get("device") and g.get("platform") == "macOS"))
                    for g in item["restore"]))


def envelope(cipher, identity, recipient, expected, target, metadata):
    require(re.fullmatch(r"age1[a-z0-9]{58}", target) and target != recipient)
    require(hashlib.sha256(cipher).hexdigest() == expected)
    require(age("age-keygen","-y",data=identity).decode().strip() == recipient)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/"input.age"
        path.write_bytes(cipher)
        payload = age("age","--decrypt","-i","-",str(path),data=identity)
    body = dict(metadata, recipient=target, payload=base64.b64encode(payload).decode())
    return age("age","--encrypt","-r",target,data=json.dumps(body).encode())


def main():
    env = os.environ
    identity = env.pop("INFRA_RECOVERY_KEY","").strip().encode()+b"\n"
    token = env.pop("GH_TOKEN")
    repo, sha, name, device = (env[key] for key in ("GITHUB_REPOSITORY","GITHUB_SHA","CREDENTIAL","DEVICE"))
    require(env["GITHUB_REF"] == "refs/heads/main" and env["GITHUB_EVENT_NAME"] == "workflow_dispatch"
            and env["GITHUB_RUN_ATTEMPT"] == "1" and env["RUNNER_ENVIRONMENT"] == "github-hosted"
            and re.fullmatch("[a-z0-9][a-z0-9_-]{0,79}",name)
            and re.fullmatch("[a-z][a-z0-9-]{0,39}",device) and sha == env["REVISION"])
    def api(route):
        result = subprocess.run(["gh","api","repos/"+repo+route], capture_output=True, timeout=45,
                                env={"PATH":env["PATH"],"HOME":env["HOME"],"GH_TOKEN":token})
        require(result.returncode == 0)
        return json.loads(result.stdout)
    def content(path):
        file = api("/contents/"+path+"?ref="+sha)
        require(file["type"] == "file" and file["path"] == path and file["encoding"] == "base64")
        return base64.b64decode(file["content"])
    private = api("")
    require(private["private"] and str(private["id"]) == env["GITHUB_REPOSITORY_ID"]
            and str(private["owner"]["id"]) == env["GITHUB_ACTOR_ID"]
            and api("/commits/main")["sha"] == sha)
    row = json.loads(content("inventory/devices/"+device+".json"))
    node = row["data"]
    require(row["id"] == device and row["schema"] == 2 and node.get("status","active") == "active"
            and node["platform"] == "macOS")
    index = json.loads(content("vault/index.json"))
    item = index["entries"][name]
    project = env.get("PROJECT") or None
    require(eligible(item,private["owner"]["login"],device,project))
    if project:
        projects = json.loads(content("inventory.json"))["projects"]
        require(any(grant.get("active",True) and grant["credential"] == name and grant["scope"] == "sign"
                    and grant["team_id"] == item["team_id"] for grant in projects[project]["signing_grants"]))
    metadata = dict(project=project,commit=sha,run=env["GITHUB_RUN_ID"],credential=name,device=device,
                    fingerprint=item["fingerprint"],cipher_sha256=item["cipher_sha256"])
    encrypted = envelope(content("vault/encrypted/"+name+".age"),identity,index["recipients"][LABEL],
                         item["cipher_sha256"],node["recovery_public"],metadata)
    Path(env["RUNNER_TEMP"],"delivery.age").write_bytes(encrypted)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Recovery failed. Verify enrollment, recipient, version and permissions.")
