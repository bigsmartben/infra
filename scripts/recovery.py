"""GitHub-native backup recipient and scoped, idempotent re-delivery to an enrolled Mac."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

import cmdb
import transaction
from cmdb import ensure
from rewrap import LABEL, age, eligible
import vault

ENVIRONMENT = "infra-recovery"
SECRET = "INFRA_RECOVERY_KEY"


def generate():
    try:
        key = age("age-keygen","-pq=false",data=b"")
    except ValueError:
        key = age("age-keygen",data=b"")
    recipient = age("age-keygen","-y",data=key).decode().strip()
    ensure(re.fullmatch("age1[a-z0-9]{58}",recipient), "Require classic age support")
    return key,recipient


def provisioning(repo, index, execute):
    """Never rotate or overwrite an existing key. Provision only for the first requested backup."""
    path = "repos/"+repo+"/environments"
    def api(url, method=None, body=None):
        flags = ["--method",method,"--input","-"] if method else []
        return json.loads(execute("gh","api",url,*flags,data=json.dumps(body).encode() if method else None))
    env = path+"/"+ENVIRONMENT
    all_envs = api(path+"?per_page=100")
    ensure(len(all_envs["environments"]) == all_envs["total_count"],"Incomplete environment list")
    if not any(v["name"] == ENVIRONMENT for v in all_envs["environments"]):
        ensure(LABEL not in index["recipients"], "Recovery environment missing")
        api(env,"PUT",dict(deployment_branch_policy=dict(protected_branches=False,custom_branch_policies=True)))
        api(env+"/deployment-branch-policies","POST",dict(name="main",type="branch"))
    ensure(api(env)["deployment_branch_policy"]["custom_branch_policies"],"Require restricted environment")
    rules = api(env+"/deployment-branch-policies")
    ensure(rules["total_count"] == 1 and [(v["name"],v["type"]) for v in rules["branch_policies"]]
           == [("main","branch")], "Require only main")
    names = execute("gh","secret","list","-R",repo,"--env",ENVIRONMENT,"--json","name","--jq",".[].name").decode().split()
    if LABEL in index["recipients"]:
        ensure(SECRET in names, "Missing recovery key")
        return index["recipients"][LABEL]
    ensure(SECRET not in names,"Existing secret without public recipient")
    key,recipient = generate()
    # Public record is recoverable after a failed publish. No private material on disk.
    pending = Path(".git")/"infra-recovery-public"
    vault.write_new(pending, recipient.encode())
    execute("gh","secret","set",SECRET,"-R",repo,"--env",ENVIRONMENT,data=key)
    index["recipients"][LABEL] = recipient
    return recipient


def backup(raw, password, profiles, recipient):
    data = dict(p12=base64.b64encode(raw).decode(),password=password,
                profiles=[base64.b64encode(p).decode() for p in profiles])
    return age("age","--encrypt","-r",recipient,data=json.dumps(data).encode())


def unpack(delivery, keyfile, metadata):
    body = json.loads(age("age","--decrypt","-i",str(keyfile),data=delivery))
    payload = body.pop("payload")
    ensure(body == metadata, "Wrong delivery binding")
    return json.loads(base64.b64decode(payload, validate=True))


def local_key(instance,device,devices):
    path = vault.external(Path.home()/".config/infra"/str(instance["repo_id"])/device/"recovery.agekey")
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    current = devices[device].get("recovery_public")
    if not path.exists():
        ensure(not current, "Do not replace a registered identity")
        key,recipient = generate()
        vault.write_new(path,key)
    ensure(path.stat().st_mode & 0o077 == 0 and path.stat().st_uid == os.getuid(),"Insecure local identity")
    recipient = age("age-keygen","-y",data=path.read_bytes()).decode().strip()
    ensure(not current or current == recipient,"Wrong local key")
    if not current:
        def register(facts):
            ensure(facts["devices"][device] == devices[device], "Device changed")
            facts["devices"][device]["recovery_public"] = recipient
        transaction.Transaction(Path.cwd()).publish("Register recovery recipient " + device, register,
                                                    kind="recipient")
    return path,recipient


def dispatch(instance, item, name, device, revision, recipient, keyfile, execute, project=None):
    repo = instance["repository"]
    workflow = "recover-development.yml"
    marker=Path(".git")/("infra-delivery-"+name+"-"+device)
    prefix="https://github.com/"+repo+"/actions/runs/"
    if not marker.exists():
        vault.write_new(marker,b"pending")
        url=execute("gh","workflow","run",workflow,"-R",repo,"--ref","main","-f","credential="+name,
                    "-f","device="+device,"-f","revision="+revision,"-f","project="+(project or "")).decode().strip()
        ensure(url.startswith(prefix) and url[len(prefix):].isdecimal(),"Locate pending dispatch")
        cmdb.atomic(marker,url[len(prefix):].encode())
    run=marker.read_text().strip()
    ensure(run.isdecimal(),"Inspect pending dispatch")
    print(prefix+run,flush=True)
    execute("gh","run","watch",run,"--exit-status","-R",repo)
    info=json.loads(execute("gh","api","repos/"+repo+"/actions/runs/"+run))
    ensure(info["id"] == int(run) and info["head_branch"] == "main" and info["head_sha"] == revision
           and info["event"] == "workflow_dispatch" and info["actor"]["id"] == instance["owner_id"]
           and info["triggering_actor"]["id"] == instance["owner_id"] and info["run_attempt"] == 1
           and info["conclusion"] == "success" and info["path"] == ".github/workflows/"+workflow,
           "Unexpected delivery job")
    with tempfile.TemporaryDirectory(dir=vault.external(tempfile.gettempdir())) as folder:
        execute("gh","run","download",run,"-R",repo,"--name","delivery-"+run,"--dir",folder)
        delivery=(Path(folder)/"delivery.age").read_bytes()
    metadata=dict(project=project,commit=revision,run=run,credential=name,device=device,recipient=recipient,
                  fingerprint=item["fingerprint"],cipher_sha256=item["cipher_sha256"])
    data=unpack(delivery,keyfile,metadata)
    return data,marker
