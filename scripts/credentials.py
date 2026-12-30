"""One reviewed developer identity at a time. No secret arguments, no Runner access."""
import argparse
from datetime import date, datetime, timezone
import base64
import secrets
import recovery
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import transaction

from cmdb import ensure, safe, valid_id
import vault

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate(name, item, entries, devices, projects):
    if item.get("schema", 0) == 0:
        ensure(item["kind"] != "apple-signing", "Apple credentials require v1")
        return
    ensure(item["schema"] == 1 and item["class"] in ("device", "development", "release")
           and item["status"] in ("active", "retired", "revoked")
           and item["owner"] and type(item["version"]) is int and item["version"] > 0
           and item["purpose"] and item["kind"] and item["storage"] in ("local", "age", "cloud")
           and item["encrypted"] == (item["storage"] == "age")
           and bool(item["recipients"]) == item["encrypted"]
           and re.fullmatch("[a-f0-9]{64}", item["fingerprint"])
           and date.fromisoformat(item["valid_from"]) < date.fromisoformat(item["expires"]),
           "Invalid credential contract")
    if item.get("format"):
        ensure(item["format"] == "infra-apple-v1" and item["recipients"] == [recovery.LABEL]
               and item["kind"] == "apple-signing" and item["class"] in ("development","release")
               and all(re.fullmatch("[a-f0-9]{64}", h) for h in item.get("profile_sha256", [])),
               "Invalid recovery envelope")
    if item["encrypted"]:
        ensure(item["class"] != "device" and re.fullmatch("[a-f0-9]{64}", item["cipher_sha256"]),
               "Invalid backup contract")
    if item["kind"] == "apple-signing":
        ensure(item["signing"] == ("cloud" if item["storage"] == "cloud" else "keychain")
               and item["class"] == ("development" if item["certificate_type"] == "Apple Development" else "release")
               and re.fullmatch("[A-Z0-9]{10}", item["team_id"]) and item["public"], "Invalid signing scope")
    if item.get("supersedes"):
        old = entries[item["supersedes"]]
        ensure(old["version"] < item["version"] and old["status"] != "active"
               and all(old[k] == item[k] for k in ("kind", "owner", "class", "purpose", "team_id")),
               "Invalid rotation")
    for grant in item["restore"]:
        ensure(item["storage"] == "age" and grant["account"] == item["owner"]
               and (grant.get("device") in devices or (item["class"] == "development" and
                    grant.get("platform") == "macOS" and "device" not in grant)) and grant["scope"] == "restore"
               and (grant.get("project") in projects if item["class"] == "release" else not grant.get("project")),
               "Invalid restore scope")
    for record in item.get("verification", []):
        ensure(set(record) == {"device", "verified_at", "fingerprint", "operation", "result"}
               and record["device"] in devices and record["fingerprint"] == item["fingerprint"]
               and record["operation"] in ("sign-test", "backup", "restore")
               and record["result"] in ("passed", "failed")
               and datetime.fromisoformat(record["verified_at"]).tzinfo, "Invalid credential evidence")


def authorize(item, device, account, project=None, today=None):
    today = today or datetime.now(timezone.utc).date()
    ensure(item["status"] == "active" and item["storage"] == "age" and item["class"] != "device"
           and date.fromisoformat(item["valid_from"]) <= today < date.fromisoformat(item["expires"])
           and any(g.get("device") == device and g["account"] == account and g["scope"] == "restore"
                   and g.get("project") == project for g in item["restore"])
           and (item["class"] != "release" or bool(project)), "Identity unavailable or outside recovery scope")


def execute(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=180)
    ensure(result.returncode == 0, "Local credential operation failed")
    return result.stdout


def inspect_p12(raw, password, item):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    ensure(password and item["kind"] == "apple-signing" and item["signing"] == "keychain", "Local PKCS#12 only")
    try:
        pkcs12.load_key_and_certificates(raw, None)
    except ValueError:
        pass
    else:
        raise ValueError("Unprotected PKCS#12")
    key, cert, chain = pkcs12.load_key_and_certificates(raw, password)
    ensure(key and cert and key.public_key() == cert.public_key(), "Certificate and private key mismatch")
    der = cert.public_bytes(serialization.Encoding.DER)
    now = datetime.now(timezone.utc)
    ensure(digest(der) == item["fingerprint"] and cert.not_valid_before_utc <= now < cert.not_valid_after_utc
           and cert.not_valid_before_utc.date().isoformat() == item["valid_from"]
           and cert.not_valid_after_utc.date().isoformat() == item["expires"]
           and [v.value for v in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)] == [item["team_id"]]
           and any(v.value.startswith(item["certificate_type"]+": ") for v in
                   cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME))
           and x509.oid.ExtendedKeyUsageOID.CODE_SIGNING in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value,
           "Unexpected, expired or mismatched developer identity")
    return key, der


def seal(raw, password, item, recipients):
    _, der = inspect_p12(raw, password, item)
    ensure(item["storage"] == "age" and item["class"] != "device" and item["recipients"], "Not exportable")
    options = []
    for label in item["recipients"]:
        key = recipients[label]
        ensure(re.fullmatch("age1[a-z0-9]+", key), "Unknown recipient")
        options.extend(["-r", key])
    encrypted = execute("age", "--encrypt", *options, data=raw)
    ensure(encrypted.startswith(b"age-encryption.org/v1\n"), "Invalid ciphertext")
    return encrypted, der


def recover(item, device, account, project, cipher, identity, password):
    authorize(item, device, account, project)
    ensure(digest(cipher) == item["cipher_sha256"], "Ciphertext integrity failure")
    raw = execute("age", "--decrypt", "-i", str(vault.external(identity)), data=cipher)
    inspect_p12(raw, password, item)
    return raw


def profile_data(raw, item, public, team):
    ensure(digest(raw) == item["fingerprint"], "Profile integrity failure")
    content = execute("/usr/bin/security", "cms", "-D", data=raw)
    data = plistlib.loads(content)
    ensure(team in data["TeamIdentifier"] and public in data["DeveloperCertificates"]
           and data["ExpirationDate"].replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
           and re.fullmatch("[0-9A-Fa-f-]{36}", data["UUID"]), "Profile does not cover certificate")
    return data["UUID"]


def mac_verify(public, supply, work, run=execute, *, isolated=False):
    # SHA-1 is only the selector accepted by codesign. Check the resulting leaf by SHA-256.
    selector = hashlib.sha1(public, usedforsecurity=False).hexdigest().upper()
    security = "/usr/bin/security"

    def signing_state():
        return (run(security, "default-keychain"), run(security, "list-keychains", "-d", "user"),
                run(security, "find-identity", "-v", "-p", "codesigning"))

    if not isolated:
        if selector.encode() not in run(security, "find-identity", "-v", "-p", "codesigning"):
            run("/usr/bin/swift", str(ROOT/"scripts/identity.swift"), data=supply())
        return sign_probe(public, work, selector, run)

    # Never reuse a login-keychain identity as recovery proof. Only the test keychain can sign.
    before = signing_state()
    chain = work/"recovery.keychain-db"
    ensure(not chain.exists() and not chain.is_symlink(), "Require a fresh test keychain")
    payload = json.loads(supply())
    ensure(set(payload) == {"p12", "password"}, "Unexpected import payload")
    payload["temporaryKeychain"] = str(chain)
    try:
        run("/usr/bin/swift", str(ROOT/"scripts/identity.swift"), data=json.dumps(payload).encode())
        ensure(chain.is_file() and not chain.is_symlink(), "Test keychain missing")
        found = run(security,"find-identity","-v","-p","codesigning",str(chain))
        ensure(selector.encode() in found, "Recovered identity missing from isolated keychain")
        sign_probe(public, work, selector, run, "--keychain", str(chain))
    finally:
        if chain.is_file() and not chain.is_symlink():
            run(security, "delete-keychain", str(chain))
        ensure(not chain.exists() and before == signing_state(), "Check original keychain and test cleanup")


def sign_probe(public, work, selector, run, *selection):
    sign = "/usr/bin/codesign"
    binary = work/"test"
    shutil.copyfile("/usr/bin/true", binary)
    binary.chmod(0o700)
    run(sign, "--force", "--timestamp=none", *selection, "--sign", selector, str(binary))
    run(sign, "--verify", "--strict", str(binary))
    run(sign, "--display", "--extract-certificates", str(work/"leaf"), str(binary))
    ensure(digest((work/"leaf0").read_bytes()) == digest(public), "Unexpected signing certificate")


def context(*, pending=False):
    import infra
    ensure(not any(os.environ.get(k) for k in ("GITHUB_ACTIONS","RUNNER_NAME","CI")) and not os.environ.get("RUNNER_ENVIRONMENT"),
           "Use the trusted owner's interactive session")
    def read(*args):
        return execute(*args).decode().strip()
    instance = infra.read(".infra.json")["identity"]
    who = json.loads(read("gh", "api", "--hostname", "github.com", "user"))
    repo = "repos/"+instance["repository"]
    remote = json.loads(read("gh", "api", "--hostname", "github.com", repo))
    sha = read("gh", "api", "--hostname", "github.com", repo+"/commits/main", "--jq", ".sha")
    ensure(ROOT == Path.cwd() and not read("git","status","--porcelain")
           and (pending or read("git","rev-parse","HEAD") == sha)
           and read("git","branch","--show-current") == "main" and remote["id"] == instance["repo_id"]
           and remote["private"] and remote["default_branch"] == "main"
           and who["id"] == instance["owner_id"] == remote["owner"]["id"], "Require verified private main")
    a, routes, index = infra.read("inventory/assets.json"), infra.read("inventory.json"), infra.read("vault/index.json")
    infra.check(routes, a, index)
    ts = json.loads(read("tailscale","status","--json"))
    matches = [k for k,n in a["tailscale"].items() if n.get("node_id") == ts["Self"]["ID"]
               and a["devices"][k].get("status","active") == "active"
               and a["devices"][k]["hostname"].casefold() == ts["Self"]["HostName"].casefold()
               and infra.tail_status(a, ts)["nodes"][k] == "online"]
    ensure(len(matches) == 1 and str(ts["Self"]["UserID"]) == a["windows_policy"]["owner_id"]
           and ts["CurrentTailnet"]["MagicDNSSuffix"] == a["windows_policy"]["dns_suffix"], "Verify enrollment")
    return matches[0], who["login"], index, a["devices"], routes["projects"], sha


def backup_identity(name, args, context_data, instance):
    device,account,index,devices,projects,sha = context_data
    entries = index["entries"]
    ensure(name not in entries and args.metadata and sys.platform == "darwin", "New identity on Mac required")
    item = json.loads(vault.external(args.metadata).read_text(encoding="utf-8"))
    safe(item)
    ensure(item["owner"] == account and item["status"] == "active" and item["kind"] == "apple-signing"
           and item["signing"] == "keychain" and item["storage"] == "age", "Exportable local identity only")
    if item["class"] == "release":
        ensure(item["certificate_type"] == "Apple Distribution" and args.project in projects
               and item["restore"] and all(g.get("project") == args.project and g.get("device") in devices
                                            for g in item["restore"]), "Require specific release scope")
    else:
        ensure(item["certificate_type"] == "Apple Development" and not args.project, "Wrong identity type")
        item["restore"] = [dict(account=account,platform="macOS",scope="restore")]
    item.update(schema=1, public=name+".cer", encrypted=True, cipher_sha256="0"*64, format="infra-apple-v1",
                recipients=[recovery.LABEL])
    password = secrets.token_urlsafe(36)
    raw = execute("/usr/bin/swift",str(ROOT/"scripts/identity.swift"),
                  data=json.dumps(dict(fingerprint=item["fingerprint"],password=password)).encode())
    _,der = inspect_p12(raw,password.encode(),item)
    profiles = [vault.external(p).read_bytes() for p in args.profile]
    item["profile_sha256"] = [digest(blob) for blob in profiles]
    for blob in profiles:
        profile_data(blob,dict(fingerprint=digest(blob)),der,item["team_id"])
    entries[name] = item
    import cmdb
    cmdb.credentials(devices,projects,index)
    recipient = recovery.provisioning(instance["repository"],index,execute)
    encrypted = recovery.backup(raw,password,profiles,recipient)
    item["cipher_sha256"] = digest(encrypted)
    transaction.Transaction(ROOT).publish_backup(sha, name, index, der, encrypted)
    print("Encrypted backup published. End-to-end restore not yet verified.")


def restore_identity(name, context_data, instance, project=None, *, isolated=False):
    device,account,index,devices,projects,sha = context_data
    item = index["entries"][name]
    ensure(sys.platform == "darwin" and devices[device]["platform"] == "macOS"
           and recovery.eligible(item,account,device,project), "No applicable backup")
    if project:
        ensure(any(g.get("active",True) and g["credential"] == name and g["scope"] == "sign"
                   for g in projects[project]["signing_grants"]), "Project signing grant missing")
    der = (ROOT/"vault/public"/item["public"]).read_bytes()
    ensure(digest(der) == item["fingerprint"], "Public certificate mismatch")
    marker = None
    profiles = []
    delivery = {}
    def receive():
        nonlocal marker
        keyfile,recipient = recovery.local_key(instance,device,devices)
        fresh = context()
        ensure(fresh[:2] == context_data[:2] and fresh[2] == index, "Authority changed")
        payload,marker = recovery.dispatch(instance,item,name,device,fresh[-1],recipient,keyfile,execute,project)
        ensure(context()[-1] == fresh[-1], "Authority changed during recovery")
        delivery.update(run=int(marker.read_text().strip()), commit=fresh[-1])
        raw=base64.b64decode(payload["p12"],validate=True)
        inspect_p12(raw,payload["password"].encode(),item)
        hashes=item.get("profile_sha256",[])
        ensure(len(payload["profiles"]) == len(hashes), "Profile count mismatch")
        for encoded,fp in zip(payload["profiles"],hashes):
            blob=base64.b64decode(encoded,validate=True)
            uid=profile_data(blob,dict(fingerprint=fp),der,item["team_id"])
            directory = work if isolated else Path.home()/"Library/Developer/Xcode/UserData/Provisioning Profiles"
            dest=directory/(uid+".mobileprovision")
            ensure(dest.resolve() == dest and (not dest.exists() or dest.read_bytes()==blob), "Profile conflict")
            profiles.append((dest,blob))
        return json.dumps(dict(p12=payload["p12"],password=payload["password"])).encode()

    with tempfile.TemporaryDirectory(dir=vault.external(tempfile.gettempdir())) as folder:
        work = Path(folder).resolve()
        mac_verify(der,receive,work,isolated=isolated)
        if isolated:
            ensure(marker and delivery, "Missing remote delivery")
            for path,blob in profiles:
                vault.write_new(path,blob)
                ensure(path.read_bytes()==blob, "Temporary profile mismatch")
            profiles.clear()
    if marker is None and item.get("profile_sha256"):
        directory=Path.home()/"Library/Developer/Xcode/UserData/Provisioning Profiles"
        present={digest(p.read_bytes()) for p in directory.glob("*.mobileprovision") if not p.is_symlink()}
        if not set(item["profile_sha256"]) <= present:
            receive()
    for dest,blob in profiles:
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not dest.exists():
            vault.write_new(dest,blob)
    proof=dict(device=device, verified_at=datetime.now(timezone.utc).isoformat(),
               fingerprint=item["fingerprint"],operation="sign-test",result="passed")
    if isolated:
        ensure(not work.exists(), "Temporary recovery directory not cleaned")
        proof.update(delivery, operation="isolated-recovery", cleanup=True)
    bucket = "recovery_tests" if isolated else "signing"
    fresh = context()
    ensure(fresh[:3] == context_data[:3] and fresh[-1] == delivery.get("commit", sha), "Authority changed")
    def record(facts):
        row = facts["devices"][device]
        ensure(row == fresh[3][device], "Device changed")
        row.setdefault("verified", {}).setdefault(bucket, {})[name] = proof
    receipt = dict(device=device, credential=name, run=delivery["run"]) if marker else None
    transaction.Transaction(ROOT).publish("Record signing verification " + name, record, kind="proof",
                                          receipt=receipt)
    if marker:
        marker.unlink()
    print(json.dumps(proof))


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("discover","backup","restore","bootstrap","verify-recovery"))
    cli.add_argument("--id")
    cli.add_argument("--purpose")
    cli.add_argument("--project")
    cli.add_argument("--metadata",type=Path)
    cli.add_argument("--profile",action="append",type=Path,default=[])
    args = cli.parse_args(argv)
    ensure(not args.project or args.action in ("backup","restore"),"No automatic release recovery")
    if args.action != "discover" and (ROOT / ".git" / transaction.STATE).exists():
        device = context(pending=True)[0]
        tx = transaction.Transaction(ROOT)
        pending = json.loads(tx.state.read_text())
        receipt = pending.get("receipt")
        if receipt:
            ensure(pending["kind"] == "proof" and device == receipt["device"] and valid_id(receipt["credential"]),
                   "Wrong recovery verification")
            marker = ROOT / ".git" / f"infra-delivery-{receipt['credential']}-{device}"
            ensure(not marker.is_symlink() and marker.read_text().strip() == str(receipt["run"]),
                   "Review outstanding recovery delivery")
        result = tx.resume("backup") if args.action == "backup" else tx.resume("recipient", "proof")
        if receipt:
            marker.unlink()
        if result["kind"] != "recipient":
            print(json.dumps(result))
            return
    values = context()
    device,account,index,devices,projects,sha = values
    instance = json.loads((ROOT/".infra.json").read_text())["identity"]
    name=args.id
    if args.action in ("discover","bootstrap"):
        candidates=[]
        for cid,item in index["entries"].items():
            if item["kind"] != "apple-signing" or args.purpose and item["purpose"] != args.purpose:
                continue
            if recovery.eligible(item,account,device):
                candidates.append(cid)
            else:
                print(cid,item.get("status"),item.get("storage"),"not eligible for automatic recovery")
        print(json.dumps(dict(eligible=candidates, legacy_uncovered=sum(
            bool(e["encrypted"]) and recovery.LABEL not in e["recipients"] for e in index["entries"].values()))))
        if args.action == "discover" or not candidates:
            return
        ensure(len(candidates)==1, "Resolve a single identity by purpose")
        name=candidates[0]
    ensure(name and valid_id(name) and re.fullmatch("[a-z0-9][a-z0-9_-]{0,79}",name), "Select one credential")
    if args.action == "backup":
        return backup_identity(name,args,values,instance)
    restore_identity(name,values,instance,args.project,isolated=args.action=="verify-recovery")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Stopped. Check private main, Actions permissions, recovery coverage and local identity.")
