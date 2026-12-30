import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"scripts"))
import cmdb
import credentials as c
import runtime
import recovery
import rewrap

EXAMPLES = json.loads((ROOT/"contracts/examples.json").read_text())


class Contracts(unittest.TestCase):
    def test_examples(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("Install jsonschema to validate Draft 2020-12")
        schema = json.loads((ROOT/"contracts/schema.json").read_text())
        validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
        self.assertEqual(EXAMPLES.keys(), schema["$defs"].keys())
        for value in EXAMPLES.values():
            validator.validate(value)
            self.assertFalse(validator.is_valid(dict(value, schema=999)))
        self.assertEqual(cmdb.checksum(EXAMPLES["cache"]["body"]), EXAMPLES["cache"]["sha256"])

    def test_private_grants_are_explicit(self):
        project = copy.deepcopy(EXAMPLES["project"])
        nodes = {"win-a": dict(platform="windows")}
        routes = dict(projects={"demo": project})
        def authorize():
            return cmdb.authorize(routes, nodes, "demo", "build", "host", "d"*40, "win-a")
        self.assertEqual(authorize()["artifact"], "demo-host.exe")
        for change in (dict(entry="../other"), dict(command="run"), dict(address="x"),
                       dict(artifact="/absolute"), dict(revision="main")):
            routes["projects"]["demo"] = dict(project, grants=[dict(project["grants"][0], **change)])
            with self.assertRaises(ValueError):
                authorize()
        for item in (dict(repository="example/demo"), dict(project, status="revoked")):
            routes["projects"]["demo"] = item
            with self.assertRaises(PermissionError):
                authorize()

    def test_layout_merge_and_rejected_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            a = copy.deepcopy(EXAMPLES["cache"]["body"]["inventory"])
            a["devices"]["one"] = dict(platform="macOS", targets=[])
            (root/"inventory").mkdir()
            cmdb.write(root,a)
            self.assertEqual(cmdb.load(root), a)
            index = root/cmdb.INDEX
            self.assertEqual(set(json.loads(index.read_text())), {"schema", *cmdb.SHARED})
            ours, theirs = copy.deepcopy(a), copy.deepcopy(a)
            ours["devices"]["one"]["status"] = "retired"
            theirs["devices"]["two"] = dict(platform="android",targets=[])
            merged = cmdb.merge(a, ours, theirs)
            self.assertEqual(set(merged["devices"]), {"one","two"})
            self.assertEqual(len(cmdb.write(root,merged)), 2)
            theirs["devices"]["one"]["status"] = "active"
            with self.assertRaises(ValueError):
                cmdb.merge(a,ours,theirs)
            current = json.loads(index.read_text())
            # Older layouts are rejected, never read through a compatibility path.
            for legacy in (dict(current, schema=2), dict(current, devices={}), {k: v for k, v in current.items() if k != "schema"}):
                index.write_text(json.dumps(legacy))
                with self.assertRaises(ValueError):
                    cmdb.load(root)
            index.write_text(json.dumps(current))
            (root/"inventory"/"ssh_connections").mkdir()
            with self.assertRaises(ValueError):
                cmdb.load(root)

    def test_cache_integrity_isolation_staleness(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(runtime,"CACHE",Path(tmp).resolve()):
            b = EXAMPLES["cache"]["body"]
            identity = b["identity"]
            args = identity,b["commit"],b["inventory"],b["routes"],b["vault_index"],b["topology"]
            runtime.publish(*args)
            self.assertTrue(runtime.offline(identity)["read_only"])
            self.assertTrue(runtime.offline(identity,runtime.now()+timedelta(days=2))["stale"])
            with patch("cmdb.os.replace",side_effect=OSError), self.assertRaises(OSError):
                runtime.publish(*args)
            self.assertFalse(runtime.offline(identity)["live"])
            for change in (dict(repo_id=4), dict(owner_id=10), dict(repository="other/repo")):
                with self.assertRaises((OSError,ValueError)):
                    runtime.offline(dict(identity, **change))
            with self.assertRaises(ValueError):
                runtime.publish(identity,b["commit"],{"token":"not allowed"},{},{},b["topology"])
            with self.assertRaises(ValueError):
                runtime.publish(identity,b["commit"],b["inventory"],{},{},dict(b["topology"],schema=9))
            path = runtime.cache_path(identity)
            path.write_text(path.read_text().replace(b["commit"],"0"*40))
            with self.assertRaises(ValueError):
                runtime.offline(identity)

    def test_verification_identity_and_scope(self):
        row = EXAMPLES["verification"]
        cmdb.verification(row,"win-a","win-b","check")
        for bad in [dict(destination="wrong"),dict(run=-1),dict(commit="missing"),dict(operation="review")]:
            with self.assertRaises(ValueError):
                cmdb.verification(dict(row,**bad),"win-a","win-b","check")

    def test_live(self):
        for state in ("unknown","offline","forbidden","busy","expired"):
            row = runtime.observation("test","github",state)
            self.assertEqual(runtime.current(row),state)
            self.assertEqual(runtime.current(row,runtime.now()+timedelta(seconds=61)),"expired")
        with patch("runtime.subprocess.run",return_value=subprocess.CompletedProcess([],1,b"",b"secret HTTP 403")):
            row = runtime.query({"runners":{"test":{}}},"github",None,"example/fleet")[0]
            self.assertEqual(row["state"],"forbidden")
            self.assertNotIn("secret",str(row))
        assets = dict(
            devices={"linux-a": dict(platform="linux", hostname="box-a")},
            services={
                "runner-linux-a": dict(device="linux-a", name="actions.runner.example-fleet.infra-linux-a.service"),
                "ssh-agent-linux-a": dict(device="linux-a", name="infra-agent.service (user)"),
                "bad-linux-a": dict(device="linux-a", name="bad;cmd"),
            },
        )
        fake_uname = type("U", (), {"sysname": "Linux"})()
        with (patch.object(runtime.os, "name", "posix"),
              patch("os.uname", create=True, return_value=fake_uname),
              patch("socket.gethostname", return_value="BOX-A"),
              patch("os.getuid", create=True, return_value=1000)):
            for out, expected, reason in (
                (b"LoadState=loaded\nActiveState=active\n", "online", None),
                (b"LoadState=loaded\nActiveState=inactive\n", "offline", None),
                (b"LoadState=loaded\nActiveState=failed\n", "failed", None),
                (b"LoadState=not-found\nActiveState=inactive\n", "unknown", "not_registered"),
            ):
                with patch("runtime.subprocess.run", return_value=subprocess.CompletedProcess([], 0, out, b"")) as call:
                    obs = runtime.service_status(assets, "runner-linux-a")
                    self.assertEqual((obs["state"], obs["reason"]), (expected, reason))
                    self.assertNotIn("--user", call.call_args.args[0])
            with patch("runtime.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, b"LoadState=loaded\nActiveState=active\n", b"")) as call:
                obs = runtime.service_status(assets, "ssh-agent-linux-a")
                self.assertEqual(obs["state"], "online")
                self.assertIn("--user", call.call_args.args[0])
            self.assertEqual(runtime.service_status(assets, "bad-linux-a")["reason"], "unavailable")

    def test_rotation_and_device_retirement(self):
        item = copy.deepcopy(EXAMPLES["credential"])
        grant = dict(credential="dev1",identity="developer",team_id=item["team_id"],scope="sign",
                     key_available="unknown", release_authorized=False)
        devices = {"mac-a":{"signing_grants":[grant]}, "mac-b":{"signing_grants":[grant]}}
        entries = {"dev1":item}
        vault = dict(entries=entries)
        cmdb.credentials(devices,{},vault)
        devices["mac-a"]["status"]="retired"
        cmdb.credentials(devices,{},vault)
        self.assertIn("dev1",entries)
        item["status"]="retired"
        entries["dev2"] = dict(item,status="active",supersedes="dev1",version=2)
        with self.assertRaises(ValueError):
            cmdb.credentials(devices,{},vault)
        grant["credential"]="dev2"
        cmdb.credentials(devices,{},vault)
        with self.assertRaises(ValueError):
            c.authorize(item,"mac-a","example",today=datetime(2026,2,1).date())
        with self.assertRaises(ValueError):
            cmdb.credentials(devices,{},dict(entries={}))

    def test_recovery_proof_requires_run_and_cleanup(self):
        item = EXAMPLES["credential"]
        proof = dict(operation="isolated-recovery", device="mac-a", fingerprint=item["fingerprint"],
                     run=123, commit="a"*40, verified_at="2026-01-01T12:00:00+00:00", result="passed", cleanup=True)
        devices = {"mac-a":dict(platform="macOS",verified=dict(recovery_tests={"dev1":proof}))}
        vault = dict(entries={"dev1":item})
        cmdb.credentials(devices,{},vault)
        for invalid in [dict(run=0),dict(cleanup=False),dict(operation="sign-test"),dict(fingerprint="b"*64)]:
            with patch.dict(proof,invalid), self.assertRaises(ValueError):
                cmdb.credentials(devices,{},vault)

    def test_mac_reuse_and_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(c.shutil,"copyfile",side_effect=OSError), self.assertRaises(OSError):
                c.mac_verify(b"leaf",lambda: self.fail("unneeded"),root,run=lambda *args:c.hashlib.sha1(b"leaf").hexdigest().upper().encode())
            with self.assertRaises(RuntimeError):
                def fake(*args,**kwargs):
                    if "/usr/bin/swift" in args:
                        raise RuntimeError()
                    return b""
                c.mac_verify(b"leaf",lambda:b"synthetic",root,run=fake)
            self.assertEqual(list(root.iterdir()),[])

    def test_isolated_recovery_never_reuses_login_identity(self):
        selector = c.hashlib.sha1(b"leaf",usedforsecurity=False).hexdigest().upper()
        import uuid
        sentinel = "test-only-" + uuid.uuid4().hex
        for fail in (None,"import","missing","verify","fingerprint","cleanup"):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                chain = root/"recovery.keychain-db"
                calls = []

                def supply():
                    calls.append("receive")
                    return json.dumps(dict(password=sentinel,p12="fixture")).encode()

                def run(*args, data=None):
                    self.assertNotIn(sentinel, str(args))
                    if args[0] == "/usr/bin/swift":
                        self.assertEqual(json.loads(data)["temporaryKeychain"], str(chain))
                        chain.touch()
                        calls.append("import")
                        if fail == "import":
                            raise ValueError("import failed")
                    elif "find-identity" in args:
                        if args[-1] == str(chain) and fail == "missing":
                            return b""
                        # Deliberately simulate an existing matching login identity.
                        return selector.encode()
                    elif "--sign" in args:
                        self.assertEqual(args[args.index("--keychain")+1],str(chain))
                        self.assertEqual(args[args.index("--sign")+1],selector)
                        calls.append("sign")
                    elif "--verify" in args:
                        calls.append("verify")
                        if fail=="verify":
                            raise ValueError("verify failed")
                    elif "--extract-certificates" in args:
                        (root/"leaf0").write_bytes(b"other" if fail=="fingerprint" else b"leaf")
                    elif "delete-keychain" in args:
                        self.assertEqual(args[-1],str(chain))
                        calls.append("delete")
                        if fail != "cleanup":
                            chain.unlink()
                    return b""

                def copy_fixture(src, dest):
                    dest.write_bytes(b"fixture")

                with patch.object(c.shutil,"copyfile",side_effect=copy_fixture):
                    if fail:
                        with self.assertRaises(ValueError):
                            c.mac_verify(b"leaf",supply,root,run=run,isolated=True)
                    else:
                        c.mac_verify(b"leaf",supply,root,run=run,isolated=True)
                        self.assertEqual(calls,["receive","import","sign","verify","delete"])
                self.assertEqual(calls.count("receive"),1)
                self.assertEqual(calls[-1],"delete")
                self.assertEqual(chain.exists(),fail=="cleanup")

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"age required")
    def test_synthetic_recovery(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization as ser
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import pkcs12
            from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        except ImportError:
            self.skipTest("Install cryptography>=45")
        item=copy.deepcopy(EXAMPLES["credential"])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            key=ec.generate_private_key(ec.SECP256R1())
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Apple Development: Fixture"),
                               x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,item["team_id"])])
            now=datetime.now(timezone.utc)
            start,end=now-timedelta(days=1),now+timedelta(days=5)
            cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                  .serial_number(1).not_valid_before(start).not_valid_after(end)
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),True)
                  .sign(key,hashes.SHA256()))
            item.update(valid_from=start.date().isoformat(),expires=end.date().isoformat(),
                        fingerprint=c.digest(cert.public_bytes(ser.Encoding.DER)))
            password=os.urandom(32).hex().encode()
            raw=pkcs12.serialize_key_and_certificates(b"test",key,cert,None,ser.BestAvailableEncryption(password))
            identity,other=root/"offline",root/"wrong"
            for path in (identity,other):
                c.execute("age-keygen","-o",str(path))
            recipient=c.execute("age-keygen","-y",str(identity)).decode().strip()
            cipher,der=c.seal(raw,password,item,{recovery.LABEL:recipient})
            item["cipher_sha256"]=c.digest(cipher)
            # No previous device, interactive prompts, private GitHub account or real Apple identity.
            import base64
            import hashlib
            replacement, target = recovery.generate()
            local = root/"new-mac"
            local.write_bytes(replacement)
            blob = recovery.backup(raw,password.decode(),[b"profile"],recipient)
            meta = dict(run="100",commit="a"*40,device="mac-a",credential="test-v1",
                        fingerprint=item["fingerprint"],cipher_sha256=c.digest(blob),recipient=target)
            self.assertTrue(recovery.eligible(item,"example","mac-a"))
            for change in [dict(status="revoked"),dict(recipients=["legacy"]),dict(storage="cloud"),
                           dict(certificate_type="Apple Distribution")]:
                self.assertFalse(recovery.eligible(dict(item,**change),"example","mac-a"))
            release = dict(item,certificate_type="Apple Distribution",restore=[dict(account="example",
                           scope="restore",device="mac-a",project="studio")],**{"class":"release"})
            self.assertFalse(recovery.eligible(release,"example","mac-a"))
            self.assertTrue(recovery.eligible(release,"example","mac-a","studio"))
            self.assertFalse(recovery.eligible(release,"example","mac-b","studio"))
            for secret in (b"",other.read_bytes()):
                with self.assertRaises(ValueError):
                    rewrap.envelope(blob,secret,recipient,c.digest(blob),target,meta)
            with self.assertRaises(ValueError):
                rewrap.envelope(blob,identity.read_bytes(),recipient,c.digest(blob),recipient,meta)
            delivery = rewrap.envelope(blob,identity.read_bytes(),recipient,c.digest(blob),target,meta)
            self.assertNotIn(password,delivery)
            self.assertNotIn(identity.read_bytes(),delivery)
            with self.assertRaises(ValueError):
                recovery.unpack(delivery,local,dict(meta,run="101"))
            delivered = recovery.unpack(delivery,local,meta)
            self.assertEqual(delivered["profiles"],[base64.b64encode(b"profile").decode()])
            restored,leaf = c.inspect_p12(base64.b64decode(delivered["p12"]),delivered["password"].encode(),item)
            cert.public_key().verify(restored.sign(b"probe",ec.ECDSA(hashes.SHA256())),b"probe",ec.ECDSA(hashes.SHA256()))
            self.assertEqual(leaf,der)
            def restore(record=item, machine="mac-a", blob=cipher, decrypt=identity, pw=password):
                return c.recover(record,machine,"example",None,blob,decrypt,pw)
            recovered=restore()
            signing,public=c.inspect_p12(recovered,password,item)
            self.assertEqual(der,public)
            payload=os.urandom(64)
            signature=signing.sign(payload,ec.ECDSA(hashes.SHA256()))
            cert.public_key().verify(signature,payload,ec.ECDSA(hashes.SHA256()))
            for failure in [dict(decrypt=other),dict(blob=cipher[:-1]),dict(pw=b"bad"),dict(machine="mac-b")]:
                with self.assertRaises(ValueError):
                    restore(**failure)
            for change in [dict(team_id="OTHER"),dict(fingerprint="0"*64),dict(status="retired"),
                           dict(status="revoked"),dict(expires="2000-01-01"),dict(storage="cloud"),{"class":"release"}]:
                with self.assertRaises(ValueError):
                    restore(dict(item,**change))

    def test_recovery_permissions_and_existing_secret(self):
        def api(*args, **kwargs):
            if "secret" in args:
                self.assertNotIn("set", args)
                return b"INFRA_RECOVERY_KEY"
            if "?" in args[2]:
                return b'{"total_count":1,"environments":[{"name":"infra-recovery"}]}'
            if args[2].endswith("policies"):
                return b'{"total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}'
            return b'{"deployment_branch_policy":{"custom_branch_policies":true}}'
        with self.assertRaises(ValueError):
            recovery.provisioning("example/fleet",{"recipients":{}},api)
        with self.assertRaises(PermissionError):
            recovery.provisioning("example/fleet",{"recipients":{}},lambda *a, **kwargs: (_ for _ in ()).throw(PermissionError()))
        index = {"recipients":{recovery.LABEL:"demo"}}
        self.assertEqual(recovery.provisioning("example/fleet",index,api),"demo")

    def test_recovery_workflow(self):
        base = ROOT/(".github" if (ROOT/".infra.json").exists() else "templates")
        body = (base/"workflows/recover-development.yml").read_text(encoding="utf-8")
        for guard in ("github.actor_id","refs/heads/main","github.triggering_actor","environment: infra-recovery",
                      "ubuntu-24.04","sha256sum -c","github.run_attempt == 1","contents: read","delivery.age"):
            self.assertIn(guard,body)
        for forbidden in ("pull_request","actions/checkout","self-hosted","secrets: inherit"):
            self.assertNotIn(forbidden,body)
        self.assertEqual(body.count("secrets.INFRA_RECOVERY_KEY"),1)
