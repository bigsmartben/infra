import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import infra
import device
import onboard


def example_key(number):
    import base64
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes([number])*32
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


class TestDeviceOnboarding(unittest.TestCase):
    def setUp(self):
        self.a = dict(devices={}, hosted_targets=[], tailscale={}, services={}, cloud={}, domains={},
                      runners={}, connections={}, windows_policy={}, windows={})
        self.routes = {"projects": {}, "devices": {}}
        self.policy = dict(owner_id="90001",dns_suffix="tail.invalid")
        self.a["windows_policy"] = self.policy
        for i, name in enumerate(("win-test","win-peer")):
            host, client = example_key(i+11), example_key(i+21)
            self.a["devices"][name] = dict(platform="windows",hostname=name,targets=[])
            self.a["tailscale"][name] = dict(node_id="nTest"+str(i),node=name,
                fqdn=name+".tail.invalid",address="100.92.0."+str(i+1),host_fingerprint=infra.fingerprint(host))
            self.a["windows"][name] = dict(host_key=host,client_key=client,trust="authorized",
                client_fingerprint=infra.fingerprint(client),user="test",
                key_folder="dev-infra-test",auth_file="dev_infra_authorized_keys")
            self.a["runners"]["infra-"+name] = dict(device=name)
            self.a["services"]["sshd-"+name] = dict(device=name,name="sshd",allow_from=[],endpoint=dict(
                protocol="ssh",transport="tcp",port=22,interface="tailscale",features=["exec","sftp"]))
        self.a["devices"]["phone"] = dict(platform="android", targets=[])
        self.a["tailscale"]["phone"] = dict(node_id="nTestPhone")
        self.target = "win-study"
        self.runner = "infra-" + self.target
        self.public = example_key(1)
        self.local = dict(hostname="STUDY", arch="AMD64", user="owner", keys=[infra.fingerprint(self.public)],
            sshd=True, agent=True, loginTasks=[], hostKey=example_key(2),
            services=[dict(name=onboard.PREFIX+self.runner, state="Running",
                account=r"NT AUTHORITY\NetworkService", directory=r"C:\ProgramData\DevInfra-Runner-win-study",
                auto=True, delayed=True, sid=True, background=True)])
        self.ts = dict(BackendState="Running", CurrentTailnet=dict(MagicDNSSuffix=self.policy["dns_suffix"]),
            Self=dict(HostName="STUDY", DNSName="study."+self.policy["dns_suffix"]+".", ID="nStudy01",
                      UserID=int(self.policy["owner_id"]), TailscaleIPs=["100.64.0.10"], Online=True, OS="windows"),
            Peer={})
        for name in ("win-test", "win-peer"):
            n = self.a["tailscale"][name]
            self.ts["Peer"][name] = dict(HostName=name, OS="windows", ID=n["node_id"], DNSName=n["fqdn"]+".", TailscaleIPs=[n["address"]],
                UserID=self.ts["Self"]["UserID"], Online=True)

    def add(self):
        target, net = onboard.identify(self.a, self.local, self.ts)
        self.assertEqual(target, self.target)
        onboard.register(self.a, target, net, self.local, self.public, device.profile({}, device.ROLES[0]))

    def validate(self):
        infra.check(self.routes, self.a, infra.read("vault/index.json"))

    def test_resume_only_reads_the_verified_onboarding_attempt(self):
        import tempfile
        sha = "a"*40
        info = dict(id=45, repository=dict(id="@REPO_ID@"), actor=dict(id=7), triggering_actor=dict(id=7),
                    event="workflow_dispatch", path=".github/workflows/runner-check.yml", head_branch="main",
                    head_sha=sha, status="completed", run_attempt=2, conclusion="success")
        with (tempfile.TemporaryDirectory() as tmp, patch.object(onboard, "ROOT", Path(tmp)),
              patch.object(onboard, "revision", return_value=sha), patch.object(onboard, "OWNER", "7"),
              patch.object(onboard, "api", side_effect=lambda p: {"sha": sha} if p.endswith("/main") else info),
              patch.object(onboard, "receipt", return_value={"run": 45}), patch.object(onboard, "command") as gh):
            cache = Path(tmp)/".git/onboard-win-test-runner-self"
            cache.parent.mkdir()
            cache.write_text("45")
            with patch.dict(info, head_sha="e"*40), self.assertRaises(ValueError):
                onboard.dispatch(self.a, "win-test", "runner")
            gh.assert_not_called()
            self.assertTrue(cache.exists())
            self.assertEqual(onboard.dispatch(self.a, "win-test", "runner")["attempt"], 2)
            gh.assert_called_once_with("gh", "run", "view", "45", "-R", onboard.REPO, "--attempt", "2", "--log")
            self.assertFalse(cache.exists())

    def test_roles_and_required_services(self):
        self.assertEqual(len(device.ROLES), 3)
        for role in device.ROLES:
            self.assertEqual(device.profile({}, role), dict(role=role, networks=["普通节点"]))
        self.assertEqual(device.profile({}, device.ROLES[1], list(device.NETWORKS[1:]))["networks"],
                         list(device.NETWORKS[1:]))
        for bad in ("控制端", "边缘设备", None):
            with self.assertRaises(ValueError):
                device.profile({}, bad)
        with self.assertRaises(ValueError):
            device.profile({}, device.ROLES[0], ["普通节点", "中继节点"])
        self.add()
        for group, key in [("services", "sshd-"+self.target), ("runners", self.runner)]:
            old = self.a[group].pop(key)
            with self.assertRaises(ValueError):
                self.validate()
            self.a[group][key] = old

    def test_mac_first_enrollment_resume_and_revocation(self):
        self.ts["Self"]["OS"]="macOS"
        target = onboard.mac_identity(self.a,self.ts,device.ROLES[2])
        self.assertEqual(target,"mac-study")
        self.assertNotIn("infra-"+target,self.a["runners"])
        self.assertEqual(onboard.mac_identity(self.a,self.ts),target)
        self.validate()
        self.a["devices"][target]["status"]="retired"
        with self.assertRaises(ValueError):
            onboard.mac_identity(self.a,self.ts)

    def test_resume_only_missing_and_platform_report(self):
        known = device.profile({}, device.ROLES[1], [device.NETWORKS[2]])
        self.assertEqual(device.profile(known), known)
        for platform in ("windows", "linux", "macOS"):
            self.a["devices"]["test"] = dict(desired=known, platform=platform)
            result = onboard.report(self.a, "test", ["runner"], False)
            self.assertEqual(result["desired"], known)
            self.assertTrue(result["registered"])
            self.assertFalse(result["main_synced"])
            self.assertEqual(result["measured"], {})
            self.assertIsNone(result["live"])

    def test_preflight_does_not_guess_roles_or_trust_duplicate_labels(self):
        self.ts["Self"]["OS"] = "macOS"
        target = onboard.mac_identity(copy.deepcopy(self.a), self.ts)
        self.assertEqual(onboard.report(self.a, target, [], None)["missing_preferences"], ["role", "networks"])
        row = dict(name="infra-demo", labels=[dict(name="infra-demo")], status="online", busy=False)
        with patch.object(onboard, "api", return_value=dict(total_count=2, runners=[row, dict(row, name="second")])), \
                self.assertRaisesRegex(ValueError, "Ambiguous Runner"):
            onboard.live_runners()

    def test_first_node_self_and_lock(self):
        self.add()
        with patch.object(onboard, "dispatch", return_value={"owner_session_locked":True}) as send:
            self.assertEqual(onboard.validate_devices(self.a, self.target, {}, apply=True), [])
            self.assertEqual([c.args[2] for c in send.call_args_list], ["runner","self"])
            self.assertEqual(self.a["runners"][self.runner]["onboarding"]["pairing"], "no peers")
            self.assertFalse([c for c in self.a["connections"].values() if c["route"] == "tailscale"])
            self.assertEqual(sorted(c["route"] for c in self.a["connections"].values()), ["local", "outbound"])

    def test_exclude_and_detect_drift(self):
        self.add()
        for key in ("retired","revoked","denied"):
            with patch.dict(self.a["devices"]["win-test"], status=key):
                self.assertNotIn("win-test", onboard.peers(self.a,self.ts,self.target,{}))
        for key in ("pending","revoked","denied"):
            with patch.dict(self.a["windows"]["win-test"], trust=key):
                self.assertNotIn("win-test", onboard.peers(self.a,self.ts,self.target,{}))
        with patch.dict(self.ts["Peer"]["win-test"], HostName="other"):
            self.assertEqual(onboard.peers(self.a,self.ts,self.target,{})["win-test"], "host changed")

    def test_direct_ssh_checks_node_agent_and_hostname(self):
        self.add()
        for name in ("win-peer", "win-test"):
            self.a["services"]["sshd-"+name]["allow_from"].append(self.target)
        self.a["runners"].clear()
        with patch.object(onboard, "command", side_effect=["", "win-test"]) as call:
            device.verify(onboard, self.a, self.target, "win-test", self.ts)
            self.assertEqual(call.call_args_list[0].args[:2], ("ssh-add", "-T"))
            self.assertIn("StrictHostKeyChecking=yes", call.call_args.args)
            self.assertEqual(call.call_args.args[-1], "hostname")
        self.assertFalse(self.a["runners"])
        self.assertTrue(onboard.paired(self.a, "win-test", self.target))
        self.assertFalse(onboard.paired(self.a, self.target, "win-test"))
        with patch.object(onboard, "command", side_effect=["", "wrong"]), self.assertRaises(ValueError):
            device.verify(onboard, self.a, self.target, "win-peer", self.ts)

    def test_new_device_no_business_route_or_duplicate(self):
        before = copy.deepcopy(self.routes)
        self.add()
        self.validate()
        once = copy.deepcopy(self.a)
        with patch.object(onboard, "date") as later:
            later.today.return_value = onboard.date(2099, 1, 1)
            self.add()
        self.assertEqual(self.a, once)
        self.assertEqual(self.routes, before)
        self.assertEqual(infra.lookup(self.runner, self.routes, self.a)["targets"], {})
        self.assertFalse(self.a["runners"][self.runner]["service_verified"])

    def test_refuse_identity_drift_and_unsafe_profiles(self):
        self.add()
        for change in [dict(ID="nOther"), dict(Online=False), dict(Expired=True),
                       dict(UserID=123), dict(TailscaleIPs=["192.168.0.50"]), dict(HostName="other")]:
            ts = copy.deepcopy(self.ts)
            ts["Self"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                onboard.identify(self.a, self.local, ts)
        for change in [dict(user="other"), dict(hostKey=example_key(3)), dict(arch="ARM64")]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                onboard.identify(self.a, dict(self.local, **change), self.ts)
        for field, bad in [("client_key", self.local["hostKey"]), ("client_key", self.public+"\nunsafe"),
                           ("key_folder", "../escape"), ("auth_file", "other")]:
            with patch.dict(self.a["windows"][self.target], {field: bad}), self.assertRaises(ValueError):
                self.validate()

    def test_service_and_legacy_conflicts(self):
        for change in [dict(account="LocalSystem"), dict(background=False), dict(sid=False), dict(auto=False),
                       dict(delayed=False), dict(name="another"), dict(state="Stopped")]:
            with patch.dict(self.local["services"][0], change), self.assertRaises(ValueError):
                self.add()
        self.local["loginTasks"] = ["old"]
        with self.assertRaises(ValueError):
            self.add()

    def test_offline_and_foreign_owner_are_not_requests(self):
        self.add()
        peers = self.ts["Peer"]
        peers["win-test"]["Online"] = False
        peers["win-peer"]["UserID"] = 122
        states = onboard.peers(self.a, self.ts, self.target, {"infra-win-peer":"ready"})
        self.assertEqual(states["win-test"], "offline")
        self.assertEqual(states["win-peer"], "different owner")
        self.assertNotIn("phone", states)
        with patch.object(onboard, "dispatch", return_value={"run":1, "owner_session_locked":False}) as dispatch:
            pending = onboard.validate_devices(self.a, self.target, states, apply=True)
            self.assertEqual([c.args[2] for c in dispatch.call_args_list], ["runner","self"])
            self.assertTrue(pending)
        self.validate()

    def test_both_directions_offline_resume_and_no_replay(self):
        self.add()
        states = {"win-test":"ready", "win-peer":"offline"}
        def receive(a, src, mode, dst):
            return {"run":123, "owner_session_locked":True}
        with patch.object(onboard, "dispatch", side_effect=receive) as send:
            self.assertEqual(onboard.validate_devices(self.a, self.target, states, apply=True), [[self.target,"offline","win-peer"], ["win-peer","offline",self.target]])
            self.assertEqual([c.args[2] for c in send.call_args_list], ["runner","inspect","inspect","review","review","check","check"])
            self.validate()
            send.reset_mock()
            states["win-peer"]="ready"
            self.assertEqual(onboard.validate_devices(self.a, self.target, states, apply=True), [])
            self.assertEqual(send.call_count, 6)
            self.assertTrue(all("win-peer" in c.args[1:] for c in send.call_args_list[1:]))
            send.reset_mock()
            onboard.validate_devices(self.a, self.target, states, apply=True)
            send.assert_not_called()
        self.validate()
        for name in states:
            pair = infra.access(self.a, self.target)["recorded_paths"][name]
            self.assertEqual([len(pair["inbound"]),len(pair["outbound"])], [1,1])

    def test_decline_or_one_way_failure_does_not_create_false_links(self):
        self.add()
        ok = {"run":7, "owner_session_locked":False}
        with patch.object(onboard, "dispatch", side_effect=[ok,ok,ok,PermissionError("Declined: 77"),ok,ok]):
            failures = onboard.validate_devices(self.a,self.target,{"win-test":"ready"}, apply=True)
            self.assertIn([self.target, "lock verification pending"], failures)
        self.assertFalse(onboard.paired(self.a, "win-test",self.target))
        self.assertTrue(onboard.paired(self.a,self.target,"win-test"))
        with patch.object(onboard,"dispatch") as send:
            pending = onboard.validate_devices(self.a,self.target,{"win-test":"ready"},apply=True)
            send.assert_not_called()
            self.assertIn([self.target, "denied", "win-test"], pending)
        self.validate()

    def test_read_only_never_requests_approval(self):
        self.add()
        with patch.object(onboard, "dispatch", return_value={"run":7,"owner_session_locked":False}) as send:
            pending = onboard.validate_devices(self.a, self.target, {"win-test":"ready"}, locked=True, force=True)
            self.assertTrue(pending)
            self.assertEqual([c.args[2] for c in send.call_args_list], ["runner"])

    def test_result_rejects_wrong_job_commit_digest_or_peer(self):
        self.add()
        sha = "b"*40
        dst = self.a["tailscale"]["win-test"]
        record = dict(target=self.target, runner=self.runner, run="77", operation="check", owner="owner",
            commit=sha, node="nStudy01", peer="win-test", remote=dst["node_id"], machine="STUDY",
            service="NetworkService", session=0, fingerprint=infra.fingerprint(self.public),
            hostFingerprint=dst["host_fingerprint"], hostname=self.a["devices"]["win-test"]["hostname"], locked=True)
        def parse(data, bad=False):
            s = json.dumps(data)
            h = hashlib.sha256(s.encode()).hexdigest() if not bad else "0"*64
            log = f"Z Checked private infra {sha}\nZ DEVICE {s}\nZ SHA256 {h}\n"
            return onboard.receipt(self.a, self.target, "win-test", "check", sha, "77", log)
        self.assertTrue(parse(record)["owner_session_locked"])
        with self.assertRaises(ValueError):
            parse(record, True)
        for change in [dict(session=1),dict(run="78"),dict(commit="f"*40),dict(remote="other"),
                       dict(hostname="other"),dict(fingerprint="other"),dict(owner="other")]:
            with self.assertRaises(ValueError):
                parse(dict(record,**change))

    def test_owner_workflow_and_signature_scope(self):
        workflow = (infra.ROOT/"templates/workflows/device-access.yml").read_text()
        owner = (onboard.WIN/"owner.ps1").read_text()
        prepare = (onboard.WIN/"prepare.ps1").read_text()
        for guard in ["contents: read", "github.ref == 'refs/heads/main'", "github.actor_id == '@OWNER_ID@'",
                      "github.triggering_actor == '@OWNER@'", "format('infra-{0}', inputs.target)"]:
            self.assertIn(guard, workflow)
        self.assertNotIn("actions/checkout",workflow)
        self.assertNotIn("inputs.project",workflow)
        self.assertNotIn("--replace",prepare.lower())
        for guard in ["ssh-add.exe\" -T $pub", "-F NUL -i $pub", "IdentitiesOnly=yes",
                      "StrictHostKeyChecking=yes", "ForwardAgent=no", "Assert-Network $me $peer",
                      "MessageBox]::Show", "gh api --hostname github.com", "Button2"]:
            self.assertIn(guard,owner)


class TestLinuxOnboarding(TestDeviceOnboarding):
    def test_first_linux_pins_only_a_verified_owner(self):
        local, ts = self.linux()
        empty = infra.read("inventory/assets.json")
        for bad in (dict(ts, BackendState="Stopped"), dict(ts, Self=dict(ts["Self"], UserID=None))):
            with self.assertRaises(ValueError):
                onboard.linux_identity(empty, local, bad)
            self.assertEqual(empty["windows_policy"], {})
        target, net = onboard.linux_identity(empty, local, ts)
        self.assertEqual(empty["windows_policy"], self.policy)
        with self.assertRaisesRegex(ValueError, "signing test"):
            onboard.linux_register(empty, target, net, dict(local, signatureVerified=False), device.profile({}, device.ROLES[1]))
        self.assertNotIn(target, empty["devices"])
        onboard.linux_register(empty, target, net, local, device.profile({}, device.ROLES[1]))
        infra.check(self.routes, empty, infra.read("vault/index.json"))
        with self.assertRaises(ValueError):
            onboard.linux_identity(empty, local, dict(ts, Self=dict(ts["Self"], UserID=42)))
        self.assertEqual(empty["windows_policy"], self.policy)

    def linux(self, hostname="box"):
        local = dict(hostname=hostname, user="owner", arch="x86_64", os="Ubuntu 24.04", wsl="Ubuntu-24.04",
                     sshd=True, agent=True, clientKey=example_key(41), hostKey=example_key(42), tools=["ssh"],
                     services=[dict(name=onboard.PREFIX+"infra-linux-box.service", user="infra-runner",
                                    state="active", enabled=True, directory="/opt/runner")])
        local.update(signatureVerified=True, clientFingerprint=infra.fingerprint(local["clientKey"]), keys=[infra.fingerprint(local["clientKey"])],
                     hostFingerprint=infra.fingerprint(local["hostKey"]))
        ts = copy.deepcopy(self.ts)
        ts["Self"].update(HostName=hostname, DNSName="box."+self.policy["dns_suffix"]+".", ID="nBox01", OS="linux",
                          TailscaleIPs=["100.64.0.20"])
        return local, ts

    def test_host_name_collision_stops_before_network_checks(self):
        local, _ = self.linux("win-test")
        with self.assertRaises(ValueError) as error:
            onboard.linux_identity(self.a, local, {})
        self.assertIn("collision", str(error.exception))
        local, _ = self.linux("box")
        with self.assertRaises(ValueError):
            onboard.linux_identity(self.a, local, {})

    def test_retired_hostname_allowed_but_retired_id_blocked(self):
        self.a["devices"]["legacy-box"] = dict(platform="linux", hostname="box", targets=[], status="retired")
        local, ts = self.linux("box")
        self.assertEqual(onboard.linux_identity(self.a, local, ts)[0], "linux-box")
        self.a["devices"]["linux-box"] = dict(platform="linux", hostname="old", targets=[], status="retired")
        with self.assertRaises(ValueError):
            onboard.linux_identity(self.a, local, ts)
        # Windows identify: same hostname as retired record allowed, same ID blocked.
        self.a["devices"]["retired-win"] = dict(platform="windows", hostname="STUDY", targets=[], status="retired")
        self.assertEqual(onboard.identify(self.a, self.local, self.ts)[0], self.target)
        self.a["devices"][self.target] = dict(platform="windows", hostname="old", targets=[], status="retired")
        with self.assertRaises(ValueError):
            onboard.identify(self.a, self.local, self.ts)

    def test_register_repeat_grant_and_receipt(self):
        local, ts = self.linux()
        target, net = onboard.linux_identity(self.a, local, ts)
        self.assertEqual(target, "linux-box")
        onboard.linux_register(self.a, target, net, local, device.profile({}, device.ROLES[1]))
        self.validate()
        once = copy.deepcopy(self.a)
        with patch.object(onboard, "date") as later:
            later.today.return_value = onboard.date(2099, 1, 1)
            onboard.linux_register(self.a, target, net, local, device.profile({}, device.ROLES[1]))
        self.assertEqual(self.a, once)
        self.assertEqual(onboard.linux_identity(self.a, local, ts)[0], target)
        with self.assertRaises(ValueError):
            onboard.linux_identity(self.a, dict(local, hostKey=example_key(43)), ts)
        alias = device.grant(self.a, "win-test", target)
        self.validate()
        self.assertEqual(self.a["connections"][alias]["user"], "owner")
        self.assertNotIn(target + "--win-test", self.a["connections"])
        self.assertEqual(device.grant(self.a, "win-test", target), alias)
        sha = "c"*40
        record = dict(run="9", commit=sha, target=target, machine="box", runner="infra-"+target, operation="self",
                      node="nBox01", session="systemd", service="infra-runner", owner="owner",
                      fingerprint=local["clientFingerprint"], hostname="box")
        def parse(data):
            s = json.dumps(data)
            log = f"Z Checked private infra {sha}\nZ DEVICE {s}\nZ SHA256 {hashlib.sha256(s.encode()).hexdigest()}\n"
            return onboard.receipt(self.a, target, None, "self", sha, "9", log)
        self.assertFalse(parse(record)["owner_session_locked"])
        for change in (dict(service="root"), dict(fingerprint="other"), dict(node="other")):
            with self.assertRaises(ValueError):
                parse(dict(record, **change))

    def test_foreground_runner_preflight_and_confirmed_retirement(self):
        import contextlib
        import io
        import tempfile
        fg = [dict(pid=4200, session=1, directory=r"C:\Users\owner\AppData\Local\actions-runner",
                   name=self.runner, url="https://github.com/example/fleet")]
        dirty_local = dict(self.local, services=[], foregroundRunners=fg, loginTasks=["Startup:run.cmd"],
                           sid="S-1-5-21-1-2-3-1001", helper=True, versionOk=True, console="unlocked", tools=["git"])
        clean_local = dict(self.local, foregroundRunners=[], loginTasks=[], sid="S-1-5-21-1-2-3-1001",
                           helper=True, versionOk=True, console="unlocked", tools=["git"])
        self.assertEqual(onboard.foreground_conflicts(dirty_local), ["foreground_runner", "login_startup_task"])
        with self.assertRaisesRegex(ValueError, "--retire-foreground"):
            onboard.service(dirty_local, self.target)
        ident = dict(repository=onboard.REPO, repo_id="@REPO_ID@", owner="example", owner_id=90001, schema=1)
        sha = "a" * 40

        def fake_read(path):
            if path == ".infra.json":
                return dict(identity=ident, infrastructure=True)
            if path == onboard.ASSETS:
                return copy.deepcopy(self.a)
            if path == "inventory.json":
                return copy.deepcopy(self.routes)
            return infra.read(path)

        def fake_api(path):
            if path == "user":
                return dict(id=90001)
            if path == onboard.API:
                return dict(id="@REPO_ID@", private=True, permissions=dict(admin=True), default_branch="main")
            if path.endswith("/commits/main"):
                return dict(sha=sha)
            return dict(total_count=1, runners=[dict(name=self.runner, labels=[dict(name=self.runner)],
                                                     status="online", busy=False)])

        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(onboard, "ROOT", Path(tmp)),
              patch.object(onboard, "OWNER", "90001"),
              patch.object(onboard.sys, "platform", "win32"),
              patch.object(onboard.runtime, "bound_main", return_value=(ident, sha)),
              patch.object(onboard, "revision", return_value=sha),
              patch.object(onboard, "clean_main"),
              patch.object(onboard, "read", side_effect=fake_read),
              patch.object(onboard, "api", side_effect=fake_api),
              patch.object(onboard, "save"),
              patch.object(onboard, "validate_devices", return_value=[])):
            (Path(tmp) / ".infra.json").write_text("{}")
            key_dir = Path(tmp) / ".ssh" / "dev-infra-device"
            key_dir.mkdir(parents=True)
            (key_dir / "id_ed25519.pub").write_text(self.public)
            buf = io.StringIO()
            with (patch.object(onboard, "ps", return_value=json.dumps(dirty_local)),
                  patch.object(onboard, "command", return_value=json.dumps(self.ts)),
                  patch.object(onboard, "admin") as adm,
                  patch.object(sys, "argv", ["onboard.py"]),
                  contextlib.redirect_stdout(buf),
                  self.assertRaises(SystemExit) as code):
                onboard.main()
            self.assertEqual(code.exception.code, 2)
            adm.assert_not_called()
            report_json = json.loads(buf.getvalue())
            self.assertEqual(report_json["pending"], ["foreground_runner", "login_startup_task"])
            self.assertEqual(report_json["foregroundRunners"], fg)
            self.assertEqual(report_json["loginTasks"], ["Startup:run.cmd"])
            with (patch.object(onboard, "ps", return_value=json.dumps(dirty_local)),
                  patch.object(onboard, "command", return_value=json.dumps(self.ts)),
                  patch.object(onboard, "admin") as adm,
                  patch.object(sys, "argv", ["onboard.py", "--apply", "--role", device.ROLES[0]]),
                  self.assertRaisesRegex(ValueError, "--retire-foreground")):
                onboard.main()
            adm.assert_not_called()
            probes = [json.dumps(dirty_local), json.dumps(clean_local), json.dumps(clean_local)]
            with (patch.object(onboard.Path, "home", return_value=Path(tmp)),
                  patch.object(onboard, "ps", side_effect=probes),
                  patch.object(onboard, "command", side_effect=lambda *a, **k: "" if a[0] == "ssh-add" else json.dumps(self.ts)),
                  patch.object(onboard, "admin") as adm,
                  patch.object(sys, "argv", ["onboard.py", "--apply", "--retire-foreground", "--role", device.ROLES[0]]),
                  contextlib.redirect_stdout(io.StringIO())):
                onboard.main()
            prepare_calls = [c for c in adm.call_args_list if c.args[0] == "prepare.ps1"]
            self.assertEqual(len(prepare_calls), 1)
            self.assertIn("-RetireForeground", prepare_calls[0].args)

    def test_linux_requires_systemd_and_no_foreground_runner(self):
        local, ts = self.linux()
        target, net = onboard.linux_identity(self.a, local, ts)
        role = device.profile({}, device.ROLES[1])
        with self.assertRaisesRegex(ValueError, "systemd"):
            onboard.linux_register(copy.deepcopy(self.a), target, net, dict(local, systemd=False), role)
        fg = [dict(pid=321, user="owner", tty="pts/0", directory="/home/owner/actions-runner")]
        with self.assertRaisesRegex(ValueError, "Foreground"):
            onboard.linux_register(copy.deepcopy(self.a), target, net, dict(local, foregroundRunners=fg), role)

    def test_linux_probe_resolves_full_username_from_uid(self):
        import importlib.util
        import io
        import contextlib
        spec = importlib.util.spec_from_file_location("linux_probe", infra.ROOT / "scripts/linux/probe.py")
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)

        def fake_run(*args):
            if args[0] == "ps":
                self.assertEqual(args, ("ps", "-eo", "pid=,uid=,tty=,comm="))
                return 0, "101 999 ? Runner.Listener\n202 1000 pts/0 Runner.Listener\n"
            return 0, ""

        class FakePw:
            def __init__(self, name):
                self.pw_name = name

        fake_pwd = type("FakePwd", (), {"getpwuid": staticmethod(lambda uid: FakePw("infra-runner" if uid == 999 else "owner"))})()
        out = io.StringIO()
        with (patch.object(probe, "run", side_effect=fake_run),
              patch.object(probe, "public", return_value=None),
              patch.object(probe, "pwd", fake_pwd),
              patch.object(probe.Path, "is_dir", return_value=True),
              patch.object(probe.Path, "is_socket", return_value=False),
              patch.object(probe.Path, "read_text", return_value='PRETTY_NAME="Ubuntu"\n'),
              patch.object(probe.os, "getuid", create=True, return_value=1000),
              patch.object(probe.os, "environ", {"USER": "owner"}),
              contextlib.redirect_stdout(out)):
            probe.main()
        data = json.loads(out.getvalue())
        self.assertEqual([r["pid"] for r in data["foregroundRunners"]], [202])
        self.assertEqual(data["foregroundRunners"][0]["user"], "owner")

        # Verify prepare.ps1 discovers runner dirs from startup entries before disabling them.
        prep = (infra.ROOT / "scripts/windows/prepare.ps1").read_text(encoding="utf-8")
        self.assertIn("Add-RunnerDirs", prep)
        self.assertIn("$act.WorkingDirectory", prep)
        self.assertIn("$sc.WorkingDirectory", prep)

