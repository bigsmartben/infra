"""Agent entry for Windows onboarding. With no options, read-only planning."""
import argparse
from datetime import date
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import device
import cmdb
import runtime
import transaction
import topology
from infra import ROOT, check, fingerprint, read, require, tail_status

REPO = "@REPOSITORY@"
API = "repos/" + REPO
ASSETS = "inventory/assets.json"
WORKFLOW = "device-access.yml"
RUNS = "https://github.com/" + REPO + "/actions/runs/"
PREFIX = "actions.runner.@SLUG@."
WIN = ROOT / "scripts/windows"
OWNER = "@OWNER_ID@"


def command(*args, timeout=60):
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1", GIT_TERMINAL_PROMPT="0",
               PYTHONUTF8="1", GH_NO_COLOR="1")
    if args[0] == "powershell.exe":
        # Windows PowerShell must discover its own modules when called from pwsh.
        env.pop("PSMODULEPATH", None)
    process = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, timeout=timeout)
    # Never copy authentication output or git remotes to a report.
    if process.returncode:
        raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed (exit {process.returncode})")
    return process.stdout.decode("utf-8-sig").strip()


def api(path):
    return json.loads(command("gh", "api", path))


def revision():
    return command("git", "rev-parse", "HEAD")


def clean_main():
    require(command("git", "branch", "--show-current") == "main" and not command("git", "status", "--porcelain"),
            "Use a clean, dedicated main checkout. Preserve other work.")
    remote = command("git", "remote", "get-url", "--push", "origin").removesuffix(".git")
    require(remote in ("https://github.com/"+REPO, "git@github.com:"+REPO), "Unexpected push destination")
    require(api(API+"/commits/main")["sha"] == revision(), "Refresh the dedicated checkout from main")


def save(assets, message):
    """All fact writes go through the transactional writer: one commit with the regenerated topology,
    a candidate branch and the hosted consistency check before main moves."""
    import copy
    check(read("inventory.json"), assets, read("vault/index.json"))
    if assets == read(ASSETS):
        return
    snapshot = copy.deepcopy(assets)

    def apply(current):
        current.clear()
        current.update(copy.deepcopy(snapshot))
    result = transaction.publish(ROOT, message, apply)
    if result:
        print("Published", result["commit"], result.get("check", ""), flush=True)
    clean_main()


def ps(script, *args):
    return command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                   "-File", str(WIN / script), *args)


def admin(script, *args):
    # Fixed scripts, no credentials or caller-provided executable paths.
    require(script in ("prepare.ps1", "install.ps1") and
            all(re.fullmatch(r"[A-Za-z0-9-]+", arg) for arg in args), "Invalid setup argument")
    path = str(WIN / script).replace("'", "''")
    line = ("$ErrorActionPreference='Stop';$file='" + path + "';"
            "$cmd='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File '+[char]34+$file+[char]34+' "
            + " ".join(args) + "';"
            "$p=Start-Process -FilePath ($PSHOME+'\\powershell.exe') -Verb RunAs -WindowStyle Hidden "
            "-ArgumentList $cmd -PassThru -Wait; exit $p.ExitCode")
    try:
        command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", line, timeout=1500)
    except RuntimeError:
        raise RuntimeError(f"{script} did not finish. Inspect setup locally before resuming.") from None


def identify(a, local, ts):
    require(local["arch"] == "AMD64", "Use the platform-specific runbook")
    policy, node = a["windows_policy"], ts["Self"]
    require(ts["BackendState"] == "Running" and node.get("Online") and not node.get("Expired")
            and node["OS"] == "windows" and str(node["UserID"]) == policy["owner_id"]
            and ts["CurrentTailnet"]["MagicDNSSuffix"] == policy["dns_suffix"],
            "Tailscale login, approval or owner check required")
    host = local["hostname"].lower()
    dns = node["DNSName"].rstrip(".").lower()
    require(re.fullmatch(r"[a-z0-9-]{1,63}", host) and node["HostName"].lower() == host
            and re.fullmatch(r"n[A-Za-z0-9]+", node["ID"])
            and re.fullmatch(r"[\w.-]{1,32}", local["user"])
            and dns.endswith("." + policy["dns_suffix"]), "Unexpected device identity")
    ips = [ip for ip in node["TailscaleIPs"] if ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")]
    require(len(ips) == 1, "Expected one Tailscale IPv4")
    net = dict(node=dns.split(".")[0], fqdn=dns, address=ips[0], node_id=node["ID"])
    matches = [k for k, n in a["tailscale"].items() if n.get("node_id") == node["ID"]]
    require(len(matches) <= 1, "Ambiguous node ID")
    target = matches[0] if matches else "win-" + net["node"]
    require(re.fullmatch("[a-z][a-z0-9-]{0,39}", target), "Invalid or long device ID")
    for k, d in a["devices"].items():
        n = a["tailscale"].get(k, {})
        if matches and k == target:
            require(d["platform"] == "windows" and d.get("hostname", host).lower() == host and
                    all(n.get(f) == v for f, v in net.items()), "Registered machine or mapping changed")
        else:
            require(target != k, "Device identity collision")
            if d.get("status", "active") != "active":
                continue
            require(d.get("hostname", "").lower() != host and
                    not any(n.get(f) == v for f, v in net.items()), "Device identity collision")
    if target in a["windows"]:
        known = a["windows"][target]
        require(device.managed(a, target), "Enrollment revoked or pending review")
        require(known["user"].lower() == local["user"].lower() and
                local["hostKey"] == known["host_key"], "Owner or host key changed")
    return target, net


def foreground_conflicts(local):
    items = []
    if local.get("foregroundRunners"):
        items.append("foreground_runner")
    if local.get("loginTasks"):
        items.append("login_startup_task")
    return items


def service(local, target):
    items = local["services"]
    require(not local.get("foregroundRunners"),
            "Foreground console Runner active; confirm and rerun with --apply --retire-foreground")
    require(not local["loginTasks"], "Inspect active login startup task")
    if not items:
        return None
    svc = items[0]
    expected = PREFIX + "infra-" + target
    existing = read(ASSETS)["runners"].get("infra-"+target, {})
    if existing.get("helper_hashes"):
        expected = existing["service"]
    require(len(items) == 1 and svc["name"] == expected and
            svc["account"].lower().replace(" ", "") == "ntauthority\\networkservice",
            "Different local registration, do not replace")
    require(all(svc[k] for k in ("background", "auto", "delayed", "sid")) and svc["state"] == "Running",
            "Repair existing runner without re-registering")
    return svc


def register(a, target, net, local, public, desired):
    svc = service(local, target)
    require(svc and local["sshd"] and local["agent"] and fingerprint(public) in local["keys"],
            "Service, SSH or loaded identity missing")
    host = local["hostKey"]
    require(host and host != public, "Missing or duplicate key")
    d = a["devices"].setdefault(target, {"targets": []})
    d["desired"] = desired
    old = d.get("verified", {})
    fresh = dict(network_on=str(date.today()), sshd_running=True, agent_running=True,
                 tools=local.get("tools", []), signature_on=str(date.today()), signing_fingerprint=fingerprint(public))
    dates = ("network_on", "signature_on")
    if all(old.get(k) for k in dates) and all(old.get(k) == v for k, v in fresh.items() if k not in dates):
        fresh.update({k: old[k] for k in dates})  # unchanged facts: a date-only refresh is not a new fact
    d.setdefault("verified", {}).update(fresh)
    if target in a["windows"]:
        require(a["windows"][target]["client_key"] == public, "Unexpected client key")
        label = "infra-" + target
        if label not in a["runners"]:
            a["runners"][label] = dict(device=target, service=svc["name"], startup="automatic-delayed",
                account=svc["account"], directory=svc["directory"], service_verified=False, reboot_verified=False)
            require("runner-"+target not in a["services"], "Runner service collision")
            a["services"]["runner-"+target] = dict(device=target, name=svc["name"], startup="automatic-delayed")
        return
    require("infra-"+target not in a["runners"], "Runner collision")
    d.update(platform="windows", role="Windows infrastructure runner", hostname=local["hostname"])
    a["tailscale"].setdefault(target, {}).update(**net, host_fingerprint=fingerprint(host),
        verified_on=str(date.today()), source="Tailscale Self and Windows OpenSSH public host key")
    a["windows"][target] = dict(user=local["user"], host_key=host, client_key=public,
        trust="authorized", client_fingerprint=fingerprint(public),
        key_folder="dev-infra-device", auth_file="dev_infra_authorized_keys")
    a["runners"]["infra-"+target] = dict(device=target, service=svc["name"], startup="automatic-delayed",
        account=svc["account"], directory=svc["directory"], service_verified=False, reboot_verified=False)
    for key, name in [("runner", svc["name"]), ("tailscale", "Tailscale"), ("ssh-agent", "ssh-agent"), ("sshd", "sshd")]:
        s = a["services"].setdefault(key+"-"+target, {})
        require(not s, "Already managed service, review before adoption")
        s.update(device=target, name=name, startup="automatic-delayed" if key in ("sshd", "runner") else "automatic")
        if key == "sshd":
            s.update(interface="Tailscale", allow_from=[], port=22, authentication="publickey")
    device.node_links(a, target, "infra-"+target)


def peers(a, ts, target, runners):
    states = tail_status(a, ts)["nodes"]
    policy = a["windows_policy"]
    out = {}
    for name in a["windows"]:
        if name == target or not device.managed(a, name):
            continue
        net = a["tailscale"][name]
        matches = [v for v in (ts.get("Peer") or {}).values() if v["ID"] == net["node_id"]]
        state = states[name]
        if len(matches) > 1 or ts["CurrentTailnet"]["MagicDNSSuffix"] != policy["dns_suffix"]:
            state = "identity conflict"
        elif matches:
            live = matches[0]
            if str(live.get("UserID")) != policy["owner_id"]:
                state = "different owner"
            elif (live.get("HostName", "").casefold() != a["devices"][name]["hostname"].casefold()
                  or live.get("OS") != "windows"):
                state = "host changed"
            elif state == "online":
                runner = runners.get("infra-"+name, "missing")
                state = "ready" if runner == "ready" else "runner " + runner
        out[name] = state
    return out


def directions(a, target, states):
    for peer, state in states.items():
        for src, dst in ((target, peer), (peer, target)):
            block = a["windows"].get(dst, {}).get("blocked_from", {}).get(src)
            checks = a["runners"].get("infra-"+src, {}).get("onboarding", {}).get("checks", {})
            if block or state != "ready":
                action = block or state
            elif not device.approved(a, src, dst):
                action = "review"
            elif not paired(a, dst, src) or dst not in checks:
                action = "check"
            else:
                action = "verified"
            yield src, dst, action


def receipt(a, target, peer, operation, sha, run, log):
    records = re.findall(r"Z DEVICE (\{[^\r\n]+\})", log)
    digests = re.findall(r"Z SHA256 ([0-9a-f]{64})", log)
    require(len(records) == 1 and digests == [hashlib.sha256(records[0].encode()).hexdigest()]
            and "Z Checked private infra "+sha in log, "Missing or inconsistent signed-in job result")
    r = json.loads(records[0])
    if a["devices"][target]["platform"] == "linux":
        return linux_receipt(a, target, peer, operation, sha, run, r, digests[0])
    expected = dict(run=str(run), commit=sha, target=target, machine=a["devices"][target]["hostname"],
        runner="infra-"+target, operation=operation, node=a["tailscale"][target]["node_id"], session=0,
        service="NetworkService")
    if operation == "self":
        expected.update(owner=a["windows"][target]["user"],
                        fingerprint=fingerprint(a["windows"][target]["client_key"]))
    if peer:
        expected.update(peer=peer, owner=a["windows"][target]["user"], remote=a["tailscale"][peer]["node_id"],
            fingerprint=fingerprint(a["windows"][target]["client_key"]),
            hostFingerprint=a["tailscale"][peer]["host_fingerprint"])
        if operation == "check":
            expected["hostname"] = a["devices"][peer]["hostname"]
    require(all(str(r.get(k)).lower() == str(v).lower() if k == "hostname" else r.get(k) == v
                for k, v in expected.items()), "Unexpected device, revision, account or key")
    return dict(schema=1, run=int(run), commit=sha, sha256=digests[0], verified_at=runtime.now().isoformat(),
                operation=operation, source=target, destination=peer, owner_session_locked=r.get("locked") is True)


def linux_receipt(a, target, peer, operation, sha, run, r, digest):
    ssh = a["devices"][target]["ssh"]
    expected = dict(run=str(run), commit=sha, target=target, machine=a["devices"][target]["hostname"],
        runner="infra-"+target, operation=operation, node=a["tailscale"][target]["node_id"], session="systemd",
        service="infra-runner")
    if operation in ("self", "check"):
        expected.update(owner=ssh["user"], fingerprint=fingerprint(ssh["client_key"]))
    if operation == "check":
        expected.update(peer=peer, hostFingerprint=a["tailscale"][peer]["host_fingerprint"])
    require(all(r.get(k) == v for k, v in expected.items())
            and (operation != "check" or r.get("hostname", "").casefold() == a["devices"][peer]["hostname"].casefold()),
            "Unexpected device, revision, account or key")
    return dict(schema=1, run=int(run), commit=sha, sha256=digest, verified_at=runtime.now().isoformat(),
                operation=operation, source=target, destination=peer, owner_session_locked=False)


def linux_managed(a, name):
    d = a["devices"].get(name, {})
    return (d.get("platform") == "linux" and d.get("status", "active") == "active" and "ssh" in d
            and a["runners"].get("infra-"+name, {}).get("device") == name)


def dispatch(a, target, operation, peer=None):
    simple = operation in ("runner", "inspect", "self")
    linux = linux_managed(a, target)
    require((device.managed(a, target) or linux) and (
        (simple and peer is None) or
        (operation == "review" and not linux and device.allowed(a, peer, target)) or
        (operation == "check" and (linux and f"{target}--{peer}" in a["connections"]
                                   or not linux and device.approved(a, target, peer)))),
        "Unknown or unauthorized request")
    if linux:
        workflow = "linux-check.yml"
        inputs = ["-f", "operation="+("inspect" if operation == "runner" else operation), "-f", "peer="+(peer or "")]
    else:
        workflow = "runner-check.yml" if operation == "runner" else WORKFLOW
        inputs = [] if operation == "runner" else ["-f", "operation="+operation, "-f", "peer="+(peer or "")]
    sha = revision()
    require(api(API+"/commits/main")["sha"] == sha, "main changed during onboarding")
    cache = ROOT / ".git" / ("onboard-"+target+"-"+operation+"-"+(peer or "self"))
    require(cache.parent.is_dir() and not cache.is_symlink(), "Use a dedicated clone")
    if cache.exists():
        run = cache.read_text().strip()
        require(run.isdecimal(), "Inspect unresolved dispatch in "+cache.name)
    else:
        # Fail closed even if gh times out after submission. Recover the run ID, never blindly retry.
        with cache.open("x") as stream:
            stream.write("pending")
        url = command("gh", "workflow", "run", workflow, "-R", REPO, "--ref", "main",
                      "-f", "target="+target, *inputs)
        require(url.startswith(RUNS) and url[len(RUNS):].isdecimal(), "Locate the submitted run before resuming")
        run = url[len(RUNS):]
        cache.write_text(run)
    print(target, operation, peer or "", RUNS+run, flush=True)
    stop = time.monotonic()+390
    while True:
        info = api(API+"/actions/runs/"+run)
        require(info["path"] == ".github/workflows/"+workflow and info["head_branch"] == "main"
                and info["event"] == "workflow_dispatch" and info["actor"]["id"] == int(OWNER)
                and info["triggering_actor"]["id"] == int(OWNER) and info["head_sha"] == sha
                and info["id"] == int(run) and str(info["repository"]["id"]) == "@REPO_ID@",
                "Wrong run, workflow, revision or actor")
        attempt = info["run_attempt"]
        require(type(attempt) is int and attempt > 0, "Invalid run attempt")
        if info["status"] == "completed":
            if info["conclusion"] != "success":
                if operation == "review":
                    log = command("gh", "run", "view", run, "-R", REPO, "--attempt", str(attempt), "--log")
                    if "Onboarding stage: declined" in log:
                        raise PermissionError("Declined: "+RUNS+run)
                else:
                    cache.unlink()
            require(info["conclusion"] == "success" and info["head_sha"] == sha,
                    "Check run conclusion and revision: "+RUNS+run)
            break
        require(time.monotonic() < stop, "Pending run: "+RUNS+run)
        time.sleep(4)
    log = command("gh", "run", "view", run, "-R", REPO, "--attempt", str(attempt), "--log")
    result = receipt(a, target, peer, "inspect" if operation == "runner" else operation, sha, run, log)
    cache.unlink()
    return dict(result, attempt=attempt)


def remember(a, target, peer, result):
    net, profiles = a["tailscale"], a["windows"]
    key = profiles[target]
    links = a["connections"]
    found = [k for k, v in links.items() if v["from"] == target and v["to"] == peer and v["route"] == "tailscale"]
    require(len(found) < 2, "Ambiguous SSH direction")
    if not found:
        alias = target+"--"+peer
        require(alias not in links, "SSH alias occupied")
        links[alias] = {"from": target, "to": peer, "service": "sshd-"+peer, "route": "tailscale",
            "operations": device.SSH_OPS, "user": profiles[peer]["user"],
            "identity": "~/.ssh/"+key["key_folder"]+"/id_ed25519",
            "client_fingerprint": fingerprint(key["client_key"]), "host_key_type": "ssh-ed25519",
            "host_fingerprint": net[peer]["host_fingerprint"], "expected_hostname": a["devices"][peer]["hostname"],
            "check": "hostname", "verified_on": str(date.today())}
    if result.get("transport") == "ssh":
        a["devices"][target].setdefault("verified", {}).setdefault("ssh", {})[peer] = result
        return
    entry = a["runners"]["infra-"+target].setdefault("onboarding", {})
    entry.setdefault("checks", {})[peer] = result
    if result["owner_session_locked"]:
        entry.setdefault("locked", {})[peer] = result


def paired(a, target, peer):
    return any(c["from"] == peer and c["to"] == target and c["route"] == "tailscale"
               for c in a["connections"].values())


def validate_devices(a, target, states, apply=False, locked=False, force=False):
    failed = []
    def job(src, mode, dst=None):
        try:
            return dispatch(a, src, mode, dst)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            failed.append([src, mode, dst, str(error)])
            return None

    entry = a["runners"]["infra-"+target]
    progress = entry.setdefault("onboarding", {})
    if force or not progress.get("runner_check"):
        result = job(target, "runner")
        if not result:
            return failed
        entry["service_verified"] = True
        progress["runner_check"] = result

    progress["pairing"] = "candidates" if states else "no peers"
    plan = list(directions(a, target, states))
    if not any(action in ("verified", "check", "review") for _, _, action in plan):
        if force or not progress.get("self_check"):
            result = job(target, "self")
            if result:
                progress["self_check"] = result
                if result["owner_session_locked"]:
                    progress["self_locked"] = result
                elif locked:
                    failed.append([target, "unlocked during self check"])

    inspected = {}
    checks = []
    for src, dst, action in plan:
        if action == "verified" and not force:
            continue
        if action == "review":
            if not apply or locked:
                failed.append([src, "approval pending", dst])
                continue
            # Verify both installed profiles against private main before asking for any new grant.
            peer = src if dst == target else dst
            if peer not in inspected:
                inspected[peer] = job(target, "inspect") and job(peer, "inspect")
            if not inspected[peer]:
                continue
            accepted = job(dst, "review", src)
            if not accepted:
                reason = "denied" if failed[-1][-1].startswith("Declined:") else "review_required"
                a["windows"][dst].setdefault("blocked_from", {})[src] = reason
                continue
            allowed = a["services"]["sshd-"+dst].get("allow_from")
            if allowed is not None and src not in allowed:
                allowed.append(src)
            dest = a["runners"]["infra-"+dst].setdefault("onboarding", {})
            dest.setdefault("approvals", {})[src] = accepted
        elif action not in ("verified", "check"):
            failed.append([src, action, dst])
            continue
        checks.append((src, dst))
    for src, dst in checks:
        result = job(src, "check", dst)
        if result:
            remember(a, src, dst, result)
            if locked and src == target and not result["owner_session_locked"]:
                failed.append([src, "unlocked during check", dst])
    if not (progress.get("locked") or progress.get("self_locked") or entry.get("locked_check", {}).get("verified")):
        failed.append([target, "lock verification pending"])
    return failed


def live_runners():
    rows = api(API+"/actions/runners?per_page=100")
    require(len(rows["runners"]) == rows["total_count"], "Check full runner list")
    data = {}
    for item in rows["runners"]:
        name = item["name"]
        require(name not in data, "Duplicate runner name")
        matches = [r["name"] for r in rows["runners"]
                   if name.casefold() in {v["name"].casefold() for v in r["labels"]}]
        require(len(matches) <= 1, "Ambiguous Runner label")
        data[name] = ("offline or missing label" if item["status"] != "online" or matches != [name]
                      else "busy" if item["busy"] else "ready")
    return data


def linux_identity(a, local, ts):
    """Identity of a Linux node. Host name collisions stop before any Tailscale, key or service change."""
    node = (ts or {}).get("Self") or {}
    matches = [k for k, n in a["tailscale"].items() if node.get("ID") and n.get("node_id") == node["ID"]]
    require(len(matches) <= 1, "Ambiguous node ID")
    host = local["hostname"]
    for k, d in a["devices"].items():
        if matches and k == matches[0]:
            continue
        if d.get("status", "active") != "active":
            continue
        require(d.get("hostname", "").casefold() != host.casefold(),
                f"Device identity collision: host name {host} already belongs to {k}. Rename this machine first")
    policy = a["windows_policy"]
    require(re.fullmatch(r"[a-z][a-z0-9-]{1,62}", host) and local["arch"] == "x86_64", "Unexpected host name or architecture")
    owner = str(node.get("UserID") or "")
    suffix = (ts.get("CurrentTailnet") or {}).get("MagicDNSSuffix")
    require(owner.isdecimal() and int(owner) > 0 and suffix and re.fullmatch(r"n[A-Za-z0-9]+", node.get("ID", "")),
            "Tailscale login or owner check required")
    if not policy and not a["tailscale"] and not a["windows"]:
        policy = dict(owner_id=owner, dns_suffix=suffix)
    require(ts and ts.get("BackendState") == "Running" and node.get("Online") and not node.get("Expired")
            and node.get("OS") == "linux" and owner == policy.get("owner_id")
            and suffix == policy.get("dns_suffix"),
            "Tailscale login, approval or owner check required")
    dns = node["DNSName"].rstrip(".").lower()
    ips = [ip for ip in node["TailscaleIPs"] if ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")]
    require(node["HostName"].casefold() == host.casefold() and len(ips) == 1
            and dns.endswith("." + policy["dns_suffix"]), "Unexpected device identity")
    net = dict(node=dns.split(".")[0], fqdn=dns, address=ips[0], node_id=node["ID"])
    target = matches[0] if matches else "linux-" + net["node"]
    require(re.fullmatch("[a-z][a-z0-9-]{0,39}", target), "Invalid or long device ID")
    if matches:
        known = a["devices"][target]
        require(known["platform"] == "linux" and known.get("status", "active") == "active"
                and known["hostname"].casefold() == host.casefold()
                and all(a["tailscale"][target].get(f) == v for f, v in net.items()), "Registered machine or mapping changed")
        ssh = known.get("ssh", {})
        require(not ssh or (ssh["client_key"] == local["clientKey"] and ssh["host_key"] == local["hostKey"]),
                "Device or host key changed")
    else:
        require(target not in a["devices"] and not any(n.get("node_id") == net["node_id"] for n in a["tailscale"].values()),
                "Device identity collision")
    # Only --apply persists the verified policy, together with the first node.
    a["windows_policy"] = policy
    return target, net


def linux_register(a, target, net, local, desired):
    name = PREFIX + "infra-" + target + ".service"
    svc = [s for s in local["services"] if s["name"] == name]
    require(local.get("systemd", True) is True,
            "Linux Runner service requires systemd as PID 1 (enable [boot] systemd=true in /etc/wsl.conf on WSL)")
    require(not local.get("foregroundRunners"),
            "Foreground or unmanaged Linux Runner active; stop console run.sh before onboarding")
    require(local.get("signatureVerified") is True, "Linux Agent signing test not verified")
    require(local["sshd"] and local["agent"] and local["clientFingerprint"] in local["keys"] and local["hostKey"]
            and local["hostKey"] != local["clientKey"], "SSH server, agent or loaded device key missing")
    require(len(svc) == 1 and svc[0]["user"] == "infra-runner" and svc[0]["state"] == "active" and svc[0]["enabled"],
            "Runner service missing or not running as infra-runner")
    d = a["devices"].setdefault(target, dict(platform="linux", hostname=local["hostname"], targets=[],
                                             role="Linux infrastructure runner"))
    d["desired"] = desired
    d["ssh"] = dict(user=local["user"], client_key=local["clientKey"], host_key=local["hostKey"])
    d["system"] = {k: v for k, v in dict(os=local["os"], architecture=local["arch"], wsl_distro=local.get("wsl")).items() if v}
    old = d.get("verified", {})
    fresh = dict(network_on=str(date.today()), sshd_running=True, agent_running=True, tools=local["tools"],
                 signature_on=str(date.today()), signing_fingerprint=local["clientFingerprint"])
    if all(old.get(k) for k in ("network_on", "signature_on")) and all(
            old.get(k) == v for k, v in fresh.items() if k not in ("network_on", "signature_on")):
        fresh.update(network_on=old["network_on"], signature_on=old["signature_on"])
    d.setdefault("verified", {}).update(fresh)
    net_record = a["tailscale"].setdefault(target, {})
    if net_record.get("host_fingerprint") != local["hostFingerprint"] or any(net_record.get(k) != v for k, v in net.items()):
        net_record.update(**net, host_fingerprint=local["hostFingerprint"], verified_on=str(date.today()),
                          source="Tailscale Self and OpenSSH public host key")
    a["runners"].setdefault("infra-"+target, dict(device=target, service=name, startup="systemd enabled",
                            account="infra-runner", directory=svc[0]["directory"], service_verified=False))
    for key, label in (("runner", name), ("tailscale", "tailscaled.service"), ("ssh-agent", "infra-agent.service (user)"),
                       ("sshd", "ssh.socket")):
        s = a["services"].setdefault(key+"-"+target, {})
        if not s:
            s.update(device=target, name=label, startup="systemd enabled")
            if key == "sshd":
                s.update(interface="Tailscale", allow_from=[], port=22, authentication="publickey")
    device.node_links(a, target, "infra-"+target, platform="linux")


def report(a, target, pending, synced, live=None):
    record = a["devices"].get(target, {})
    runner = a["runners"].get("infra-"+target, {})
    desired = record.get("desired", {})
    missing = [key for key in ("role", "networks") if not desired.get(key)]
    return dict(device=target, desired=desired or None, registered=bool(record), missing_preferences=missing,
                measured=record.get("verified", {}), evidence=runner.get("onboarding", {}),
                live=live, pending=pending, main_synced=synced)


def linux_main(args):
    a = read(ASSETS)
    check(read("inventory.json"), a, read("vault/index.json"))
    local = json.loads(command(sys.executable, str(ROOT/"scripts/linux/probe.py")))
    try:
        ts = json.loads(command("tailscale", "status", "--json"))
    except (OSError, RuntimeError, ValueError):
        ts = {}
    target, net = linux_identity(a, local, ts)
    require(api("user")["id"] == int(OWNER), "Login to the repository owner's account")
    repo = api(API)
    require(str(repo["id"]) == "@REPO_ID@" and repo["private"] and repo["permissions"]["admin"]
            and repo["default_branch"] == "main", "Check private repository access")
    if isinstance(args.verify, str):
        clean_main()
        evidence = device.verify(sys.modules[__name__], a, target, args.verify, ts)
        print(json.dumps(dict(evidence, observation=runtime.observation(args.verify, "ssh", "ready"))))
        if args.record:
            save(a, f"Record direct SSH from {target} to {args.verify}")
        return
    runners = live_runners()
    label = "infra-"+target
    svc_ok = any(s["name"] == PREFIX + label + ".service" and s["state"] == "active" and s["enabled"]
                 for s in local["services"])
    systemd_ok = local.get("systemd", True) is True
    fg = local.get("foregroundRunners", [])
    pending = []
    if not systemd_ok:
        pending.append("systemd")
    if fg:
        pending.append("foreground_runner")
    ready = bool(target in a["devices"] and systemd_ok and not fg and local["sshd"] and local["agent"]
                 and local.get("versionOk") and local["clientFingerprint"] in local["keys"]
                 and svc_ok and label in runners)
    if not ready and not pending:
        pending.append("setup")
    print(json.dumps(dict(report(a, target, pending, None, runners.get(label)),
                          machine=local["hostname"],
                          setup_required=not ready, runner=runners.get(label, "not registered"),
                          systemd=systemd_ok, foregroundRunners=fg,
                          sshd=local["sshd"], agent=local["agent"], versionOk=local.get("versionOk", False),
                          tools=local["tools"]), indent=2), flush=True)
    if not (args.apply or args.verify):
        if fg or not systemd_ok:
            sys.exit(2)
        return
    clean_main()
    desired = device.profile(a["devices"].get(target, {}).get("desired", {}), args.role, args.network)
    if args.apply:
        require(systemd_ok, "Linux Runner service requires systemd as PID 1 (enable [boot] systemd=true in /etc/wsl.conf on WSL)")
        require(not fg, "Foreground or unmanaged Linux Runner active; stop console run.sh before onboarding")
        if not (local["agent"] and local["clientKey"] and local["clientFingerprint"] in local["keys"]):
            command("bash", str(ROOT / "scripts/linux/agent.sh"))
            local = json.loads(command(sys.executable, str(ROOT / "scripts/linux/probe.py")))
        svc_ok = any(s["name"] == PREFIX + label + ".service" and s["state"] == "active" and s["enabled"]
                     for s in local["services"])
        if not (local["sshd"] and local.get("versionOk") and svc_ok):
            is_root = os.geteuid() == 0
            can_sudo = is_root or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
            require(can_sudo,
                    "Privileged Linux setup required: run scripts/linux/prepare.sh sshd, helper, and runner as root first")
            prefix = [] if is_root else ["sudo"]
            prep = str(ROOT / "scripts/linux/prepare.sh")
            if not local["sshd"]:
                command(*prefix, "bash", prep, "sshd")
            if not local.get("versionOk"):
                command(*prefix, "bash", prep, "helper", local["user"], target)
            if not svc_ok:
                token = json.loads(command("gh", "api", "-X", "POST", f"{API}/actions/runners/registration-token"))["token"]
                subprocess.run([*prefix, "bash", prep, "runner", target], input=(token + "\n").encode(),
                               check=True, capture_output=True, timeout=600)
            local = json.loads(command(sys.executable, str(ROOT / "scripts/linux/probe.py")))
        local = json.loads(command(sys.executable, str(ROOT/"scripts/linux/probe.py"), "--verify-key"))
        require(linux_identity(a, local, json.loads(command("tailscale", "status", "--json"))) == (target, net),
                "Linux identity changed during setup")
        linux_register(a, target, net, local, desired)
        save(a, "Register Linux device "+target)
        for _ in range(18):
            if live_runners().get(label) == "ready":
                break
            time.sleep(5)
        else:
            raise ValueError("Runner not ready, resume when online")
    else:
        require(ready and runners.get(label) == "ready", "Finish or resume setup first")
    failed = []
    progress = a["runners"][label].setdefault("onboarding", {})
    for mode, key in (("runner", "runner_check"), ("self", "self_check")):
        if args.verify or not progress.get(key):
            try:
                progress[key] = dispatch(a, target, mode)
                if mode == "runner":
                    a["runners"][label]["service_verified"] = True
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
                failed.append([target, mode, str(error)])
    for alias, link in sorted(a["connections"].items()):
        if (link["from"] == target and link["route"] == "tailscale" and alias == f"{target}--{link['to']}"
                and link.get("status", "active") == "active" and "ssh.exec" in link["operations"]
                and a["devices"][link["to"]].get("status", "active") == "active"):
            if args.verify or link["to"] not in progress.get("checks", {}):
                try:
                    progress.setdefault("checks", {})[link["to"]] = dispatch(a, target, "check", link["to"])
                except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
                    failed.append([target, "check", link["to"], str(error)])
    progress["lock"] = "not verified: Linux lock check unsupported"
    if args.apply or args.record:
        save(a, "Record verified onboarding for "+target)
    print(json.dumps(report(a, target, [*failed, progress["lock"]], args.apply or args.record), indent=2))
    sys.exit(2)  # Linux cannot claim a fully verified locked session yet.


def mac_identity(a, ts, role=None, networks=None):
    """Register only the authenticated personal node. Keep native service acceptance independent."""
    node = ts["Self"]
    suffix = ts["CurrentTailnet"]["MagicDNSSuffix"]
    require(ts["BackendState"] == "Running" and node.get("Online") and not node.get("Expired")
            and node.get("OS", "").casefold() in ("macos", "darwin") and node.get("UserID")
            and re.fullmatch("n[A-Za-z0-9]+", node["ID"]), "Verify the local Mac and Tailscale session")
    policy = dict(owner_id=str(node["UserID"]), dns_suffix=suffix)
    if not a["windows_policy"] and not a["tailscale"]:
        a["windows_policy"] = policy
    require(a["windows_policy"] == policy, "Different personal network")
    dns = node["DNSName"].rstrip(".")
    name = dns.split(".")[0]
    ips = [ip for ip in node["TailscaleIPs"] if ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")]
    require(dns == name+"."+suffix and len(ips)==1 and re.fullmatch("[a-z0-9-]{1,36}",name),
            "Unexpected network mapping")
    net = dict(node_id=node["ID"],node=name,fqdn=dns,address=ips[0])
    matches = [k for k,n in a["tailscale"].items() if n.get("node_id") == node["ID"]]
    require(len(matches) <= 1, "Ambiguous Mac identity")
    target = matches[0] if matches else "mac-"+name
    if matches:
        current = a["devices"][target]
        require(current["platform"] == "macOS" and current.get("status","active") == "active"
                and current["hostname"].casefold() == node["HostName"].casefold()
                and all(a["tailscale"][target].get(k) == v for k,v in net.items()), "Registered Mac changed")
    else:
        require(target not in a["devices"] and not any(
            d.get("hostname","").casefold() == node["HostName"].casefold() for d in a["devices"].values()),
            "Mac identity collision")
        current = a["devices"][target] = dict(platform="macOS",hostname=node["HostName"],
                                               targets=[],role="Personal Mac")
        a["tailscale"][target] = net
    if role is not None or networks is not None or "desired" in current:
        current["desired"] = device.profile(current.get("desired",{}),role,networks)
    current.setdefault("verified", {})["network_on"] = str(date.today())
    return target


def mac_bootstrap(args):
    import credentials
    clean_main()
    repo = api(API)
    require(str(repo["id"]) == "@REPO_ID@" and repo["private"] and repo["permissions"]["admin"]
            and api("user")["id"] == int(OWNER) and repo["default_branch"] == "main", "Check private main")
    a = read(ASSETS)
    check(read("inventory.json"),a,read("vault/index.json"))
    target = mac_identity(a,json.loads(command("tailscale","status","--json")),args.role,args.network)
    require(a["devices"][target].get("desired"), "Missing device role")
    save(a,"Register verified Mac network identity "+target)
    credentials.main(["bootstrap"])
    mac_acceptance(a, target)


def mac_acceptance(a, target):
    # Never treat application signing or a Tailscale login as an accepted infrastructure service.
    registered = a["runners"].get("infra-"+target,{})
    missing = [key for key, ok in (
        ("runner", registered.get("service_verified")),
        ("ssh", a["services"].get("sshd-"+target) and a["devices"][target]["verified"].get("ssh")),
        ("locked", registered.get("onboarding", {}).get("self_locked"))) if not ok]
    print(json.dumps(report(a, target, missing, True), indent=2))
    if missing:
        sys.exit(2)


def verify_phone(assets, target, serial, sha, record=False):
    """Only complete the identity of an already registered USB link, without adding permissions."""
    graph = topology.validate(topology.build(assets))
    host = runtime.self_node(graph, live=True)
    phone = graph["nodes"].get(target, {})
    require(phone.get("platform", "").lower() == "android" and phone.get("via") == host,
            "Verify on the registered USB host")
    source = dict(kind="main", topology=graph, commit=sha)
    link = runtime.resolve(source, target, "adb.shell", host)
    require(link["route"] == "usb" and graph["endpoints"][link["endpoint"]]["transport"] == "usb",
            "Expected a registered USB shell connection")
    current = assets["devices"][target].get("adb_serial")
    serial = serial or current
    require(serial and (not current or current == serial)
            and not any(k != target and d.get("adb_serial") == serial for k, d in assets["devices"].items()),
            "Supply a confirmed USB serial. Never replace a registered identity")
    runtime.verify_usb(serial, runtime.android_command)
    if record:
        def update(facts):
            require(facts == assets, "Device facts changed. Review the registered route again")
            facts["devices"][target]["adb_serial"] = serial
        transaction.Transaction(ROOT).publish("Record verified USB identity for "+target, update, attempts=1)
        clean_main()
    return dict(device=target, via=host, usb_verified=True, serial_registered=bool(current or record),
                main_synced=bool(record), installed=False)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--role", choices=device.ROLES)
    cli.add_argument("--network", choices=device.NETWORKS, action="append")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="Prepare, publish, request approvals and verify missing links")
    mode.add_argument("--verify", nargs="?", const=True, metavar="PEER", help="Run service checks or direct SSH to PEER")
    mode.add_argument("--phone", metavar="ID", help="Check an existing Android USB link on this host")
    cli.add_argument("--serial", help="Explicit USB serial for --phone")
    cli.add_argument("--locked", action="store_true", help="Wait for owner lock, no authorization or device changes")
    cli.add_argument("--record", action="store_true", help="Save --verify evidence or confirmed --phone identity to private main")
    cli.add_argument("--retire-foreground", action="store_true",
                     help="After owner confirmation, retire foreground console Runners and login startup tasks during --apply")
    cli.add_argument("--grant", nargs=2, metavar=("SOURCE", "TARGET"),
                     help="Record one direction already authorized on the receiving node")
    args = cli.parse_args()
    require(not args.serial or args.phone, "Use --serial with --phone")
    require(not args.phone or not (args.role or args.network or args.grant or args.locked or args.retire_foreground),
            "Check one phone separately")
    require(not args.retire_foreground or args.apply, "Use --retire-foreground with --apply")
    require((ROOT/".infra.json").is_file(), "Run onboard.py in the bound dedicated private checkout")
    bound, main_sha = runtime.bound_main()
    require(bound == read(".infra.json")["identity"] and bound["repository"] == REPO
            and str(bound["repo_id"]) == "@REPO_ID@", "Unexpected onboarding instance")
    if not (ROOT/".git"/transaction.STATE).exists():
        require(main_sha == revision(), "Refresh the private main before onboarding")
        clean_main()
    if (args.apply or args.grant or args.record) and (ROOT / ".git" / transaction.STATE).exists():
        tx = transaction.Transaction(ROOT)
        meta = api(API)
        require(tx.repo == REPO and str(tx.ident["repo_id"]) == "@REPO_ID@"
                and api("user")["id"] == int(OWNER) == tx.ident["owner_id"] and meta["id"] == tx.ident["repo_id"]
                and meta["private"] and meta["permissions"]["admin"] and meta["default_branch"] == "main",
                "Check private repository identity before resuming")
        if json.loads(tx.state.read_text())["kind"] in ("recipient", "proof"):
            require(sys.platform == "darwin" and args.apply, "Resume the original credentials command")
            import credentials
            credentials.main(["bootstrap"])
            return mac_acceptance(read(ASSETS), credentials.context()[0])
        result = tx.resume("facts")
        print(json.dumps(result), flush=True)
        if not args.apply:
            return
    if args.phone:
        clean_main()
        require(main_sha == revision(), "Refresh main before USB verification")
        a = read(ASSETS)
        check(read("inventory.json"), a, read("vault/index.json"))
        print(json.dumps(verify_phone(a, args.phone, args.serial, main_sha, args.record)))
        return
    if args.grant:
        clean_main()
        a = read(ASSETS)
        alias = device.grant(a, *args.grant)
        save(a, "Record approved SSH direction " + alias)
        print(json.dumps(dict(connection=alias, **a["connections"][alias]), indent=2))
        return
    require(not (args.role or args.network) or args.apply, "Use --apply for preferences")
    require(not args.locked or args.verify is True, "Lock checks require service verification")
    require((not args.record or args.verify) and (not args.locked or args.verify), "Use --verify for --locked or --record")
    if sys.platform.startswith("linux"):
        require(not args.locked, "Linux console lock verification unsupported")
        require(not args.retire_foreground, "--retire-foreground applies to Windows console Runners")
        return linux_main(args)
    if sys.platform == "darwin":
        require(not args.retire_foreground, "--retire-foreground applies to Windows console Runners")
    if sys.platform == "darwin" and args.apply:
        return mac_bootstrap(args)
    if sys.platform == "darwin":
        require(not args.verify, "Mac native verification unsupported. See runbooks/bootstrap.md")
        clean_main()
        a = read(ASSETS)
        ts = json.loads(command("tailscale", "status", "--json"))
        import copy
        target = mac_identity(copy.deepcopy(a), ts)
        print(json.dumps(report(a, target, ["native verification unsupported"], None,
                                {"tailscale": "online"}), indent=2))
        return
    require(sys.platform == "win32", "Unsupported platform. See runbooks/bootstrap.md")
    a = read(ASSETS)
    check(read("inventory.json"), a, read("vault/index.json"))
    ts = json.loads(command("tailscale", "status", "--json"))
    local = json.loads(ps("probe.ps1"))
    if not a.get("windows_policy") and not a["windows"] and not a["tailscale"]:
        a["windows_policy"] = dict(owner_id=str(ts["Self"]["UserID"]),
                                   dns_suffix=ts["CurrentTailnet"]["MagicDNSSuffix"])
    target, net = identify(a, local, ts)
    require(api("user")["id"] == int(OWNER), "Login to the repository owner's account")
    repo = api(API)
    require(str(repo["id"]) == "@REPO_ID@" and repo["private"] and repo["permissions"]["admin"] and repo["default_branch"] == "main",
            "Check private repository access")
    if isinstance(args.verify, str):
        clean_main()
        try:
            device.verify(sys.modules[__name__], a, target, args.verify, ts)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            print(json.dumps(runtime.observation(args.verify, "ssh", "failed", "verification_failed")))
            raise
        print(json.dumps(runtime.observation(args.verify, "ssh", "ready")))
        if args.record:
            save(a, "Record direct SSH from "+target+" to "+args.verify)
        return
    require(read(".infra.json").get("infrastructure"), "Upgrade the CMDB infrastructure workflows first")
    runners = live_runners()
    states = peers(a, ts, target, runners)
    label = "infra-"+target
    known = a["windows"].get(target)
    conflicts = foreground_conflicts(local)
    if conflicts and not (args.apply or args.verify):
        print(json.dumps(dict(report(a, target, conflicts, None, runners.get(label)),
            machine=local["hostname"], setup_required=True, runner=runners.get(label, "not registered"),
            foregroundRunners=local.get("foregroundRunners", []), loginTasks=local.get("loginTasks", []),
            helper=local["helper"], versionOk=local["versionOk"], console=local["console"], peers=states,
            directions=list(directions(a, target, states)), tools=local["tools"]), indent=2), flush=True)
        sys.exit(2)
    prepared = False
    if conflicts and args.apply and args.retire_foreground:
        clean_main()
        device.profile(a["devices"].get(target, {}).get("desired", {}), args.role, args.network)
        if not read(ASSETS)["windows_policy"]:
            save(a, "Pin verified personal Tailscale owner and tailnet")
        admin("prepare.ps1", "-Device", target, "-Node", net["node_id"], "-OwnerSid", local["sid"],
              "-RetireForeground")
        prepared = True
        local = json.loads(ps("probe.ps1"))
        require(not foreground_conflicts(local), "Foreground Runner or startup task still active")
        ts = json.loads(command("tailscale", "status", "--json"))
        require(identify(a, local, ts) == (target, net), "Identity changed during setup")
        runners = live_runners()
        states = peers(a, ts, target, runners)
    svc = service(local, target)
    require(bool(svc) == (label in runners), "Local service and GitHub registration disagree. Do not replace.")
    require(label not in a["runners"] or svc or a["runners"][label].get("migration_pending"), "Missing existing runner, inspect before recovery")
    require(args.apply or not local["helper"] or local["versionOk"],
            "Installed helper scripts differ from checkout; rerun with --apply")
    ready = bool(known and svc and local["sshd"] and local["agent"] and fingerprint(known["client_key"]) in local["keys"])
    print(json.dumps(dict(report(a, target, [] if ready else ["setup"], None, runners.get(label)),
        machine=local["hostname"],
        setup_required=not ready, runner=runners.get(label, "not registered"),
        foregroundRunners=local.get("foregroundRunners", []), loginTasks=local.get("loginTasks", []),
        helper=local["helper"], versionOk=local["versionOk"], console=local["console"], peers=states,
        directions=list(directions(a, target, states)), tools=local["tools"]), indent=2), flush=True)
    if not (args.apply or args.verify):
        return
    clean_main()
    if args.apply:
        desired = device.profile(a["devices"].get(target, {}).get("desired", {}), args.role, args.network)
        if not read(ASSETS)["windows_policy"]:
            save(a, "Pin verified personal Tailscale owner and tailnet")
        if not ready and not prepared:
            admin("prepare.ps1", "-Device", target, "-Node", net["node_id"], "-OwnerSid", local["sid"])
            local = json.loads(ps("probe.ps1"))
            require(identify(a, local, json.loads(command("tailscale", "status", "--json"))) == (target, net),
                    "Identity changed during setup")
        if local["helper"] and not local["versionOk"] and known:
            admin("install.ps1", "-Upgrade")
            local = json.loads(ps("probe.ps1"))
            require(local["versionOk"], "Check upgraded helper")
            if a["runners"].get(label, {}).get("helper_hashes"):
                a["runners"][label]["helper_hashes"] = {
                    f: hashlib.sha256((WIN / f).read_bytes()).hexdigest()
                    for f in ("owner.ps1", "job.ps1", "approve.ps1", "common.ps1")}
        key_dir = known["key_folder"] if known else "dev-infra-device"
        pub = Path.home()/".ssh"/key_dir/"id_ed25519.pub"
        public = " ".join(pub.read_text(encoding="utf-8").split()[:2])
        command("ssh-add", "-T", str(pub))
        register(a, target, net, local, public, desired)
        if a["runners"][label].pop("migration_pending", False):
            a["runners"][label]["directory"] = service(local, target)["directory"]
        save(a, "Register standalone Windows device "+target)
        if not local["helper"]:
            admin("install.ps1")
            require(json.loads(ps("probe.ps1"))["versionOk"], "Check installed helper")
        for _ in range(18):
            if live_runners().get(label) == "ready":
                break
            time.sleep(5)
        else:
            raise ValueError("Runner not ready, resume when online")
    else:
        require(ready and local["versionOk"] and runners.get(label) == "ready", "Finish or resume setup first")
    if args.locked:
        print("Waiting for owner to lock the active console. No lock, logout or reboot is initiated.", flush=True)
        deadline = time.monotonic()+180
        while json.loads(ps("probe.ps1"))["console"] != "locked":
            require(time.monotonic() < deadline, "Lock verification pending")
            time.sleep(2)
    ts = json.loads(command("tailscale", "status", "--json"))
    require(identify(a, local, ts) == (target, net), "Device identity changed")
    states = peers(a, ts, target, live_runners())
    failed = validate_devices(a, target, states, apply=args.apply, locked=args.locked, force=args.verify)
    if args.apply or args.record:
        save(a, "Record verified onboarding directions for "+target)
    reverse = {name: a["runners"]["infra-"+name].get("onboarding", {}).get("checks", {}).get(target)
               for name in a["windows"] if name != target and "infra-"+name in a["runners"]}
    print(json.dumps(dict(report(a, target, failed, args.apply or args.record),
                          reverse_checks=reverse), indent=2))
    if failed:
        sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
