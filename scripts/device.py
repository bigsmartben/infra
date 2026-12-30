"""Node preferences and direct, Agent-only SSH verification."""
from datetime import date
from pathlib import Path
import re
import tempfile

from infra import fingerprint, require, tail_status

ROLES = ("7×24 开发主力机", "7×24 服务器", "移动开发机")
NETWORKS = ("普通节点", "出口节点", "中继节点", "子网路由节点")


def profile(previous, role=None, networks=None):
    role = role or previous.get("role")
    networks = networks or previous.get("networks") or ["普通节点"]
    require(role in ROLES and isinstance(networks, list) and set(networks) <= set(NETWORKS)
            and ("普通节点" not in networks or len(set(networks)) == 1), "Check device and network roles")
    return {**previous, "role": role, "networks": list(dict.fromkeys(networks))}


def managed(a, name):
    return (a["windows"].get(name, {}).get("trust") == "authorized"
            and a["devices"][name].get("status", "active") == "active"
            and a["devices"][name]["platform"] == "windows"
            and a["services"].get("sshd-"+name, {}).get("device") == name)


def allowed(a, src, dst):
    return (managed(a, src) and managed(a, dst) and src != dst
            and src not in a["windows"][dst].get("blocked_from", {}))


def approved(a, src, dst):
    approvals = a["runners"].get("infra-"+dst, {}).get("onboarding", {}).get("approvals", {})
    return allowed(a, src, dst) and (
        src in approvals or src in a["services"]["sshd-"+dst].get("allow_from", [])
        or any(c["from"] == src and c["to"] == dst and c["route"] == "tailscale"
               and c.get("status", "active") == "active" for c in a["connections"].values()))


SSH_OPS = ["sftp.get", "sftp.list", "sftp.put", "ssh.exec"]


def github_actions(a):
    """External GitHub node and Actions endpoint that every self-hosted Runner connects out to."""
    a["devices"].setdefault("github.com", dict(platform="external", hostname="github.com", targets=[],
                                                role="External service"))
    a["services"].setdefault("actions-github.com", dict(device="github.com", name="GitHub Actions", endpoint=dict(
        protocol="https", transport="tcp", port=443, interface="public", features=["actions"])))
    return "actions-github.com"


def node_links(a, target, runner, platform="windows"):
    """Facts every formal node needs: SSH and agent endpoints, local agent use and the outbound Runner path."""
    sshd = a["services"]["sshd-"+target]
    sshd.setdefault("endpoint", dict(protocol="ssh", transport="tcp", port=sshd.get("port", 22), interface="tailscale",
                                     features=["exec", "sftp"]))
    agent = a["services"]["ssh-agent-"+target]
    agent.setdefault("endpoint", dict(protocol="ssh-agent", features=["sign"],
                                      transport="named-pipe" if platform == "windows" else "unix-socket"))
    a["connections"].setdefault("agent-"+target, {"from": target, "to": target, "service": "ssh-agent-"+target,
                                "route": "local", "operations": ["ssh-agent.sign"]})
    a["connections"].setdefault("outbound-"+runner, {"from": target, "to": "github.com", "service": github_actions(a),
                                "route": "outbound", "operations": ["actions.pull"]})


def verify(o, a, src, dst, ts):
    if dst not in a["windows"] or src not in a["windows"]:
        return direct(o, a, src, dst, ts)
    require(approved(a, src, dst), "Check SSH authorization first")
    net = a["tailscale"][dst]
    peers = [v for v in (ts.get("Peer") or {}).values() if v["ID"] == net["node_id"]]
    host = a["devices"][dst]["hostname"]
    require(len(peers) == 1 and str(peers[0]["UserID"]) == a["windows_policy"]["owner_id"]
            and peers[0]["HostName"].casefold() == host.casefold()
            and tail_status(a, ts)["nodes"][dst] == "online", "Peer unavailable or identity changed")
    identity, peer = a["windows"][src], a["windows"][dst]
    with tempfile.TemporaryDirectory() as tmp:
        pub, known = Path(tmp)/"only.pub", Path(tmp)/"known_hosts"
        pub.write_text(identity["client_key"], encoding="ascii")
        known.write_text(net["address"]+" "+peer["host_key"]+"\n", encoding="ascii")
        o.command("ssh-add", "-T", str(pub))
        result = o.command("ssh", "-n", "-T", "-F", "NUL", "-i", str(pub),
            "-o", "UserKnownHostsFile="+str(known), "-o", "GlobalKnownHostsFile=none",
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "PreferredAuthentications=publickey",
            "-o", "ConnectTimeout=10", peer["user"]+"@"+net["address"], "hostname")
    require(result.casefold() == host.casefold(), "Wrong remote hostname")
    evidence = dict(transport="ssh", verified_on=str(date.today()), hostname=result,
                    client_fingerprint=fingerprint(identity["client_key"]), host_fingerprint=fingerprint(peer["host_key"]))
    o.remember(a, src, dst, evidence)
    return evidence


def client_key(a, name):
    """Public device key of a formal node, from its Windows profile or its Linux SSH record."""
    if name in a["windows"]:
        return a["windows"][name]["client_key"]
    return a["devices"][name].get("ssh", {}).get("client_key")


def login(a, name):
    if name in a["windows"]:
        return a["windows"][name]["user"]
    return a["devices"][name].get("ssh", {}).get("user")


def identity_file(a, name):
    if name in a["windows"]:
        return "~/.ssh/" + a["windows"][name]["key_folder"] + "/id_ed25519"
    return "~/.ssh/infra-device/id_ed25519"


def grant(a, src, dst):
    """Record one approved direction after the receiving node authorized the key. Never implies the reverse."""
    for name in (src, dst):
        require(a["devices"][name].get("status", "active") == "active" and name in a["tailscale"]
                and client_key(a, name), "Both ends must be active formal nodes: " + name)
    sshd = a["services"]["sshd-" + dst]
    if src not in sshd.setdefault("allow_from", []):
        sshd["allow_from"].append(src)
    alias = src + "--" + dst
    found = [k for k, c in a["connections"].items() if c["from"] == src and c["to"] == dst and c["route"] == "tailscale"
             and c["service"] == "sshd-" + dst]
    require(len(found) < 2, "Ambiguous SSH direction")
    if found:
        return found[0]
    a["connections"][alias] = {"from": src, "to": dst, "service": "sshd-" + dst, "route": "tailscale",
        "operations": SSH_OPS, "user": login(a, dst), "identity": identity_file(a, src),
        "client_fingerprint": fingerprint(client_key(a, src)), "host_key_type": "ssh-ed25519",
        "host_fingerprint": a["tailscale"][dst]["host_fingerprint"], "expected_hostname": a["devices"][dst]["hostname"],
        "check": "hostname"}
    return alias


def direct(o, a, src, dst, ts):
    """Platform-neutral direct SSH check over a registered direction: pinned host key, device key, hostname only."""
    import adapters
    import os
    links = [k for k, c in a["connections"].items() if c["from"] == src and c["to"] == dst and c["route"] == "tailscale"
             and c.get("status", "active") == "active" and "ssh.exec" in c["operations"]]
    require(len(links) == 1, "Register the approved direction first")
    link = a["connections"][links[0]]
    net = a["tailscale"][dst]
    host = a["devices"][dst]["hostname"]
    peers = [v for v in (ts.get("Peer") or {}).values() if v["ID"] == net["node_id"]]
    require(len(peers) == 1 and str(peers[0]["UserID"]) == a["windows_policy"]["owner_id"] and peers[0].get("Online")
            and net["address"] in peers[0]["TailscaleIPs"], "Peer unavailable or identity changed")
    port = a["services"][link["service"]]["endpoint"]["port"]
    scan = adapters.keyscan(net["address"], port)
    keys = [" ".join(l.split()[1:3]) for l in scan.splitlines() if l and not l.startswith("#")]
    keys = [k for k in keys if re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", k)
            and adapters.fingerprint(k) == link["host_fingerprint"]]
    require(len(keys) == 1, "Host identity changed")
    identity = os.path.expanduser(link["identity"]) + ".pub"
    require(Path(identity).is_file() and fingerprint(" ".join(Path(identity).read_text().split()[:2]))
            == link["client_fingerprint"], "Registered device key missing on this machine")
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp) / "known_hosts"
        name = net["address"] if port == 22 else f"[{net['address']}]:{port}"
        known.write_text(name + " " + keys[0] + "\n", encoding="ascii")
        o.command("ssh-add", "-T", identity)
        result = o.command("ssh", "-n", "-T", *adapters.ssh_options(known, identity), "-p", str(port),
                           link["user"] + "@" + net["address"], "hostname")
    require(result.casefold() == host.casefold(), "Wrong remote hostname")
    evidence = dict(transport="ssh", verified_on=str(date.today()), hostname=result,
                    client_fingerprint=link["client_fingerprint"], host_fingerprint=link["host_fingerprint"])
    a["devices"][src].setdefault("verified", {}).setdefault("ssh", {})[dst] = evidence
    link["verified_on"] = evidence["verified_on"]
    return evidence
