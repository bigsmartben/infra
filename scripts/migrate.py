"""One-time in-place migration of a CMDB v2 instance to the v3 fact contract. Used only by bootstrap upgrade."""
import copy
import json
from pathlib import Path
import shutil

import cmdb

V2_GROUPS = ("devices", "tailscale", "windows", "services", "runners", "ssh_connections")
SSH_OPS = ["sftp.get", "sftp.list", "sftp.put", "ssh.exec"]
GIT_OPS = ["git.fetch", "git.push"]
DROP = ("port", "to_service")
ensure = cmdb.ensure


def read_v2(root):
    index = json.loads((root / cmdb.INDEX).read_text(encoding="utf-8"))
    ensure(index.get("schema") == 2, "Expected a CMDB v2 instance")
    a = {k: index[k] for k in cmdb.SHARED}
    for group in V2_GROUPS:
        rows = a[group] = {}
        for path in sorted((root / "inventory" / group).glob("*.json")):
            row = json.loads(path.read_text(encoding="utf-8"))
            ensure(row["schema"] == 2 and row["id"] == path.stem, "Invalid v2 record: " + path.name)
            rows[row["id"]] = row["data"]
    return a


def interface(service, routes):
    text = str(service.get("interface", "")).casefold()
    if "tailscale" in text or "tailscale" in routes:
        return "tailscale"
    return "public" if "public" in routes else "tailscale"


def endpoint_for(name, service, device, routes):
    label = str(service.get("name", "")).casefold()
    if label == "sshd" or (name.startswith("ssh-") and label.startswith("ssh.")):
        return dict(protocol="ssh", transport="tcp", port=service.get("port", 22),
                    interface=interface(service, routes), features=["exec", "sftp"])
    if label == "ssh-agent":
        return dict(protocol="ssh-agent", transport="named-pipe" if device["platform"] == "windows" else "unix-socket",
                    features=["sign"])
    if label == "postgresql":
        return dict(protocol="postgresql", transport="tcp", port=service["port"], interface="tailscale",
                    features=["sql"])
    if label == "elasticsearch":
        return dict(protocol="https", transport="tcp", port=service["port"], interface="tailscale", features=["api"])
    return None


def migrate(old):
    a = {k: copy.deepcopy(old[k]) for k in cmdb.SHARED + ("devices", "tailscale", "windows", "runners")}
    services = a["services"] = copy.deepcopy(old["services"])
    links = a["connections"] = {}
    report = dict(renamed={}, added=[], moved=[])
    routes = {}
    for link in old["ssh_connections"].values():
        if link["to"]:
            routes.setdefault(link["to"], set()).add(link["route"])
    for name, service in services.items():
        endpoint = endpoint_for(name, service, a["devices"][service["device"]], routes.get(service["device"], set()))
        if endpoint:
            service["endpoint"] = endpoint
    def external(host):
        if host not in a["devices"]:
            a["devices"][host] = dict(platform="external", hostname=host, targets=[], role="External service")
            report["added"].append("devices/" + host)
    def add_service(name, record):
        ensure(name not in services, "Service ID collision: " + name)
        services[name] = record
        report["added"].append("services/" + name)
    def add_link(name, record):
        ensure(name not in links, "Connection ID collision: " + name)
        links[name] = record
        report["added"].append("connections/" + name)
    if old["runners"] or any(l["route"] == "git" and l.get("check") == "git-auth" for l in old["ssh_connections"].values()):
        external("github.com")
        add_service("actions-github.com", dict(device="github.com", name="GitHub Actions", endpoint=dict(
            protocol="https", transport="tcp", port=443, interface="public", features=["actions"])))
    for alias, link in old["ssh_connections"].items():
        row = {k: v for k, v in link.items() if k not in DROP}
        if link["route"] == "git":
            external(alias)
            service = "git-" + alias
            if service not in services:
                add_service(service, dict(device=alias, name="git", endpoint=dict(
                    protocol="ssh", transport="tcp", port=link.get("port", 22), interface="public", features=["git"])))
            row.update(to=alias, service=service, operations=GIT_OPS)
        else:
            found = [k for k, s in services.items() if s["device"] == link["to"]
                     and s.get("endpoint", {}).get("protocol") == "ssh"]
            ensure(len(found) == 1, "Expected one SSH endpoint on " + link["to"])
            port = services[found[0]]["endpoint"]["port"]
            ensure(link.get("port", 22) == port, "Connection port differs from endpoint: " + alias)
            row.update(service=found[0], operations=SSH_OPS)
        links[alias] = row
        report["renamed"]["ssh_connections/" + alias] = "connections/" + alias
    for name, service in list(services.items()):
        grants = service.pop("agent_credentials", None)
        if grants:
            ops = {"postgresql": ["postgresql.query"], "https": ["https.request"]}[service["endpoint"]["protocol"]]
            for source, credential in sorted(grants.items()):
                add_link(source + "--" + name, {"from": source, "to": service["device"], "service": name,
                         "route": "tailscale", "operations": ops, "credential": credential,
                         **({"verified_on": service["verified_on"]} if service.get("verified_on") else {})})
            report["moved"].append(f"services/{name}.agent_credentials -> connections")
        if service.get("endpoint", {}).get("protocol") == "ssh-agent":
            add_link("agent-" + service["device"], {"from": service["device"], "to": service["device"],
                     "service": name, "route": "local", "operations": ["ssh-agent.sign"]})
    for name, device in a["devices"].items():
        host = device.get("via")
        if host and device["platform"] == "android":
            add_service("adb-" + name, dict(device=name, name="adb", endpoint=dict(
                protocol="adb", transport="usb", features=["install", "shell"])))
            add_link("usb-" + name, {"from": host, "to": name, "service": "adb-" + name, "route": "usb",
                     "operations": ["adb.install", "adb.shell"]})
    for runner, record in a["runners"].items():
        add_link("outbound-" + runner, {"from": record["device"], "to": "github.com", "service": "actions-github.com",
                 "route": "outbound", "operations": ["actions.pull"]})
    return a, report


def upgrade(root):
    """Rewrite inventory to v3 and remove the v2 projection and group. Returns a coverage report."""
    root = Path(root).resolve()
    index = json.loads((root / cmdb.INDEX).read_text(encoding="utf-8"))
    if index.get("schema") == cmdb.VERSION:
        return None
    old = read_v2(root)
    a, report = migrate(old)
    legacy = root / "inventory" / "ssh_connections"
    if legacy.exists():
        shutil.rmtree(legacy)
    cmdb.write(root, a)
    loaded = cmdb.load(root)
    ensure(loaded == a, "Lossy migration")
    for group in V2_GROUPS:
        for name in old[group]:
            target = "connections" if group == "ssh_connections" else group
            ensure(name in loaded[target], f"Unmapped record {group}/{name}")
    report["coverage"] = {g: len(old[g]) for g in V2_GROUPS}
    return report


def route_review(root):
    """Report manual reviews even when the facts are already v3. Never infer authority."""
    routes = json.loads((Path(root)/"inventory.json").read_text(encoding="utf-8"))
    return sorted(k for k, p in routes["projects"].items() if p.get("schema") != 1)
