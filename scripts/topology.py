"""Topology Builder: derive topology/physical.json from the complete CMDB facts. Never edit the output by hand."""
import argparse
import json
from pathlib import Path
import re
import sys

import adapters
import cmdb

SCHEMA = 1
GENERATOR = "infra-topology/1"
PATH = "topology/physical.json"
ensure = cmdb.ensure
SSH_FIELDS = ("user", "client_fingerprint", "host_fingerprint")
OPTIONAL = ("user", "client_fingerprint", "host_fingerprint", "credential", "paths", "verified_on", "address",
            "identity")


def active(a, device):
    return device in a["devices"] and a["devices"][device].get("status", "active") == "active"


def trusted(a, device):
    profile = a["windows"].get(device)
    return profile is None or profile.get("trust") == "authorized"


def check_fields(row, spec, name):
    """Keep the dependency-free reader's closed field sets in sync with the contract."""
    fields = spec["properties"]
    ensure(isinstance(row, dict) and set(spec["required"]) <= row.keys() <= fields.keys(),
           "Missing or unexpected field: " + name)
    for key, value in row.items():
        kind = fields[key].get("type")
        if kind == "string" or kind == ["string", "null"] and value is not None:
            ensure(isinstance(value, str), "Invalid text field: " + name)
        if key.endswith("_fingerprint"):
            ensure(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value), "Invalid " + key + ": " + name)
        if key == "verified_on":
            cmdb.check_date(value)


def check_endpoint(name, endpoint):
    check_fields(endpoint, cmdb.schema()["$defs"]["endpoint"], name)
    ensure(isinstance(endpoint, dict) and endpoint.get("transport") in adapters.TRANSPORTS,
           "Invalid endpoint transport: " + name)
    ensure(isinstance(endpoint["features"], list) and all(isinstance(f, str) for f in endpoint["features"]),
           "Invalid endpoint features: " + name)
    adapters.operations(endpoint.get("protocol"), endpoint.get("features"))
    ensure(len(set(endpoint["features"])) == len(endpoint["features"]), "Duplicate feature: " + name)
    if endpoint["transport"] == "tcp":
        ensure(type(endpoint.get("port")) is int and 0 < endpoint["port"] <= 65535
               and endpoint.get("interface") in adapters.INTERFACES, "TCP endpoint needs port and interface: " + name)
    else:
        ensure("port" not in endpoint and "interface" not in endpoint,
               "Local, pipe and USB endpoints have no network port: " + name)


def check_facts(a, vault=None):
    """Structure, references, identity and authorization rules for the topology-relevant facts."""
    devices, services = a["devices"], a["services"]
    for name, device in devices.items():
        ensure(device.get("platform") and device.get("status", "active") in ("active", "retired"),
               "Invalid device lifecycle: " + name)
        if device["platform"] == "external":
            ensure(name not in a["tailscale"] and name not in a["windows"] and not device.get("targets")
                   and device.get("hostname"), "External node cannot join the tailnet: " + name)
    for name, service in services.items():
        ensure(service.get("device") in devices, "Unknown device for service: " + name)
        if "endpoint" in service:
            check_endpoint(name, service["endpoint"])
    seen = {}
    for name, link in sorted(a["connections"].items()):
        check_fields(link, cmdb.schema()["$defs"]["connection"], name)
        ensure(all(cmdb.valid_id(link[k]) for k in ("from", "to", "service")), "Invalid reference: " + name)
        ops = link["operations"]
        ensure(isinstance(ops, list) and ops and all(isinstance(op, str) for op in ops)
               and len(set(ops)) == len(ops), "Invalid operations: " + name)
        ensure("user" not in link or link["user"], "Empty user: " + name)
        if "host_key_type" in link:
            ensure(link["host_key_type"] == "ssh-ed25519" or
                   (link["host_key_type"] == "ssh-rsa" and link["route"] == "git"
                    and link.get("check") == "git-auth" and set(ops) <= {"git.fetch", "git.push"}),
                   "Unsupported host key type: " + name)
        if link.get("status", "active") != "active":
            continue
        key = json.dumps([link.get(k) for k in ("from", "service", "route", "user", "client_fingerprint",
                                                  "credential", "paths")] + [sorted(link.get("operations", []))])
        ensure(key not in seen, f"Duplicate grant: {seen.get(key)} and {name}")
        seen[key] = name
    for name, link in a["connections"].items():
        service = services.get(link.get("service"), {})
        endpoint = service.get("endpoint")
        ensure(link.get("from") in devices and endpoint and link.get("to") == service["device"],
               "Connection must point from a node to a registered endpoint: " + name)
        route, transport = link.get("route"), endpoint["transport"]
        ensure(route in adapters.ROUTES and link.get("status", "active") in ("active", "revoked"),
               "Invalid route or status: " + name)
        target = devices[link["to"]]
        if route == "local":
            ensure(link["from"] == link["to"] and transport in adapters.LOCAL, "Local route must stay on one node: " + name)
        elif route == "usb":
            ensure(transport == "usb" and target.get("via") == link["from"], "USB route needs the registered host: " + name)
        else:
            ensure(transport == "tcp" and link["from"] != link["to"], "Network route needs a TCP endpoint: " + name)
            if route in ("outbound", "git"):
                ensure(target["platform"] == "external", "Outbound routes target external nodes: " + name)
            if route == "tailscale":
                ensure(endpoint["interface"] == "tailscale" and link["from"] in a["tailscale"]
                       and link["to"] in a["tailscale"], "Tailscale route needs both tailnet records: " + name)
            if route == "public":
                ensure(endpoint["interface"] == "public", "Public route needs a public endpoint: " + name)
        ops = link.get("operations")
        ensure(adapters.effective(endpoint, ops) == sorted(ops),
               "Grant exceeds adapter or enabled endpoint features: " + name)
        if endpoint["protocol"] == "ssh" and transport == "tcp":
            for key in SSH_FIELDS:
                ensure(link.get(key), f"Missing {key}: {name}")
            pinned = a["tailscale"].get(link["to"], {}).get("host_fingerprint")
            ensure(not pinned or route != "tailscale" or pinned == link["host_fingerprint"],
                   "SSH host key mismatch: " + name)
        if "paths" in link:
            ensure(isinstance(link["paths"], list) and link["paths"]
                   and all(op.startswith("sftp.") for op in ops), "Path scopes apply to SFTP grants only: " + name)
            for scope in link["paths"]:
                adapters.allowed_path(scope, [])
        if link.get("credential") is not None and vault is not None:
            ensure(link["credential"] in vault["entries"], "Unknown credential reference: " + name)
        allow = service.get("allow_from")
        if allow is not None and route == "tailscale" and link.get("status", "active") == "active":
            ensure(link["from"] in allow, "Recorded route exceeds server scope: " + name)


def build(a):
    """Pure function of the facts. Same facts and generator produce the same bytes."""
    nodes, endpoints, connections = {}, {}, {}
    for name, device in a["devices"].items():
        if not active(a, name):
            continue
        external = device["platform"] == "external"
        node = dict(kind="external" if external else "device", lifecycle="external" if external else "active",
                    platform=device["platform"])
        for key in ("hostname", "via"):
            if device.get(key):
                node[key] = device[key]
        net = a["tailscale"].get(name)
        if net:
            node["interfaces"] = [dict(name="tailscale", **{k: net[k] for k in ("node_id", "address", "fqdn")
                                                            if net.get(k)})]
        nodes[name] = node
    for name, service in a["services"].items():
        endpoint = service.get("endpoint")
        if not endpoint or service["device"] not in nodes:
            continue
        row = dict(node=service["device"], service=name, protocol=endpoint["protocol"],
                   transport=endpoint["transport"], features=sorted(endpoint["features"]))
        for key in ("port", "interface", "auth"):
            if key in endpoint:
                row[key] = endpoint[key]
        pinned = a["tailscale"].get(service["device"], {}).get("host_fingerprint")
        if endpoint["protocol"] == "ssh" and pinned:
            row["host_fingerprint"] = pinned
        endpoints[name] = row
    for name, link in a["connections"].items():
        target = link["service"]
        if (link.get("status", "active") != "active" or link["from"] not in nodes or target not in endpoints
                or not trusted(a, link["from"]) or not trusted(a, link["to"])):
            continue
        ops = adapters.effective(endpoints[target], link["operations"])
        if not ops:
            continue
        row = dict(to=target, route=link["route"], operations=ops, **{"from": link["from"]})
        for key in OPTIONAL:
            if link.get(key) is not None:
                row[key] = sorted(link[key]) if key == "paths" else link[key]
        connections[name] = row
    return dict(schema=SCHEMA, generator=GENERATOR, inputs=dict(contract=cmdb.VERSION, sha256=cmdb.checksum(a)),
                nodes=nodes, endpoints=endpoints, connections=connections)


def encode(document):
    return (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def validate(document):
    """Validate only the graph. Reuse fact semantics without querying inventory or rebuilding it."""
    spec = cmdb.schema()["$defs"]["topology"]
    check_fields(document, spec, "topology")
    ensure(type(document["schema"]) is int and document["schema"] == SCHEMA and document["generator"] == GENERATOR,
           "Unsupported topology document")
    fields = spec["properties"]
    check_fields(document["inputs"], fields["inputs"], "inputs")
    ensure(type(document["inputs"]["contract"]) is int and document["inputs"]["contract"] == cmdb.VERSION
           and re.fullmatch("[0-9a-f]{64}", document["inputs"]["sha256"]), "Invalid topology inputs")
    for group in ("nodes", "endpoints", "connections"):
        rows = document[group]
        ensure(isinstance(rows, dict) and all(cmdb.valid_id(k) for k in rows), "Invalid " + group)
        for name, row in rows.items():
            check_fields(row, fields[group]["additionalProperties"], name)
    nodes = document["nodes"]
    networks, services, grants = {}, {}, {}
    interface_spec = fields["nodes"]["additionalProperties"]["properties"]["interfaces"]["items"]
    for name, node in nodes.items():
        external = node["platform"] == "external"
        ensure(node["kind"] == ("external" if external else "device")
               and node["lifecycle"] == ("external" if external else "active"), "Invalid lifecycle: " + name)
        if "via" in node:
            ensure(node["via"] in nodes and node["via"] != name, "Invalid host: " + name)
        if "interfaces" in node:
            entries = node["interfaces"]
            ensure(isinstance(entries, list) and len(entries) == 1 and not external, "Invalid interface: " + name)
            check_fields(entries[0], interface_spec, name)
            ensure(entries[0]["name"] == "tailscale", "Unknown interface: " + name)
            networks[name] = dict(entries[0])
    for name, endpoint in document["endpoints"].items():
        node = endpoint["node"]
        ensure(node in nodes and endpoint["service"] == name, "Dangling or mismatched endpoint: " + name)
        if "host_fingerprint" in endpoint:
            pin = endpoint["host_fingerprint"]
            ensure(endpoint["protocol"] == "ssh" and node in networks
                   and networks[node].setdefault("host_fingerprint", pin) == pin, "Inconsistent SSH pin: " + name)
        features = {k: v for k, v in endpoint.items() if k not in ("node", "service", "host_fingerprint")}
        services[name] = dict(device=node, endpoint=features)
    for name, link in document["connections"].items():
        service = link["to"]
        ensure(service in services, "Dangling connection: " + name)
        grants[name] = dict(link, service=service, to=services[service]["device"])
    check_facts(dict(devices=nodes, tailscale=networks, windows={}, services=services, connections=grants))
    cmdb.safe(document)
    return document


def generate(root):
    root = Path(root).resolve()
    a = cmdb.load(root)
    return encode(build(a))


def write(root):
    path = Path(root).resolve() / PATH
    data = generate(root)
    if path.exists() and path.read_bytes() == data:
        return False
    cmdb.atomic(path, data)
    return True


def verify(root):
    """Rebuild from the committed facts and compare byte for byte."""
    root = Path(root).resolve()
    path = root / PATH
    ensure(path.is_file() and path.resolve() == path, "Missing or redirected " + PATH)
    expected, actual = generate(root), path.read_bytes()
    if expected != actual:
        old = json.loads(actual)
        new = json.loads(expected)
        changed = sorted(k for k in new if old.get(k) != new.get(k))
        raise ValueError("Topology drift: rebuild differs in " + ", ".join(changed or ["encoding"]))
    validate(json.loads(actual))
    return True


def load(path):
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def mermaid(document):
    """Read-only view rendered from the same JSON. Never edit or commit it as a source."""
    def key(text):
        return re.sub(r"[^A-Za-z0-9_]", "_", text)
    lines = ["%% Generated read-only view of topology/physical.json " + document["inputs"]["sha256"][:12],
             "flowchart LR"]
    for name, node in sorted(document["nodes"].items()):
        lines.append(f'    subgraph {key("n_" + name)}["{name} ({node["platform"]})"]')
        for ep_name, ep in sorted(document["endpoints"].items()):
            if ep["node"] == name:
                where = f':{ep["port"]}' if "port" in ep else f' {ep["transport"]}'
                lines.append(f'        {key("e_" + ep_name)}["{ep["protocol"]}{where}"]')
        lines.append(f'        {key("s_" + name)}(("{name}"))')
        lines.append("    end")
    for name, link in sorted(document["connections"].items()):
        ops = ",".join(op.split(".", 1)[1] for op in link["operations"])
        arrow = "-.->" if link["route"] == "outbound" else "-->"
        lines.append(f'    {key("s_" + link["from"])} {arrow}|"{link["route"]}: {ops}"| {key("e_" + link["to"])}')
    return "\n".join(lines) + "\n"


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("build", "verify", "render"))
    cli.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = cli.parse_args(argv)
    root = args.root.resolve()
    if args.action == "build":
        print("updated" if write(root) else "unchanged", PATH)
    elif args.action == "verify":
        verify(root)
        print("Topology matches facts", json.loads((root / PATH).read_text())["inputs"]["sha256"])
    else:
        sys.stdout.write(mermaid(load(root / PATH)))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
