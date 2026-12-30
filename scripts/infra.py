"""Inspect bound infrastructure or validate a local candidate explicitly."""

import argparse
import zipfile
import cmdb
import runtime
import topology
import base64
import hashlib
import json
import ipaddress
from pathlib import Path
import re
import ssl
import sys
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    if path == cmdb.INDEX:
        return cmdb.load(ROOT)
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fingerprint(key):
    require(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", key), "Expected a single Ed25519 public key")
    blob = base64.b64decode(key.split()[1], validate=True)
    require(blob[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0 ", "Invalid Ed25519 key")
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def check(routes, assets, vault):
    devices = assets["devices"]
    targets = routes["devices"]
    assigned = list(assets["hosted_targets"])
    for name, device in devices.items():
        assigned.extend(device["targets"])
        if "desired" in device:
            from device import profile as preferences
            desired = device["desired"]
            require(isinstance(desired, dict) and preferences(desired) == desired,
                    f"Invalid preferences: {name}")
        verified = device.get("verified", {})
        require(isinstance(verified, dict), f"Invalid verification record: {name}")
        for field in ("network_on", "signature_on"):
            if field in verified:
                cmdb.check_date(verified[field])
        if "adb_serial" in device:
            require(device["platform"].lower() == "android" and "via" in device
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", device["adb_serial"])
                    and sum(d.get("adb_serial") == device["adb_serial"] for d in devices.values()) == 1,
                    "Invalid or duplicate USB serial")
        if "via" in device:
            host = device["via"]
            require(host in devices and host != name, f"Unknown host for {name}")
            runners = {targets[t]["runner"] for t in devices[host]["targets"]}
            for target in device["targets"]:
                require(targets[target]["runner"] in runners, f"Wrong host for {target}")
    require(sorted(assigned) == sorted(targets), "Every Deploy target needs exactly one assignment")
    seen = set()
    for name, network in assets["tailscale"].items():
        require(name in devices, f"Unknown Tailscale device: {name}")
        for field in ("node_id", "node", "fqdn", "address", "ipv6"):
            value = network.get(field)
            if not value:
                continue
            if field in ("address", "ipv6"):
                value = str(ipaddress.ip_address(value))
            item = (field, value.lower())
            require(item not in seen, f"Duplicate {field} on {name}")
            seen.add(item)
        credential = network.get("credential")
        require(credential is None or credential in vault["entries"], f"Unknown credential for {name}")
    recovery_keys = set()
    for name, device_record in devices.items():
        public = device_record.get("recovery_public")
        if public is not None:
            require(device_record["platform"] == "macOS" and re.fullmatch("age1[a-z0-9]{58}",public)
                    and public not in recovery_keys and public not in vault["recipients"].values(),
                    "Invalid or shared recovery public key")
            recovery_keys.add(public)
    for name, service in assets["services"].items():
        require(service["device"] in devices, f"Unknown device for {name}")
        for source in service.get("allow_from", []):
            require(source in assets["tailscale"] and source != service["device"],
                    f"Unknown access source: {source}")
    for name, runner in assets.get("runners", {}).items():
        device = devices[runner["device"]]
        progress = runner.get("onboarding", {})
        for bucket in ("checks", "locked", "approvals"):
            for peer, evidence in progress.get(bucket, {}).items():
                require(peer in devices and peer != runner["device"], "Invalid evidence direction")
                if evidence.get("schema") is not None:
                    cmdb.verification(evidence, runner["device"], peer, "review" if bucket == "approvals" else "check")
                    require(bucket != "locked" or evidence["owner_session_locked"], "Missing console evidence")
        for bucket in ("runner_check","self_check","self_locked"):
            evidence = progress.get(bucket, {})
            if evidence.get("schema") is not None:
                cmdb.verification(evidence, runner["device"], None, "inspect" if bucket == "runner_check" else "self")
                require(bucket != "self_locked" or evidence["owner_session_locked"], "Missing console evidence")
        if device["targets"]:
            require(any(targets[t]["runner"] == name for t in device["targets"]), f"Wrong runner: {name}")
        else:
            require(name == "infra-" + runner["device"], f"Unknown standalone runner: {name}")
    seen_keys = set()
    policy = assets.get("windows_policy", {})
    if assets.get("windows"):
        require(re.fullmatch(r"[0-9]+", policy.get("owner_id", "")) and policy.get("dns_suffix"),
                "Missing personal tailnet identity")
    for name, profile in assets.get("windows", {}).items():
        net = assets["tailscale"][name]
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name) and
                devices[name]["platform"] == "windows" and devices[name].get("hostname") and
                profile.get("trust") in ("authorized", "revoked", "denied", "pending") and
                profile.get("client_fingerprint") == fingerprint(profile["client_key"]),
                f"Invalid Windows device or client fingerprint: {name}")
        if profile["trust"] == "authorized" and devices[name].get("status", "active") == "active":
            sshd = assets["services"].get("sshd-"+name, {})
            require(assets["runners"].get("infra-"+name, {}).get("device") == name and
                    sshd.get("device") == name and sshd.get("name") == "sshd",
                    f"Missing Runner or SSH Server: {name}")
        blocked = profile.get("blocked_from", {})
        require(isinstance(blocked, dict) and all(src in assets["windows"] and src != name
                and reason in ("denied", "revoked", "review_required") for src, reason in blocked.items()),
                f"Invalid blocked direction: {name}")
        require(net.get("node_id") and net["fqdn"] == net["node"]+"."+policy["dns_suffix"]
                and ipaddress.ip_address(net["address"]) in ipaddress.ip_network("100.64.0.0/10")
                and fingerprint(profile["host_key"]) == net["host_fingerprint"], f"Invalid host: {name}")
        require(re.fullmatch(r"dev-infra-[a-z0-9-]+", profile["key_folder"]) and
                re.fullmatch(r"[\w.-]{1,32}", profile["user"]) and
                profile["auth_file"] in ("dev_infra_authorized_keys", "administrators_authorized_keys"),
                f"Invalid SSH profile: {name}")
        for key in ("host_key", "client_key"):
            fp = fingerprint(profile[key])
            require(fp not in seen_keys, f"Duplicate Windows key: {name}")
            seen_keys.add(fp)
    topology.check_facts(assets, vault)
    for alias, link in assets["connections"].items():
        endpoint = assets["services"][link["service"]]["endpoint"]
        if endpoint["protocol"] != "ssh":
            continue
        if link["route"] == "git":
            require(link.get("check") == "git-auth", f"Unexpected endpoint: {alias}")
            continue
        target = link["to"]
        require(link.get("check") != "hostname" or link.get("expected_hostname", "").casefold()
                == devices[target].get("hostname", "").casefold(), f"SSH machine mismatch: {alias}")
        net = assets["tailscale"].get(target, {})
        if net.get("host_fingerprint"):
            require(net["host_fingerprint"] == link["host_fingerprint"], f"SSH host key mismatch: {alias}")
        profiles = assets.get("windows", {})
        if target in profiles and link["from"] in profiles:
            require(link["client_fingerprint"] == fingerprint(profiles[link["from"]]["client_key"])
                    and link["user"].casefold() == profiles[target]["user"].casefold(),
                    f"SSH owner mismatch: {alias}")
    cmdb.projects(routes, devices)
    cmdb.credentials(devices, routes["projects"], vault)
    check_vault(vault)


def check_public(path):
    data = path.read_bytes()
    require(data and b"PRIVATE KEY" not in data and b"AGE-SECRET-KEY" not in data,
            "Unexpected secret in public directory")
    if path.suffix == ".pub":
        lines = data.splitlines()
        require(len(lines) == 1, "Expected one SSH public key")
        parts = lines[0].split()
        require(len(parts) >= 2 and parts[0].startswith((b"ssh-", b"ecdsa-", b"sk-")),
                "Expected an OpenSSH public key")
        blob = base64.b64decode(parts[1], validate=True)
        prefix = len(parts[0]).to_bytes(4, "big") + parts[0]
        require(blob.startswith(prefix) and len(blob) > len(prefix), "Invalid SSH public key header")
    else:
        # Ask the platform TLS library to parse the certificate, without trusting it.
        if data.startswith(b"-----BEGIN CERTIFICATE-----"):
            require(data.count(b"-----BEGIN") == 1 and data.rstrip().endswith(b"-----END CERTIFICATE-----"),
                    "Expected a single public certificate")
            data = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=data)


def check_vault(vault):
    expected = set()
    base = ROOT / "vault"
    for name, key in vault["recipients"].items():
        require(re.fullmatch(r"age1[a-z0-9]+", key), f"Invalid recipient: {name}")
    for name, entry in vault["entries"].items():
        require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}", name), "Invalid vault ID")
        require(entry["kind"] and entry["purpose"], f"Missing purpose or kind: {name}")
        recipients = entry["recipients"]
        require(isinstance(recipients, list) and set(recipients) <= vault["recipients"].keys(),
                f"Unknown recipient: {name}")
        require(entry["encrypted"] is bool(recipients), f"Check recipients: {name}")
        if entry["encrypted"]:
            path = base / "encrypted" / (name + ".age")
            require(path.resolve() == path and path.is_file(), f"Missing or redirected ciphertext: {name}")
            with path.open("rb") as stream:
                require(stream.read(22) == b"age-encryption.org/v1\n", f"Bad age header: {name}")
            if entry.get("schema") == 1:
                require(hashlib.sha256(path.read_bytes()).hexdigest() == entry["cipher_sha256"], "Corrupt ciphertext")
            expected.add(path)
        filename = entry["public"]
        require(filename or entry["encrypted"], f"No material registered for {name}")
        if filename:
            require(re.fullmatch(r"[A-Za-z0-9_-]+\.(pub|cer|crt|der)", filename),
                    f"Invalid public filename: {name}")
            path = base / "public" / filename
            require(path.resolve() == path and path.is_file(), f"Missing or redirected public file: {name}")
            check_public(path)
            if entry.get("kind") == "apple-signing":
                require(hashlib.sha256(path.read_bytes()).hexdigest() == entry["fingerprint"], "Certificate mismatch")
            expected.add(path)
    actual = {p for folder in ("public", "encrypted") for p in (base / folder).glob("*")}
    require(actual == expected, "Unregistered files in vault/public or vault/encrypted")


def lookup(query, routes, assets):
    query = query.casefold()
    hits = []
    for name, project in routes["projects"].items():
        if query in (name.casefold(), project["repository"].casefold()):
            hits.append({"project": name, **project})
    for name, device in assets["devices"].items():
        targets = {t: routes["devices"][t] for t in device["targets"]}
        network = assets["tailscale"].get(name, {})
        aliases = [name, device.get("hostname"), *targets,
                   *(network.get(k) for k in ("node", "fqdn", "address", "ipv6"))]
        aliases.extend(a for a, c in assets["connections"].items() if c["to"] == name)
        aliases.extend(r for r, entry in assets.get("runners", {}).items() if entry["device"] == name)
        for target in targets.values():
            aliases.extend([target.get("model"), target.get("distro")])
            if target["platform"] == "windows":
                aliases.append(target.get("machine"))
        if query in {v.casefold() for v in aliases if v}:
            hits.append({"device": name, **device, "targets": targets, "tailscale": network,
                         "connections": {a: c for a, c in assets["connections"].items()
                                         if c["to"] == name or c["from"] == name}})
    for name in assets["hosted_targets"]:
        if query == name.casefold():
            hits.append({"hosted": name, **routes["devices"][name]})
    require(len(hits) == 1, "Unknown or ambiguous name. Check the inventory before acting")
    return hits[0]


def tail_status(assets, state):
    require(state.get("BackendState") == "Running", "Tailscale is not running")
    nodes = {peer["ID"]: peer for peer in [state["Self"], *(state.get("Peer") or {}).values()]}
    result = {}
    for name, record in assets["tailscale"].items():
        peer = nodes.pop(record.get("node_id"), None)
        if not peer:
            result[name] = "not visible or identity changed"
        elif peer.get("Expired"):
            result[name] = "node key expired"
        elif (record.get("address") not in peer.get("TailscaleIPs", [])
              or record.get("fqdn") != peer.get("DNSName", "").rstrip(".")):
            result[name] = "mapping changed"
        else:
            result[name] = {True: "online", False: "offline"}.get(peer.get("Online"), "unknown")
    return {"nodes": result, "unregistered_count": len(nodes)}


def access(assets, origin):
    require(origin in assets["devices"], "Expected a device ID")
    links = assets["connections"]
    paths = {}
    for peer in assets["devices"]:
        if peer != origin:
            paths[peer] = {
                "outbound": [alias for alias, c in links.items() if (c["from"], c["to"]) == (origin, peer)],
                "inbound": [alias for alias, c in links.items() if (c["from"], c["to"]) == (peer, origin)],
            }
    return {"device": origin, "recorded_paths": paths,
            "git_hosts": [c["to"] for c in links.values() if c["from"] == origin and c["route"] == "git"]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    where = argparse.ArgumentParser(add_help=False)
    where.add_argument("--offline", action="store_true", help="Read the last validated snapshot, read-only")
    commands.add_parser("list", parents=[where])
    check_cli = commands.add_parser("check")
    check_cli.add_argument("--schema", action="store_true", help="Also validate actual files with jsonschema")
    status = commands.add_parser("status")
    status.add_argument("target", nargs="?", help="Project mode only (with --component): target device ID")
    status.add_argument("--source", choices=("tailscale", "github", "service", "agent"), default=None)
    status.add_argument("--resource")
    status.add_argument("--component", help="Probe a registered project component via its SSOT Runner")
    status.add_argument("--repo-dir", default=".")
    status.add_argument("--revision")
    status.add_argument("--state")
    status_mode = status.add_mutually_exclusive_group()
    status_mode.add_argument("--plan-only", action="store_true")
    status_mode.add_argument("--rebuild", action="store_true")
    commands.add_parser("access", parents=[where]).add_argument("device")
    commands.add_parser("lookup", parents=[where]).add_argument("name")
    top = commands.add_parser("topology", parents=[where])
    top.add_argument("operation", choices=("build", "verify", "render"))
    caps = commands.add_parser("capabilities", parents=[where])
    caps.add_argument("name")
    caps.add_argument("--live", action="store_true")
    route = commands.add_parser("route", parents=[where])
    route.add_argument("target")
    route.add_argument("--op", required=True)
    route.add_argument("--source")
    route.add_argument("--connection")
    for name in ("get", "put", "exec"):
        sub = commands.add_parser(name)
        sub.add_argument("target")
        sub.add_argument("--source")
        sub.add_argument("--connection")
        if name == "exec":
            sub.add_argument("command")
        else:
            sub.add_argument("remote" if name == "get" else "local")
            sub.add_argument("local" if name == "get" else "remote")
            sub.add_argument("--expect-sha256")
    install = commands.add_parser("install-apk")
    install.add_argument("target")
    install.add_argument("apk", type=Path)
    install.add_argument("--via", help="Default to the phone's unique registered USB host")
    for flag in ("project", "component", "revision", "sha256"):
        install.add_argument("--"+flag, required=True)
    replace = install.add_mutually_exclusive_group()
    replace.add_argument("--replace", action="store_true", help="Only after explicit replacement authorization")
    replace.add_argument("--verify-only", action="store_true", help="Check an existing installation without reinstalling")
    install.add_argument("--remote-dir", help="Authorized SFTP staging directory on the named USB host")
    install.add_argument("--expected-main", help="Reject revision changes during a handoff")
    history = commands.add_parser("fetch-build", help="Verify an identified historical private artifact without a receipt")
    history.add_argument("target")
    for flag in ("project", "component", "revision"):
        history.add_argument("--"+flag, required=True)
    for flag in ("run", "attempt", "artifact-id"):
        history.add_argument("--"+flag, type=int, required=True)
    history.add_argument("--download", type=Path, required=True)
    build = commands.add_parser("build")
    build.add_argument("target", nargs="?", help="Omit only for a unique or explicitly defaulted grant")
    build.add_argument("--component", required=True)
    build.add_argument("--repo-dir", default=".")
    build.add_argument("--revision", help="Explicit remote commit, without substituting the working tree")
    build.add_argument("--state")
    build.add_argument("--download")
    mode = build.add_mutually_exclusive_group()
    mode.add_argument("--plan-only", action="store_true")
    mode.add_argument("--rebuild", action="store_true")
    for op_name in ("deploy", "start", "stop", "restart"):
        sub = commands.add_parser(op_name)
        sub.add_argument("target", nargs="?", help="Omit only for a unique or explicitly defaulted grant")
        sub.add_argument("--component", required=True)
        sub.add_argument("--repo-dir", default=".")
        sub.add_argument("--revision", help="Explicit remote commit, without substituting the working tree")
        sub.add_argument("--state")
        if op_name == "deploy":
            sub.add_argument("--download")
            src_grp = sub.add_mutually_exclusive_group()
            src_grp.add_argument("--from-build", help="Path to a prior build receipt JSON")
            src_grp.add_argument("--artifact-id", type=int, help="Numeric GitHub Actions artifact ID")
            sub.add_argument("--launch", action="store_true", help="Start and probe immediately after deploy")
        op_mode = sub.add_mutually_exclusive_group()
        op_mode.add_argument("--plan-only", action="store_true")
        op_mode.add_argument("--rebuild", action="store_true")
    args = cli.parse_args()
    if args.action == "fetch-build":
        print(json.dumps(runtime.fetch_build(args), ensure_ascii=False, indent=2))
        return
    if args.action == "install-apk":
        source = runtime.topology_source(ROOT, authoritative=True)
        print(json.dumps(runtime.install_apk(source, args), ensure_ascii=False, indent=2))
        return
    if args.action == "topology":
        if args.operation == "render":
            source = runtime.topology_source(ROOT, offline_read=args.offline)
            sys.stdout.write(topology.mermaid(source["topology"]))
            return
        require(not args.offline, "--offline only applies to topology render")
        return topology.main([args.operation, "--root", str(ROOT)])
    if args.action in ("capabilities", "route", "get", "put", "exec", "build", "deploy", "start", "stop", "restart") or (
            args.action == "status" and args.component is not None):
        if args.action == "status":
            require(args.source is None and args.resource is None,
                    "Do not combine --component with --source or --resource")
        is_lifecycle = args.action in ("build", "deploy", "start", "stop", "restart") or (
            args.action == "status" and args.component is not None)
        source = runtime.topology_source(ROOT, offline_read=getattr(args, "offline", False),
                                         authoritative=args.action in ("get", "put", "exec") or is_lifecycle
                                         or getattr(args, "live", False))
        if args.action == "capabilities":
            result = runtime.capabilities(source, args.name, live=args.live)
        elif args.action == "route":
            result = runtime.resolve(source, args.target, args.op, args.source, connection=args.connection)
        elif is_lifecycle:
            result = runtime.project_lifecycle(source, args, operation=args.action, root=ROOT)
        else:
            result = runtime.execute(source, args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.action == "check":
        assets = read("inventory/assets.json")
        routes = read("inventory.json")
        check(routes, assets, read("vault/index.json"))
        if (ROOT / topology.PATH).exists() or (ROOT / ".infra.json").exists():
            topology.verify(ROOT)
        if args.schema:
            cmdb.check_schema(ROOT)
        else:
            cmdb.check_adapters(ROOT, routes)
        print("Inventory, topology and vault references OK")
        return
    meta, assets, routes = runtime.inventory_source(ROOT, getattr(args, "offline", False))
    if args.action == "status":
        require(args.target is None and not args.revision and not args.state and not args.plan_only and not args.rebuild,
                "Project lifecycle flags require --component")
        repo = meta["repository"]
        result = runtime.query(assets, args.source or "tailscale", tail_status, repo, args.resource)
    elif args.action == "access":
        result = access(assets, args.device)
    elif args.action == "lookup":
        result = lookup(args.name, routes, assets)
    else:
        result = {k: list(v) for k, v in assets.items()}
        result.update(projects=list(routes["projects"]), targets=list(routes["devices"]))
    print(json.dumps(dict(meta=meta, result=result), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        sys.exit(str(error))
