"""On-demand observations, topology reads and the last validated snapshot, never a write source."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import os
import time
import tempfile
import zipfile

import cmdb
import adapters
import bundles
from cmdb import VERSION, atomic, checksum, ensure, safe
import topology as topo

CACHE = Path.home()/".cache"/"infra"
BINDING = Path.home()/".config"/"infra"/"cmdb.json"
TTL = 86400
SOURCES = {"tailscale": "node", "github": "runner", "ssh": "hostname", "service": "health", "agent": "keys"}
STATES = {"online", "offline", "busy", "ready", "unknown", "forbidden", "expired", "failed"}
ERRORS = {"permission_denied", "timeout", "not_visible", "identity_changed", "key_expired",
          "unavailable", "invalid_response", "not_registered", "verification_failed"}


def now():
    return datetime.now(timezone.utc)


def observation(resource, source, state, reason=None, at=None):
    ensure(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}", resource) and source in SOURCES
           and state in STATES and (reason is None or reason in ERRORS), "Invalid observation")
    return dict(schema=1, resource=resource, source=source, scope=SOURCES[source],
                observed_at=(at or now()).isoformat(), ttl_seconds=60, state=state, reason=reason)


def current(row, at=None):
    observed = datetime.fromisoformat(row["observed_at"])
    ensure(row == observation(row["resource"], row["source"], row["state"], row["reason"], observed),
           "Invalid live contract")
    age = ((at or now())-observed).total_seconds()
    return row["state"] if 0 <= age <= row["ttl_seconds"] else "expired"


def service_status(assets, resource):
    ensure(resource in assets["services"], "Select a registered service with --resource")
    record = assets["services"][resource]
    device = assets["devices"][record["device"]]
    name = record["name"]
    # Only the current host. Never interpret a command string from inventory.
    if os.name == "nt" and device["platform"] == "windows":
        if (device.get("hostname", "").casefold() != os.environ.get("COMPUTERNAME", "").casefold()
                or not re.fullmatch("[a-zA-Z0-9_.-]+", name)):
            return observation(resource, "service", "unknown", "unavailable")
        try:
            result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference='Stop'; (Get-Service -Name $env:INFRA_SERVICE).Status.ToString()"],
                    capture_output=True, timeout=15, env=dict(os.environ, INFRA_SERVICE=name))
            if result.returncode == 0 and result.stdout.strip() in (b"Running", b"Stopped"):
                state = "online" if result.stdout.strip() == b"Running" else "offline"
                return observation(resource, "service", state)
            if b"PermissionDenied" in result.stderr or b"UnauthorizedAccess" in result.stderr:
                return observation(resource, "service", "forbidden", "permission_denied")
        except subprocess.TimeoutExpired:
            return observation(resource, "service", "unknown", "timeout")
        except OSError:
            pass
        return observation(resource, "service", "unknown", "unavailable")
    if os.name == "posix" and os.uname().sysname.lower() == "linux" and device["platform"] == "linux":
        import socket
        user_unit = name.endswith(" (user)")
        unit = name[:-7] if user_unit else name
        if (device.get("hostname", "").casefold() != socket.gethostname().casefold()
                or not re.fullmatch(r"[a-zA-Z0-9_.@-]+", unit)):
            return observation(resource, "service", "unknown", "unavailable")
        env = dict(os.environ)
        if user_unit and "XDG_RUNTIME_DIR" not in env:
            env["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
        try:
            result = subprocess.run(
                ["systemctl", *(["--user"] if user_unit else []), "show", unit, "-p", "LoadState", "-p", "ActiveState"],
                capture_output=True, timeout=15, env=env)
            if result.returncode == 0:
                props = dict(line.split("=", 1) for line in result.stdout.decode("utf-8", "replace").splitlines()
                             if "=" in line)
                if props.get("LoadState") == "not-found":
                    return observation(resource, "service", "unknown", "not_registered")
                active = props.get("ActiveState")
                if active == "active":
                    return observation(resource, "service", "online")
                if active == "failed":
                    return observation(resource, "service", "failed")
                if active in ("inactive", "deactivating", "activating", "reloading"):
                    return observation(resource, "service", "offline")
            if access_denied(result.stderr):
                return observation(resource, "service", "forbidden", "permission_denied")
        except subprocess.TimeoutExpired:
            return observation(resource, "service", "unknown", "timeout")
        except OSError:
            pass
    return observation(resource, "service", "unknown", "unavailable")


def agent_status(resource):
    """ssh-agent reachability and loaded identities for the current user. Never prints keys."""
    try:
        result = subprocess.run(["ssh-add", "-l"], capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        return observation(resource, "agent", "unknown", "timeout")
    except OSError:
        return observation(resource, "agent", "unknown", "unavailable")
    if result.returncode == 0:
        return observation(resource, "agent", "ready")
    if result.returncode == 1:
        return observation(resource, "agent", "unknown", "not_registered")
    if re.search(rb"denied|permission", result.stderr, re.I):
        return observation(resource, "agent", "forbidden", "permission_denied")
    return observation(resource, "agent", "offline", "unavailable")


def access_denied(stderr):
    return bool(re.search(rb"\bHTTP(?:/\d(?:\.\d)?)?\s+(?:401|403)\b|permission denied|access denied|"
                          rb"resource not accessible|authentication required", stderr, re.I))


def query(assets, source, tail_status, repository=None, resource=None):
    if source == "service":
        return [service_status(assets,resource)]
    if source == "agent":
        return [agent_status(resource or "ssh-agent")]
    group = "runners" if source == "github" else "tailscale"
    ids = list(assets[group])
    if resource:
        ensure(resource in ids, "Unknown resource")
        ids = [resource]
    command = (["gh", "api", f"repos/{repository}/actions/runners?per_page=100", "--paginate", "--slurp"]
               if source == "github" else ["tailscale", "status", "--json"])
    try:
        proc = subprocess.run(command, capture_output=True, timeout=20)
        if proc.returncode:
            if access_denied(proc.stderr):
                return [observation(k, source, "forbidden", "permission_denied") for k in ids]
            return [observation(k, source, "unknown", "unavailable") for k in ids]
        data = json.loads(proc.stdout)
        if source == "github":
            items = [v for page in data for v in page["runners"]]
            ensure(len(items) == data[0]["total_count"] == len({v["name"] for v in items}), "Partial runner list")
            rows = {v["name"]: ("busy" if v["status"] == "online" and v["busy"] else v["status"])
                    for v in items}
        else:
            rows = tail_status(assets, data)["nodes"]
        result = []
        for k in ids:
            state = rows.get(k)
            if state in ("online", "offline", "busy"):
                result.append(observation(k, source, state))
            elif state == "node key expired":
                result.append(observation(k, source, "expired", "key_expired"))
            else:
                reason = "not_registered" if not state else "identity_changed" if state == "mapping changed" else "not_visible"
                result.append(observation(k, source, "unknown", reason))
        return result
    except subprocess.TimeoutExpired:
        error = "timeout"
    except OSError:
        error = "unavailable"
    except (ValueError, KeyError, TypeError, IndexError):
        error = "invalid_response"
    return [observation(k, source, "unknown", error) for k in ids]


def cache_path(identity):
    owner, repo = identity["owner_id"], identity["repo_id"]
    ensure(type(owner) is int and type(repo) is int and owner > 0 and repo > 0, "Invalid cache identity")
    base = CACHE.resolve() if not CACHE.is_symlink() else CACHE
    path = base/str(owner)/str(repo)/"snapshot.json"
    ensure(path.resolve() == path, "Unexpected cache link")
    return path


def publish(identity, sha, inventory, routes, vault, topology, at=None):
    ensure(re.fullmatch("[a-f0-9]{40}", sha), "Invalid revision")
    topo.validate(topology)
    body = dict(identity=identity, commit=sha, schema=VERSION, synced_at=(at or now()).isoformat(),
                inventory=inventory, routes=routes, vault_index=vault, topology=topology)
    safe(body)
    atomic(cache_path(identity), json.dumps(dict(body=body, sha256=checksum(body))).encode())


def offline(identity, at=None):
    data = json.loads(cache_path(identity).read_text(encoding="utf-8"))
    body = data["body"]
    ensure(data["sha256"] == checksum(body) and body["identity"] == identity
           and body["schema"] == VERSION and re.fullmatch("[a-f0-9]{40}", body["commit"]),
           "Untrusted snapshot")
    topo.validate(body["topology"])
    age = ((at or now())-datetime.fromisoformat(body["synced_at"])).total_seconds()
    ensure(age >= 0, "Unexpected snapshot time")
    return dict(source="offline-cache", read_only=True, live=False, stale=age > TTL, age_seconds=int(age), **body)


# ------------------------------------------------------------------ topology reads

def _gh(*args):
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1")
    result = subprocess.run(["gh", *args], capture_output=True, timeout=30, env=env)
    if result.returncode:
        if access_denied(result.stderr):
            raise PermissionError("GitHub access forbidden")
        if re.search(rb"\bHTTP(?:/\d(?:\.\d)?)?\s+404\b", result.stderr, re.I):
            raise RuntimeError("GitHub resource missing or inaccessible (404)")
        raise RuntimeError("GitHub unavailable. Use --offline only for read-only queries")
    return result.stdout.decode("utf-8-sig")


def bound_main(binding=None):
    """Verify the local binding against the current GitHub account and a pinned marker."""
    ensure(binding is not None or BINDING.is_file(), "No CMDB binding. Run bootstrap.py discover")
    identity = binding or json.loads(BINDING.read_text(encoding="utf-8"))
    repo = identity["repository"]
    ensure(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo), "Invalid binding")
    me = json.loads(_gh("api", "user"))
    meta = json.loads(_gh("api", "repos/" + repo))
    ensure(identity["schema"] == 1 and me["login"] == identity["owner"] == repo.split("/")[0]
           and me["id"] == identity["owner_id"] == meta["owner"]["id"] and meta["id"] == identity["repo_id"]
           and meta["full_name"] == repo and meta["private"] and meta["permissions"]["admin"]
           and meta["default_branch"] == "main" and not meta.get("archived") and not meta.get("fork"),
           "Bound CMDB identity or access changed")
    sha = _gh("api", f"repos/{repo}/commits/main", "--jq", ".sha").strip()
    ensure(re.fullmatch("[0-9a-f]{40}", sha), "Unexpected main revision")
    ensure(remote_json(repo, sha, ".infra.json")["identity"] == identity, "CMDB marker mismatch")
    return identity, sha


def remote_json(repo, sha, path):
    return json.loads(_gh("api", "-H", "Accept: application/vnd.github.raw+json",
                          f"repos/{repo}/contents/{path}?ref={sha}"))


def topology_source(root, offline_read=False, binding=None, *, authoritative=False):
    """A local checkout is suitable for inspection, never an implicit execution authority."""
    if offline_read:
        identity = binding or json.loads(BINDING.read_text())
        snap = offline(identity)
        return dict(kind="offline", repository=identity["repository"], commit=snap["commit"],
                    age_seconds=snap["age_seconds"], stale=snap["stale"], read_only=True, topology=snap["topology"])
    root = Path(root)
    if (root/".infra.json").exists() and not authoritative:
        sha = _git_out(root, "rev-parse", "HEAD")
        identity = _committed_json(root, sha, ".infra.json")["identity"]
        return dict(kind="checkout", repository=identity["repository"], commit=sha, read_only=True,
                    topology=topo.validate(_committed_json(root, sha, topo.PATH)))
    identity, sha = bound_main(binding)
    repo = identity["repository"]
    return dict(kind="main", repository=repo, commit=sha, read_only=False, identity=identity,
                topology=topo.validate(remote_json(repo, sha, topo.PATH)))


def remote_records(repo, sha, records):
    """Fetch only validated inventory paths, in bounded batches against the same commit."""
    owner, name = repo.split("/")
    for offset in range(0, len(records), 50):
        paths = records[offset:offset+50]
        fields = " ".join(f"r{i}:object(expression:{json.dumps(sha+':'+path)})"
                          "{...on Blob{text isTruncated}}" for i, path in enumerate(paths))
        query = "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){" + fields + "}}"
        result = json.loads(_gh("api", "graphql", "-f", "query="+query, "-f", "owner="+owner, "-f", "name="+name))
        ensure(not result.get("errors"), "Partial GitHub inventory response")
        rows = result["data"]["repository"]
        for i in range(len(paths)):
            row = rows[f"r{i}"]
            ensure(row and row["text"] and not row["isTruncated"], "Missing or truncated CMDB record")
            yield json.loads(row["text"])


def inventory_source(root, offline_read=False, binding=None):
    """Read all fact shards from one immutable tree. Reject partial listings and redirects."""
    if offline_read:
        snap = offline(binding or json.loads(BINDING.read_text()))
        meta = {k: snap[k] for k in ("source", "commit", "age_seconds", "stale", "read_only")}
        return meta, snap["inventory"], snap["routes"]
    source = topology_source(root, binding=binding)
    sha, repo = source["commit"], source["repository"]
    if source["kind"] == "checkout":
        paths = _git_out(root, "ls-tree", "-r", "--name-only", sha, "--", "inventory").splitlines()
        def read(path):
            return _committed_json(root, sha, path)
    else:
        tree = json.loads(_gh("api", f"repos/{repo}/git/trees/{sha}?recursive=1"))
        ensure(not tree["truncated"], "Incomplete CMDB tree")
        paths = []
        for item in tree["tree"]:
            if item["type"] != "tree" and item["path"].startswith("inventory/"):
                ensure(item["mode"] in ("100644", "100755"), "Redirected inventory record")
                paths.append(item["path"])
        def read(path):
            return remote_json(repo, sha, path)
    index = read(cmdb.INDEX)
    ensure(index.pop("schema") == VERSION and set(index) == set(cmdb.SHARED), "Invalid facts index")
    assets = dict(index, **{g: {} for g in cmdb.GROUPS})
    records = []
    for path in paths:
        if path == cmdb.INDEX or not path.endswith(".json"):
            continue
        parts = path[:-5].split("/")
        ensure(len(parts) == 3 and parts[1] in cmdb.GROUPS and cmdb.valid_id(parts[2]), "Invalid fact path")
        records.append(path)
    values = map(read, records) if source["kind"] == "checkout" else remote_records(repo, sha, records)
    for path, row in zip(records, values, strict=True):
        _, group, key = path[:-5].split("/")
        ensure(row == dict(schema=VERSION, id=key, data=row["data"]) and isinstance(row["data"], dict)
               and key not in assets[group], "Invalid CMDB record")
        assets[group][key] = row["data"]
    ensure(checksum(assets) == source["topology"]["inputs"]["sha256"], "Facts do not match topology")
    routes = read("inventory.json")
    safe(assets)
    safe(routes)
    return dict(source=source["kind"], repository=repo, commit=sha, read_only=True), assets, routes


def find_node(document, name):
    key = name.casefold()
    hits = [n for n, node in document["nodes"].items()
            if key in {n.casefold(), node.get("hostname", "").casefold(),
                       *(i.get(f, "").casefold() for i in node.get("interfaces", []) for f in ("fqdn", "node_id"))}
            or any(i.get("fqdn", "").split(".")[0].casefold() == key for i in node.get("interfaces", []))]
    ensure(len(hits) == 1, "Unknown or ambiguous node: " + name)
    return hits[0]


def self_node(document, state=None, *, live=False):
    """The current device, identified by its Tailscale node ID, never by host name alone."""
    if state is None:
        try:
            proc = subprocess.run(["tailscale", "status", "--json"], capture_output=True, timeout=15)
            state = json.loads(proc.stdout) if proc.returncode == 0 else {}
        except (OSError, subprocess.TimeoutExpired, ValueError):
            state = {}
    node_id = (state.get("Self") or {}).get("ID")
    hits = [n for n, node in document["nodes"].items()
            if node_id and any(i.get("node_id") == node_id for i in node.get("interfaces", []))]
    ensure(len(hits) == 1, "Current device is not a registered node. Pass --source or complete onboarding")
    if live:
        own = state["Self"]
        net = next(i for i in document["nodes"][hits[0]]["interfaces"] if i.get("node_id") == node_id)
        ensure(state.get("BackendState") == "Running" and own.get("Online") and not own.get("Expired")
               and (not net.get("address") or net["address"] in own.get("TailscaleIPs", []))
               and (not net.get("fqdn") or net["fqdn"] == own.get("DNSName", "").rstrip(".")),
               "Local Tailscale identity changed or unavailable")
    return hits[0]


def _row(document, name, link):
    endpoint = document["endpoints"][link["to"]]
    return dict(connection=name, source=link["from"], target=endpoint["node"], endpoint=link["to"],
                protocol=endpoint["protocol"], route=link["route"], operations=link["operations"],
                verified_on=link.get("verified_on"), paths=link.get("paths"))


def capabilities(source, name, live=False, state=None, runners=None):
    document = source["topology"]
    node = find_node(document, name)
    eps = {k: v for k, v in document["endpoints"].items() if v["node"] == node}
    rows = {k: _row(document, k, v) for k, v in document["connections"].items()}
    inbound = [r for r in rows.values() if r["target"] == node]
    outbound = [r for r in rows.values() if r["source"] == node]
    missing = []
    for r in inbound + outbound:
        if not r["verified_on"] and r["route"] in ("tailscale", "public", "usb"):
            missing.append(f"unverified: {r['connection']}")
    formal = {r["source"] for r in rows.values() if r["route"] == "outbound" and "actions.pull" in r["operations"]}
    ssh_nodes = {e["node"] for e in document["endpoints"].values() if e["protocol"] == "ssh"} & formal
    def has(src, dst):
        return any(r["source"] == src and r["target"] == dst and r["protocol"] == "ssh" for r in rows.values())
    for r in inbound + outbound:
        other = r["target"] if r["source"] == node else r["source"]
        if (r["protocol"] == "ssh" and r["route"] in ("tailscale", "public")
                and document["nodes"][other]["kind"] == "device" and {node, other} <= ssh_nodes):
            for src, dst in ((node, other), (other, node)):
                if not has(src, dst):
                    missing.append(f"direction not registered: {src} -> {dst}")
    for k in eps:
        if not any(r["endpoint"] == k for r in inbound):
            missing.append(f"endpoint without grants: {k}")
    result = dict(source={k: source[k] for k in ("kind", "repository", "commit", "age_seconds", "stale", "read_only")
                          if k in source}, node=dict(id=node, **document["nodes"][node]), endpoints=eps,
                  inbound=sorted(inbound, key=lambda r: r["connection"]),
                  outbound=sorted(outbound, key=lambda r: r["connection"]), missing=sorted(set(missing)))
    if live:
        ensure(source["kind"] != "offline", "Offline snapshots never report live state")
        info = document["nodes"][node]
        net = [i for i in info.get("interfaces", []) if i["name"] == "tailscale"]
        assets = dict(tailscale={node: {k: v for k, v in net[0].items() if k != "name"}} if net else {},
                      runners={"infra-" + node: {}})
        from infra import tail_status
        observed = []
        if net:
            if state is None:
                observed += query(assets, "tailscale", tail_status, resource=node)
            else:
                seen = tail_status(assets, state)["nodes"].get(node)
                ok = seen in ("online", "offline")
                observed.append(observation(node, "tailscale", seen if ok else "unknown", None if ok else "not_visible"))
        if any(r["route"] == "outbound" and "actions.pull" in r["operations"] for r in outbound):
            observed += runners if runners is not None else query(assets, "github", None, source["repository"],
                                                                  "infra-" + node)
        result["live"] = observed
    return result


def resolve(source, target, operation, origin=None, state=None, connection=None):
    """Pick the single registered connection that grants the operation. Report blockers, never widen."""
    document = source["topology"]
    ensure(operation in adapters.all_operations(), "Unknown operation: " + operation)
    origin = origin or self_node(document, state)
    ensure(origin in document["nodes"], "Unknown source node: " + origin)
    node = find_node(document, target)
    rows = [_row(document, k, v) for k, v in sorted(document["connections"].items())
            if v["from"] == origin and document["endpoints"][v["to"]]["node"] == node]
    if connection is not None:
        rows = [r for r in rows if r["connection"] == connection]
        if not rows:
            raise PermissionError(json.dumps(dict(blocked=f"{origin} -> {node}", operation=operation,
                                  connection=connection, reason="named connection not registered between these nodes"),
                                  ensure_ascii=False))
    usable = [r for r in rows if operation in r["operations"]]
    if not usable:
        existing = {r["connection"]: r["operations"] for r in rows}
        raise PermissionError(json.dumps(dict(blocked=f"{origin} -> {node}", operation=operation,
                              reason="no registered connection grants this operation" if rows else
                              "no registered connection between these nodes", existing=existing), ensure_ascii=False))
    rank = {"tailscale": 0, "local": 0, "usb": 0, "public": 1, "git": 2, "outbound": 2}
    best = min(rank[r["route"]] for r in usable)
    usable = [r for r in usable if rank[r["route"]] == best]
    ensure(len(usable) == 1, "Several equivalent connections. Name one explicitly")
    return dict(usable[0], commit=source["commit"], source_kind=source["kind"])


def execute(source, args, state=None):
    ensure(source["kind"] != "offline" and not source.get("read_only"), "Need verified main for execution")
    operation = {"get": "sftp.get", "put": "sftp.put", "exec": "ssh.exec"}[args.action]
    origin = self_node(source["topology"], state, live=True)
    ensure(args.source is None or args.source == origin, "Execution requires the current device as source")
    chosen = resolve(source, args.target, operation, origin, state, getattr(args, "connection", None))
    plan = adapters.Plan(source["topology"], chosen["source"], chosen["connection"], operation)
    with adapters.client_identity(plan.connection) as identity:
        return _execute_plan(source, args, plan, chosen, identity)


def _execute_plan(source, args, plan, chosen, identity):
    operation = plan.operation
    expected = getattr(args, "expect_sha256", None)
    if expected is not None:
        ensure(re.fullmatch("[0-9a-fA-F]{64}", expected), "Invalid expected SHA-256")
    if operation == "sftp.put":
        local_digest = adapters.sha256_file(args.local)
        ensure(expected is None or local_digest == expected.lower(), "Upload source SHA-256 mismatch")
    host_key = adapters.pinned_host_key(plan)
    report = dict(connection=chosen["connection"], route=chosen["route"], commit=source["commit"],
                  host_fingerprint=plan.connection.get("host_fingerprint") or plan.endpoint.get("host_fingerprint"))
    if operation == "ssh.exec":
        report["output"] = adapters.redact(adapters.ssh_exec(plan, host_key, identity, args.command))
        return report
    if operation == "sftp.put":
        report["local_sha256"] = local_digest
    report.update(adapters.sftp_transfer(plan, host_key, identity, args.remote, args.local))
    if operation == "sftp.put":
        ensure(report["sha256"] == local_digest, "Local file changed during upload")
        report["remote_sha256_verified"] = False
    if expected and operation == "sftp.get":
        if report["sha256"] != expected.lower():
            Path(args.local).unlink()
            raise ValueError("SHA-256 mismatch, download removed")
        report["sha256_verified"] = True
    return report


def _github_repo(url):
    match = re.fullmatch(r"(?:git@github\.com:|https://github\.com/)([A-Za-z0-9-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?",
                         url.strip())
    ensure(match and match.group(1).split("/")[1] not in (".", ".."), "Expected a GitHub origin remote")
    return match.group(1)


def _git_out(repo_dir, *args):
    proc = subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, encoding="utf-8", timeout=30)
    ensure(proc.returncode == 0, f"git {args[0]} failed in {repo_dir}")
    return proc.stdout.strip()


def _committed_json(root, sha, path):
    ensure(re.fullmatch("[0-9a-f]{40}", sha), "Invalid instance revision")
    return json.loads(_git_out(root, "show", f"{sha}:{path}"))


def _runner_live(repo, runner_name, api):
    raw = api(f"repos/{repo}/actions/runners?per_page=100")
    pages = raw if isinstance(raw, list) else [raw]
    items = [v for page in pages for v in page.get("runners", [])]
    ensure(len(items) == pages[0]["total_count"] == len({r["name"] for r in items}), "Partial runner list")
    labeled = [r["name"] for r in items if runner_name.casefold() in
               {label["name"].casefold() for label in r.get("labels", [])}]
    if labeled != [runner_name]:
        return observation(runner_name, "github", "unknown", "identity_changed")
    rows = {v["name"]: ("busy" if v["status"] == "online" and v["busy"] else v["status"]) for v in items}
    state = rows.get(runner_name)
    if state in ("online", "offline", "busy"):
        return observation(runner_name, "github", state)
    return observation(runner_name, "github", "unknown", "not_registered")


def _verify_bundle(folder, identity):
    bundle_path = folder / "bundle.zip"
    ensure(bundle_path.is_file() and not bundle_path.is_symlink(), "Missing build artifact bundle.zip")
    try:
        manifest = bundles.inspect_manifest(bundle_path, identity)
    except (zipfile.BadZipFile, KeyError, TypeError) as exc:
        raise ValueError("Invalid build artifact bundle.zip") from exc
    return manifest["files"], manifest.get("toolchain")


def check_remote_adapter(api, repo, sha, adapter):
    for key, path in (("workflow", ".github/workflows/deploy.yml"), ("executor", "scripts/execute.py")):
        file = api(f"repos/{repo}/contents/{path}?ref={sha}")
        ensure(file["type"] == "file" and file["path"] == path and file["sha"] == adapter[key],
               "Private adapter changed. Review original adapter")


def build_checks(routes, project_id, grant, platform, instance_id):
    node, adapter = grant["target"], grant["adapter"]
    op = grant["operation"]
    step_auth = ("Authorize private operation"
                 if adapter["step"] == "Execute lifecycle operation"
                 else "Authorize private build")
    checks = dict(runner="infra-"+node, required=[adapter["job"]], instance_id=instance_id,
                  steps=[[adapter["job"], step_auth], [adapter["job"], adapter["step"]]])
    if op == "build":
        identity = dict(project=project_id, repository=routes["projects"][project_id]["repository"],
                        component=grant["component"], platform=platform, entry=grant["artifact"],
                        commit=grant["revision"])
        device_cfg = routes.get("devices", {}).get(node, {})
        if device_cfg.get("arch"):
            identity["arch"] = device_cfg["arch"]
        checks["bundle"] = identity
    return checks


def lifecycle_checks(routes, project_id, grant, executor_node, platform, instance_id):
    adapter = grant["adapter"]
    op = grant["operation"]
    kind = grant.get("kind") or ("mobile" if platform.lower() == "android" else "service")
    checks = dict(
        runner="infra-" + executor_node,
        required=[adapter["job"]],
        instance_id=instance_id,
        steps=[[adapter["job"], "Authorize private operation"], [adapter["job"], adapter["step"]]],
        lifecycle=dict(
            project=project_id,
            repository=routes["projects"][project_id]["repository"],
            component=grant["component"],
            operation=op,
            kind=kind,
            target=grant["target"],
            executor_node=executor_node,
            commit=grant["revision"],
        ),
    )
    if op == "build":
        identity = dict(project=project_id, repository=routes["projects"][project_id]["repository"],
                        component=grant["component"], platform=platform, entry=grant["artifact"],
                        commit=grant["revision"])
        device_cfg = routes.get("devices", {}).get(grant["target"], {})
        if device_cfg.get("arch"):
            identity["arch"] = device_cfg["arch"]
        checks["bundle"] = identity
    return checks


def fetch_build(args, api=None, fetch=None):
    """Reconstruct evidence for an identified historical build, with no path to dispatch."""
    api = api or (lambda path: json.loads(_gh("api", path)))
    ensure(all(type(v) is int and v > 0 for v in (args.run, args.attempt, args.artifact_id)),
           "Expected original run, attempt and artifact IDs")
    binding, _ = bound_main()
    repo = binding["repository"]
    row = api(f"repos/{repo}/actions/runs/{args.run}/attempts/{args.attempt}")
    sha = row["head_sha"]
    ensure(re.fullmatch("[0-9a-f]{40}", sha) and row["repository"]["id"] == binding["repo_id"]
           and row["head_branch"] == "main" and row["path"] == ".github/workflows/deploy.yml"
           and row["event"] == "workflow_dispatch" and row["id"] == args.run and row["run_attempt"] == args.attempt
           and row["actor"]["id"] == row["triggering_actor"]["id"] == binding["owner_id"], "Wrong build history")
    ensure(remote_json(repo, sha, ".infra.json")["identity"] == binding, "Instance identity changed")
    # Historical grants are evidence for this artifact only, never authority to execute again.
    routes = remote_json(repo, sha, "inventory.json")
    nodes = topo.validate(remote_json(repo, sha, topo.PATH))["nodes"]
    grant = cmdb.authorize(routes, nodes, args.project, "build", args.component, args.revision, args.target)
    check_remote_adapter(api, repo, sha, grant["adapter"])
    checks = build_checks(routes, args.project, grant, nodes[args.target]["platform"], binding["repo_id"])
    saved = dict(repo=repo, workflow="deploy.yml", actor_id=binding["owner_id"], run=args.run, sha=sha,
                 inputs=dict(target=args.target), checks=checks)
    return adapters.query_run(saved, api, args.attempt, args.download, args.artifact_id, fetch)


def project_lifecycle(source, args, operation=None, root=None, call_gh=None, api=None,
                      poll_interval=6, max_wait=1800, fetch=None):
    """Execute or plan a registered project lifecycle operation via the bound SSOT Runner."""
    ensure(source["kind"] != "offline", "Offline snapshots are read-only")
    document = source["topology"]
    ensure(not source.get("read_only"), "Use the verified bound main to execute")
    op = operation or args.action
    ensure(op in cmdb.RUNNER_OPS, "Unsupported lifecycle operation: " + str(op))
    node = find_node(document, args.target) if getattr(args, "target", None) else None
    repo = source["repository"]
    if api is None:
        def api(path):
            flags = ("--paginate", "--slurp") if "/actions/runners?" in path else ()
            return json.loads(_gh("api", path, *flags))
    root = Path(root) if root else None
    if source["kind"] == "checkout" and root:
        routes = _committed_json(root, source["commit"], "inventory.json")
        identity = _committed_json(root, source["commit"], ".infra.json")["identity"]
        ensure(identity["repository"] == repo, "Instance identity changed")
        owner_id = identity["owner_id"]
    else:
        raw_routes = (_gh("api", "-H", "Accept: application/vnd.github.raw+json",
                          f"repos/{repo}/contents/inventory.json?ref={source['commit']}") if call_gh is None else
                      call_gh("api", "-H", "Accept: application/vnd.github.raw+json",
                              f"repos/{repo}/contents/inventory.json?ref={source['commit']}"))
        routes = json.loads(raw_routes)
        owner_id = source["identity"]["owner_id"]
    repo_dir = Path(getattr(args, "repo_dir", None) or ".").resolve()
    origin_slug = _github_repo(_git_out(repo_dir, "remote", "get-url", "origin"))
    hits = [(pid, cfg) for pid, cfg in routes.get("projects", {}).items()
            if cfg.get("repository", "").casefold() == origin_slug.casefold()]
    if len(hits) != 1:
        raise PermissionError("Project missing or ambiguous. Inspect the bound main authorization")
    project_id, project_cfg = hits[0]
    head = getattr(args, "revision", None)
    if not head:
        ensure(not _git_out(repo_dir, "status", "--porcelain"), "Working tree has uncommitted changes")
        head = _git_out(repo_dir, "rev-parse", "HEAD")
    ensure(re.fullmatch("[0-9a-f]{40}", head), "Expected a 40-char commit SHA")
    grant = cmdb.authorize(routes, document["nodes"], project_id, op, args.component, head, node)
    node = grant["target"]
    platform = document["nodes"][node]["platform"]
    is_android = platform.lower() == "android"
    if is_android:
        ensure(op != "build", "Android device cannot execute build")
        executor_node = document["nodes"][node].get("via")
        ensure(executor_node and executor_node in document["nodes"], "Missing registered USB host")
        ensure(any(c["from"] == executor_node and document["endpoints"][c["to"]]["node"] == node
                   and c["route"] == "usb" and "adb.install" in c["operations"] and "adb.shell" in c["operations"]
                   for c in document["connections"].values()), "USB authorization missing")
    else:
        executor_node = node
    has_actions = any(c["from"] == executor_node and c["route"] == "outbound" and "actions.pull" in c["operations"]
                      for c in document["connections"].values())
    if not has_actions:
        raise PermissionError(json.dumps(dict(blocked=executor_node, reason="no outbound actions.pull connection for node"),
                                         ensure_ascii=False))
    runner_name = "infra-" + executor_node
    adapter = grant["adapter"]
    ensure(getattr(args, "workflow", "deploy.yml") == "deploy.yml", "Unreviewed workflow")
    metadata = api(f"repos/{origin_slug}")
    ensure(metadata["id"] == project_cfg["repo_id"] and metadata["full_name"].casefold() == origin_slug.casefold()
           and not metadata.get("archived"), "Project repository changed")
    try:
        remote_commit = api(f"repos/{origin_slug}/commits/{head}")
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise PermissionError("Cannot verify remote commit or access. Refusing to push or substitute") from error
    ensure(remote_commit["sha"] == head, "Remote commit mismatch")
    entry = api(f"repos/{origin_slug}/contents/{grant['entry']}?ref={head}")
    ensure(entry["type"] == "file" and entry["path"] == grant["entry"], "Missing reviewed project entry")
    check_remote_adapter(api, repo, source["commit"], adapter)
    artifact_id = ""
    source_kind = "source" if op == "build" else "artifact" if op == "deploy" else "none"
    launch_flag = bool(getattr(args, "launch", False)) if op == "deploy" else False
    if op == "deploy":
        raw_aid = getattr(args, "artifact_id", None)
        from_build = getattr(args, "from_build", None)
        ensure(bool(raw_aid) ^ bool(from_build), "Specify exactly one of --from-build or --artifact-id")
        if from_build:
            bp = Path(from_build)
            ensure(bp.is_file() and not bp.is_symlink(), "Missing build receipt")
            saved_build = json.loads(bp.read_text(encoding="utf-8"))
            build_run = saved_build.get("run")
            ensure(type(build_run) is int and build_run > 0, "Build receipt has no run ID")
            if isinstance(saved_build.get("inputs"), dict):
                b_inputs = saved_build["inputs"]
                b_project = b_inputs.get("project")
                b_component = b_inputs.get("component")
                b_commit = b_inputs.get("version")
                b_art_id = None
            else:
                b_project = saved_build.get("project")
                b_component = saved_build.get("component")
                b_commit = saved_build.get("source_commit")
                raw_saved_art = saved_build.get("artifact")
                b_art_id = raw_saved_art.get("artifact") if isinstance(raw_saved_art, dict) else None
                ensure(saved_build.get("operation") == "build", "Build receipt operation must be build")
            ensure(b_project == project_id and b_component == args.component and b_commit == head,
                   "Build receipt does not match project, component or revision")
            arts = api(f"repos/{repo}/actions/runs/{build_run}/artifacts?per_page=100")["artifacts"]
            prefix = f"{project_id}-{args.component}-"
            hits_art = [a for a in arts if not a.get("expired") and a.get("name", "").startswith(prefix)
                        and a.get("name", "").endswith(f"-{build_run}-{saved_build.get('attempt', 1)}")
                        and (b_art_id is None or a.get("id") == b_art_id)]
            ensure(len(hits_art) == 1, "Build artifact missing, expired or ambiguous")
            artifact_id = str(hits_art[0]["id"])
        else:
            ensure(re.fullmatch(r"[1-9][0-9]*", str(raw_aid)), "Invalid --artifact-id")
            artifact_id = str(raw_aid)
    kind = grant.get("kind") or ("mobile" if is_android else "service")
    plan_only = bool(getattr(args, "plan_only", False))
    if plan_only:
        return dict(operation=op, plan_only=True, project=project_id, repository=project_cfg["repository"],
                    component=args.component, kind=kind, target=node, executor_node=executor_node,
                    source_commit=head, cmdb_commit=source["commit"], runner=runner_name,
                    source=source_kind, artifact_id=artifact_id or None, launch=launch_flag, dispatched=False)
    download_dir = getattr(args, "download", None)
    if op == "build":
        ensure(download_dir, "Specify --download <empty directory> for builds")
        dest = Path(download_dir)
        ensure(not dest.exists() or (dest.is_dir() and not any(dest.iterdir())), "Use an empty download directory")
    checks = lifecycle_checks(routes, project_id, grant, executor_node, platform,
                              source.get("identity", {}).get("repo_id"))
    inputs = dict(project=project_id, component=args.component, target=node, source=source_kind,
                  version=head, operation=op, launch="true" if launch_flag else "false")
    if executor_node != node:
        inputs["executor"] = executor_node
    if op == "deploy":
        inputs["artifact_id"] = artifact_id
    workflow = "deploy.yml"
    key = checksum([repo, owner_id, workflow, inputs])
    state_path = (Path(args.state) if getattr(args, "state", None) else CACHE / "runs" / f"{op}-{key}.json")
    if op == "build" and not getattr(args, "state", None):
        old_key = checksum([repo, owner_id, source["commit"], workflow, inputs])
        old_path = Path(tempfile.gettempdir()) / f"infra-build-{old_key}.json"
        ensure(not old_path.exists() or state_path.exists(),
               f"Earlier receipt found at {old_path}. Recover it before considering a new build")
    if getattr(args, "rebuild", False):
        ensure(args.state and not state_path.exists(), "An explicit rebuild needs a new --state path")
    state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state_path.exists():
        obs = _runner_live(repo, runner_name, api)
        if obs["state"] != "online":
            raise PermissionError(json.dumps(dict(
                blocked=runner_name, state=obs["state"],
                reason=obs["reason"] or "runner is not ready; refusing to switch device"),
                ensure_ascii=False))
    run_id = adapters.dispatch(repo, workflow, inputs, source["commit"], owner_id, state_path,
                               api=api, call=call_gh, checks=checks)
    deadline = time.monotonic() + max_wait
    while True:
        info = adapters.verify_run(repo, run_id, workflow, source["commit"], owner_id, runner=runner_name, api=api,
                                   required=checks["required"], steps=checks["steps"], repo_id=checks["instance_id"])
        adapters.remember_attempt(state_path, info)
        if info["status"] == "completed":
            break
        ensure(time.monotonic() < deadline, f"{op} run {run_id} still {info['status']}; resume with the same --state")
        time.sleep(poll_interval)
    receipt = dict(operation=op, project=project_id, repository=project_cfg["repository"],
                   component=args.component, kind=kind, target=node, executor_node=executor_node,
                   runner=runner_name, source_commit=head, cmdb_commit=source["commit"],
                   state=str(state_path), path="cmdb-runner", pending=[], **info)
    # Download structured receipt artifact (always emitted by generic deploy.yml).
    receipt_art_name = f"receipt-{run_id}-{info['attempt']}"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            r_dl = adapters.download(repo, run_id, receipt_art_name, Path(tmp) / "rcpt", api=api, fetch=fetch)
            rec_file = Path(tmp) / "rcpt" / "receipt.json"
            if rec_file.is_file():
                payload = json.loads(rec_file.read_text(encoding="utf-8"))
                receipt.update(
                    bundle_sha256=payload.get("bundle_sha256"),
                    bundle_files=payload.get("bundle_files"),
                    alive=payload.get("alive"),
                    healthy=payload.get("healthy"),
                    probe=payload.get("probe"),
                    receipt_artifact=r_dl["artifact"],
                )
    except (ValueError, OSError, RuntimeError):
        receipt["pending"].append("lifecycle receipt unavailable")
    if op == "build":
        identity = checks["bundle"]
        art_name = f"{project_id}-{args.component}-{platform}-{run_id}-{info['attempt']}"
        def verify(folder):
            files, tools = _verify_bundle(folder, identity)
            receipt.update(bundle_files=files, toolchains=tools)
        art = adapters.download(repo, run_id, art_name, Path(download_dir), api=api, fetch=fetch, verify=verify)
        receipt.update(artifact=art, package_verified=True)
    return receipt


def project_build(source, args, root=None, call_gh=None, api=None, poll_interval=6, max_wait=1500, fetch=None):
    """Build or plan a registered project commit on a registered runner and verify the downloaded artifact."""
    ensure(source["kind"] != "offline", "Offline snapshots are read-only")
    document = source["topology"]
    ensure(not source.get("read_only"), "Use the verified bound main to execute")
    node = find_node(document, args.target) if args.target else None
    repo = source["repository"]
    if api is None:
        def api(path):
            flags = ("--paginate", "--slurp") if "/actions/runners?" in path else ()
            return json.loads(_gh("api", path, *flags))
    root = Path(root) if root else None
    if source["kind"] == "checkout" and root:
        routes = _committed_json(root, source["commit"], "inventory.json")
        identity = _committed_json(root, source["commit"], ".infra.json")["identity"]
        ensure(identity["repository"] == repo, "Instance identity changed")
        owner_id = identity["owner_id"]
    else:
        raw_routes = _gh("api", "-H", "Accept: application/vnd.github.raw+json",
                         f"repos/{repo}/contents/inventory.json?ref={source['commit']}") if call_gh is None else \
            call_gh("api", "-H", "Accept: application/vnd.github.raw+json",
                    f"repos/{repo}/contents/inventory.json?ref={source['commit']}")
        routes = json.loads(raw_routes)
        owner_id = source["identity"]["owner_id"]
    repo_dir = Path(args.repo_dir or ".").resolve()
    origin_slug = _github_repo(_git_out(repo_dir, "remote", "get-url", "origin"))
    hits = [(pid, cfg) for pid, cfg in routes.get("projects", {}).items()
            if cfg.get("repository", "").casefold() == origin_slug.casefold()]
    if len(hits) != 1:
        raise PermissionError("Project missing or ambiguous. Inspect the bound main authorization")
    project_id, project_cfg = hits[0]
    head = getattr(args, "revision", None)
    if not head:
        ensure(not _git_out(repo_dir, "status", "--porcelain"), "Working tree has uncommitted changes")
        head = _git_out(repo_dir, "rev-parse", "HEAD")
    ensure(re.fullmatch("[0-9a-f]{40}", head), "Expected a 40-char commit SHA")
    grant = cmdb.authorize(routes, document["nodes"], project_id, "build", args.component, head, node)
    node = grant["target"]
    has_actions = any(c["from"] == node and c["route"] == "outbound" and "actions.pull" in c["operations"]
                      for c in document["connections"].values())
    if not has_actions:
        raise PermissionError(json.dumps(dict(blocked=node, reason="no outbound actions.pull connection for node"),
                                         ensure_ascii=False))
    platform = document["nodes"][node]["platform"]
    runner_name = "infra-" + node
    adapter = grant["adapter"]
    ensure(getattr(args, "workflow", "deploy.yml") == "deploy.yml", "Unreviewed workflow")
    metadata = api(f"repos/{origin_slug}")
    ensure(metadata["id"] == project_cfg["repo_id"] and metadata["full_name"].casefold() == origin_slug.casefold()
           and not metadata.get("archived"), "Project repository changed")
    try:
        remote_commit = api(f"repos/{origin_slug}/commits/{head}")
    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
        raise PermissionError("Cannot verify remote commit or access. Refusing to push or substitute") from error
    ensure(remote_commit["sha"] == head, "Remote commit mismatch")
    entry = api(f"repos/{origin_slug}/contents/{grant['entry']}?ref={head}")
    ensure(entry["type"] == "file" and entry["path"] == grant["entry"], "Missing reviewed project entry")
    check_remote_adapter(api, repo, source["commit"], adapter)
    plan_only = bool(getattr(args, "plan_only", False))
    download_dir = getattr(args, "download", None)
    if plan_only:
        return dict(operation="plan", project=project_id, repository=project_cfg["repository"],
                    component=args.component, target=node, source_commit=head, cmdb_commit=source["commit"],
                    runner=runner_name, dispatched=False)
    ensure(download_dir, "Specify --download <empty directory> for builds")
    dest = Path(download_dir)
    ensure(not dest.exists() or (dest.is_dir() and not any(dest.iterdir())), "Use an empty download directory")
    checks = build_checks(routes, project_id, grant, platform, source.get("identity", {}).get("repo_id"))
    identity = checks["bundle"]
    inputs = dict(project=project_id, component=args.component, target=node, source="source",
                  version=head, operation="build", launch="false")
    workflow = "deploy.yml"
    key = checksum([repo, owner_id, workflow, inputs])
    state_path = (Path(args.state) if getattr(args, "state", None) else CACHE/"runs"/f"build-{key}.json")
    if not getattr(args, "state", None):
        old_key = checksum([repo, owner_id, source["commit"], workflow, inputs])
        old_path = Path(tempfile.gettempdir()) / f"infra-build-{old_key}.json"
        ensure(not old_path.exists() or state_path.exists(),
               f"Earlier receipt found at {old_path}. Recover it before considering a new build")
    if getattr(args, "rebuild", False):
        ensure(args.state and not state_path.exists(), "An explicit rebuild needs a new --state path")
    state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not state_path.exists():
        obs = _runner_live(repo, runner_name, api)
        if obs["state"] != "online":
            raise PermissionError(json.dumps(dict(
                blocked=runner_name, state=obs["state"],
                reason=obs["reason"] or "runner is not ready; refusing to switch device"),
                ensure_ascii=False))
    run_id = adapters.dispatch(repo, workflow, inputs, source["commit"], owner_id, state_path,
                               api=api, call=call_gh, checks=checks)
    deadline = time.monotonic() + max_wait
    while True:
        info = adapters.verify_run(repo, run_id, workflow, source["commit"], owner_id, runner=runner_name, api=api,
                                   required=checks["required"], steps=checks["steps"], repo_id=checks["instance_id"])
        adapters.remember_attempt(state_path, info)
        if info["status"] == "completed":
            break
        ensure(time.monotonic() < deadline, f"Build run {run_id} still {info['status']}; resume with the same --state")
        time.sleep(poll_interval)
    base_receipt = dict(operation="build", project=project_id,
                        repository=project_cfg["repository"], component=args.component, target=node,
                        source_commit=head, cmdb_commit=source["commit"], **info)
    art_name = f"{project_id}-{args.component}-{platform}-{run_id}-{info['attempt']}"
    def verify(folder):
        files, tools = _verify_bundle(folder, identity)
        base_receipt.update(bundle_files=files, toolchains=tools)
    art = adapters.download(repo, run_id, art_name, Path(download_dir), api=api, fetch=fetch, verify=verify)
    base_receipt.update(artifact=art, state=str(state_path),
                        path="cmdb-runner", package_verified=True, pending=[])
    return base_receipt


def android_tool(name):
    """Resolve a trusted SDK tool without changing PATH or running a project-local executable."""
    import shutil
    ensure(name in ("adb", "aapt"), "Unknown Android tool")
    executable = name + (".exe" if os.name == "nt" else "")
    roots = [Path(os.environ[k]) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT") if os.environ.get(k)]
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        roots.append(Path(os.environ["LOCALAPPDATA"])/"Android"/"Sdk")
    roots.extend([Path.home()/"Library/Android/sdk", Path.home()/"Android/Sdk"])
    for root in roots:
        if not root.is_absolute():
            continue
        if name == "adb":
            paths = [root/"platform-tools"/executable]
        else:
            paths = [p for p in (root/"build-tools").glob("*/"+executable)
                     if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", p.parent.name)]
            paths.sort(key=lambda p: tuple(map(int, p.parent.name.split("."))), reverse=True)
        for path in paths:
            if path.is_file():
                return str(path)
    path = shutil.which(executable)
    ensure(path and Path(path).is_absolute() and Path(path).parent.resolve() != Path.cwd().resolve(),
           f"Missing trusted {name}. Check Android SDK tools")
    return path


def android_command(*command):
    if command[0] == "adb":
        ensure(not any(os.environ.get(key) for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS",
                                                       "ANDROID_ADB_SERVER_PORT")), "Use the host's local ADB server")
    result = subprocess.run([android_tool(command[0]), *command[1:]], capture_output=True, timeout=180)
    ensure(result.returncode == 0, f"{command[0]} failed. Check the original device before continuing")
    return result.stdout.decode("utf-8", "strict").strip()


def verify_usb(serial, tool):
    ensure(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", serial), "Expected one USB serial")
    def adb(*command):
        return tool("adb", "-s", serial, *command).strip()
    ensure(adb("get-state") == "device" and adb("get-devpath").startswith("usb:")
           and adb("shell", "getprop", "ro.serialno") == serial, "USB device disconnected or changed")


def forward_apk(source, args, origin, host, phone, staged):
    """One SFTP transfer, then the installed host CLI. Never send arbitrary Runner inputs."""
    import uuid
    graph = source["topology"]
    route = resolve(source, host, "sftp.put", origin)
    ensure("ssh.exec" in route["operations"], "Require both SFTP and SSH on the selected host connection")
    put = adapters.Plan(graph, origin, route["connection"], "sftp.put")
    execute = adapters.Plan(graph, origin, route["connection"], "ssh.exec")
    directory = args.remote_dir
    ensure(directory and re.fullmatch(r"/(?:[A-Za-z]:/)?[A-Za-z0-9_./-]+", directory)
           and put.connection.get("paths"), "Specify a registered absolute --remote-dir on the USB host")
    directory = adapters.allowed_path(directory, put.connection["paths"])
    path = directory+"/infra-"+uuid.uuid4().hex+"/"+staged.name
    windows = graph["nodes"][host]["platform"] == "windows"
    if windows:
        ensure(re.match(r"^/[A-Za-z]:/", path), "Use the Windows host's SFTP drive path")
    name = path[1:] if windows else path
    args_list = ["install-apk", phone, name, "--via", host, "--project", args.project,
                 "--component", args.component, "--revision", args.revision, "--sha256", args.sha256,
                 "--expected-main", source["commit"]]
    if args.replace:
        args_list.append("--replace")
    ensure(all(re.fullmatch(r"[A-Za-z0-9_./:@-]+", token) for token in args_list), "Unsafe host parameter")
    launcher = ('python "%USERPROFILE%/.agents/skills/infra/scripts/infra.py"' if windows
                else 'python3 "$HOME/.agents/skills/infra/scripts/infra.py"')
    command = launcher+" "+" ".join(args_list)
    with adapters.client_identity(put.connection) as identity:
        key = adapters.pinned_host_key(put)
        transfer = adapters.sftp_transfer(put, key, identity, path, staged, new_directory=True)
        ensure(transfer["sha256"] == args.sha256, "Upload changed")
        try:
            reply = json.loads(adapters.ssh_exec(execute, key, identity, command))
            ensure(reply["target"] == phone and reply["via"] == host and reply["sha256"] == args.sha256
                   and reply["cmdb_commit"] == source["commit"] and reply["source_commit"] == args.revision
                   and reply["operation"] == "install" and reply["project"] == args.project
                   and reply["package_verified"] and not reply["launched"] and reply["conclusion"] == "success"
                   and reply["version_code"] and reply["version"], "Unexpected remote installation evidence")
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"Installation unconfirmed. Verify original package on the same host: {name}") from error
    return dict(reply, path="sftp-ssh-usb-adb", staging_path=name, connection=route["connection"])


def install_apk(source, args, *, read=None, run=None):
    """Run on the authorized USB host. Never dispatch a build, select another phone or launch."""
    import shutil
    ensure(source["kind"] == "main" and not source["read_only"], "Installation requires verified live main")
    graph = source["topology"]
    phone = find_node(graph, args.target)
    device = graph["nodes"][phone]
    ensure(device.get("via"), "Missing registered USB host")
    host = find_node(graph, args.via) if args.via else device["via"]
    ensure(not getattr(args, "expected_main", None) or args.expected_main == source["commit"],
           "CMDB changed during transfer")
    ensure(device["platform"].lower() == "android" and device.get("via") == host,
           "Run on the exact registered USB host")
    origin = self_node(graph, live=True)
    verify_only = getattr(args, "verify_only", False)
    if origin != host:
        ensure(not verify_only and getattr(args, "remote_dir", None), "Run on the USB host or specify --remote-dir")
    else:
        ensure(not getattr(args, "remote_dir", None), "Already on the USB host")
    route = resolve(source, phone, "adb.install", host)
    ensure(route["route"] == "usb" and "adb.shell" in route["operations"]
           and graph["endpoints"][route["endpoint"]]["transport"] == "usb", "Need USB install and verification")
    read = read or (lambda path: remote_json(source["repository"], source["commit"], path))
    routes = read("inventory.json")
    grant = cmdb.authorize(routes, graph["nodes"], args.project, "install", args.component, args.revision, phone)
    project = routes["projects"][args.project]
    meta = json.loads(_gh("api", "repos/"+project["repository"]))
    ensure(meta["id"] == project["repo_id"] and meta["full_name"] == project["repository"],
           "Unexpected business repository")
    fact = read(f"inventory/devices/{phone}.json")
    ensure(fact["schema"] == VERSION and fact["id"] == phone and fact["data"]["via"] == host, "Wrong phone record")
    serial = fact["data"].get("adb_serial", "")
    ensure(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", serial), "Missing registered USB serial")
    raw_apk = Path(args.apk)
    apk = raw_apk.parent.resolve() / raw_apk.name
    expected_name = Path(grant["artifact"]).name
    ensure(raw_apk.name not in ("", ".", "..") and not raw_apk.is_symlink()
           and apk.resolve() == apk and apk.is_file() and apk.name in (expected_name, "bundle.zip")
           and re.fullmatch("[a-f0-9]{64}", args.sha256), "Expected exact APK and SHA-256")
    package = grant["package"]

    tool = run or android_command

    def adb(*command):
        return tool("adb", "-s", serial, *command)

    def connected():
        verify_usb(serial, tool)

    with tempfile.TemporaryDirectory() as temp:
        staged = Path(temp)/expected_name
        if apk.name == "bundle.zip":
            identity = dict(project=args.project, repository=project["repository"], component=args.component,
                            commit=args.revision, entry=grant["artifact"])
            manifest = bundles.inspect_manifest(apk, identity)
            ensure(manifest["files"][grant["artifact"]] == args.sha256, "APK not in original manifest")
            with zipfile.ZipFile(apk) as z, z.open("bin/"+grant["artifact"]) as src, staged.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        else:
            shutil.copyfile(apk, staged)
        ensure(bundles.digest(staged) == args.sha256, "APK digest mismatch")
        if origin != host:
            result = forward_apk(source, args, origin, host, phone, staged)
            ensure(result["package"] == package, "Unexpected installed package")
            return result
        badging = tool("aapt", "dump", "badging", str(staged))
        match = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badging, re.M)
        ensure(match and match[1] == package, "APK identity mismatch")
        code, version = match[2], match[3]
        connected()
        if not verify_only:
            prior = adb("shell", "pm", "list", "packages", package).splitlines()
            ensure(all(line.startswith("package:") for line in prior), "Cannot determine installed package")
            if "package:"+package in prior:
                ensure(args.replace, "Already installed. Verify version or obtain replacement authorization")
            connected()
            ensure(bundles.digest(staged) == args.sha256, "APK changed before installation")
            result = adb("install", *(["-r"] if args.replace else []), str(staged))
            ensure("Success" in result.splitlines(), "Installation not confirmed. Inspect the same device")
    connected()
    installed = adb("shell", "dumpsys", "package", package)
    ensure(set(re.findall(r"(?m)^\s*versionCode=(\d+)\b", installed)) == {code}
           and set(re.findall(r"(?m)^\s*versionName=([^\r\n]+)", installed)) == {version}
           and f"Package [{package}]" in installed, "Installed version not verified. Do not reinstall automatically")
    return dict(project=args.project, operation="verify" if verify_only else "install", source_commit=args.revision, cmdb_commit=source["commit"],
                path="usb-adb", via=host, target=phone, package=package, version=version, version_code=code,
                artifact=expected_name, sha256=args.sha256, package_verified=True, launched=False,
                conclusion="success", pending=[])
