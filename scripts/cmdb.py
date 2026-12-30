"""Versioned CMDB storage. Only files under inventory are changed here."""
from datetime import date, datetime
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

VERSION = 3
GROUPS = ("devices", "tailscale", "windows", "services", "runners", "connections")
SHARED = ("windows_policy", "hosted_targets", "cloud", "domains")
INDEX = "inventory/assets.json"
RUNNER_OPS = ("build", "deploy", "start", "stop", "restart", "status")
PROJECT_OPS = (*RUNNER_OPS, "install")
PROJECT_KINDS = ("service", "desktop", "mobile")


def ensure(condition, message):
    if not condition:
        raise ValueError(message)


def valid_id(name):
    return bool(isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,99}", name) and not name.endswith(".")
                and not re.match(r"^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", name))


def check_date(value):
    ensure(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value),
           "Expected a calendar date")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError("Invalid calendar date") from None


@cache
def schema():
    return json.loads((Path(__file__).resolve().parents[1]/"contracts/schema.json").read_text(encoding="utf-8"))


def check_schema(root):
    """Validate actual files against their specific Draft 2020-12 definitions, never just the example set."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        raise ValueError("check --schema requires jsonschema") from None
    root = Path(root).resolve()
    Draft202012Validator.check_schema(schema())
    validator = Draft202012Validator(schema(), format_checker=FormatChecker())
    checks = {key: validator.evolve(schema=schema()["$defs"][key])
              for key in ("cmdb", "endpoint", "connection", "topology", "project")}

    def validate(key, value, path):
        error = next(checks[key].iter_errors(value), None)
        if error:
            # The validation message and instance can contain private values.
            rule = "/".join(map(str, error.schema_path))
            raise ValueError(f"{path.relative_to(root)}: {key} schema failed at {rule}")

    for group in GROUPS:
        for path in sorted((root/"inventory"/group).glob("*.json")):
            row = json.loads(path.read_text(encoding="utf-8"))
            validate("cmdb", row, path)
            if group == "services" and "endpoint" in row["data"]:
                validate("endpoint", row["data"]["endpoint"], path)
            if group == "connections":
                validate("connection", row["data"], path)
    routes = root/"inventory.json"
    if routes.exists():
        records = json.loads(routes.read_text(encoding="utf-8"))
        check_adapters(root, records)
        for project in records["projects"].values():
            if "schema" in project:
                validate("project", project, routes)
    graph = root/"topology/physical.json"
    if graph.exists() or (root/".infra.json").exists():
        validate("topology", json.loads(graph.read_text(encoding="utf-8")), graph)


def safe(value):
    if isinstance(value, dict):
        for k, v in value.items():
            ensure(not re.fullmatch(r"(?i)(password|passphrase|token|private[_-]?key|secret|p12|identity_file)", k),
                   "Secret field prohibited")
            safe(v)
    elif isinstance(value, list):
        for item in value:
            safe(item)
    elif isinstance(value, str):
        ensure(not re.search(r"PRIVATE KEY-----|AGE-SECRET-KEY-|github_pat_|gh[pousr]_[a-zA-Z0-9]{30,}", value),
               "Potential secret prohibited")


def shared(a):
    # inventory/assets.json holds cross-device settings only. Each resource lives in its own file.
    return dict(schema=VERSION, **{k: a[k] for k in SHARED})


def load(root):
    root = Path(root).resolve()
    ensure((root/INDEX).resolve() == root/INDEX, "Redirected inventory index")
    index = json.loads((root / INDEX).read_text(encoding="utf-8"))
    ensure(index.get("schema") == VERSION and set(index) == {"schema", *SHARED},
           "Unsupported inventory layout. Run bootstrap upgrade on a dedicated main clone")
    a = {k: index[k] for k in SHARED}
    for group in GROUPS:
        folder = root/"inventory"/group
        ensure(folder.resolve() == folder, "Redirected group")
        ensure(not any(p.is_dir() for p in folder.glob("*")), "Nested inventory group: " + group)
        rows = a[group] = {}
        for path in sorted(folder.glob("*.json")):
            ensure(path.resolve() == path and valid_id(path.stem), "Unsafe record path")
            row = json.loads(path.read_text(encoding="utf-8"))
            ensure(set(row) == {"schema","id","data"} and row["schema"] == VERSION and row["id"] == path.stem
                   and isinstance(row["data"], dict), "Invalid record: "+path.name)
            rows[row["id"]] = row["data"]
    folder = root/"inventory"
    ensure(all(p.name == "assets.json" for p in folder.glob("*.json")), "Unexpected inventory index")
    unknown = sorted(p.name for p in folder.iterdir() if p.is_dir() and p.name not in GROUPS)
    ensure(not unknown, "Unknown inventory group: " + ", ".join(unknown))
    safe(a)
    return a


def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def write(root, a, deletions=()):
    """Write every record. Only records named in deletions, as (group, id), may disappear."""
    root = Path(root).resolve()
    safe(a)
    ensure(set(a) == set(GROUPS + SHARED), "Unexpected inventory groups")
    for group, name in deletions:
        ensure(group in GROUPS and valid_id(name) and name not in a[group], "Invalid deletion")
        path = root / "inventory" / group / (name + ".json")
        ensure(path.resolve() == path and path.is_file(), "Missing or redirected record to delete")
        path.unlink()
    files = {}
    for group in GROUPS:
        for name, data in sorted(a[group].items()):
            ensure(valid_id(name) and isinstance(data, dict), "Invalid resource")
            files[f"inventory/{group}/{name}.json"] = dict(schema=VERSION, id=name, data=data)
    files[INDEX] = shared(a)
    changed = []
    for name, data in files.items():
        path = root / name
        ensure(path.resolve() == path, "Redirected path")
        body = json.dumps(data, ensure_ascii=False, indent=2).encode()+b"\n"
        if not path.exists() or path.read_bytes() != body:
            atomic(path, body)
            changed.append(name)
    ensure(load(root) == a, "Lossy conversion or unreviewed deletion")
    return changed


def merge(base, ours, theirs):
    """Merge independent resources. Concurrent edits to the same resource require review."""
    result = {}
    missing = object()

    def choose(old, left, right):
        ensure(left == old or right == old or left == right, "Concurrent resource edit. Re-read main and review")
        return right if left == old else left

    for key in SHARED:
        result[key] = choose(base[key], ours[key], theirs[key])
    for key in GROUPS:
        rows = result[key] = {}
        for name in sorted(base[key].keys() | ours[key].keys() | theirs[key].keys()):
            value = choose(*(v[key].get(name, missing) for v in (base, ours, theirs)))
            if value is not missing:
                rows[name] = value
    return result


def credentials(devices, projects, vault):
    entries = vault["entries"]
    safe(vault)
    from credentials import validate
    for cid, entry in entries.items():
        validate(cid, entry, entries, devices, projects)
        if entry["kind"] != "apple-signing":
            continue
        ensure(re.fullmatch("[A-Z0-9]{10}", entry["team_id"]) and entry["purpose"]
               and entry["certificate_type"] in ("Apple Development", "Apple Distribution", "Developer ID Application",
                                                  "Developer ID Installer")
               and entry["signing"] in ("keychain", "cloud") and entry["public"]
               and re.fullmatch("[0-9a-f]{64}", entry["fingerprint"])
               and date.fromisoformat(entry["valid_from"]) < date.fromisoformat(entry["expires"])
               and entry["status"] in ("active", "retired", "revoked"), "Invalid Apple certificate")
        for profile in entry.get("profiles", []):
            ensure(entries.get(profile, {}).get("kind") == "provisioning-profile", "Invalid provisioning profile")
    for device_id, device in devices.items():
        for cid, proof in device.get("verified", {}).get("recovery_tests", {}).items():
            item = entries.get(cid, {})
            ensure(device["platform"] == "macOS" and item.get("kind") == "apple-signing"
                   and item["class"] == "development" and proof["device"] == device_id
                   and proof["fingerprint"] == item["fingerprint"] and proof["operation"] == "isolated-recovery"
                   and proof["result"] == "passed" and proof["cleanup"] is True
                   and type(proof["run"]) is int and proof["run"] > 0
                   and re.fullmatch("[a-f0-9]{40}", proof["commit"])
                   and datetime.fromisoformat(proof["verified_at"]).tzinfo, "Invalid isolated recovery evidence")
    for obj in [*devices.values(), *projects.values()]:
        for grant in obj.get("signing_grants", []):
            cert = entries.get(grant["credential"], {})
            ensure(cert.get("kind") == "apple-signing" and grant["identity"] and
                   grant["team_id"] == cert["team_id"] and grant["scope"] in ("sign", "verify")
                   and grant.get("key_available") in ("unknown", "verified", "unavailable", "cloud")
                   and (not grant.get("signature_verified_on") or date.fromisoformat(grant["signature_verified_on"]))
                   and grant.get("release_authorized") in (True, False) and
                   (not grant.get("active", True) or cert["status"] == "active"), "Invalid signing grant")


def checksum(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",",":")).encode()).hexdigest()

def verification(row, source, destination, operation):
    ensure(row["schema"] == 1 and row["source"] == source and row["destination"] == destination
           and row["operation"] == operation and type(row["run"]) is int and row["run"] > 0
           and re.fullmatch("[a-f0-9]{40}",row["commit"]) and re.fullmatch("[a-f0-9]{64}",row["sha256"])
           and type(row["owner_session_locked"]) is bool and datetime.fromisoformat(row["verified_at"]).tzinfo,
           "Invalid service verification")


def projects(routes, nodes):
    """Legacy records are preserved for review but grant no operations to this runtime."""
    import bundles
    safe(routes)
    seen = set()
    for key, project in routes["projects"].items():
        ensure(isinstance(project, dict), "Malformed project")
        if "schema" not in project:
            ensure("grants" not in project, "Version required for project permissions")
            continue
        ensure(valid_id(key) and project["schema"] == 1 and type(project["schema"]) is int
               and set(project) <= {"schema", "repository", "repo_id", "status", "grants", "signing_grants"}
               and re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", project["repository"])
               and project["repository"].split("/")[1] not in (".", "..")
               and type(project["repo_id"]) is int and project["repo_id"] > 0
               and project["status"] in ("active", "revoked") and isinstance(project["grants"], list),
               "Invalid project authorization")
        aliases = {project["repository"].casefold(), project["repo_id"]}
        ensure(not seen.intersection(aliases), "Ambiguous project identity")
        seen.update(aliases)
        grants, defaults = set(), set()
        for g in project["grants"]:
            op = g["operation"]
            target = g["target"]
            ensure(op in PROJECT_OPS and valid_id(g["component"]) and valid_id(target)
                   and type(g.get("defaultTarget", False)) is bool and re.fullmatch("[a-f0-9]{40}", g["revision"]),
                   "Invalid operation or version")
            allowed = {"operation", "kind", "component", "target", "revision", "entry", "artifact",
                       "defaultTarget", "evidence"}
            if op in RUNNER_OPS:
                allowed |= {"adapter", "package", "activity"}
            else:
                allowed |= {"package", "activity"}
            ensure(set(g) <= allowed, "Unexpected grant field")
            if "kind" in g:
                ensure(g["kind"] in PROJECT_KINDS, "Invalid component kind")
            if nodes is not None and project["status"] == "active":
                ensure(target in nodes and nodes[target]["platform"] != "external", "Unknown private target")
                is_android = nodes[target]["platform"].lower() == "android"
                if is_android:
                    ensure(op != "build", "Android device cannot execute build")
                    ensure(g.get("kind", "mobile") == "mobile", "Android target requires mobile kind")
                    host = nodes[target].get("via")
                    ensure(host in nodes and nodes[host]["platform"] != "external"
                           and nodes[host].get("status", "active") == "active"
                           and nodes[host].get("lifecycle", "active") == "active",
                           "Android target requires an active registered via host")
                    ensure("package" in g, "Android grant requires package")
                    if op in ("start", "restart"):
                        ensure("activity" in g, "Android start/restart requires activity")
                elif "kind" in g:
                    ensure(g["kind"] in ("service", "desktop"), "Non-Android target kind must be service or desktop")
            ensure(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@/-]{0,199}", g["entry"]), "Invalid project path")
            bundles.safe_name(g["entry"])
            if op in ("build", "deploy", "install"):
                ensure("artifact" in g, "Artifact required for " + op)
            if "artifact" in g:
                ensure(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@/-]{0,199}", g["artifact"]), "Invalid project path")
                bundles.safe_name(g["artifact"])
            if "package" in g:
                ensure(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", g["package"]),
                       "Expected Android package")
            if "activity" in g:
                ensure("package" in g and re.fullmatch(r"\.?[A-Za-z][A-Za-z0-9_.]*", g["activity"]),
                       "Expected Android activity with package")
            if op in RUNNER_OPS:
                adapter = g["adapter"]
                ensure(isinstance(adapter, dict) and set(adapter) == {"workflow", "executor", "job", "step"}
                       and all(re.fullmatch("[0-9a-f]{40}", adapter[k]) for k in ("workflow", "executor"))
                       and all(re.fullmatch(r"[^\x00-\x1f]{1,120}", adapter[k]) for k in ("job", "step")),
                       "Expected reviewed adapter and required job/step")
                if g.get("kind") == "mobile" and op == "deploy":
                    ensure("package" in g and g["artifact"].lower().endswith(".apk"),
                           "Expected Android package and APK artifact")
            else:
                ensure("adapter" not in g and "package" in g and g["artifact"].lower().endswith(".apk"),
                       "Expected Android package")
            scope = (op, g["component"], g["revision"])
            ensure((*scope, target) not in grants, "Duplicate authorization")
            grants.add((*scope, target))
            if g.get("defaultTarget"):
                ensure(scope not in defaults, "Ambiguous default target")
                defaults.add(scope)
            if "evidence" in g:
                ev = g["evidence"]
                ensure(set(ev) in ({"sha256"}, {"sha256", "run", "attempt"})
                       and re.fullmatch("[a-f0-9]{64}", ev["sha256"])
                       and all(type(ev[k]) is int and ev[k] > 0 for k in ev if k != "sha256"),
                       "Invalid acceptance evidence")


def authorize(routes, nodes, project_id, operation, component, revision, target=None):
    projects(routes, None)
    project = routes["projects"].get(project_id, {})
    if project.get("schema") != 1 or project.get("status") != "active":
        raise PermissionError("Project missing, legacy or revoked. Review authorization")
    matches = [g for g in project["grants"] if g["operation"] == operation and g["component"] == component
               and g["revision"] == revision and (target is None or g["target"] == target)]
    if target is None and len(matches) > 1:
        matches = [g for g in matches if g.get("defaultTarget")]
    if len(matches) != 1:
        raise PermissionError("Missing or ambiguous authorization for operation, target, component and version")
    chosen = matches[0]
    device = nodes.get(chosen["target"], {"status": "missing"})
    if device.get("status", "active") != "active" or device.get("lifecycle", "active") != "active":
        raise PermissionError("Inactive target")
    return chosen


def check_adapters(root, routes):
    """Reject a candidate whose private lifecycle authorization pins different adapter content."""
    import subprocess
    hashes = {}
    root = Path(root).resolve()
    marker = root/".infra.json"
    built_in = marker.is_file() and json.loads(marker.read_bytes()).get("build_image")
    facts = None
    for project in routes["projects"].values():
        if project.get("schema") != 1 or project.get("status") != "active":
            continue
        for grant in project["grants"]:
            if grant["operation"] not in RUNNER_OPS:
                continue
            if built_in and grant["operation"] == "build":
                if facts is None:
                    facts = load(root)
                node = grant["target"]
                runner = facts["runners"].get("infra-"+node, {})
                ensure(facts["devices"][node]["platform"] == "linux"
                       and Path(grant["entry"]).suffix in (".py", ".sh")
                       and grant["adapter"]["job"] == "execute"
                       and grant["adapter"]["step"] == "Execute lifecycle operation"
                       and runner.get("device") == node and runner.get("service_verified") is True
                       and any(c["from"] == node and c["route"] == "outbound" and "actions.pull" in c["operations"]
                               and c.get("status", "active") == "active" for c in facts["connections"].values()),
                       "Grant incompatible with the isolated Linux build adapter")
            for field, path in (("workflow", ".github/workflows/deploy.yml"), ("executor", "scripts/execute.py")):
                if field not in hashes:
                    target = root/path
                    ensure(target.is_file() and target.resolve() == target, "Missing or redirected private adapter")
                    hashes[field] = subprocess.check_output(["git", "hash-object", path], cwd=root,
                                                            timeout=15, text=True).strip()
                ensure(grant["adapter"][field] == hashes[field], "Adapter digest differs from approved route")
