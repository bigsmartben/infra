"""Protocol adapters. One definition per protocol, shared by the topology builder and the executors."""
import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import tempfile
import time

from urllib.parse import quote

import cmdb

# protocol -> endpoint feature -> operations the adapter can perform through that feature
PROTOCOLS = {
    "ssh": {"exec": ("ssh.exec",), "sftp": ("sftp.get", "sftp.put", "sftp.list"), "git": ("git.fetch", "git.push")},
    "https": {"api": ("https.request",), "actions": ("actions.pull", "actions.dispatch", "actions.download")},
    "postgresql": {"sql": ("postgresql.query",)},
    "adb": {"shell": ("adb.shell",), "install": ("adb.install",)},
    "ssh-agent": {"sign": ("ssh-agent.sign",)},
}
TRANSPORTS = ("tcp", "named-pipe", "unix-socket", "usb", "local")
LOCAL = ("named-pipe", "unix-socket", "local")
INTERFACES = ("tailscale", "public", "loopback", "lan")
ROUTES = ("tailscale", "public", "git", "local", "usb", "outbound")
EXECUTABLE = ("ssh.exec", "sftp.get", "sftp.put", "sftp.list", "actions.dispatch", "actions.download")


def ensure(condition, message):
    if not condition:
        raise ValueError(message)


def operations(protocol, features):
    ensure(protocol in PROTOCOLS, "Unknown protocol: " + str(protocol))
    known = PROTOCOLS[protocol]
    ensure(isinstance(features, list) and features and set(features) <= set(known),
           "Unsupported features for " + protocol)
    return sorted({op for feature in features for op in known[feature]})


def all_operations():
    return sorted({op for features in PROTOCOLS.values() for ops in features.values() for op in ops})


def effective(endpoint, granted):
    """adapter operations ∩ enabled endpoint features ∩ directed grant."""
    return sorted(set(operations(endpoint["protocol"], endpoint["features"])) & set(granted))


def allowed_path(path, scopes):
    """Absolute POSIX path under one of the granted prefixes. No traversal or ambiguity."""
    ensure(isinstance(path, str) and path.startswith("/") and "\\" not in path and "\0" not in path
           and ".." not in path.split("/"), "Remote path must be absolute and normalized")
    ensure(not re.search(r'[\x00-\x1f"]', path), "Invalid SFTP path")
    normal = posixpath.normpath(path)
    ensure(normal == path.rstrip("/") or (path == "/" and normal == "/"), "Remote path must be normalized")
    if not scopes:
        return normal
    for scope in scopes:
        root = posixpath.normpath(scope)
        if normal == root or normal.startswith(root.rstrip("/") + "/"):
            return normal
    raise PermissionError("Path outside granted scope")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def redact(text):
    text = re.sub(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}", "[token]", text)
    return re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[key]", text)


class Plan:
    """A resolved, pre-checked request: one connection, one operation, from the current node."""

    def __init__(self, topology, source, connection_id, operation):
        connection = topology["connections"].get(connection_id)
        ensure(connection and connection["from"] == source, "No registered connection from " + source)
        if operation not in connection["operations"]:
            raise PermissionError(operation + " is not granted on " + connection_id)
        ensure(operation in EXECUTABLE, operation + " has no executable adapter in this release")
        self.connection, self.operation = connection, operation
        self.endpoint = topology["endpoints"][connection["to"]]
        self.node = topology["nodes"][self.endpoint["node"]]

    def address(self):
        route = self.connection["route"]
        if route == "tailscale":
            interface = [i for i in self.node.get("interfaces", []) if i["name"] == "tailscale"]
            ensure(interface and interface[0].get("address"), "Missing Tailscale address")
            return interface[0]["address"]
        ensure(route == "public" and self.node.get("hostname"), "Route has no network address")
        return self.connection.get("address") or self.node["hostname"]


def ssh_options(known, identity=None):
    options = ["-F", "NUL" if os.name == "nt" else "/dev/null", "-o", "UserKnownHostsFile=" + str(known),
               "-o", "GlobalKnownHostsFile=none",
               "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
               "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10",
               "-o", "PreferredAuthentications=publickey"]
    if identity:
        options += ["-i", str(identity), "-o", "IdentitiesOnly=yes"]
    return options


def _known_hosts(folder, plan, host_key):
    ensure(re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", host_key or ""), "Pinned host key required")
    known = Path(folder) / "known_hosts"
    port = plan.endpoint.get("port", 22)
    name = plan.address() if port == 22 else "[" + plan.address() + "]:" + str(port)
    known.write_text(name + " " + host_key + "\n", encoding="ascii")
    return known


def fingerprint(key):
    import base64
    blob = base64.b64decode(key.split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def keyscan(address, port=22, runner=None):
    """Fetch ssh-ed25519 host key; fall back when Windows OpenSSH 9.5p2 ssh-keyscan hits unsupported KEX."""
    args = ["ssh-keyscan", "-T", "10", "-t", "ed25519", "-p", str(port), address]
    if runner is not None:
        return runner(args)
    try:
        output = run(args, timeout=30)
        if "ssh-ed25519 " in output:
            return output
    except RuntimeError:
        pass
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            alt = Path(git).resolve().parents[1] / "usr/bin/ssh-keyscan.exe"
            if alt.is_file():
                try:
                    output = run([str(alt), *args[1:]], timeout=30)
                    if "ssh-ed25519 " in output:
                        return output
                except RuntimeError:
                    pass
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "known_hosts"
        subprocess.run(["ssh", "-n", "-T", "-F", "NUL" if os.name == "nt" else "/dev/null",
                        "-o", "UserKnownHostsFile=" + str(probe), "-o", "GlobalKnownHostsFile=none",
                        "-o", "HashKnownHosts=no", "-o", "BatchMode=yes",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", "PreferredAuthentications=none",
                        "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=10",
                        "-p", str(port), "nobody@" + address],
                       capture_output=True, timeout=20)
        if probe.is_file():
            text = probe.read_text(encoding="utf-8", errors="replace")
            if "ssh-ed25519 " in text:
                return text
    raise PermissionError(f"Host {address}:{port} unreachable")


def pinned_host_key(plan, runner=None):
    """Fetch the host key and accept it only if it matches the registered fingerprint."""
    expected = plan.connection.get("host_fingerprint") or plan.endpoint.get("host_fingerprint")
    ensure(expected, "No registered host fingerprint for this endpoint")
    lines = keyscan(plan.address(), plan.endpoint.get("port", 22), runner=runner).splitlines()
    keys = [" ".join(line.split()[1:3]) for line in lines if line and not line.startswith("#")]
    match = [k for k in keys if re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", k) and fingerprint(k) == expected]
    if not match:
        raise PermissionError("Host identity changed or unreachable. Expected " + expected)
    return match[0]


@contextmanager
def client_identity(connection, runner=None):
    """Pin one public key and require the local Agent to prove possession before connecting."""
    runner = runner or run
    expected = connection.get("client_fingerprint")
    ensure(expected, "Missing registered client fingerprint")
    path = connection.get("identity")
    if path:
        full = Path(path).expanduser()
        public = full if full.suffix == ".pub" else full.with_name(full.name + ".pub")
        ensure(public.is_absolute() and public.is_file(), "Missing registered public key")
        lines = public.read_text(encoding="utf-8").splitlines()
    else:
        lines = runner(["ssh-add", "-L"]).splitlines()
    keys = [" ".join(line.split()[:2]) for line in lines if line.strip()]
    matches = [k for k in keys if re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", k)
               and fingerprint(k) == expected]
    ensure(len(matches) == 1, "Registered client fingerprint not found or ambiguous")
    with tempfile.TemporaryDirectory() as tmp:
        selected = Path(tmp) / "client.pub"
        selected.write_text(matches[0] + "\n", encoding="ascii")
        runner(["ssh-add", "-T", str(selected)])
        yield selected


def run(args, timeout=120, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode}): "
                           + redact(result.stderr.decode("utf-8", "replace"))[-400:])
    return result.stdout.decode("utf-8", "replace")


def ssh_exec(plan, host_key, identity, command, runner=run):
    ensure(plan.operation == "ssh.exec", "Expected ssh.exec")
    ensure(isinstance(command, str) and command and "\n" not in command, "Single non-interactive command")
    with tempfile.TemporaryDirectory() as tmp:
        known = _known_hosts(tmp, plan, host_key)
        args = ["ssh", "-n", "-T", *ssh_options(known, identity),
                "-p", str(plan.endpoint.get("port", 22)), plan.connection["user"] + "@" + plan.address(), command]
        return runner(args).strip()


def sftp_transfer(plan, host_key, identity, remote, local, runner=run, *, new_directory=False):
    """get or put one file within the granted path scope, then compare SHA-256 on the local side."""
    ensure(plan.operation in ("sftp.get", "sftp.put", "sftp.list"), "Expected an SFTP operation")
    remote = allowed_path(remote, plan.connection.get("paths"))
    local = Path(local)
    ensure(not re.search(r'[\x00-\x1f"]', local.resolve().as_posix()), "Invalid local transfer path")
    with tempfile.TemporaryDirectory() as tmp:
        known = _known_hosts(tmp, plan, host_key)
        batch = Path(tmp) / "batch"
        quoted = '"' + remote.replace('"', '\\"') + '"'
        if plan.operation == "sftp.get":
            ensure(not local.exists(), "Refuse to overwrite local file")
            part = local.with_name(local.name + ".part")
            ensure(not part.exists(), "Remove stale partial download first")
            batch.write_text(f'get {quoted} "{part.resolve().as_posix()}"\n', encoding="utf-8")
        elif plan.operation == "sftp.put":
            ensure(local.is_file(), "Local file missing")
            create = ""
            if new_directory:
                parent = allowed_path(posixpath.dirname(remote), plan.connection.get("paths"))
                ensure(re.fullmatch(r"/[A-Za-z0-9_./:-]+/infra-[0-9a-f]{32}", parent), "Unexpected staging path")
                create = f'mkdir "{parent}"\n'
            batch.write_text(create + f'put "{local.resolve().as_posix()}" {quoted}\n', encoding="utf-8")
        else:
            batch.write_text(f"ls -l {quoted}\n", encoding="utf-8")
        args = ["sftp", "-q", "-b", str(batch), *ssh_options(known, identity),
                "-P", str(plan.endpoint.get("port", 22)), plan.connection["user"] + "@" + plan.address()]
        output = runner(args, timeout=900)
    if plan.operation == "sftp.list":
        return dict(operation="sftp.list", path=remote, listing=output.strip().splitlines()[-50:])
    if plan.operation == "sftp.get":
        os.replace(part, local)
    return dict(operation=plan.operation, path=remote, local=str(local), size=local.stat().st_size,
                sha256=sha256_file(local))


# ---------------------------------------------------------------- github-actions

def gh(*args, timeout=60):
    env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1", GH_NO_COLOR="1")
    result = subprocess.run(["gh", *args], capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError("gh " + args[0] + " failed: " + redact(result.stderr.decode("utf-8", "replace"))[-300:])
    return result.stdout.decode("utf-8-sig")


def _recent_runs(repo, workflow, api, ref="main"):
    path = (f"repos/{repo}/actions/workflows/{workflow}/runs?event=workflow_dispatch"
            f"&branch={quote(ref, safe='')}&per_page=100")
    return api(path)["workflow_runs"]


def _recover_run(saved, api):
    """A time window and a shared CMDB revision alone do not identify a build."""
    repo, workflow = saved["repo"], saved["workflow"]
    matches = []
    recent = _recent_runs(repo, workflow, api, saved.get("ref", "main"))
    ensure(len(recent) < 100 or any(row["created_at"] < saved["since"] for row in recent),
           "Incomplete recovery window. Inspect original runs, do not resend")
    for row in recent:
        if (row["id"] in saved["previous"] or row["head_sha"] != saved["sha"]
                or row["created_at"] < saved["since"] or row["actor"]["id"] != saved["actor_id"]):
            continue
        if "inputs" not in row:
            row = api(f"repos/{repo}/actions/runs/{row['id']}")
        if (row.get("inputs") == saved["inputs"] and row.get("event") == "workflow_dispatch"
                and row.get("head_branch") == saved.get("ref", "main") and row.get("path") == ".github/workflows/" + workflow):
            matches.append(row["id"])
    ensure(len(matches) == 1, "Pending dispatch cannot be uniquely verified. Inspect runs, do not resend")
    return matches[0]


def dispatch(repo, workflow, inputs, sha, actor_id, state, api=None, call=None, *, ref="main", repo_id=None,
             checks=None):
    """Dispatch at most once per state file. On timeout, look up the existing run instead of resending."""
    api = api or (lambda path: json.loads(gh("api", path)))
    call = call or gh
    state = Path(state)
    request = dict(repo=repo, workflow=workflow, inputs=inputs, sha=sha, actor_id=actor_id)
    if checks is not None:
        request["checks"] = checks
    if repo_id is not None:
        request.update(ref=ref, repo_id=repo_id)
    ensure(repo_id is not None or ref == "main", "CMDB requires main")
    ensure(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", ref) and ".." not in ref
           and re.fullmatch(r"[0-9a-f]{40}", sha) and re.fullmatch(r"[\w.-]+\.ya?ml", workflow),
           "Invalid dispatch revision or workflow")
    ensure(not state.is_symlink(), "Refuse linked receipt")
    if state.exists():
        saved = json.loads(state.read_text(encoding="utf-8"))
        ensure(all(saved.get(k) == v for k, v in request.items()),
               "Saved dispatch belongs to a different request. Inspect the original run")
        if saved.get("run"):
            ensure(type(saved["run"]) is int and saved["run"] > 0, "Invalid run ID")
            return saved["run"]
        run_id = _recover_run(saved, api)
    else:
        info = api(f"repos/{repo}/actions/workflows/{workflow}")
        ensure(info.get("state") == "active" and info.get("path") == ".github/workflows/" + workflow,
               "Expected an active registered workflow")
        previous = [row["id"] for row in _recent_runs(repo, workflow, api, ref)]
        ensure(api(f"repos/{repo}/commits/{quote(ref, safe='')}")["sha"] == sha, "Remote ref moved")
        saved = dict(request, previous=previous, since=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time()-5)))
        # Exclusive reservation prevents two clients sharing this path from sending twice.
        with state.open("x", encoding="utf-8") as stream:
            json.dump(saved, stream)
        args = ["workflow", "run", workflow, "-R", repo, "--ref", ref]
        for key, value in sorted(inputs.items()):
            args += ["-f", f"{key}={value}"]
        output = call(*args).strip()
        match = re.fullmatch(r"https://github\.com/" + re.escape(repo) + r"/actions/runs/(\d+)", output)
        run_id = int(match.group(1)) if match else _recover_run(saved, api)
    cmdb.atomic(state, json.dumps(dict(saved, run=run_id)).encode())
    return run_id


def remember_attempt(state, info):
    """Pin the first verified attempt. A later rerun cannot silently replace it."""
    path = Path(state)
    saved = json.loads(path.read_text(encoding="utf-8"))
    ensure(saved["run"] == info["run"], "Receipt run changed")
    ensure(saved.get("attempt", info["attempt"]) == info["attempt"], "Attempt changed. Recover the original run")
    if "attempt" not in saved:
        cmdb.atomic(path, json.dumps(dict(saved, attempt=info["attempt"])).encode())


def verify_run(repo, run_id, workflow, sha, actor_id, runner=None, api=None, *, ref="main", repo_id=None,
               required=(), steps=(), attempt=None, event="workflow_dispatch"):
    api = api or (lambda path: json.loads(gh("api", path)))
    url = f"repos/{repo}/actions/runs/{run_id}"
    if attempt is not None:
        url += f"/attempts/{attempt}"
    run_info = api(url)
    ensure(attempt is None or attempt == run_info["run_attempt"], "Wrong attempt")
    if repo_id is not None:
        ensure(run_info["repository"]["id"] == repo_id, "Unexpected run repository")
    ensure(run_info["path"] == ".github/workflows/" + workflow and run_info["head_sha"] == sha
           and run_info["head_branch"] == ref and run_info["event"] == event
           and event in ("workflow_dispatch", "push", "pull_request")
           and run_info["actor"]["id"] == actor_id and run_info["triggering_actor"]["id"] == actor_id
           and run_info["id"] == run_id, "Run does not match workflow, revision or actor")
    jobs = []
    if run_info["status"] == "completed":
        ensure(run_info["conclusion"] == "success",
               f"Run {run_id} attempt {run_info['run_attempt']} concluded {run_info['conclusion']}")
        path = url if attempt is not None else url + "/attempts/" + str(run_info["run_attempt"])
        page = 1
        while True:
            data = api(f"{path}/jobs?per_page=100&page={page}")
            jobs.extend(data["jobs"])
            if len(jobs) >= data.get("total_count", len(jobs)):
                break
            ensure(data["jobs"], "Incomplete jobs")
            page += 1
        for name in required:
            matches = [j for j in jobs if j["name"] == name]
            ensure(len(matches) == 1 and matches[0]["conclusion"] == "success"
                   and (not runner or matches[0]["runner_name"] == runner), "Required job missing or unsuccessful")
        for name, step in steps:
            matches = [s for j in jobs if j["name"] == name for s in j.get("steps", []) if s["name"] == step]
            ensure(name in required and len(matches) == 1 and matches[0]["conclusion"] == "success",
                   "Required step missing or unsuccessful")
        if runner:
            ensure(any(j["runner_name"] == runner and j["conclusion"] == "success" for j in jobs),
                   "Expected runner did not complete the job")
    return dict(run=run_id, attempt=run_info["run_attempt"], url=run_info["html_url"], sha=sha,
                status=run_info["status"], conclusion=run_info.get("conclusion"),
                runners=sorted({j["runner_name"] for j in jobs if j.get("runner_name")}))


def extract_artifact(archive, expected, folder):
    """Check the downloaded archive itself, then materialize only regular files in a fresh tree."""
    import bundles
    import zipfile
    ensure(re.fullmatch("sha256:[0-9a-f]{64}", expected or "")
           and sha256_file(archive) == expected[7:], "Artifact digest mismatch")
    files = {}
    with zipfile.ZipFile(archive) as z:
        members = z.infolist()
        ensure(len(members) <= 25000 and sum(i.file_size for i in members) <= 2**31, "Oversized artifact")
        seen = set()
        for member in members:
            name = member.filename.removesuffix("/")
            bundles.safe_name(name)
            ensure(name.casefold() not in seen and (member.external_attr >> 16) & 0o170000 != 0o120000,
                   "Duplicate or linked artifact member")
            seen.add(name.casefold())
            if member.is_dir():
                continue
            target = folder/name
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(member) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            files[name] = sha256_file(target)
    ensure(files, "Artifact is empty")
    return files


def fetch_archive(repo, artifact_id, path):
    with path.open("xb") as out:
        result = subprocess.run(["gh", "api", f"repos/{repo}/actions/artifacts/{artifact_id}/zip"],
                                stdout=out, stderr=subprocess.PIPE, timeout=600,
                                env=dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1"))
    ensure(result.returncode == 0, "Artifact unavailable or access denied")


def download(repo, run_id, name, folder, api=None, *, artifact_id=None, fetch=None, verify=None):
    """Download by immutable ID only. Never launch, rebuild or look up the latest release."""
    api = api or (lambda path: json.loads(gh("api", path)))
    folder = Path(folder).absolute()
    ensure(not folder.is_symlink() and (not folder.exists() or (folder.is_dir() and not any(folder.iterdir()))),
           "Use an empty download directory")
    items = []
    page = 1
    while True:
        data = api(f"repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}")
        items += data["artifacts"]
        if len(items) >= data.get("total_count", len(items)):
            break
        ensure(data["artifacts"], "Incomplete artifact list")
        page += 1
    items = [a for a in items if not a["expired"] and (name is None or a["name"] == name)
             and (artifact_id is None or a["id"] == artifact_id)]
    ensure(len(items) == 1, "Artifact missing, expired or ambiguous")
    item = items[0]
    ensure(type(item["id"]) is int and item["id"] > 0 and item.get("digest"), "Missing artifact ID or digest")
    folder.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as temp:
        archive, stage = Path(temp)/"download.zip", Path(temp)/"payload"
        (fetch or fetch_archive)(repo, item["id"], archive)
        files = extract_artifact(archive, item["digest"], stage)
        if verify:
            verify(stage)
        if folder.exists():
            ensure(not any(folder.iterdir()), "Download directory changed")
            for entry in stage.iterdir():
                ensure(not (folder/entry.name).exists(), "Output already exists")
                entry.rename(folder/entry.name)
        else:
            stage.rename(folder)
    return dict(artifact=item["id"], name=item["name"], digest=item["digest"], files=files,
                archive_verified=True)


def recover(state, api=None, attempt=None, download_dir=None, artifact_id=None, fetch=None):
    """Read only. Never call dispatch, even when the receipt or the remote run is missing."""
    api = api or (lambda path: json.loads(gh("api", path)))
    path = Path(state)
    ensure(path.is_file() and not path.is_symlink(), "Missing receipt. Inspect the original run, do not resend")
    saved = json.loads(path.read_text(encoding="utf-8"))
    return query_run(saved, api, attempt, download_dir, artifact_id, fetch)


def query_run(saved, api, attempt=None, download_dir=None, artifact_id=None, fetch=None):
    """Verify an existing run independently of the current branch, checkout and dispatch path."""
    repo, workflow = saved["repo"], saved["workflow"]
    ensure(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo) and repo.split("/")[1] not in (".", "..")
           and re.fullmatch(r"[\w.-]+\.ya?ml", workflow) and re.fullmatch("[a-f0-9]{40}", saved["sha"]),
           "Invalid receipt")
    ensure(api("user")["id"] == saved["actor_id"], "Check original actor")
    expected = saved.get("repo_id") or saved.get("checks", {}).get("instance_id")
    if "repo_id" not in saved:
        import runtime
        binding, _ = runtime.bound_main()
        ensure(binding["repository"] == repo and binding["owner_id"] == saved["actor_id"]
               and (not expected or binding["repo_id"] == expected), "Wrong bound CMDB for recovery")
    if expected:
        ensure(api("repos/"+repo)["id"] == expected, "Repository identity changed")
    run_id = saved.get("run") or _recover_run(saved, api)
    if attempt is None:
        attempt = saved.get("attempt")
    else:
        ensure(saved.get("attempt", attempt) == attempt, "Receipt identifies another attempt")
    ensure(type(run_id) is int and run_id > 0 and (attempt is None or (type(attempt) is int and attempt > 0)),
           "Invalid run or attempt")
    checks = saved.get("checks", {})
    event = saved.get("event", "workflow_dispatch")
    ensure(event == "workflow_dispatch" or (saved.get("repo_id") and saved.get("run") and not checks.get("bundle")
                                             and not checks.get("lifecycle")),
           "Only identified business runs support a different event")
    info = verify_run(repo, run_id, workflow, saved["sha"], saved["actor_id"], api=api,
                      ref=saved.get("ref", "main"), repo_id=expected, attempt=attempt, event=event,
                      runner=checks.get("runner"), required=checks.get("required", []), steps=checks.get("steps", []))
    result = dict(info, repository=repo, workflow=workflow, dispatched=False, pending=[],
                  operation="query", path="github-actions", project=repo, target=saved.get("ref", "main"), event=event)
    if not checks:
        result["pending"].append("original job and step requirements unavailable")
    identity = checks.get("bundle")
    lifecycle = checks.get("lifecycle")
    if identity:
        result.update(project=identity["project"], target=saved["inputs"]["target"], source_commit=identity["commit"],
                      cmdb_commit=saved["sha"], component=identity["component"], path="cmdb-runner")
    elif lifecycle:
        result.update(project=lifecycle["project"], target=lifecycle["target"],
                      executor_node=lifecycle["executor_node"], source_commit=lifecycle["commit"],
                      cmdb_commit=saved["sha"], component=lifecycle["component"],
                      operation=lifecycle["operation"], kind=lifecycle.get("kind"), path="cmdb-runner")
    ensure(download_dir or artifact_id is None, "Specify --download")
    if download_dir:
        ensure(info["status"] == "completed" and info["conclusion"] == "success" and artifact_id,
               "Supply the original artifact ID of a completed run")
        name, verify = None, None
        if identity:
            ensure(attempt is not None, "Verify the original attempt with --attempt before downloading")
            import bundles
            name = (f"{identity['project']}-{identity['component']}-{identity['platform']}"
                    f"-{run_id}-{info['attempt']}")
            def verify(stage):
                result["bundle_files"] = bundles.inspect_manifest(stage/"bundle.zip", identity)["files"]
                result["package_verified"] = True
        elif lifecycle:
            ensure(attempt is not None, "Verify the original attempt with --attempt before downloading")
            name = f"receipt-{run_id}-{info['attempt']}"
            def verify(stage):
                rec_path = stage / "receipt.json"
                ensure(rec_path.is_file() and not rec_path.is_symlink(), "Missing receipt.json")
                result["receipt"] = json.loads(rec_path.read_text(encoding="utf-8"))
        else:
            ensure(attempt is not None, "Specify --attempt when downloading a historical artifact")
            result["pending"].append("business package content and attempt association")
        result["artifact"] = download(repo, run_id, name, download_dir, api, artifact_id=artifact_id,
                                      fetch=fetch, verify=verify)
    elif lifecycle and info["status"] == "completed" and info["conclusion"] == "success":
        # Fetch the small structured lifecycle receipt when recovering a completed run.
        name = f"receipt-{run_id}-{info['attempt']}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dl = download(repo, run_id, name, Path(tmp) / "receipt", api, fetch=fetch)
                rec_path = Path(tmp) / "receipt" / "receipt.json"
                if rec_path.is_file():
                    result["receipt"] = json.loads(rec_path.read_text(encoding="utf-8"))
                    result["receipt_artifact"] = dl["artifact"]
        except (ValueError, OSError, RuntimeError):
            result["pending"].append("lifecycle receipt unavailable")
    return result
