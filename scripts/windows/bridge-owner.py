"""Generic limited desktop-session bridge worker. Zero business hardcoding."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

BASE = Path(__file__).resolve().parent
API = "repositories/@REPO_ID@"
OWNER_ID = "@OWNER_ID@"
REPO = "@REPOSITORY@"
REPO_ID = "@REPO_ID@"
MANAGED_SCRIPTS = (
    "scripts/execute.py",
    "scripts/guard.py",
    "scripts/cmdb.py",
    "scripts/runtime.py",
    "scripts/adapters.py",
    "scripts/bundles.py",
    "scripts/topology.py",
)
MANAGED_DATA = (
    ".infra.json",
    "inventory.json",
    "contracts/schema.json",
    "topology/physical.json",
)


def check(value, message):
    if not value:
        raise ValueError(message)


def api(path, raw=False):
    extra = ["-H", "Accept: application/vnd.github.raw+json"] if raw else []
    result = subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", *extra, path],
        stderr=subprocess.DEVNULL, timeout=60)
    return result if raw else json.loads(result)


def _refresh_env():
    """Merge machine and user PATH/toolchain vars from registry without hardcoded paths."""
    if os.name != "nt":
        return
    import winreg
    def read_reg(hive, subkey, name):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return os.path.expandvars(str(val))
        except OSError:
            return ""
    sys_path = read_reg(winreg.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "Path")
    usr_path = read_reg(winreg.HKEY_CURRENT_USER, "Environment", "Path")
    parts = [p for p in (usr_path + os.pathsep + sys_path + os.pathsep + os.environ.get("PATH", "")).split(os.pathsep) if p]
    seen = set()
    unique = []
    for p in parts:
        key = p.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    os.environ["PATH"] = os.pathsep.join(unique)
    for var in ("JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "RUSTUP_HOME", "CARGO_HOME"):
        if not os.environ.get(var):
            val = read_reg(winreg.HKEY_CURRENT_USER, "Environment", var) or read_reg(
                winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", var)
            if val:
                os.environ[var] = val


def authorize(q, me):
    for key, pattern in (
        ("nonce", r"[a-f0-9]{32}"),
        ("sha", r"[a-f0-9]{40}"),
        ("version", r"[a-f0-9]{40}"),
        ("run", r"[1-9][0-9]*"),
        ("attempt", r"[1-9][0-9]*"),
        ("project", r"[a-z0-9][a-z0-9_.-]{0,99}"),
        ("component", r"[a-z0-9][a-z0-9_.-]{0,99}"),
        ("target", r"[a-z0-9][a-z0-9_.-]{0,99}"),
    ):
        check(re.fullmatch(pattern, str(q.get(key, ""))), "Invalid request " + key)
    check(q.get("operation") in ("build", "deploy", "start", "stop", "restart", "status"), "Invalid operation")
    check(q.get("source") in ("source", "artifact", "none"), "Invalid source")
    check(q.get("launch") in ("true", "false"), "Invalid launch flag")
    check(me["machine"].casefold() == os.environ["COMPUTERNAME"].casefold()
          and me["user"].casefold() == os.environ["USERNAME"].casefold(), "Wrong owner or host")
    check(str(api("user")["id"]) == str(OWNER_ID) and api(API + "/commits/main")["sha"] == q["sha"],
          "Wrong owner or stale CMDB main")
    run = api(f"{API}/actions/runs/{q['run']}")
    check(str(run["id"]) == q["run"] and str(run["run_attempt"]) == q["attempt"]
          and run["event"] == "workflow_dispatch"
          and run["path"] == ".github/workflows/deploy.yml"
          and run["head_branch"] == "main"
          and run["head_sha"] == q["sha"]
          and run["status"] == "in_progress"
          and str(run["actor"]["id"]) == str(OWNER_ID)
          and str(run["triggering_actor"]["id"]) == str(OWNER_ID),
          "Run does not authorize this request")
    authorized = False
    for attempt_idx in range(6):
        jobs = api(f"{API}/actions/runs/{q['run']}/attempts/{q['attempt']}/jobs?per_page=100")["jobs"]
        current = [j for j in jobs if j["name"] == "execute"]
        check(len(current) == 1 and current[0]["runner_name"] == "infra-" + me["id"]
              and current[0]["status"] == "in_progress", "Runner mismatch")
        if any(s["name"] == "Authorize private operation" and s["conclusion"] == "success"
               for s in current[0]["steps"]):
            authorized = True
            break
        if attempt_idx < 5:
            time.sleep(2)
    check(authorized, "Authorization step not verified")
    check(q["operation"] != "build" or (q["source"] == "source" and not q.get("artifact_id") and q["launch"] == "false"),
          "Invalid build request")
    check(q["operation"] != "deploy" or (q["source"] == "artifact" and bool(re.fullmatch(r"[1-9][0-9]*", str(q.get("artifact_id") or "")))),
          "Invalid deploy artifact")
    if q["operation"] in ("start", "stop", "restart", "status"):
        check(q["source"] == "none" and not q.get("artifact_id") and q["launch"] == "false", "Invalid control/status request")
    expected_title = "{operation} · {project}/{component} → {target} · {version} · {source} · launch={launch}".format(**q)
    check(run.get("display_title") == expected_title, "Run title does not match request")


def execute(q, me, work):
    os.environ["BRIDGE_RUNNER_DEVICE"] = me["id"]
    sha = q["sha"]
    files = list(MANAGED_SCRIPTS) + list(MANAGED_DATA) + [
        ".github/workflows/deploy.yml",
        f"inventory/runners/infra-{me['id']}.json",
    ]
    if q["target"] != me["id"]:
        files.append(f"inventory/devices/{q['target']}.json")
    for rel in files:
        dest = work / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(api(f"{API}/contents/{rel}?ref={sha}", raw=True))
    # Verify exact committed blob SHAs match git hash-object before executing scripts.
    subprocess.run(["git", "init", "-q"], cwd=work, check=True, timeout=30)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=work, check=True, timeout=30)
    for rel in (".github/workflows/deploy.yml", "scripts/execute.py"):
        meta = api(f"{API}/contents/{rel}?ref={sha}")
        local_blob = subprocess.check_output(["git", "hash-object", rel], cwd=work, text=True).strip()
        check(meta["type"] == "file" and meta["sha"] == local_blob, "Managed blob mismatch: " + rel)
    inputs = {
        "project": q["project"],
        "component": q["component"],
        "target": q["target"],
        "version": q["version"],
        "operation": q["operation"],
        "source": q["source"],
        "artifact_id": q.get("artifact_id") or "",
        "launch": q["launch"] == "true",
    }
    event_path = work / "event.json"
    event_path.write_text(json.dumps({"inputs": inputs}), encoding="utf-8")
    name = "infra-{run}-{attempt}".format(**q)
    out_dir = BASE / "out" / name
    stage_out = work / "handoff"
    incoming = BASE / "in" / name / "bundle.zip"
    env = dict(
        os.environ,
        GITHUB_EVENT_PATH=str(event_path),
        GITHUB_EVENT_NAME="workflow_dispatch",
        GITHUB_REF="refs/heads/main",
        GITHUB_REPOSITORY=REPO,
        GITHUB_REPOSITORY_ID=str(REPO_ID),
        GITHUB_ACTOR_ID=str(OWNER_ID),
        GITHUB_ACTOR=REPO.split("/")[0],
        GITHUB_TRIGGERING_ACTOR=REPO.split("/")[0],
        GITHUB_WORKFLOW_REF=REPO + "/.github/workflows/deploy.yml@refs/heads/main",
        GITHUB_SHA=sha,
        GITHUB_RUN_ID=q["run"],
        GITHUB_RUN_ATTEMPT=q["attempt"],
        RUNNER_NAME="infra-" + me["id"],
        INFRA_HANDOFF_DIR=str(stage_out),
    )
    if q["operation"] == "deploy":
        check(incoming.is_file(), "Missing verified incoming bundle.zip")
        env["INFRA_INCOMING_BUNDLE"] = str(incoming)
    env.pop("INFRA_PROJECT_READ", None)
    # Check out exact pinned blobs directly without needing a fake git commit, and bind runtime helpers to verified sha.
    runner_code = (
        "import json, os, sys; from pathlib import Path; "
        "sys.path.insert(0, str(Path.cwd()/'scripts')); "
        "import execute, guard, runtime; "
        "orig_git = runtime._git_out; orig_cj = runtime._committed_json; "
        "sha = os.environ['GITHUB_SHA']; "
        "def fake_git(r, *a): "
        "    if a == ('rev-parse', 'HEAD'): return sha\n"
        "    if len(a) == 2 and a[0] == 'rev-parse' and a[1].startswith(sha+':'): "
        "        return orig_git(r, 'hash-object', a[1].split(':', 1)[1])\n"
        "    return orig_git(r, *a)\n"
        "def fake_cj(r, rev, p): "
        "    if rev != sha: raise ValueError('wrong rev')\n"
        "    return json.loads((Path(r)/p).read_text(encoding='utf-8'))\n"
        "runtime._git_out = fake_git; runtime._committed_json = fake_cj; "
        "execute.main()"
    )
    log_dir = Path(os.environ["LOCALAPPDATA"]) / "DevInfra" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log = log_dir / (name + ".log")
    with log.open("xb") as out:
        rc = subprocess.run([sys.executable, "-I", "-c", runner_code], cwd=work, env=env,
                            stdout=out, stderr=subprocess.STDOUT, timeout=3000).returncode
    check(rc == 0, "Lifecycle executor failed; inspect local run log")
    receipt_src = stage_out / "receipt.json"
    check(receipt_src.is_file(), "Missing receipt.json")
    receipt = json.loads(receipt_src.read_text(encoding="utf-8"))
    check(receipt["project"] == q["project"] and receipt["component"] == q["component"]
          and receipt["operation"] == q["operation"] and receipt["source_commit"] == q["version"]
          and receipt["target"] == q["target"] and receipt["conclusion"] == "success",
          "Receipt mismatch")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    shutil.copyfile(receipt_src, out_dir / "receipt.json")
    receipt_sha = hashlib.sha256((out_dir / "receipt.json").read_bytes()).hexdigest()
    bundle_sha = None
    if q["operation"] == "build":
        bundle_src = stage_out / "bundle.zip"
        check(bundle_src.is_file(), "Missing bundle.zip")
        shutil.copyfile(bundle_src, out_dir / "bundle.zip")
        bundle_sha = hashlib.sha256((out_dir / "bundle.zip").read_bytes()).hexdigest()
    # Recompute platform from pinned node file to match execute.py naming.
    node_path = work / f"inventory/devices/{q['target']}.json"
    if node_path.is_file():
        plat = json.loads(node_path.read_text(encoding="utf-8"))["data"]["platform"]
    else:
        plat = json.loads((work / "topology/physical.json").read_text(encoding="utf-8"))["nodes"][q["target"]]["platform"]
    artifact = f"{q['project']}-{q['component']}-{plat}-{q['run']}-{q['attempt']}"
    return dict(receipt_sha256=receipt_sha, bundle_sha256=bundle_sha, artifact=artifact)


def main():
    os.environ.update(GH_HOST="github.com", GH_PROMPT_DISABLED="1", GIT_TERMINAL_PROMPT="0", PYTHONUTF8="1")
    _refresh_env()
    local = Path(os.environ["LOCALAPPDATA"])
    result = {"ok": False}
    try:
        request = (BASE / "request.json").read_bytes()
        check(len(request) < 4096, "Invalid request")
        q = json.loads(request)
        if re.fullmatch("[0-9a-f]{32}", str(q.get("nonce", ""))):
            result["nonce"] = q["nonce"]
        me = json.loads((BASE.parent / "self.json").read_bytes())
        authorize(q, me)
        with tempfile.TemporaryDirectory(prefix="di-", dir=local) as work:
            outcome = execute(q, me, Path(work))
        result.update(ok=True, **outcome)
    except Exception as exc:
        result["error"] = str(exc) if type(exc) is ValueError else type(exc).__name__
    (BASE / "result.json").write_text(json.dumps(result), encoding="utf-8")


if __name__ == "__main__":
    main()
