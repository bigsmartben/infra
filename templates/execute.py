"""Generic cross-project lifecycle executor. Zero business hardcoding."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

import adapters
import bundles
import cmdb
import guard
import runtime
from cmdb import ensure

IMAGE = "@BUILD_IMAGE@"
REPO_ID = "@REPO_ID@"
OWNER_ID = "@OWNER_ID@"
REPOSITORY = "@REPOSITORY@"


def _sanitized_env(base_env=None):
    source = os.environ if base_env is None else base_env
    drop = re.compile(r"TOKEN|PASSWORD|SECRET|PRIVATE_KEY|SSH_AUTH_SOCK|^GH_|^GITHUB_|^ACTIONS_|^RUNNER_|^AGE_", re.I)
    return {k: v for k, v in source.items() if not drop.search(k)}


def _interpreter(entry):
    suffix = Path(entry).suffix.lower()
    if suffix == ".py":
        return [sys.executable]
    if suffix == ".sh":
        return ["/bin/sh"]
    if suffix == ".ps1":
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File"]
    raise ValueError("Unsupported entry suffix: " + suffix)


def _write_receipt(path, receipt):
    cmdb.safe(receipt)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return receipt


def _state_root():
    if os.environ.get("INFRA_EXECUTOR_ROOT"):
        return Path(os.environ["INFRA_EXECUTOR_ROOT"]).resolve()
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return (Path(os.environ["LOCALAPPDATA"]) / "DevInfra" / "apps").resolve()
    return (Path.home() / ".local" / "share" / "infra" / "apps").resolve()


def _component_dirs(approved):
    root = _state_root() / approved["project"] / approved["component"]
    deploy_dir = root / "current"
    state_dir = root / "state"
    deploy_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    return deploy_dir, state_dir


def _bundle_identity(approved, *, include_platform=True):
    identity = dict(
        project=approved["project"],
        repository=approved["repository"],
        component=approved["component"],
        entry=approved["artifact"],
    )
    if include_platform:
        identity["platform"] = approved["platform"]
        if approved.get("arch"):
            identity["arch"] = approved["arch"]
    return identity


def _pack_outputs(output_dir, work, approved, bundle_path):
    artifact = approved["artifact"]
    files = {}
    if output_dir.is_dir():
        for path in sorted(output_dir.rglob("*")):
            ensure(not path.is_symlink(), "Symlink output prohibited")
            if path.is_file():
                rel = path.relative_to(output_dir).as_posix()
                bundles.safe_name(rel)
                files[rel] = bundles.digest(path)
    if files:
        ensure(artifact in files, "Declared artifact missing from INFRA_OUTPUT_DIR")
        src_root = output_dir
    else:
        product = work / artifact
        ensure(product.resolve() == product and product.is_file() and product.stat().st_size > 0,
               "Missing declared output")
        files[artifact] = bundles.digest(product)
        src_root = work
    identity = _bundle_identity(approved, include_platform=True)
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundles.pack(bundle_path, identity, approved["revision"], src_root, files)
    bundles.inspect_manifest(bundle_path, dict(identity, commit=approved["revision"]))
    return files, bundles.digest(bundle_path)


def _materialize_source(approved, dest, token=None):
    """Fetch exact committed revision into an isolated tree with no .git metadata or credentials."""
    repo = approved["repository"]
    revision = approved["revision"]
    if token:
        meta = json.loads(subprocess.check_output(
            ["gh", "api", "repos/" + repo],
            env=dict(os.environ, GH_TOKEN=token, GH_HOST="github.com"),
            stderr=subprocess.PIPE, timeout=30))
        helper_env = dict(os.environ, GH_TOKEN=token, GH_HOST="github.com",
                          GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    else:
        owner = json.loads(subprocess.check_output(
            ["gh", "api", "user"],
            env=dict(os.environ, GH_HOST="github.com"),
            stderr=subprocess.PIPE, timeout=30))
        ensure(str(owner["id"]) == str(OWNER_ID), "Unexpected git user session")
        meta = json.loads(subprocess.check_output(
            ["gh", "api", "repos/" + repo],
            env=dict(os.environ, GH_HOST="github.com"),
            stderr=subprocess.PIPE, timeout=30))
        helper_env = dict(os.environ, GH_HOST="github.com", GIT_TERMINAL_PROMPT="0")
    ensure(meta["id"] == approved["repo_id"] and meta["full_name"].casefold() == repo.casefold()
           and not meta.get("archived"), "Unexpected business repository")
    with tempfile.TemporaryDirectory() as git_tmp:
        git_dir = Path(git_tmp).resolve()
        subprocess.run(["git", "init", "-q"], cwd=git_dir, env=helper_env, check=True, timeout=30)
        subprocess.run(["git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
                        "fetch", "--no-tags", "--depth=1", f"https://github.com/{repo}.git", revision],
                       cwd=git_dir, env=helper_env, check=True, capture_output=True, timeout=600)
        subprocess.run(["git", "checkout", "--detach", "-q", "FETCH_HEAD"],
                       cwd=git_dir, env=helper_env, check=True, capture_output=True, timeout=60)
        ensure(runtime._git_out(git_dir, "rev-parse", "HEAD") == revision, "Fetched unexpected revision")
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "checkout-index", "--all", "--prefix=" + dest.as_posix() + "/"],
                       cwd=git_dir, env=helper_env, check=True, capture_output=True, timeout=90)


def _fetch_verified_bundle(approved, artifact_id, dest_bundle, *, token=None, api=None, fetch=None):
    """Fetch and verify a previously built bundle.zip artifact from this CMDB instance."""
    ensure(re.fullmatch(r"[1-9][0-9]*", str(artifact_id)), "Invalid artifact ID")
    aid = int(artifact_id)
    cmdb_repo = os.environ.get("GITHUB_REPOSITORY") or REPOSITORY
    if api is None:
        env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1")
        if token:
            env["GH_TOKEN"] = token
        def api(path):
            out = subprocess.check_output(["gh", "api", path], env=env, stderr=subprocess.PIPE, timeout=60)
            return json.loads(out)
    item = api(f"repos/{cmdb_repo}/actions/artifacts/{aid}")
    ensure(not item.get("expired") and item.get("id") == aid and item.get("digest"),
           "Artifact missing, expired or lacks digest")
    run_id = int(item["workflow_run"]["id"])
    run_info = api(f"repos/{cmdb_repo}/actions/runs/{run_id}")
    ensure(run_info["path"] == ".github/workflows/deploy.yml"
           and run_info["head_branch"] == "main"
           and run_info["event"] == "workflow_dispatch"
           and run_info["conclusion"] == "success"
           and str(run_info["actor"]["id"]) == str(OWNER_ID)
           and str(run_info["triggering_actor"]["id"]) == str(OWNER_ID)
           and str(run_info["repository"]["id"]) == str(REPO_ID),
           "Artifact source run is untrusted")
    prefix = f"{approved['project']}-{approved['component']}-"
    ensure(item["name"].startswith(prefix), "Artifact does not match project/component")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "download.zip"
        if fetch is not None:
            fetch(cmdb_repo, aid, archive)
        else:
            env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1")
            if token:
                env["GH_TOKEN"] = token
            with archive.open("xb") as out:
                res = subprocess.run(["gh", "api", f"repos/{cmdb_repo}/actions/artifacts/{aid}/zip"],
                                     stdout=out, stderr=subprocess.PIPE, timeout=600, env=env)
                ensure(res.returncode == 0, "Artifact download failed")
        extracted = Path(tmp) / "extracted"
        adapters.extract_artifact(archive, item["digest"], extracted)
        src_bundle = extracted / "bundle.zip"
        ensure(src_bundle.is_file() and not src_bundle.is_symlink(), "Missing bundle.zip inside artifact")
        dest_bundle.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_bundle, dest_bundle)
    return dest_bundle


def _load_bundle_file(approved, bundle_path, extract_dir=None):
    identity = dict(_bundle_identity(approved, include_platform=(approved.get("kind") != "mobile")),
                    commit=approved["revision"])
    manifest = bundles.inspect_manifest(bundle_path, identity, dest=extract_dir)
    return manifest, bundles.digest(bundle_path)


def build_container(source, output, inputs, approved):
    revision = approved["revision"]
    ensure(approved["executor_platform"] == "linux" and source.resolve() == source and not output.exists(),
           "Expected fresh Linux workspace")
    ensure(runtime._git_out(source, "rev-parse", "HEAD") == revision and
           runtime._github_repo(runtime._git_out(source, "remote", "get-url", "origin")).casefold()
           == approved["repository"].casefold(), "Business checkout identity mismatch")
    entry, artifact = approved["entry"], approved["artifact"]
    interpreter = {".py": "python3", ".sh": "/bin/sh"}.get(Path(entry).suffix)
    ensure(interpreter and "@sha256:" in IMAGE, "Unsupported entry or toolchain")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder).resolve()
        subprocess.run(["git", "checkout-index", "--all", "--prefix="+work.as_posix()+"/"],
                       cwd=source, check=True, capture_output=True, timeout=90)
        ensure(runtime._git_out(source, "write-tree") == runtime._git_out(source, "rev-parse", "HEAD^{tree}"),
               "Unexpected staged changes")
        ensure((work/entry).resolve() == work/entry and (work/entry).is_file()
               and not (work/artifact).exists(), "Missing reviewed entry or pre-existing artifact")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_RUNTIME_DIR") if k in os.environ}
        ensure(os.geteuid() != 0, "Use a dedicated unprivileged Runner account")
        subprocess.run(["podman", "--remote=false", "run", "--rm", "--pull=never", "--network=none",
                        "--userns=keep-id", "--cap-drop=all", "--security-opt=no-new-privileges",
                        "--read-only", "--pids-limit=512", "--volume", str(work)+":/work:rw",
                        "--workdir=/work", "--entrypoint="+interpreter, IMAGE, "./"+entry],
                       cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800)
        output.mkdir(parents=True, exist_ok=True)
        files, bundle_sha = _pack_outputs(work / "_infra_out", work, approved, output / "bundle.zip")
        return files, bundle_sha


def _mobile_lifecycle(approved, env, root, output, bundle_path=None, *, tool=None, serial=None):
    operation = approved["operation"]
    package = approved["package"]
    activity = approved.get("activity")
    tool = tool or runtime.android_command
    if serial is None:
        fact = runtime._committed_json(root, env["GITHUB_SHA"], f"inventory/devices/{approved['target']}.json")
        serial = fact["data"].get("adb_serial", "")
    ensure(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", serial), "Missing registered USB serial")

    def adb(*args):
        return tool("adb", "-s", serial, *args).strip()

    runtime.verify_usb(serial, tool)
    bundle_files = None
    bundle_sha = None
    version = None
    version_code = None

    def installed_info():
        raw = adb("shell", "dumpsys", "package", package)
        codes = sorted(set(re.findall(r"(?m)^\s*versionCode=(\d+)\b", raw)))
        names = sorted(set(re.findall(r"(?m)^\s*versionName=([^\r\n]+)", raw)))
        return codes, names, f"Package [{package}]" in raw

    def pids():
        try:
            out = adb("shell", "pidof", package)
            return [p for p in out.split() if p.isdigit()]
        except (ValueError, RuntimeError, subprocess.SubprocessError):
            return []

    if operation == "deploy":
        ensure(bundle_path and bundle_path.is_file(), "Missing verified APK bundle")
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            manifest, bundle_sha = _load_bundle_file(approved, bundle_path, extract_dir=stage)
            bundle_files = manifest["files"]
            apk = stage / approved["artifact"]
            badging = tool("aapt", "dump", "badging", str(apk))
            match = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badging, re.M)
            ensure(match and match[1] == package, "APK identity mismatch")
            version_code, version = match[2], match[3]
            res = adb("install", "-r", str(apk))
            ensure("Success" in res.splitlines(), "APK installation failed")
        codes, names, present = installed_info()
        ensure(present and codes == [version_code] and names == [version], "Installed APK version mismatch")
        if approved.get("launch"):
            ensure(activity, "Missing activity for launch")
            started = adb("shell", "am", "start", "-W", "-n", f"{package}/{activity}")
            ensure("Status: ok" in started, "Android launch failed")
            running = pids()
            ensure(bool(running), "App not alive after launch")
            alive, healthy = True, True
        else:
            running = pids()
            alive, healthy = bool(running), bool(running)
    elif operation in ("start", "restart"):
        ensure(activity, "Missing activity for " + operation)
        if operation == "restart":
            adb("shell", "am", "force-stop", package)
        started = adb("shell", "am", "start", "-W", "-n", f"{package}/{activity}")
        ensure("Status: ok" in started, "Android launch failed")
        running = pids()
        ensure(bool(running), "App not alive after " + operation)
        codes, names, present = installed_info()
        ensure(present, "Package not installed")
        version_code, version = (codes[0] if codes else None), (names[0] if names else None)
        alive, healthy = True, True
    elif operation == "stop":
        adb("shell", "am", "force-stop", package)
        running = pids()
        ensure(not running, "App still alive after stop")
        alive, healthy = False, False
    else:  # status
        codes, names, present = installed_info()
        running = pids()
        version_code, version = (codes[0] if codes else None), (names[0] if names else None)
        alive, healthy = bool(present and running), bool(present and running)

    probe = dict(package=package, version=version, version_code=version_code, pids=running)
    return dict(
        bundle_files=bundle_files,
        bundle_sha256=bundle_sha,
        alive=alive,
        healthy=healthy,
        probe=probe,
    )


def _run_entry(work, approved, operation, env_extra, timeout=1800):
    entry = approved["entry"]
    entry_path = (work / entry).resolve()
    ensure(entry_path.is_relative_to(work.resolve()) and entry_path.is_file(), "Missing reviewed entry")
    cmd = [*_interpreter(entry), "./" + entry]
    env = _sanitized_env()
    env.update(env_extra)
    env["INFRA_OPERATION"] = operation
    proc = subprocess.run(cmd, cwd=work, env=env, capture_output=True, timeout=timeout)
    if proc.returncode:
        tail = adapters.redact(proc.stderr.decode("utf-8", "replace"))[-400:]
        raise RuntimeError(f"Entry {operation} failed (exit {proc.returncode}): {tail}")


def _read_probe(result_file):
    ensure(result_file.is_file(), "Entry did not write INFRA_RESULT_FILE")
    data = json.loads(result_file.read_text(encoding="utf-8"))
    ensure(isinstance(data, dict) and type(data.get("alive")) is bool and type(data.get("healthy")) is bool,
           "Invalid INFRA_RESULT_FILE schema")
    probe = data.get("probe")
    if isinstance(probe, str):
        probe = adapters.redact(probe)[:500]
    elif isinstance(probe, dict):
        cmdb.safe(probe)
    else:
        probe = None
    return data["alive"], data["healthy"], probe


def _host_lifecycle(approved, work, output, *, bundle_path=None, run_id="", attempt="", deploy_dir=None, state_dir=None):
    operation = approved["operation"]
    if deploy_dir is None or state_dir is None:
        deploy_dir, state_dir = _component_dirs(approved)
    state_file = state_dir / "deployed.json"
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp).resolve()
        out_dir = stage / "output"
        bundle_dir = stage / "bundle"
        result_file = stage / "result.json"
        out_dir.mkdir()
        bundle_dir.mkdir()
        env_extra = dict(
            INFRA_PROJECT=approved["project"],
            INFRA_COMPONENT=approved["component"],
            INFRA_TARGET=approved["target"],
            INFRA_KIND=approved["kind"],
            INFRA_PLATFORM=approved["platform"],
            INFRA_REVISION=approved["revision"],
            INFRA_ARTIFACT=approved.get("artifact") or "",
            INFRA_OUTPUT_DIR=str(out_dir),
            INFRA_BUNDLE_DIR=str(bundle_dir),
            INFRA_DEPLOY_DIR=str(deploy_dir),
            INFRA_STATE_DIR=str(state_dir),
            INFRA_LAUNCH="true" if approved.get("launch") else "false",
            INFRA_RESULT_FILE=str(result_file),
        )
        bundle_files = None
        bundle_sha = None
        alive = None
        healthy = None
        probe = None
        if operation == "build":
            _run_entry(work, approved, "build", env_extra)
            output.mkdir(parents=True, exist_ok=True)
            bundle_files, bundle_sha = _pack_outputs(out_dir, work, approved, output / "bundle.zip")
        elif operation == "deploy":
            ensure(bundle_path and bundle_path.is_file(), "Missing verified bundle.zip")
            manifest, bundle_sha = _load_bundle_file(approved, bundle_path, extract_dir=bundle_dir)
            bundle_files = manifest["files"]
            _run_entry(work, approved, "deploy", env_extra)
            deployed = dict(revision=approved["revision"], bundle_sha256=bundle_sha, files=bundle_files,
                            run=run_id, attempt=attempt)
            cmdb.atomic(state_file, (json.dumps(deployed, indent=2) + "\n").encode("utf-8"))
            if result_file.is_file():
                alive, healthy, probe = _read_probe(result_file)
            if approved.get("launch") and not (alive is True and healthy is True):
                if result_file.exists():
                    result_file.unlink()
                _run_entry(work, approved, "start", env_extra, timeout=300)
                alive, healthy, probe = _read_probe(result_file)
                ensure(alive is True and healthy is True, "Component failed health check after launch")
        else:
            if operation in ("start", "restart", "status"):
                ensure(state_file.is_file(), "Component not yet deployed")
                deployed = json.loads(state_file.read_text(encoding="utf-8"))
                ensure(deployed.get("revision") == approved["revision"], "Deployed revision mismatch")
                bundle_sha = deployed.get("bundle_sha256")
                bundle_files = deployed.get("files")
            _run_entry(work, approved, operation, env_extra, timeout=300)
            alive, healthy, probe = _read_probe(result_file)
            if operation in ("start", "restart"):
                ensure(alive is True and healthy is True, f"Component not healthy after {operation}")
            elif operation == "stop":
                ensure(alive is False, "Component still alive after stop")
        return dict(bundle_files=bundle_files, bundle_sha256=bundle_sha,
                    alive=alive, healthy=healthy, probe=probe)


def run_lifecycle(root, env, inputs, output, *, source_dir=None, bundle_path=None, token=None,
                  api=None, fetch=None, deploy_dir=None, state_dir=None, android_tool=None, serial=None):
    approved = guard.authorize(root, env, inputs, api or (lambda p: json.loads(runtime._gh("api", p))))
    output.mkdir(parents=True, exist_ok=True)
    run_id = str(env.get("GITHUB_RUN_ID", ""))
    attempt = str(env.get("GITHUB_RUN_ATTEMPT", ""))
    operation = approved["operation"]
    if operation == "build" and IMAGE:
        src = source_dir or (root / "source")
        if source_dir is None and not src.is_dir():
            with tempfile.TemporaryDirectory() as src_tmp:
                fetched = Path(src_tmp).resolve() / "source"
                _materialize_source(approved, fetched, token=token)
                subprocess.run(["git", "init", "-q", "-b", "main"], cwd=fetched, check=True, timeout=30)
                subprocess.run(["git", "config", "user.name", "infra"], cwd=fetched, check=True, timeout=30)
                subprocess.run(["git", "config", "user.email", "infra@local"], cwd=fetched, check=True, timeout=30)
                subprocess.run(["git", "remote", "add", "origin", f"https://github.com/{approved['repository']}.git"],
                               cwd=fetched, check=True, timeout=30)
                subprocess.run(["git", "add", "."], cwd=fetched, check=True, timeout=60)
                subprocess.run(["git", "commit", "-qm", approved["revision"]], cwd=fetched, check=True, timeout=60)
                orig_git_out = runtime._git_out
                def _pin_rev(repo_dir, *args):
                    if args == ("rev-parse", "HEAD") and Path(repo_dir).resolve() == fetched.resolve():
                        return approved["revision"]
                    return orig_git_out(repo_dir, *args)
                runtime._git_out = _pin_rev
                try:
                    files, bundle_sha = build_container(fetched, output, inputs, approved)
                finally:
                    runtime._git_out = orig_git_out
        else:
            files, bundle_sha = build_container(src, output, inputs, approved)
        outcome = dict(bundle_files=files, bundle_sha256=bundle_sha, alive=None, healthy=None, probe=None)
    elif approved["kind"] == "mobile" and operation != "build":
        bpath = bundle_path
        if operation == "deploy" and bpath is None:
            bpath = output / "incoming-bundle.zip"
            _fetch_verified_bundle(approved, approved["artifact_id"], bpath, token=token, api=api, fetch=fetch)
        outcome = _mobile_lifecycle(approved, env, root, output, bundle_path=bpath,
                                    tool=android_tool, serial=serial)
    else:
        bpath = bundle_path
        if operation == "deploy" and bpath is None:
            bpath = output / "incoming-bundle.zip"
            _fetch_verified_bundle(approved, approved["artifact_id"], bpath, token=token, api=api, fetch=fetch)
        if source_dir is not None:
            outcome = _host_lifecycle(approved, source_dir, output, bundle_path=bpath,
                                      run_id=run_id, attempt=attempt, deploy_dir=deploy_dir, state_dir=state_dir)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp).resolve() / "src"
                _materialize_source(approved, work, token=token)
                outcome = _host_lifecycle(approved, work, output, bundle_path=bpath,
                                          run_id=run_id, attempt=attempt, deploy_dir=deploy_dir, state_dir=state_dir)
    receipt = dict(
        schema=1,
        project=approved["project"],
        repository=approved["repository"],
        operation=operation,
        component=approved["component"],
        kind=approved["kind"],
        target=approved["target"],
        executor_node=approved["executor_node"],
        runner=approved["runner"],
        source_commit=approved["revision"],
        cmdb_commit=env["GITHUB_SHA"],
        run=int(run_id) if run_id.isdigit() else None,
        attempt=int(attempt) if attempt.isdigit() else None,
        conclusion="success",
        **outcome,
    )
    receipt_path = output / "receipt.json"
    _write_receipt(receipt_path, receipt)
    artifact_name = "-".join([
        approved["project"], approved["component"], approved["platform"], run_id or "0", attempt or "0",
    ])
    return receipt, receipt_path, output / "bundle.zip", artifact_name


def main():
    root = Path(__file__).resolve().parents[1]
    inputs = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())["inputs"]
    token = os.environ.pop("INFRA_PROJECT_READ", "") or None
    out_dir = Path(os.environ.get("INFRA_HANDOFF_DIR") or (root / "handoff"))
    incoming = os.environ.get("INFRA_INCOMING_BUNDLE")
    bundle_path = Path(incoming) if incoming else None
    receipt, receipt_path, bundle_file, artifact_name = run_lifecycle(
        root, os.environ, inputs, out_dir, bundle_path=bundle_path, token=token)
    out_file = os.environ.get("GITHUB_OUTPUT")
    if out_file:
        with Path(out_file).open("a", encoding="utf-8") as stream:
            print("artifact=" + artifact_name, file=stream)
            print("receipt=" + str(receipt_path), file=stream)
            if bundle_file.is_file():
                print("bundle=" + str(bundle_file), file=stream)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit("Private lifecycle failed: " + type(exc).__name__ + ": " + adapters.redact(str(exc))[:300])
