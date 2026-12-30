"""Inspect an engineering workspace and use its original GitHub workflow. No CMDB required."""
import argparse
import json
import os
import fnmatch
from pathlib import Path
import re
import subprocess
import sys
import zipfile
from urllib.parse import quote

import adapters
import bundles
import cmdb
import runtime
from cmdb import ensure


def inspect(directory):
    """Report engineering entry points, never execute project code during discovery."""
    directory = Path(directory).resolve(strict=True)
    ensure(directory.is_dir(), "Expected project directory")
    git = runtime._git_out
    try:
        root = Path(git(directory, "rev-parse", "--show-toplevel")).resolve()
    except (ValueError, FileNotFoundError):
        ensure(not any((p/".git").exists() for p in (directory, *directory.parents)),
               "Cannot inspect existing Git checkout")
        root, branch, head, dirty = directory, None, None, None
    else:
        branch = git(root, "branch", "--show-current")
        dirty = bool(git(root, "--no-optional-locks", "status", "--porcelain"))
        try:
            head = git(root, "rev-parse", "--verify", "HEAD")
        except ValueError:
            head = None
    patterns = ("AGENTS.md", "README*", "package.json", "gradlew*", "build.gradle*", "settings.gradle*",
                "Makefile", "build.*", "package.*", "release.*", "*.sln", "*.csproj", "*.wxs", "*.iss",
                "CMakeLists.txt", "Cargo.toml", "Fastfile", "pyproject.toml", "pom.xml", "go.mod")
    files = []
    for parent, dirs, names in os.walk(root):
        parent = Path(parent)
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "target", ".gradle",
                                               "dist", "__pycache__", "vendor", "build"}
                   and (parent/d).resolve() == parent/d]
        for name in names:
            path = parent/name
            rel = path.relative_to(root).as_posix()
            if (any(fnmatch.fnmatchcase(name, pat) for pat in patterns) or parent.name == "scripts"
                    or (rel.startswith(".github/workflows/") and path.suffix in (".yml", ".yaml"))):
                if path.resolve() == path and path.is_file():
                    files.append(rel)
    return dict(directory=str(directory), root=str(root), branch=branch, commit=head, dirty=dirty, files=sorted(files))


def private_status(directory):
    """Optional identity-based discovery. Absence is meaningful only after both reads succeeded."""
    slug = runtime._github_repo(runtime._git_out(directory, "remote", "get-url", "origin"))
    binding, sha = runtime.bound_main()
    repo = json.loads(runtime._gh("api", "repos/"+slug))
    ensure(repo["full_name"].casefold() == slug.casefold() and type(repo["id"]) is int and repo["id"] > 0
           and not repo.get("archived"), "Repository unavailable or changed")
    routes = runtime.remote_json(binding["repository"], sha, "inventory.json")
    cmdb.projects(routes, None)
    found = []
    unresolved = False
    for key, record in routes["projects"].items():
        name, number = record.get("repository"), record.get("repo_id")
        if not name and not number:
            unresolved = True
            continue
        if (name and name.casefold() == slug.casefold()) or number == repo["id"]:
            ensure((not number or number == repo["id"]) and (not name or name.casefold() == slug.casefold()),
                   "Conflicting private project identity")
            found.append((key, record))
    ensure(len(found) <= 1, "Ambiguous private project")
    result = dict(cmdb_commit=sha, repository=slug, grants=[])
    if not found:
        return dict(result, status="review_legacy" if unresolved else "unregistered")
    key, record = found[0]
    if record.get("status") == "revoked" or record.get("schema") != 1:
        return dict(result, project=key, status="revoked" if record.get("status") == "revoked" else "review_legacy")
    for grant in record["grants"]:
        item = {k: grant[k] for k in ("operation", "component", "target", "revision", "entry", "artifact")}
        result["grants"].append(dict(item, defaultTarget=grant.get("defaultTarget", False),
                                      recorded_evidence=bool(grant.get("evidence"))))
    return dict(result, project=key, status="active")


def check_output(path):
    ensure(path.resolve() == path, "Redirected project artifact")
    if path.exists():
        ensure(path.is_file(), "Expected regular file")
        info = path.stat()
        return info.st_mtime_ns, info.st_ctime_ns, info.st_size, bundles.digest(path)


def verify_local(receipt):
    for name, digest in receipt["files"].items():
        path = Path(name)
        ensure(path.is_absolute() and path.resolve() == path and path.is_file()
               and bundles.digest(path) == digest, "Missing or changed local artifact. Do not rebuild automatically")
    if receipt.get("installer"):
        ensure(len(receipt["files"]) == 1, "Expected one installer")
        receipt.update(bundles.windows_installer(next(iter(receipt["files"])), *receipt["installer"]))
    return receipt


def local(args):
    """Only for a trusted local workspace. Never use user-supplied commands as Runner inputs."""
    ensure(not any(os.environ.get(k) for k in ("GITHUB_ACTIONS", "RUNNER_NAME", "RUNNER_ENVIRONMENT")),
           "Local execution is not a Runner adapter")
    directory = args.directory.resolve()
    info = inspect(directory)
    ensure(args.command[:1] == ["--"] and len(args.command) > 1, "Pass -- followed by the reviewed native command")
    command = args.command[1:]
    outputs = [Path(os.path.abspath(directory/name)) for name in args.artifact]
    ensure(not args.installer or len(outputs) == 1, "Specify a single --artifact for the installer")
    ensure(len(outputs) == len(set(outputs)), "Duplicate artifact")
    before = {p: check_output(p) for p in outputs}
    result = dict(project=info["root"], operation="build", target="local", path="workspace",
                  directory=str(directory), branch=info["branch"], source_commit=info["commit"],
                  dirty=info["dirty"], installer=args.installer, files={}, pending=[])
    if args.plan_only:
        return dict(result, operation="plan", dispatched=False)
    state = None
    if args.state:
        raw_state = Path(args.state)
        ensure(raw_state.name not in ("", ".", "..") and not raw_state.is_symlink(),
               "Use a receipt outside the workspace")
        state = raw_state.parent.resolve() / raw_state.name
        ensure(not state.resolve().is_relative_to(info["root"]) and state.resolve() == state and state not in outputs,
               "Use a receipt outside the workspace")
        state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with state.open("x", encoding="utf-8") as stream:
            json.dump(dict(result, conclusion="pending"), stream)
    env = {k: v for k, v in os.environ.items()
           if not re.search(r"TOKEN|PASSWORD|SECRET|PRIVATE_KEY|SSH_AUTH_SOCK|^GH_|^GITHUB_|^AGE_", k, re.I)}
    # No shell interpretation or logging the environment/arguments. Native tools own build semantics.
    code = subprocess.run(command, cwd=directory, env=env, stdout=sys.stderr).returncode
    result.update(exit_code=code, conclusion="failed" if code else "unverified")
    if state:
        cmdb.atomic(state, json.dumps(result).encode())
    ensure(code == 0, f"Local tool exited with {code}")
    for path in outputs:
        after = check_output(path)
        ensure(after and after != before[path] and after[2], "Missing, empty or stale output. Inspect the original build")
        result["files"][str(path)] = after[-1]
    if state:
        cmdb.atomic(state, json.dumps(result).encode())
    verify_local(result)
    result["conclusion"] = "success"
    if state:
        cmdb.atomic(state, json.dumps(result).encode())
    return result


def recover(args):
    ensure(args.state.is_file() and not args.state.is_symlink(), "Missing receipt. Inspect the original run")
    receipt = json.loads(args.state.read_text(encoding="utf-8"))
    if receipt.get("path") == "workspace":
        ensure(args.attempt is None and not args.download and not args.artifact_id, "Local receipts have no remote run")
        ensure(receipt.get("exit_code") == 0 and (receipt.get("files") or receipt["conclusion"] == "success"),
               "Local execution incomplete. Inspect original outputs before retrying")
        return dict(verify_local(receipt), dispatched=False, conclusion="success")
    return adapters.recover(args.state, attempt=args.attempt, download_dir=args.download, artifact_id=args.artifact_id)


def ci(args, api=None, call=None):
    api = api or (lambda path: json.loads(adapters.gh("api", path)))
    repo = runtime._github_repo(runtime._git_out(args.directory, "remote", "get-url", "origin"))
    meta = api("repos/"+repo)
    ensure(meta["full_name"].casefold() == repo.casefold() and not meta.get("archived"), "Repository changed")
    actor = api("user")["id"]
    ensure(re.fullmatch(r"[\w.-]+\.ya?ml", args.workflow)
           and re.fullmatch("[a-f0-9]{40}", args.sha), "Expected workflow filename and exact version")
    fields = {}
    for field in args.field:
        key, sep, value = field.partition("=")
        ensure(sep and re.fullmatch(r"[\w-]+", key) and key not in fields, "Invalid input")
        fields[key] = value
    cmdb.safe(fields)
    steps = [s.partition("::")[::2] for s in args.step]
    ensure(all(job in args.require and step for job, step in steps), "Use --require JOB --step JOB::STEP")
    result = dict(project=repo, operation="ci", path="github-actions", target=args.ref, version=args.sha,
                  workflow=args.workflow, required=args.require)
    checks = dict(required=args.require, steps=[list(s) for s in steps], runner=args.runner)
    if args.run is not None:
        ensure(not fields, "Do not supply dispatch fields for a historical run")
        saved = dict(repo=repo, repo_id=meta["id"], actor_id=actor, workflow=args.workflow, sha=args.sha,
                     ref=args.ref, run=args.run, checks=checks)
        if args.state:
            ensure(args.state.is_file() and not args.state.is_symlink(), "Use recover with an existing receipt")
            original = json.loads(args.state.read_bytes())
            ensure(all(original.get(k) == v for k, v in saved.items())
                   and args.event == original.get("event", "workflow_dispatch"), "Run differs from receipt")
            saved = original
        else:
            saved["event"] = args.event
        return {**result, **adapters.query_run(saved, api, args.attempt, args.download, args.artifact_id)}
    ensure(args.event == "workflow_dispatch", "Use --run to inspect an existing push or pull_request run")
    ensure(not args.download and args.artifact_id is None and args.attempt is None,
           "Historical artifacts require --run. Never dispatch a download")
    workflow = api(f"repos/{repo}/actions/workflows/{args.workflow}")
    ensure(workflow["path"] == ".github/workflows/"+args.workflow and workflow["state"] == "active",
           "Inactive or unexpected workflow")
    ensure(api(f"repos/{repo}/commits/{quote(args.ref, safe='')}")["sha"] == args.sha,
           "Remote version differs from requested version")
    if not (args.dispatch or args.rebuild):
        return dict(result, dispatched=False)
    if args.rebuild:
        ensure(args.state and not args.state.exists(), "Rebuild needs a fresh receipt")
    ensure(args.state, "Supply --state outside the project to track this request")
    root = Path(runtime._git_out(args.directory, "rev-parse", "--show-toplevel")).resolve()
    ensure(not args.state.resolve().is_relative_to(root), "Use a receipt outside the workspace")
    if args.runner and not args.state.exists():
        live = runtime._runner_live(repo, args.runner, api)
        ensure(live["state"] == "online", "Required Runner unavailable. Do not switch")
    args.state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    run = adapters.dispatch(repo, args.workflow, fields, args.sha, actor, args.state,
                            api=api, call=call, ref=args.ref, repo_id=meta["id"], checks=checks)
    info = adapters.verify_run(repo, run, args.workflow, args.sha, actor, api=api,
                               ref=args.ref, repo_id=meta["id"], required=args.require, steps=steps, runner=args.runner)
    adapters.remember_attempt(args.state, info)
    result.update(state=str(args.state))
    return dict(result, **info)


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--directory", type=Path, default=Path.cwd())
    actions = cli.add_subparsers(dest="action", required=True)
    actions.add_parser("inspect").add_argument("--private", action="store_true", help="Also inspect bound main grants")
    build = actions.add_parser("local")
    build.add_argument("--artifact", type=Path, action="append", default=[])
    build.add_argument("--installer", nargs=2, metavar=("PRODUCT", "VERSION"))
    build.add_argument("--state", type=Path)
    build.add_argument("--plan-only", action="store_true")
    build.add_argument("command", nargs=argparse.REMAINDER)
    installer = actions.add_parser("installer")
    installer.add_argument("file", type=Path)
    installer.add_argument("--product", required=True)
    installer.add_argument("--version", required=True)
    job = actions.add_parser("ci")
    job.add_argument("workflow")
    job.add_argument("--ref", required=True)
    job.add_argument("--sha", required=True)
    job.add_argument("--require", action="append", required=True, metavar="JOB")
    job.add_argument("--step", action="append", default=[], metavar="JOB::STEP")
    job.add_argument("-f", "--field", action="append", default=[])
    mode = job.add_mutually_exclusive_group()
    mode.add_argument("--dispatch", action="store_true")
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--run", type=int)
    job.add_argument("--state", type=Path)
    job.add_argument("--runner", help="Require all named jobs on this exact registered self-hosted Runner")
    job.add_argument("--event", choices=("workflow_dispatch", "push", "pull_request"), default="workflow_dispatch")
    job.add_argument("--attempt", type=int)
    job.add_argument("--artifact-id", type=int)
    job.add_argument("--download", type=Path)
    recover = actions.add_parser("recover")
    recover.add_argument("state", type=Path)
    recover.add_argument("--attempt", type=int)
    recover.add_argument("--download", type=Path)
    recover.add_argument("--artifact-id", type=int)
    return cli


if __name__ == "__main__":
    try:
        args = parser().parse_args()
        if args.action == "recover":
            result = recover(args)
        elif args.action == "local":
            result = local(args)
        elif args.action == "installer":
            result = bundles.windows_installer(args.file, args.product, args.version)
        elif args.action == "inspect":
            result = inspect(args.directory)
            if args.private:
                result["private"] = private_status(args.directory)
        else:
            result = ci(args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        sys.exit(str(error))
