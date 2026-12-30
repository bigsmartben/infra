"""Skill helper for a personal private CMDB. Only init can create a repository."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import cmdb
import migrate
import runtime
import topology
import transaction
from infra import require

ROOT = Path(__file__).resolve().parents[1]
BINDING = Path.home() / ".config/infra/cmdb.json"
MARKER = ".infra.json"
SEEDS = ("inventory/assets.json", "inventory.json", "vault/index.json")
CORE = ("scripts/guard.py", "scripts/workflow.py", "scripts/rewrap.py", "scripts/recovery.py", "scripts/identity.swift", "scripts/cmdb.py", "scripts/runtime.py", "scripts/credentials.py", "contracts/schema.json",
        "contracts/examples.json", "contracts/README.md", "scripts/infra.py", "scripts/device.py", "scripts/onboard.py", "scripts/bundles.py", "scripts/vault.py",
        "scripts/adapters.py", "scripts/topology.py", "scripts/transaction.py", "scripts/migrate.py",
        "policies/operations.md", "runbooks/README.md", "runbooks/bootstrap.md", "runbooks/upgrade.md", "runbooks/ops.md",
        "docs/architecture.md", "docs/project.md",
        "inventory/README.md", "vault/README.md", "templates/onboarding.md",
        ".gitattributes", ".gitignore")
WORKFLOWS = ("device-access.yml", "runner-check.yml", "recover-development.yml", "consistency.yml", "linux-check.yml", "deploy.yml")


def run(*args, cwd=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=180,
                            env=dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1",
                                     GIT_TERMINAL_PROMPT="0", PYTHONUTF8="1"))
    if result.returncode and args[0] == "gh" and runtime.access_denied(result.stderr):
        raise PermissionError("GitHub access forbidden")
    if result.returncode and args[0] == sys.executable:
        raise RuntimeError("Local instance validation failed. Inspect infra.py check and the instance tests")
    require(result.returncode == 0, f"{args[0]} {args[1]} failed. Check access and remote state before retrying.")
    return result.stdout.decode("utf-8-sig").strip()


def api(path):
    return json.loads(run("gh", "api", path))


def identity(user, repo):
    owner = user["login"]
    name = repo["full_name"]
    require(re.fullmatch(r"[A-Za-z0-9-]{1,39}", owner) and
            re.fullmatch(re.escape(owner) + r"/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", name)
            and type(user["id"]) is int and type(repo["id"]) is int
            and repo["owner"]["id"] == user["id"] and repo["private"] is True
            and repo["default_branch"] == "main" and repo["permissions"]["admin"]
            and not repo.get("fork") and not repo.get("archived"), "Expected own private main with admin access")
    return dict(repository=name, repo_id=repo["id"], owner=owner, owner_id=user["id"], schema=1)


def payload(instance, build_image=None):
    tokens = {**instance, "slug": instance["repository"].replace("/", "-"), "build_image": build_image or ""}
    tokens["rewrap_sha"] = digest((ROOT/"scripts/rewrap.py").read_text(encoding="utf-8").encode())
    files = {p: ROOT / p for p in CORE}
    if build_image is not None:
        require(re.fullmatch(r"[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}", build_image),
                "Expected a locally provisioned, digest-pinned build image")
    files["scripts/execute.py"] = ROOT/"templates/execute.py"
    for path in (ROOT / "scripts/windows").glob("*.ps1"):
        if path.name in ("prepare.ps1", "bootstrap.ps1", "common.ps1", "install.ps1",
                         "job.ps1", "owner.ps1", "approve.ps1", "probe.ps1", "bridge-job.ps1"):
            files["scripts/windows/" + path.name] = path
    files["scripts/windows/bridge-owner.py"] = ROOT / "scripts/windows/bridge-owner.py"
    for workflow in WORKFLOWS:
        files[".github/workflows/" + workflow] = ROOT / "templates/workflows" / workflow
    for name in ("prepare.sh", "agent.sh", "job.sh", "owner.sh", "probe.py", "verify.py"):
        files["scripts/linux/" + name] = ROOT / "scripts/linux" / name
    files["tests/test_contracts.py"] = ROOT / "templates/test_contracts.py"
    files["tests/test_instance.py"] = ROOT / "templates/test_instance.py"
    rendered = {}
    for name, path in files.items():
        data = path.read_text(encoding="utf-8")
        for key, value in tokens.items():
            data = data.replace("@" + key.upper() + "@", str(value))
        require(not re.search(r"@[A-Z_]+@", data), "Unknown template token in " + name)
        rendered[name] = data.encode()
    return rendered


def digest(data):
    return hashlib.sha256(data).hexdigest()


def render(directory, instance, upgrade=False, build_image=None):
    directory = Path(directory).resolve()
    marker = directory / MARKER
    if upgrade:
        require(not marker.is_symlink(), "Unexpected marker link")
        previous = json.loads(marker.read_text(encoding="utf-8"))
        build_image = build_image or previous.get("build_image")
        if build_image:
            for name in ("scripts/execute.py", ".github/workflows/deploy.yml"):
                managed_sha = previous.get("managed", {}).get(name)
                is_clean_managed = (
                    managed_sha is not None
                    and (directory / name).is_file()
                    and digest((directory / name).read_bytes().replace(b"\r\n", b"\n")) == managed_sha
                )
                require(name not in previous.get("custom", [])
                        and (not (directory / name).exists() or is_clean_managed),
                        "Existing private adapter must be reviewed separately")
    files = payload(instance, build_image)
    hashes = {name: digest(data) for name, data in files.items()}
    custom = []
    if upgrade:
        require(previous["identity"] == instance, "Instance binding changed")
        custom = previous.get("custom", [])
        for name in custom:
            files.pop(name, None)
            hashes.pop(name, None)
        old = previous["managed"]
        review = migrate.route_review(directory)
        report = migrate.upgrade(directory.resolve())
        if review:
            report = dict(report or {}, projects_pending_review=review)
        inventory = cmdb.load(directory.resolve())
        for key, record in inventory["windows"].items():
            from infra import fingerprint
            record.setdefault("client_fingerprint", fingerprint(record["client_key"]))
            record.setdefault("trust", "pending")
        adopted = []
        for name in files:
            path = directory / name
            require(path.resolve().is_relative_to(directory.resolve()) and not path.is_symlink(),
                    "Unsafe managed path")
            if path.exists():
                if name in old:
                    require(digest(path.read_bytes().replace(b"\r\n", b"\n")) in (old.get(name), hashes[name]),
                            "Review customized file before upgrade: " + name)
                elif digest(path.read_bytes().replace(b"\r\n", b"\n")) != hashes[name]:
                    adopted.append(name)
        if adopted:
            report = dict(report or {}, adopted_managed=sorted(adopted))
        retired_files = (
            "scripts/windows/probe-device.ps1",
            "scripts/windows/trust.ps1",
            "scripts/windows/client-job.ps1",
            "scripts/windows/client-owner.py",
            "scripts/windows/install-client.ps1",
            "runbooks/onboard.md",
            "docs/deploy.md",
            "docs/onboarding.md",
        )
        for retired in retired_files:
            path = directory / retired
            if path.exists() and retired not in custom:
                if retired in old:
                    require(path.resolve() == path and
                            digest(path.read_bytes().replace(b"\r\n", b"\n")) == old[retired],
                            "Review modified legacy helper: " + retired)
                else:
                    require(path.resolve() == path, "Unsafe legacy path: " + retired)
                path.unlink()
        cmdb.write(directory.resolve(), inventory)
    else:
        require(not any(p.name != ".git" for p in directory.iterdir()), "Refuse populated directory")
        for name in SEEDS:
            seed = json.loads((ROOT / name).read_text(encoding="utf-8"))
            require(all(v == {} or v == [] or (k == "schema" and v == cmdb.VERSION) for k, v in seed.items()), "Source must contain empty seeds")
            files[name] = (json.dumps(seed, indent=2) + "\n").encode()
        for name in ("README.md", "AGENTS.md"):
            files[name] = (ROOT / "templates/instance.md").read_bytes()
    for name, data in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    record = dict(previous if upgrade else {}, identity=instance, managed=hashes, custom=custom, infrastructure=True)
    if build_image:
        record["build_image"] = build_image
    marker.write_bytes((json.dumps(record, indent=2) + "\n").encode())
    topology.write(directory.resolve())
    return report if upgrade else None


def bind(instance, replace=False):
    base = "repos/" + instance["repository"]
    sha = api(base + "/commits/main")["sha"]
    require(re.fullmatch("[a-f0-9]{40}", sha), "Invalid main commit")
    info = api(base + "/contents/" + MARKER + "?ref=" + sha)
    require(json.loads(base64.b64decode(info["content"]))["identity"] == instance, "CMDB marker mismatch")
    if BINDING.exists() and not replace:
        require(json.loads(BINDING.read_text()) == instance, "Use bind explicitly to switch CMDB")
        return
    BINDING.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=BINDING.parent, delete=False) as file:
        file.write((json.dumps(instance, indent=2) + "\n").encode())
    os.replace(file.name, BINDING)


def check(directory):
    run(sys.executable, "scripts/infra.py", "check", cwd=directory)
    run(sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v", cwd=directory)


def snapshot(directory, instance):
    directory = Path(directory).resolve()
    def git(*args):
        return run("git", *args, cwd=directory)
    sha = git("rev-parse", "HEAD")
    def load(path):
        return json.loads((directory/path).read_text(encoding="utf-8"))
    require(load(MARKER)["identity"] == instance and load(cmdb.INDEX)["schema"] == cmdb.VERSION,
            "Wrong instance or schema")
    tracked = git("ls-tree", "-r", "--name-only", sha, "--", "inventory", "inventory.json",
                  "vault/index.json", MARKER, topology.PATH).splitlines()
    require(topology.PATH in tracked, "Missing committed topology")
    for path in tracked:
        if path.endswith(".json"):
            target = directory/path
            require(target.resolve() == target and target.is_file() and
                    git("hash-object", "--no-filters", path) == git("rev-parse", sha+":"+path),
                    "Missing or changed tracked resource")
    # Validate with installed code. Never execute code from a snapshot.
    import infra
    inventory = cmdb.load(directory)
    routes, vault = load("inventory.json"), load("vault/index.json")
    old = infra.ROOT
    try:
        infra.ROOT = directory
        infra.check(routes, inventory, vault)
    finally:
        infra.ROOT = old
    topology.verify(directory)
    document = topology.load(directory / topology.PATH)
    require(not git("status", "--porcelain", "--untracked-files=all")
            and not git("ls-files", "--others", "--ignored", "--exclude-standard", "inventory", "vault")
            and git("rev-parse", "HEAD") == sha == api("repos/"+instance["repository"]+"/commits/main")["sha"],
            "Incomplete or changed main snapshot")
    runtime.publish(instance, sha, inventory, routes, vault, document)
    print("Validated inventory and topology snapshot", sha)


def candidates(user):
    """Only inspect marker files in owned private repositories. A partial response is not absence."""
    query = """query($endCursor: String) {
      viewer { repositories(first: 50, after: $endCursor, ownerAffiliations: OWNER, privacy: PRIVATE) {
        nodes { nameWithOwner object(expression: "main:.infra.json") { ... on Blob { text } } }
        pageInfo { hasNextPage endCursor }
      } }
    }"""
    rows = run("gh", "api", "graphql", "--paginate", "-f", "query="+query,
               "--jq", ".data.viewer.repositories.nodes[] | select(.object != null) | @json")
    found = []
    for line in rows.splitlines():
        row = json.loads(line)
        repo = row["nameWithOwner"]
        marker = json.loads(row["object"]["text"])
        if marker.get("infrastructure") is True or "identity" in marker:
            info = identity(user, api("repos/" + repo))
            require(info == marker.get("identity") and repo == info["repository"], "Instance marker mismatch")
            found.append(repo)
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["discover", "init", "bind", "upgrade", "snapshot", "offline"])
    parser.add_argument("--repo", help="owner/name")
    parser.add_argument("--checkout", type=Path)
    parser.add_argument("--publish", action="store_true", help="upgrade: gate on hosted CI, then fast-forward main")
    parser.add_argument("--build-image", help="upgrade: opt in to isolated Linux builds using a pinned local image")
    args = parser.parse_args()
    require(not args.build_image or args.action == "upgrade", "--build-image applies to upgrade only")
    saved = json.loads(BINDING.read_text()) if BINDING.exists() else {}
    if args.action == "offline":
        require(saved and not args.repo and not args.checkout, "Offline read requires the bound repository")
        print(json.dumps(runtime.offline(saved), ensure_ascii=False))
        return
    user = api("user")
    repo = args.repo or saved.get("repository") or user["login"] + "/infra-cmdb"
    require(re.fullmatch(re.escape(user["login"]) + r"/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", repo),
            "Expected current user's repository")
    if args.action != "bind" and saved:
        require(repo == saved["repository"], "Use bind to switch")
    discovered = False
    if not saved and not args.repo and args.action in ("discover", "init"):
        choices = candidates(user)
        if args.action == "discover":
            print(json.dumps(dict(bound=False, candidates=choices, accessible=bool(choices),
                                  status="available" if choices else "no_visible_instance")))
            return
        require(len(choices) <= 1, "Several CMDB instances. Select --repo explicitly")
        if choices:
            discovered = True
            repo = choices[0]
    names = run("gh", "api", "--paginate", "user/repos?affiliation=owner&per_page=100",
                "--jq", ".[].full_name").splitlines()
    exists = repo in names
    if args.action == "discover":
        require(exists, "Repository not visible. Check access, do not initialize")
        found = identity(user, api("repos/" + repo))
        require(not saved or saved == found, "Repository ID changed")
        _, sha = runtime.bound_main(found)
        print(json.dumps(dict(repository=repo, accessible=True, bound=bool(saved), commit=sha,
                              status="ready" if saved else "available")))
        return
    if not exists:
        require(args.action == "init" and not saved and not discovered,
                "Access changed or repository unavailable. Check access before creating any instance")
        run("gh", "repo", "create", repo, "--private")
    instance = identity(user, api("repos/" + repo))
    require(instance["repository"] == repo, "Redirected repository")
    if args.action != "bind":
        require(not saved or instance == saved, "Repository identity changed")
    if args.action in ("upgrade", "snapshot"):
        require(saved == instance, "Bind the verified instance first")
        directory = args.checkout
        if args.action == "upgrade" and args.publish and directory:
            if (directory / ".git" / transaction.STATE).exists():
                tx = transaction.Transaction(directory)
                require(tx.ident == instance, "Instance binding changed")
                print(json.dumps(tx.resume("upgrade")))
                return
        require(directory and directory.resolve() == Path(run("git", "rev-parse", "--show-toplevel", cwd=directory)).resolve()
                and run("git", "remote", "get-url", "--push", "origin", cwd=directory).removesuffix(".git")
                in ("git@github.com:" + repo, "https://github.com/" + repo)
                and run("git", "branch", "--show-current", cwd=directory) == "main"
                and not run("git", "status", "--porcelain", cwd=directory)
                and run("git", "rev-parse", "HEAD", cwd=directory) == api("repos/" + repo + "/commits/main")["sha"],
                "Use a fresh dedicated main clone")
        if args.action == "snapshot":
            snapshot(directory.resolve(), instance)
            return
        report = render(directory, instance, upgrade=True, build_image=args.build_image)
        check(directory)
        if report:
            print(json.dumps(dict(migration=report), ensure_ascii=False, indent=2))
        if args.publish:
            result = transaction.Transaction(directory.resolve()).publish_tree("Upgrade private CMDB to fact contract v3 with generated topology")
            print(json.dumps(result))
        else:
            print("Review git diff, then rerun with --publish to gate and merge")
        return
    if args.action == "init" and not saved and not api("repos/" + repo + "/branches"):
        require(not discovered, "Discovered instance changed. Inspect main before continuing")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            render(directory, instance)
            check(directory)
            run("git", "init", "-b", "main", cwd=directory)
            run("git", "add", ".", cwd=directory)
            run("git", "-c", "user.name=" + user["login"], "-c",
                f"user.email={user['id']}+{user['login']}@users.noreply.github.com",
                "commit", "-m", "Initialize private CMDB", cwd=directory)
            run("git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
                "push", "https://github.com/" + repo + ".git", "HEAD:main", cwd=directory)
    bind(instance, replace=args.action == "bind")
    print(repo)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
