"""Unified transactional writer for CMDB facts and the generated topology.

facts -> check -> build topology -> verify both layers -> one commit -> candidate branch
-> hosted consistency check -> fast-forward main. Nothing else may push main.
"""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import cmdb
import topology

CHECK = "consistency"
PREFIX = "cmdb/candidate/"
STATE = "infra-transaction.json"
PATHS = ("inventory", topology.PATH)
ensure = cmdb.ensure


class Git:
    def __init__(self, root):
        self.root = Path(root).resolve()

    def __call__(self, *args, check=True, timeout=180):
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1", GH_HOST="github.com",
                   PYTHONUTF8="1")
        result = subprocess.run(args, cwd=self.root, env=env, capture_output=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed (exit {result.returncode})")
        return result.stdout.decode("utf-8-sig").strip() if check else result

    def api(self, path):
        return json.loads(self("gh", "api", path))


def identity(root):
    return json.loads((Path(root) / ".infra.json").read_text(encoding="utf-8"))["identity"]


def request_id():
    return cmdb.checksum([Path(sys.argv[0]).name, *sys.argv[1:]])


def facts_at(run, revision):
    """Materialize inventory files of a commit and load them with the installed contract."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        for name in run("git", "ls-tree", "-r", "--name-only", revision, "--", "inventory").splitlines():
            if name.endswith(".json"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(run("git", "show", f"{revision}:{name}").encode("utf-8") + b"\n")
        return cmdb.load(root)


def validate(root, a):
    import infra
    old = infra.ROOT
    try:
        infra.ROOT = root
        infra.check(infra.read("inventory.json"), a, infra.read("vault/index.json"))
    finally:
        infra.ROOT = old


def wait_check(run, repo, sha, timeout=900, sleep=time.sleep, clock=time.monotonic):
    deadline = clock() + timeout
    while True:
        rows = run.api(f"repos/{repo}/commits/{sha}/check-runs?check_name={CHECK}&per_page=20")["check_runs"]
        done = [r for r in rows if r["status"] == "completed"]
        if done:
            latest = max(done, key=lambda r: r["completed_at"] or "")
            if latest["conclusion"] == "success":
                return latest["html_url"]
            raise PermissionError(f"Hosted consistency check {latest['conclusion']}: {latest['html_url']}")
        if clock() > deadline:
            raise TimeoutError("Consistency check pending. Re-run the same command to resume, do not recommit")
        sleep(10)


class Transaction:
    def __init__(self, root, run=None, tests=True, timeout=900, sleep=time.sleep):
        self.root = Path(root).resolve()
        self.run = run or Git(self.root)
        self.repo = identity(self.root)["repository"]
        self.ident = identity(self.root)
        self.tests, self.timeout, self.sleep = tests, timeout, sleep
        self.state = self.root / ".git" / STATE

    def remote_main(self):
        return self.run.api(f"repos/{self.repo}/commits/main")["sha"]

    def clean_main(self):
        run = self.run
        ensure(run("git", "branch", "--show-current") == "main" and not run("git", "status", "--porcelain"),
               "Use a clean, dedicated main checkout. Preserve other work.")
        remote = run("git", "remote", "get-url", "--push", "origin").removesuffix(".git")
        ensure(remote in ("https://github.com/" + self.repo, "git@github.com:" + self.repo), "Unexpected push destination")

    def offer(self, base, sha, message, kind, receipt=None):
        branch = PREFIX + sha[:12]
        data = dict(base=base, sha=sha, branch=branch, message=message, kind=kind,
                    request=request_id(), identity=self.ident, receipt=receipt)
        cmdb.atomic(self.state, json.dumps(data).encode())
        self.run("git", "push", "-q", "origin", f"{sha}:refs/heads/{branch}")
        return self.finish(data)

    def resume(self, *kinds):
        """Continue only the original invocation, never a different command or checkout."""
        self.clean_main()
        data = json.loads(self.state.read_text())
        sha = data["sha"]
        ensure(data.get("identity") == self.ident and data.get("kind") in kinds
               and data.get("request") == request_id()
               and re.fullmatch("[0-9a-f]{40}", sha) and data["branch"] == PREFIX + sha[:12]
               and self.run("git", "rev-parse", "HEAD") == sha
               and self.run("git", "rev-parse", "HEAD^") == data["base"],
               "Pending transaction differs from this request or checkout. Review the original candidate")
        result = self.finish(data)
        ensure(result, "main moved while resuming. Review the original candidate")
        return dict(result, resumed=True, kind=data["kind"], receipt=data.get("receipt"))

    def candidate(self, a, base, message):
        """Write, generate and verify locally, then create exactly one commit with both layers."""
        validate(self.root, a)
        current = cmdb.load(self.root)
        deletions = [(g, n) for g in cmdb.GROUPS for n in current[g] if n not in a[g]]
        cmdb.write(self.root, a, deletions)
        topology.write(self.root)
        return self.checked_commit(message, PATHS)

    def checked_commit(self, message, paths):
        topology.verify(self.root)
        if self.tests:
            self.run(sys.executable, "scripts/infra.py", "check")
            self.run(sys.executable, "-m", "unittest", "discover", "-s", "tests", timeout=600)
        self.run("git", "add", "--all", "--", *paths)
        staged = self.run("git", "diff", "--cached", "--name-only").splitlines()
        if paths == PATHS:
            ensure(staged and all(p.startswith("inventory/") or p == topology.PATH for p in staged),
                   "Unexpected staged paths")
            ensure(topology.PATH in staged, "Facts changed without a regenerated topology")
        else:
            ensure(set(staged) == set(paths), "Unexpected backup files")
        owner, number = self.ident["owner"], self.ident["owner_id"]
        self.run("git", "-c", "user.name=" + owner, "-c", f"user.email={number}+{owner}@users.noreply.github.com",
                 "commit", "-q", "-m", message)
        return self.run("git", "rev-parse", "HEAD")

    def publish_project(self, base, key, project):
        """Replace one reviewed record. Never merge permissions from two writers."""
        ensure(cmdb.valid_id(key) and project.get("schema") == 1, "Expected reviewed project")
        kind = "project-" + cmdb.checksum([base, key, project])
        if self.state.exists():
            return self.resume(kind)
        self.clean_main()
        ensure(self.run("git", "rev-parse", "HEAD") == base == self.remote_main(),
               "main moved. Review permissions against current main")
        path = self.root/"inventory.json"
        ensure(path.resolve() == path, "Redirected route file")
        old = path.read_bytes()
        routes = json.loads(old)
        previous = review_project(routes, key, project)
        if previous == project:
            return None
        routes["projects"][key] = project
        assets = cmdb.load(self.root)
        cmdb.projects(routes, assets["devices"])
        cmdb.check_adapters(self.root, routes)
        before = (self.root/topology.PATH).read_bytes()
        message = "Update reviewed authorization for " + key
        try:
            cmdb.atomic(path, (json.dumps(routes, ensure_ascii=False, indent=2)+"\n").encode())
            validate(self.root, assets)
            ensure((self.root/topology.PATH).read_bytes() == before, "Unexpected topology change")
            sha = self.checked_commit(message, ("inventory.json",))
        except Exception:
            if self.run("git", "rev-parse", "HEAD") == base:
                self.run("git", "reset", "-q", "HEAD", "--", "inventory.json")
                cmdb.atomic(path, old)
            raise
        result = self.offer(base, sha, message, kind)
        ensure(result, "main moved. Preserve candidate and review authorization")
        return result

    def publish_backup(self, base, name, index, public, cipher):
        """A single new encrypted credential. Vault-only changes leave topology bytes unchanged."""
        import vault
        ensure(re.fullmatch("[a-z0-9][a-z0-9_-]{0,79}", name), "Invalid credential ID")
        self.clean_main()
        ensure(not self.state.exists() and self.run("git", "rev-parse", "HEAD") == base == self.remote_main(),
               "Refresh the dedicated checkout before backup")
        paths = ("vault/index.json", f"vault/public/{name}.cer", f"vault/encrypted/{name}.age")
        index_path, cert_path, cipher_path = [self.root / p for p in paths]
        ensure(all(p.resolve() == p for p in (index_path, cert_path, cipher_path)), "Redirected backup path")
        old = index_path.read_bytes()
        previous = json.loads(old)
        ensure(name not in previous["entries"] and index["entries"][name]["public"] == name + ".cer"
               and {k: v for k, v in index["entries"].items() if k != name} == previous["entries"]
               and all(index["recipients"].get(k) == v for k, v in previous["recipients"].items()),
               "Backup must preserve existing credentials")
        message = "Register signing backup " + name
        created = []
        try:
            for path, data in ((cert_path, public), (cipher_path, cipher)):
                path.parent.mkdir(parents=True, exist_ok=True)
                vault.write_new(path, data)
                created.append(path)
            cmdb.atomic(index_path, (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode())
            validate(self.root, cmdb.load(self.root))
            sha = self.checked_commit(message, paths)
        except Exception:
            if self.run("git", "rev-parse", "HEAD") == base:
                self.run("git", "reset", "-q", "HEAD", "--", *paths)
                cmdb.atomic(index_path, old)
                for path in created:
                    path.unlink(missing_ok=True)
            raise
        result = self.offer(base, sha, message, "backup")
        ensure(result, "main moved during backup. Review the existing candidate before continuing")
        return result

    def discard(self, base, branch=None):
        self.run("git", "reset", "-q", "--hard", base)
        if branch:
            self.run("git", "push", "-q", "origin", "--delete", branch, check=False)
        self.state.unlink(missing_ok=True)

    def finish(self, data):
        """Gate the candidate on the hosted check, then fast-forward main. Main stays untouched on failure."""
        sha, branch, base = data["sha"], data["branch"], data["base"]
        if self.remote_main() == sha:
            self.discard(sha, branch)
            return dict(commit=sha, merged=True, resumed=True)
        try:
            url = wait_check(self.run, self.repo, sha, self.timeout, self.sleep)
        except PermissionError:
            self.discard(base, branch)
            raise
        pushed = self.run("git", "push", "-q", "origin", f"{sha}:refs/heads/main", check=False)
        if pushed.returncode:
            return None
        self.run("git", "fetch", "-q", "origin", "main")
        ensure(self.run("git", "rev-parse", "FETCH_HEAD") == sha, "main did not advance to the checked commit")
        self.discard(sha, branch)
        return dict(commit=sha, check=url, merged=True)

    def publish_tree(self, message):
        """bootstrap upgrade only: managed files and migrated facts as one gated commit."""
        if self.state.exists():
            return self.resume("upgrade")
        ensure(self.run("git", "branch", "--show-current") == "main", "Use the dedicated main clone")
        base = self.run("git", "rev-parse", "HEAD")
        ensure(base == self.remote_main(), "Refresh the dedicated checkout from main")
        topology.verify(self.root)
        self.run("git", "add", "--all")
        ensure(self.run("git", "diff", "--cached", "--name-only"), "Nothing to upgrade")
        owner, number = self.ident["owner"], self.ident["owner_id"]
        self.run("git", "-c", "user.name=" + owner, "-c", f"user.email={number}+{owner}@users.noreply.github.com",
                 "commit", "-q", "-m", message)
        sha = self.run("git", "rev-parse", "HEAD")
        result = self.offer(base, sha, message, "upgrade")
        ensure(result, "main moved during upgrade. Start again from a fresh clone")
        return result

    def publish(self, message, mutate, attempts=3, *, kind="facts", receipt=None):
        if self.state.exists():
            return self.resume(kind)
        self.clean_main()
        self.run("git", "fetch", "-q", "origin", "main")
        base = self.remote_main()
        ensure(self.run("git", "rev-parse", "HEAD") == base, "Refresh the dedicated checkout from main")
        before = cmdb.load(self.root)
        ours = copy.deepcopy(before)
        mutate(ours)
        if ours == before and topology.PATH in self.run("git", "ls-files", topology.PATH):
            return None
        origin = before
        for _ in range(attempts):
            try:
                sha = self.candidate(ours, base, message)
            except Exception:
                self.run("git", "reset", "-q", "--hard", base)
                self.run("git", "clean", "-qfd", "--", *PATHS)
                raise
            branch = PREFIX + sha[:12]
            result = self.offer(base, sha, message, kind, receipt)
            if result:
                return result
            # main moved: three-way merge facts, regenerate the topology, gate again. Never merge derived files.
            self.discard(base, branch)
            self.run("git", "fetch", "-q", "origin", "main")
            latest = self.run("git", "rev-parse", "FETCH_HEAD")
            changed_paths = self.run("git", "diff", "--name-only", base, latest).splitlines()
            ensure(all(p.startswith("inventory/") or p == topology.PATH for p in changed_paths),
                   "Review concurrent policy, vault or code change")
            theirs = facts_at(self.run, latest)
            merged = cmdb.merge(origin, ours, theirs)
            self.run("git", "reset", "-q", "--hard", latest)
            base, origin, ours = latest, theirs, merged
        raise RuntimeError("main keeps moving. Retry later")


def publish(root, message, mutate, **options):
    return Transaction(root, **options).publish(message, mutate)


def review_project(routes, key, project):
    ensure(cmdb.valid_id(key) and project.get("schema") == 1, "Expected reviewed project")
    previous = routes["projects"].get(key, {})
    ensure(previous.get("signing_grants", []) == project.get("signing_grants", []),
           "Use separate credential authorization")
    ensure(previous.get("repository", project["repository"]).casefold() == project["repository"].casefold()
           and previous.get("repo_id", project["repo_id"]) == project["repo_id"], "Project identity changed")
    return previous


def append_grant(project, grant):
    """Idempotent capability addition, never a replacement or a reactivation."""
    ensure(project.get("schema") == 1 and project.get("status") == "active",
           "Review missing, legacy or revoked project first")
    updated = copy.deepcopy(project)
    if grant not in updated["grants"]:
        updated["grants"].append(grant)
    cmdb.projects({"projects": {"review": updated}}, None)
    return updated


if __name__ == "__main__":
    import argparse
    import runtime
    cli = argparse.ArgumentParser(description="Review or publish one private project authorization")
    cli.add_argument("project")
    cli.add_argument("record", type=Path, help="Reviewed JSON kept outside the checkout")
    cli.add_argument("--base", required=True)
    cli.add_argument("--publish", action="store_true")
    cli.add_argument("--append", action="store_true", help="Record contains only the new grant")
    args = cli.parse_args()
    try:
        tx = Transaction(Path(__file__).resolve().parents[1])
        identity_now, sha = runtime.bound_main()
        ensure(tx.ident == identity_now and (tx.state.exists() or args.base == sha), "Check binding and base")
        ensure(not args.record.resolve().is_relative_to(tx.root), "Keep the input outside the checkout")
        value = json.loads(args.record.read_text(encoding="utf-8"))
        if args.append:
            ensure(re.fullmatch("[a-f0-9]{40}", args.base), "Expected full reviewed base")
            original = runtime._committed_json(tx.root, args.base, "inventory.json")
            value = append_grant(original["projects"][args.project], value)
        if args.publish:
            print(json.dumps(tx.publish_project(args.base, args.project, value)))
        else:
            tx.clean_main()
            ensure(not tx.state.exists() and tx.run("git", "rev-parse", "HEAD") == sha, "Refresh main first")
            routes = json.loads((tx.root/"inventory.json").read_bytes())
            previous = review_project(routes, args.project, value)
            routes["projects"][args.project] = value
            cmdb.projects(routes, cmdb.load(tx.root)["devices"])
            cmdb.check_adapters(tx.root, routes)
            print(json.dumps(dict(before=cmdb.checksum(previous), after=cmdb.checksum(value),
                                  changed=previous != value, published=False)))
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
