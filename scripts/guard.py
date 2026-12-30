"""Run on the private Runner before obtaining project code, artifacts or credentials."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

import cmdb
import runtime
import topology
from cmdb import ensure

ALLOWED_INPUTS = {"project", "component", "target", "executor", "source", "version", "operation", "launch", "artifact_id"}
ADAPTER_JOB = "execute"
ADAPTER_STEP = "Execute lifecycle operation"


def _launch_bool(value):
    if isinstance(value, bool):
        return value
    if value in ("true", "false"):
        return value == "true"
    raise ValueError("Invalid launch flag")


def authorize(root, env, inputs, api, *, select=False):
    sha = env["GITHUB_SHA"]
    ensure(runtime._git_out(root, "rev-parse", "HEAD") == sha, "Unexpected CMDB checkout")
    read = lambda path: runtime._committed_json(root, sha, path)
    marker = read(".infra.json")
    owner = marker["identity"]
    repo = owner["repository"]
    ensure(env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_REF"] == "refs/heads/main"
           and env["GITHUB_REPOSITORY"] == repo and env["GITHUB_REPOSITORY_ID"] == str(owner["repo_id"])
           and env["GITHUB_ACTOR_ID"] == str(owner["owner_id"])
           and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == owner["owner"]
           and env["GITHUB_WORKFLOW_REF"] == repo+"/.github/workflows/deploy.yml@refs/heads/main"
           and api(f"repos/{repo}/commits/main")["sha"] == sha, "Unauthorized workflow context")
    keys = set(inputs)
    ensure({"project", "component", "target", "source", "version", "operation", "launch"} <= keys <= ALLOWED_INPUTS,
           "Unexpected workflow inputs")
    operation = inputs["operation"]
    source = inputs["source"]
    artifact_id = str(inputs.get("artifact_id") or "").strip()
    launch = _launch_bool(inputs["launch"])
    ensure(operation in cmdb.RUNNER_OPS, "Unsupported lifecycle operation")
    if operation == "build":
        ensure(source == "source" and not artifact_id and not launch, "Invalid build inputs")
    elif operation == "deploy":
        ensure(source == "artifact" and bool(re.fullmatch(r"[1-9][0-9]*", artifact_id)), "Invalid deploy inputs")
    else:
        ensure(source == "none" and not artifact_id and not launch, "Invalid control/status inputs")
    graph = topology.validate(read(topology.PATH))
    routes = read("inventory.json")
    target, project = inputs["target"], inputs["project"]
    grant = cmdb.authorize(routes, graph["nodes"], project, operation, inputs["component"], inputs["version"], target)
    device = graph["nodes"][target]
    is_android = device["platform"].lower() == "android"
    if is_android:
        ensure(operation != "build", "Android target cannot execute build")
        executor_node = device.get("via")
        ensure(executor_node and executor_node in graph["nodes"]
               and graph["nodes"][executor_node]["kind"] == "device", "Missing registered USB host")
        ensure(any(c["from"] == executor_node and graph["endpoints"][c["to"]]["node"] == target
                   and c["route"] == "usb" and "adb.install" in c["operations"] and "adb.shell" in c["operations"]
                   for c in graph["connections"].values()), "USB authorization missing")
    else:
        executor_node = target
    raw_executor = str(inputs.get("executor") or "").strip()
    if raw_executor:
        ensure(raw_executor == executor_node, "Executor input does not match authorized topology")
    executor_device = graph["nodes"][executor_node]
    runner_name = "infra-" + executor_node
    runner = read("inventory/runners/" + runner_name + ".json")
    ensure(runner["schema"] == cmdb.VERSION and runner["id"] == runner_name
           and runner["data"]["device"] == executor_node and runner["data"].get("service_verified") is True,
           "Expected verified Runner")
    ensure(grant["adapter"]["job"] == ADAPTER_JOB and grant["adapter"]["step"] == ADAPTER_STEP,
           "Expected approved lifecycle job and step")
    if marker.get("build_image") and operation == "build":
        ensure(executor_device["platform"] == "linux" and Path(grant["entry"]).suffix in (".py", ".sh"),
               "Built-in container adapter needs a Linux shell or Python entry")
    if not select:
        ensure(env["RUNNER_NAME"] == runner_name and executor_device.get("hostname")
               and executor_device["hostname"].casefold() == socket.gethostname().casefold()
               and runtime.self_node(graph, live=True) == executor_node, "Unexpected host identity")
    ensure(any(c["from"] == executor_node and c["route"] == "outbound" and "actions.pull" in c["operations"]
               for c in graph["connections"].values()), "Runner authorization missing")
    for key, path in (("workflow", ".github/workflows/deploy.yml"), ("executor", "scripts/execute.py")):
        expected = grant["adapter"][key]
        ensure(runtime._git_out(root, "rev-parse", sha+":"+path) == expected
               and runtime._git_out(root, "hash-object", path) == expected, "Adapter changed")
    record = routes["projects"][project]
    kind = grant.get("kind") or ("mobile" if is_android else "service")
    result = dict(
        project=project,
        repository=record["repository"],
        repo_id=record["repo_id"],
        revision=grant["revision"],
        operation=operation,
        component=inputs["component"],
        target=target,
        executor_node=executor_node,
        kind=kind,
        entry=grant["entry"],
        artifact=grant.get("artifact"),
        package=grant.get("package"),
        activity=grant.get("activity"),
        platform=device["platform"],
        executor_platform=executor_device["platform"],
        runner=runner_name,
        source=source,
        artifact_id=artifact_id or None,
        launch=launch,
    )
    arch = routes.get("devices", {}).get(target, {}).get("arch")
    if arch:
        result["arch"] = arch
    return result


if __name__ == "__main__":
    try:
        root = Path(__file__).resolve().parents[1]
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        select = sys.argv[1:] == ["--select"]
        prepare = sys.argv[1:] == ["--prepare"]
        ensure(select or prepare or len(sys.argv) == 1, "Unexpected argument")
        result = authorize(root, os.environ, event["inputs"],
                           lambda path: json.loads(runtime._gh("api", path)), select=select)
        if select:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                print("runner=" + result["runner"], file=output)
        elif prepare:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                for key in ("repository", "revision", "executor_node"):
                    print(key+"="+str(result[key]), file=output)
        else:
            print(json.dumps(result))
    except (KeyError, ValueError, RuntimeError, TypeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit("Private operation refused: " + type(exc).__name__)
