#!/usr/bin/env python3
"""Run the Kubernetes admission lab against a disposable kind cluster and write evidence.

The cluster is created by the CI workflow (pinned kind binary and pinned
``kindest/node`` digest). This runner only talks to the kube context named
with ``--context``, which must be a ``kind-`` context, so it cannot be pointed
at a real cluster by accident. For each case in ``manifest.json`` it runs real
``kubectl`` commands (create, server-side dry-run, ``auth can-i``, ``exec`` +
``wget``), compares the result with the committed expectation and writes an
evidence manifest: tool versions, cluster facts, input SHA-256 hashes, expected
vs observed per case and an overall verdict. Exit status:

    0  every selected case matched and every input hash matched
    1  at least one mismatch, tool error, hash mismatch, or (with
       --require-complete) a case that was not run
    2  usage error (bad manifest, evidence file already exists, bad context)

Scope: admission and authorization decisions by one kind cluster, plus
NetworkPolicy enforcement by kind's default CNI (kindnetd with
kube-network-policies), all on synthetic workloads. It says nothing about a
managed or production cluster, its CNI, or its admission configuration.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
KINDS = ("psa", "vap", "rbac", "netpol")
TYPES = ("create", "replicaset-blocked", "can-i", "token", "reach")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tail(text: str, lines: int = 15) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


# --------------------------------------------------------------------------
# Pure helpers (unit-tested offline in tools/tests/test_k8s_admission_lab.py)
# --------------------------------------------------------------------------

def parse_kind_version(text: str) -> str | None:
    """``kind v0.33.0 go1.25.1 linux/amd64`` -> ``v0.33.0``."""
    match = re.search(r"\bkind (v\d+\.\d+\.\d+)\b", text or "")
    return match.group(1) if match else None


def parse_kubectl_versions(text: str) -> tuple[str | None, str | None]:
    """Client and server gitVersion from ``kubectl version -o json``."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return None, None
    return ((data.get("clientVersion") or {}).get("gitVersion"),
            (data.get("serverVersion") or {}).get("gitVersion"))


def compare_output(expect: dict, observed: dict) -> list[str]:
    problems = []
    if observed.get("returncode") != expect["returncode"]:
        problems.append(f"returncode {observed.get('returncode')} != {expect['returncode']}")
    output = observed.get("output", "")
    for needle in expect.get("output_contains", []):
        if needle not in output:
            problems.append(f"output lacks {needle!r}")
    for needle in expect.get("output_lacks", []):
        if needle in output:
            problems.append(f"output unexpectedly contains {needle!r}")
    return problems


def reach_state(attempt: dict, token: str) -> str:
    """Classify one wget attempt: reachable only if it exits 0 and prints the token."""
    if "error" in attempt:
        return "error"
    if attempt.get("returncode") == 0 and token in attempt.get("output", ""):
        return "reachable"
    if attempt.get("returncode") not in (0, None):
        return "blocked"
    return "unexpected"


def judge_reach(states: list[str], expect: str, confirm: int, strict: bool = False) -> list[str]:
    """The expected state must appear and then hold for ``confirm`` consecutive attempts.

    ``states`` is the sequence observed while polling. Unless ``strict`` is set,
    earlier attempts in the other state are allowed, because NetworkPolicy
    programming is eventually consistent; anything after the first expected
    attempt must also match. With ``strict`` every attempt must match.
    """
    if expect not in ("reachable", "blocked"):
        return [f"unknown expectation {expect!r}"]
    if "error" in states or "unexpected" in states:
        return [f"attempt errored or was ambiguous: {states}"]
    if strict and any(s != expect for s in states):
        return [f"strict: an attempt was not {expect}: {states}"]
    if expect not in states:
        return [f"never {expect} in {len(states)} attempts: {states}"]
    after = states[states.index(expect):]
    if any(s != expect for s in after):
        return [f"state flapped after first {expect}: {states}"]
    if len(after) < confirm:
        return [f"only {len(after)} consecutive {expect} attempts, need {confirm}"]
    return []


def build_cases(manifest: dict) -> list[dict]:
    return [dict(c) for c in manifest["cases"]]


def tracked_inputs(manifest: dict) -> list[str]:
    paths = {"kind-config.yaml", *manifest["setup"]["apply"], *manifest["setup"]["netpol_pods"]["apply"]}
    for case in manifest["cases"]:
        paths |= set(case.get("apply", []))
        if case.get("file"):
            paths.add(case["file"])
    return sorted(paths)


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected,
                     "match": actual == expected})
    return rows


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

class Kube:
    def __init__(self, kubectl: str, context: str, timeout: int = 90):
        self.kubectl = kubectl
        self.context = context
        self.timeout = timeout

    def run(self, args: list[str], extra: list[str] | None = None, shown: list[str] | None = None,
            timeout: int | None = None) -> dict:
        """Run kubectl; ``shown`` is the argument list recorded in evidence (no secrets)."""
        base = extra if extra is not None else ["--context", self.context]
        cmd = [self.kubectl, *base, *args]
        record = ["kubectl", *(shown if shown is not None else args)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=HERE,
                                  timeout=timeout or self.timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"command": record, "error": repr(exc)}
        out = proc.stdout + proc.stderr
        return {"command": record, "returncode": proc.returncode, "output": out,
                "stdout": proc.stdout, "output_tail": tail(out)}


def clean(obs: dict) -> dict:
    return {k: v for k, v in obs.items() if k not in ("output", "stdout")}


def wait_for(fn, timeout: float, interval: float = 2.0):
    """Call ``fn`` until it returns a truthy value or ``timeout`` elapses."""
    deadline = time.monotonic() + timeout
    last = None
    while True:
        last = fn()
        if last and last[0]:
            return last
        if time.monotonic() >= deadline:
            return last
        time.sleep(interval)


def apply_files(kube: Kube, files: list[str]) -> list[dict]:
    done = []
    for rel in files:
        obs = kube.run(["apply", "-f", rel])
        done.append(clean(obs))
        if obs.get("returncode") != 0:
            raise RuntimeError(f"apply {rel} failed: {obs.get('output_tail') or obs.get('error')}")
    return done


def wait_pod_ready(kube: Kube, ns: str, pod: str, timeout: int) -> dict:
    obs = kube.run(["wait", "-n", ns, "--for=condition=Ready", f"pod/{pod}", f"--timeout={timeout}s"],
                   timeout=timeout + 30)
    info = kube.run(["get", "pod", "-n", ns, pod, "-o", "json"])
    facts = {}
    if info.get("returncode") == 0:
        data = json.loads(info["stdout"])
        statuses = data.get("status", {}).get("containerStatuses", [])
        facts = {"phase": data.get("status", {}).get("phase"),
                 "images": [s.get("image") for s in statuses],
                 "image_ids": [s.get("imageID") for s in statuses],
                 "pod_ip": data.get("status", {}).get("podIP")}
    return {"wait": clean(obs), "ready": obs.get("returncode") == 0, **facts}


def run_create(kube: Kube, case: dict) -> tuple[dict, list[str]]:
    args = ["create", "-f", case["file"]]
    if case.get("dry_run"):
        args.append("--dry-run=server")
    settle = case.get("settle")
    if settle:
        # Policies take effect asynchronously; poll with a server-side dry run
        # (nothing is persisted) until the expected decision appears.
        def probe():
            o = kube.run(["create", "-f", case["file"], "--dry-run=server"])
            return (settle["until_output_contains"] in o.get("output", ""), o)
        ok, probe_obs = wait_for(probe, settle["timeout_seconds"])
        if not ok:
            return {"settle": clean(probe_obs), "error": "policy never took effect"}, ["settle timeout"]
    obs = kube.run(args)
    if "error" in obs:
        return clean(obs), [obs["error"]]
    problems = compare_output(case["expect"], obs)
    result = clean(obs)
    ready = case.get("wait_ready")
    if ready and obs.get("returncode") == 0:
        result["pod"] = wait_pod_ready(kube, ready["namespace"], ready["pod"], ready["timeout_seconds"])
        if not result["pod"]["ready"]:
            problems.append(f"pod {ready['pod']} not Ready within {ready['timeout_seconds']}s")
        want = case["expect"].get("image_id_contains")
        if want and not any(want in (i or "") for i in result["pod"].get("image_ids", [])):
            problems.append(f"no container imageID contains {want}")
    return result, problems


def run_replicaset_blocked(kube: Kube, case: dict) -> tuple[dict, list[str]]:
    obs = kube.run(["create", "-f", case["file"]])
    if obs.get("returncode") != 0:
        return clean(obs), [f"create rc {obs.get('returncode')}"]
    ns, label = case["namespace"], case["selector"]
    needle = case["expect"]["condition_message_contains"]

    def probe():
        o = kube.run(["get", "replicaset", "-n", ns, "-l", label, "-o", "json"])
        if o.get("returncode") != 0:
            return (False, o)
        items = json.loads(o["stdout"]).get("items", [])
        conds = [c for rs in items for c in rs.get("status", {}).get("conditions", [])
                 if c.get("type") == "ReplicaFailure"]
        msgs = [c.get("message", "") for c in conds]
        ready = sum(rs.get("status", {}).get("readyReplicas", 0) or 0 for rs in items)
        return (any(needle in m for m in msgs), {"replicasets": len(items), "ready_replicas": ready,
                                                  "replica_failure_messages": msgs})
    ok, facts = wait_for(probe, case["timeout_seconds"])
    result = {"create": clean(obs), **(facts if isinstance(facts, dict) and "command" not in facts
                                       else {"probe": clean(facts)})}
    problems = [] if ok else [f"no ReplicaFailure condition containing {needle!r}"]
    if ok and result.get("ready_replicas"):
        problems.append(f"{result['ready_replicas']} replicas became ready")
    return result, problems


def run_can_i(kube: Kube, case: dict) -> tuple[dict, list[str]]:
    args = ["auth", "can-i", case["verb"], case["resource"], "--as", case["as"]]
    if case.get("subresource"):
        args += ["--subresource", case["subresource"]]
    if case.get("namespace"):
        args += ["-n", case["namespace"]]
    obs = kube.run(args)
    if "error" in obs:
        return clean(obs), [obs["error"]]
    return clean(obs), compare_output(case["expect"], obs)


def run_token(kube: Kube, case: dict) -> tuple[dict, list[str]]:
    """Request a short-lived bound token and call the API as the ServiceAccount itself."""
    tok = kube.run(["create", "token", case["service_account"], "-n", case["token_namespace"],
                    "--duration", "10m"])
    if tok.get("returncode") != 0:
        return {"token_request": clean(tok)}, ["token request failed"]
    token = tok["stdout"].strip()
    server = kube.run(["config", "view", "--raw", "--minify", "-o",
                       "jsonpath={.clusters[0].cluster.server}"])
    ca = kube.run(["config", "view", "--raw", "--minify", "-o",
                   "jsonpath={.clusters[0].cluster.certificate-authority-data}"])
    if server.get("returncode") != 0 or ca.get("returncode") != 0:
        return {}, ["could not read cluster endpoint from kubeconfig"]
    with tempfile.TemporaryDirectory() as tmp:
        ca_file = Path(tmp) / "ca.crt"
        ca_file.write_bytes(base64.b64decode(ca["stdout"].strip()))
        empty = Path(tmp) / "empty-kubeconfig"
        empty.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
        extra = ["--kubeconfig", str(empty), "--server", server["stdout"].strip(),
                 "--certificate-authority", str(ca_file), "--token", token]
        obs = kube.run(case["args"], extra=extra,
                       shown=["--token", "<redacted bound token>", *case["args"]])
    token_obs = {"command": tok["command"], "returncode": tok["returncode"]}
    if "error" in obs:
        return {"token_request": token_obs, **clean(obs)}, [obs["error"]]
    if token in obs.get("output", ""):
        return {"token_request": token_obs}, ["token echoed in output; not recorded"]
    return {"token_request": token_obs, **clean(obs)}, compare_output(case["expect"], obs)


def run_reach(kube: Kube, case: dict, state: dict) -> tuple[dict, list[str]]:
    target = state.get("netpol_target_ip")
    if not target:
        return {"error": "no server pod IP recorded"}, ["no server pod IP"]
    url = f"http://{target}:{case['port']}/"
    attempts, states = [], []
    deadline = time.monotonic() + case["settle_timeout_seconds"]
    expect, confirm = case["expect"]["state"], case["expect"]["confirm"]
    strict = bool(case["expect"].get("strict"))
    while True:
        o = kube.run(["exec", "-n", case["namespace"], case["client"], "--",
                      "wget", "-q", "-T", str(case["client_timeout_seconds"]), "-O", "-", url],
                     timeout=case["client_timeout_seconds"] + 30)
        s = reach_state(o, case["token"])
        attempts.append({"returncode": o.get("returncode"), "state": s,
                         "output_tail": o.get("output_tail") or o.get("error")})
        states.append(s)
        tail_states = states[states.index(expect):] if expect in states else []
        if s in ("error", "unexpected") or (strict and s != expect):
            break
        if tail_states and (len(tail_states) >= confirm or any(x != expect for x in tail_states)):
            break
        if not tail_states and time.monotonic() >= deadline:
            break
        time.sleep(1)
    obs = {"command": ["kubectl", "exec", "-n", case["namespace"], case["client"], "--", "wget", "-q",
                       "-T", str(case["client_timeout_seconds"]), "-O", "-", f"http://<{case['target']} pod IP>:{case['port']}/"],
           "target_ip": target, "attempts": attempts, "states": states}
    return obs, judge_reach(states, expect, confirm, strict)


def wait_service_accounts(kube: Kube, namespaces: list[str], timeout: int = 60) -> list[dict]:
    rows = []
    for ns in namespaces:
        ok, obs = wait_for(lambda: ((o := kube.run(["get", "serviceaccount", "default", "-n", ns]))
                                    .get("returncode") == 0, o), timeout)
        rows.append({"namespace": ns, "default_sa": bool(ok)})
        if not ok:
            raise RuntimeError(f"default ServiceAccount never appeared in {ns}")
    return rows


def setup_cluster(kube: Kube, manifest: dict, selected: set[str], state: dict) -> dict:
    setup = manifest["setup"]
    info = {"applied": apply_files(kube, setup["apply"]),
            "service_accounts": wait_service_accounts(kube, setup["namespaces"])}
    if "netpol" in selected:
        net = setup["netpol_pods"]
        apply_files(kube, net["apply"])
        pods = {}
        for pod in net["pods"]:
            pods[pod] = wait_pod_ready(kube, net["namespace"], pod, net["timeout_seconds"])
            if not pods[pod]["ready"]:
                raise RuntimeError(f"netpol pod {pod} not Ready")
        state["netpol_target_ip"] = pods[net["target"]].get("pod_ip")
        info["netpol_pods"] = pods
    return info


def cluster_facts(kube: Kube) -> dict:
    facts: dict = {}
    nodes = kube.run(["get", "nodes", "-o", "json"])
    if nodes.get("returncode") == 0:
        items = json.loads(nodes["stdout"]).get("items", [])
        facts["nodes"] = [{"name": n["metadata"]["name"], "node_info": n["status"].get("nodeInfo")}
                          for n in items]
    ds = kube.run(["get", "daemonsets", "-n", "kube-system", "-o", "json"])
    if ds.get("returncode") == 0:
        facts["kube_system_daemonsets"] = [
            {"name": d["metadata"]["name"],
             "images": [c["image"] for c in d["spec"]["template"]["spec"]["containers"]]}
            for d in json.loads(ds["stdout"]).get("items", [])]
    return facts


def tool_versions(kind: str, kube: Kube | None) -> dict:
    found = {"kind": None, "kubectl": None, "kubernetes_server": None}
    try:
        proc = subprocess.run([kind, "version"], capture_output=True, text=True, check=False, timeout=30)
        found["kind"] = parse_kind_version(proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass
    if kube is not None:
        obs = kube.run(["version", "-o", "json"])
        found["kubectl"], found["kubernetes_server"] = parse_kubectl_versions(obs.get("stdout", ""))
    return found


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        proc = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return None
    return proc.stdout.strip() or None


def update_hashes(manifest_path: Path, manifest: dict) -> int:
    manifest["sha256"] = {rel: sha256(HERE / rel) for rel in tracked_inputs(manifest)}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"refreshed {len(manifest['sha256'])} input hashes")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, help="evidence manifest to write (must not already exist)")
    parser.add_argument("--context", help="kube context of the disposable kind cluster (must start with kind-)")
    parser.add_argument("--kubectl", default=shutil.which("kubectl") or "kubectl")
    parser.add_argument("--kind", default=shutil.which("kind") or "kind")
    parser.add_argument("--kinds", default=",".join(KINDS), help=f"comma list from {','.join(KINDS)}")
    parser.add_argument("--require-complete", action="store_true", help="fail if any case was not run")
    parser.add_argument("--update-hashes", action="store_true", help="refresh the manifest SHA-256 table and exit")
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    if args.update_hashes:
        return update_hashes(args.manifest, manifest)
    if args.evidence is None:
        print("--evidence is required", file=sys.stderr)
        return 2
    if args.evidence.exists():
        print(f"evidence output already exists: {args.evidence}", file=sys.stderr)
        return 2
    selected = {k.strip() for k in args.kinds.split(",") if k.strip()}
    if selected - set(KINDS):
        print(f"unknown kinds: {sorted(selected - set(KINDS))}", file=sys.stderr)
        return 2
    if selected and not (args.context or "").startswith("kind-"):
        print("--context must name a disposable kind cluster (kind-...)", file=sys.stderr)
        return 2

    hashes = input_hashes(manifest)
    kube = Kube(args.kubectl, args.context) if selected else None
    state: dict = {}
    setup_info: dict = {}
    setup_error = None
    if kube is not None:
        try:
            setup_info = setup_cluster(kube, manifest, selected, state)
        except (RuntimeError, ValueError, KeyError) as exc:
            setup_error = str(exc)

    runners = {"create": run_create, "replicaset-blocked": run_replicaset_blocked,
               "can-i": run_can_i, "token": run_token}
    results = []
    for case in build_cases(manifest):
        row = {"id": case["id"], "kind": case["kind"], "type": case["type"],
               "description": case["description"], "inputs": sorted(set(case.get("apply", []))
                                                                   | ({case["file"]} if case.get("file") else set()))}
        if case["kind"] not in selected:
            results.append({**row, "expected": None, "observed": None, "status": "not-run", "problems": []})
            continue
        if setup_error:
            results.append({**row, "expected": case["expect"], "observed": {"error": setup_error},
                            "status": "error", "problems": [f"setup failed: {setup_error}"]})
            continue
        try:
            pre = apply_files(kube, case.get("apply", []))
            if case["type"] == "reach":
                obs, problems = run_reach(kube, case, state)
            else:
                obs, problems = runners[case["type"]](kube, case)
            if pre:
                obs = {"applied_first": pre, **obs}
        except (RuntimeError, ValueError, KeyError) as exc:
            obs, problems = {"error": str(exc)}, [str(exc)]
        status = "error" if "error" in obs else ("pass" if not problems else "fail")
        results.append({**row, "expected": case["expect"], "observed": obs, "status": status,
                        "problems": problems})

    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok
    if args.require_complete and counts["not-run"]:
        ok = False
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    installed = tool_versions(args.kind, kube)
    pins = {k: v["version"] for k, v in manifest["tools"].items()}
    evidence = {
        "schema_version": 1,
        "lab": manifest["lab"],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "evidence_origin": "ci-observed" if run_url else "local-observed",
        "scope_statement": manifest["scope_statement"],
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform()},
        "tools": {"pinned": pins, "installed": installed,
                  "node_image": manifest["images"]["node"], "workload_image": manifest["images"]["workload"]},
        "cluster": {"context": args.context, **(cluster_facts(kube) if kube and not setup_error else {}),
                    "setup": setup_info, "setup_error": setup_error},
        "kinds_selected": sorted(selected),
        "inputs": hashes,
        "results": results,
        "summary": {**counts, "total": len(results), "input_hashes_match": hash_ok,
                    "complete": counts["not-run"] == 0, "overall": "pass" if ok else "fail"},
    }
    pins_match = installed == pins
    evidence["summary"]["tool_pins_match"] = pins_match
    if not pins_match and counts["not-run"] < len(results):
        ok = False  # results from other tool versions are not evidence for this manifest
        evidence["summary"]["overall"] = "fail"
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    for r in results:
        print(f"{r['status']:8} {r['kind']:7} {r['id']}"
              + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    for h in hashes:
        if not h["match"]:
            print(f"hash mismatch: {h['path']}")
    if setup_error:
        print(f"setup error: {setup_error}")
    print(f"installed: {installed}  pinned: {pins}")
    print(f"summary: {evidence['summary']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
