#!/usr/bin/env python3
"""Run the PNWC Wazuh/Suricata/Sigma/YARA-X detection lab and write evidence.

Runs each selected engine against the committed synthetic fixtures, compares
what the engine actually produced with ``manifest.json`` and writes an
evidence manifest (engine versions, image digest, input SHA-256 hashes,
expected vs observed per fixture, pass/fail). Exit status:

    0  every selected fixture matched and every input hash matched
    1  at least one mismatch, engine error, hash mismatch, or (with
       --require-complete) a fixture that was not run
    2  usage error (bad manifest path, evidence file already exists, ...)

The evidence only records what was observed for synthetic canaries. It is
not a claim about production coverage, alert delivery or SOC response.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.metadata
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
ENGINES = ("suricata", "wazuh", "sigma", "yara_x")
CONTAINER_RULE_PATH = "/var/ossec/etc/rules/pnwc_detection_lab_rules.xml"
CONTAINER_PYTHON = "/var/ossec/framework/python/bin/python3"
CONTAINER_CLIENT = "/tmp/pnwc_logtest_client.py"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)


def tail(text: str, lines: int = 15) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


# --------------------------------------------------------------------------
# Comparison helpers (pure; unit-tested offline)
# --------------------------------------------------------------------------

def compare_suricata(expect: dict, observed: dict) -> list[str]:
    problems = []
    if observed.get("returncode") != expect.get("returncode", 0):
        problems.append(f"returncode {observed.get('returncode')} != {expect.get('returncode', 0)}")
    want = sorted(expect["alert_sids"])
    got = sorted(observed.get("alert_sids", []))
    if want != got:
        problems.append(f"alert_sids {got} != expected {want}")
    return problems


def wazuh_event_view(reply: dict) -> dict:
    """Reduce one raw logtest reply to the fields the lab compares."""
    if "client_error" in reply:
        return {"client_error": reply["client_error"]}
    data = reply.get("data") or {}
    output = data.get("output") or {}
    rule = output.get("rule") or {}
    decoder = output.get("decoder") or {}
    view = {
        "error": reply.get("error"),
        "codemsg": data.get("codemsg"),
        "alert": data.get("alert"),
        "rule_id": None if "id" not in rule else str(rule["id"]),
        "rule_id_json_type": type(rule["id"]).__name__ if "id" in rule else None,
        "level": rule.get("level"),
        "description": rule.get("description"),
        "firedtimes": rule.get("firedtimes"),
        "decoder": decoder.get("name"),
    }
    if data.get("messages"):
        view["messages"] = data["messages"]
    return view


def compare_wazuh_event(expect: dict, view: dict) -> list[str]:
    problems = []
    if "client_error" in view:
        return [f"client error: {view['client_error']}"]
    if view.get("error") != 0:
        problems.append(f"logtest error {view.get('error')}")
    if view.get("codemsg") is None or view["codemsg"] < 0:
        problems.append(f"codemsg {view.get('codemsg')}")
    for key in ("rule_id", "level", "alert", "decoder"):
        if key in expect and view.get(key) != expect[key]:
            problems.append(f"{key} {view.get(key)!r} != expected {expect[key]!r}")
    if "rule_id_not_in" in expect and view.get("rule_id") in expect["rule_id_not_in"]:
        problems.append(f"rule_id {view.get('rule_id')!r} is in forbidden set")
    return problems


def compare_wazuh(expect: dict, views: list[dict]) -> list[str]:
    wanted = expect["events"]
    if len(views) != len(wanted):
        return [f"{len(views)} replies != {len(wanted)} expected events"]
    problems = []
    for idx, (want, view) in enumerate(zip(wanted, views), start=1):
        problems.extend(f"event {idx}: {p}" for p in compare_wazuh_event(want, view))
    return problems


def compare_sigma(expect: dict, observed: dict) -> list[str]:
    problems = []
    if observed.get("returncode") != expect["returncode"]:
        problems.append(f"returncode {observed.get('returncode')} != {expect['returncode']}")
    if "stdout" in expect and observed.get("stdout", "").strip() != expect["stdout"]:
        problems.append("converted query differs from expected")
    for needle in expect.get("output_contains", []):
        if needle not in observed.get("output", ""):
            problems.append(f"output lacks {needle!r}")
    return problems


def compare_yara(expect: dict, observed: dict) -> list[str]:
    if expect.get("compile_error"):
        if not observed.get("compile_error"):
            return ["expected CompileError, rules compiled"]
        code = expect.get("error_code")
        if code and code not in observed["compile_error"]:
            return [f"compile error lacks {code}"]
        return []
    if observed.get("compile_error"):
        return [f"unexpected CompileError: {observed['compile_error']}"]
    problems = []
    if sorted(observed.get("matching_rules", [])) != sorted(expect["matching_rules"]):
        problems.append(f"matching_rules {observed.get('matching_rules')} != {expect['matching_rules']}")
    for pattern, count in expect.get("pattern_match_counts", {}).items():
        got = observed.get("pattern_match_counts", {}).get(pattern, 0)
        if got != count:
            problems.append(f"{pattern} matched {got} times, expected {count}")
    return problems


# --------------------------------------------------------------------------
# Engine runners (record observations only)
# --------------------------------------------------------------------------

class Lab:
    def __init__(self, args: argparse.Namespace, manifest: dict):
        self.args = args
        self.manifest = manifest
        self.engines_info: dict[str, dict] = {}
        self.suricata_eve: dict[str, list[str]] = {}
        self.workdir = Path(tempfile.mkdtemp(prefix="pnwc-detection-lab-"))

    # ---- Suricata ----
    def suricata_cmd(self) -> list[str]:
        # The Ubuntu/PPA package can leave /etc/suricata unreadable for normal
        # users; --suricata-sudo runs the engine through non-interactive sudo.
        return (["sudo", "-n"] if self.args.suricata_sudo else []) + [self.args.suricata_bin]

    def suricata_versions(self) -> dict:
        binary = shutil.which(self.args.suricata_bin) or self.args.suricata_bin
        version = run([binary, "-V"])
        match = re.search(r"version\s+(\S+)", version.stdout + version.stderr)
        test = run([*self.suricata_cmd(), "-T", "-c", self.args.suricata_config, "-S",
                    str(HERE / self.manifest["rule_files"]["suricata"]),
                    "-l", str(self.workdir)])
        return {"binary": binary, "via_sudo": self.args.suricata_sudo, "version_output": (version.stdout or version.stderr).strip(),
                "version": match.group(1) if match else None,
                "config": self.args.suricata_config,
                "config_test_returncode": test.returncode,
                "config_test_output_tail": tail(test.stdout + test.stderr, 8)}

    def run_suricata(self, fixture: dict) -> dict:
        outdir = self.workdir / fixture["id"]
        outdir.mkdir(parents=True, exist_ok=True)
        cmd = [*self.suricata_cmd(), "-r", str(HERE / fixture["input"]),
               "-c", self.args.suricata_config,
               "-S", str(HERE / self.manifest["rule_files"]["suricata"]),
               "-l", str(outdir), "-k", "all", "--runmode", "single"]
        proc = run(cmd)
        if self.args.suricata_sudo:  # make root-written logs readable for parsing
            run(["sudo", "-n", "chmod", "-R", "a+rX", str(outdir)])
        eve = outdir / "eve.json"
        alerts, alert_lines, event_types = [], [], {}
        if eve.is_file():
            for line in eve.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                etype = record.get("event_type")
                event_types[etype] = event_types.get(etype, 0) + 1
                if etype == "alert":
                    alerts.append(record["alert"]["signature_id"])
                    alert_lines.append(line)
        self.suricata_eve[fixture["id"]] = alert_lines
        return {"command": cmd, "returncode": proc.returncode, "eve_present": eve.is_file(),
                "alert_sids": alerts, "event_type_counts": event_types,
                "alerts": [{k: json.loads(l).get(k) for k in ("timestamp", "src_ip", "src_port",
                            "dest_ip", "dest_port", "proto", "app_proto")}
                           | {"signature": json.loads(l)["alert"].get("signature")}
                           for l in alert_lines],
                "stderr_tail": tail(proc.stderr, 6)}

    # ---- Wazuh ----
    def docker(self, *cmd: str, **kw) -> subprocess.CompletedProcess:
        return run(["docker", *cmd], **kw)

    def wazuh_wait(self) -> dict:
        ctr = self.args.wazuh_container
        started = time.monotonic()
        last = ""
        cp = self.docker("cp", str(HERE / "tools" / "logtest_client.py"), f"{ctr}:{CONTAINER_CLIENT}")
        if cp.returncode != 0:
            raise RuntimeError(f"docker cp failed: {cp.stderr.strip()}")
        while time.monotonic() - started < self.args.wazuh_timeout:
            probe = self.docker("exec", "-i", ctr, CONTAINER_PYTHON, CONTAINER_CLIENT,
                                input=json.dumps({"probe": True}))
            if probe.returncode == 0:
                try:
                    reply = json.loads(probe.stdout)["probe"]
                    if reply.get("error") == 0 and reply["data"]["codemsg"] >= 0:
                        return {"ready_after_seconds": round(time.monotonic() - started, 1),
                                "probe_codemsg": reply["data"]["codemsg"]}
                except (ValueError, KeyError, TypeError):
                    pass
            last = tail(probe.stderr or probe.stdout, 3)
            time.sleep(5)
        raise RuntimeError(f"logtest not ready after {self.args.wazuh_timeout}s: {last}")

    def wazuh_versions(self) -> dict:
        ctr = self.args.wazuh_container
        info = self.docker("exec", ctr, "/var/ossec/bin/wazuh-control", "info")
        fields = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', info.stdout, re.M))
        image = self.docker("inspect", "--format", "{{.Config.Image}}", ctr).stdout.strip()
        image_id = self.docker("inspect", "--format", "{{.Image}}", ctr).stdout.strip()
        digests = self.docker("image", "inspect", "--format", "{{json .RepoDigests}}", image_id)
        loaded = self.docker("exec", ctr, "sha256sum", CONTAINER_RULE_PATH)
        local_rules = sha256(HERE / self.manifest["rule_files"]["wazuh"])
        loaded_hash = loaded.stdout.split()[0] if loaded.returncode == 0 and loaded.stdout else None
        try:
            repo_digests = json.loads(digests.stdout or "[]")
        except ValueError:
            repo_digests = []
        return {"container": ctr, "image_ref": image, "image_id": image_id,
                "repo_digests": repo_digests,
                "pinned_index_digest": self.manifest["engines"]["wazuh"]["index_digest"],
                "pinned_digest_present": any(self.manifest["engines"]["wazuh"]["index_digest"] in d
                                             for d in repo_digests),
                "wazuh_control_info": fields,
                "version": fields.get("WAZUH_VERSION"),
                "lab_rules_sha256_in_container": loaded_hash,
                "lab_rules_sha256_committed": local_rules,
                "lab_rules_loaded_match": loaded_hash == local_rules}

    def wazuh_events(self, fixture: dict) -> list[str]:
        source = fixture["input"]
        if source.startswith("suricata-eve:"):
            return list(self.suricata_eve.get(source.split(":", 1)[1], []))
        return [line.rstrip("\r\n") for line in
                (HERE / source).read_text(encoding="utf-8").splitlines() if line.strip()]

    def run_wazuh(self, fixtures: list[dict]) -> dict[str, dict]:
        spec = {"location": self.manifest["engines"]["wazuh"]["logtest_location"],
                "log_format": "json",
                "cases": [{"id": f["id"], "events": self.wazuh_events(f)} for f in fixtures]}
        proc = self.docker("exec", "-i", self.args.wazuh_container, CONTAINER_PYTHON,
                           CONTAINER_CLIENT, input=json.dumps(spec))
        if proc.returncode != 0:
            raise RuntimeError(f"logtest client failed rc={proc.returncode}: {tail(proc.stderr)}")
        replies = {c["id"]: c["replies"] for c in json.loads(proc.stdout)["cases"]}
        out = {}
        for case in spec["cases"]:
            views = [wazuh_event_view(r) for r in replies.get(case["id"], [])]
            out[case["id"]] = {"events_sent": len(case["events"]),
                               "events_sha256": [hashlib.sha256(e.encode()).hexdigest()
                                                 for e in case["events"]],
                               "per_event": views}
        return out

    # ---- Sigma ----
    def sigma_versions(self) -> dict:
        pkgs = {}
        for name in self.manifest["engines"]["sigma"]["packages"]:
            try:
                pkgs[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                pkgs[name] = None
        return {"packages": pkgs, "cli": shutil.which("sigma")}

    def run_sigma(self, fixture: dict) -> dict:
        cmd = ["sigma", *fixture["args"], str(HERE / fixture["input"])]
        proc = run(cmd)
        return {"command": ["sigma", *fixture["args"], fixture["input"]],
                "returncode": proc.returncode, "stdout": proc.stdout.strip(),
                "output": proc.stdout + proc.stderr,
                "output_tail": tail(proc.stdout + proc.stderr, 10)}

    # ---- YARA-X ----
    def yara_versions(self) -> dict:
        try:
            return {"package": "yara-x", "version": importlib.metadata.version("yara-x")}
        except importlib.metadata.PackageNotFoundError:
            return {"package": "yara-x", "version": None}

    def run_yara(self, fixture: dict) -> dict:
        import yara_x  # imported lazily so offline tests need no engine
        rule_path = HERE / fixture.get("rule", self.manifest["rule_files"]["yara_x"])
        try:
            rules = yara_x.compile(rule_path.read_text(encoding="utf-8"))
        except yara_x.CompileError as exc:
            return {"rule": str(rule_path.relative_to(HERE)), "compile_error": str(exc).splitlines()[0]}
        results = rules.scan((HERE / fixture["input"]).read_bytes())
        counts, matches = {}, []
        for rule in results.matching_rules:
            matches.append(rule.identifier)
            for pattern in rule.patterns:
                counts[pattern.identifier] = counts.get(pattern.identifier, 0) + len(pattern.matches)
        return {"rule": str(rule_path.relative_to(HERE)), "matching_rules": matches,
                "pattern_match_counts": counts}


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected,
                     "match": actual == expected})
    return rows


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    proc = run(["git", "-C", str(HERE), "rev-parse", "HEAD"])
    return proc.stdout.strip() or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, required=True,
                        help="evidence manifest to write (must not already exist)")
    parser.add_argument("--engines", default=",".join(ENGINES),
                        help=f"comma list from {','.join(ENGINES)}")
    parser.add_argument("--suricata-bin", default="suricata")
    parser.add_argument("--suricata-config", default="/etc/suricata/suricata.yaml")
    parser.add_argument("--suricata-sudo", action="store_true",
                        help="run suricata via 'sudo -n' (CI: packaged config is root-only)")
    parser.add_argument("--wazuh-container", default="pnwc-wazuh-lab")
    parser.add_argument("--wazuh-timeout", type=int, default=600)
    parser.add_argument("--require-complete", action="store_true",
                        help="fail if any fixture was not run")
    args = parser.parse_args(argv)

    if args.evidence.exists():
        print(f"evidence output already exists: {args.evidence}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
    selected = {e.strip() for e in args.engines.split(",") if e.strip()}
    unknown = selected - set(ENGINES)
    if unknown:
        print(f"unknown engines: {sorted(unknown)}", file=sys.stderr)
        return 2

    lab = Lab(args, manifest)
    hashes = input_hashes(manifest)
    results: dict[str, dict] = {}
    fixtures = manifest["fixtures"]
    by_engine = {e: [f for f in fixtures if f["engine"] == e] for e in ENGINES}

    def record(fixture, observed, problems, status=None):
        results[fixture["id"]] = {
            "id": fixture["id"], "engine": fixture["engine"], "kind": fixture["kind"],
            "input": fixture["input"], "description": fixture["description"],
            "expected": fixture["expect"], "observed": observed,
            "status": status or ("pass" if not problems else "fail"),
            "problems": problems}

    # Suricata first: the chain fixture feeds its real eve.json alert to Wazuh.
    if "suricata" in selected:
        try:
            lab.engines_info["suricata"] = lab.suricata_versions()
            for f in by_engine["suricata"]:
                obs = lab.run_suricata(f)
                record(f, obs, compare_suricata(f["expect"], obs))
        except (OSError, ValueError, KeyError) as exc:
            lab.engines_info.setdefault("suricata", {})["error"] = repr(exc)
    if "wazuh" in selected:
        try:
            lab.engines_info["wazuh"] = {"readiness": lab.wazuh_wait()}
            lab.engines_info["wazuh"].update(lab.wazuh_versions())
            wanted = [f for f in by_engine["wazuh"]
                      if not f["input"].startswith("suricata-eve:")
                      or f["input"].split(":", 1)[1] in results]
            observed = lab.run_wazuh(wanted)
            for f in wanted:
                obs = observed[f["id"]]
                problems = compare_wazuh(f["expect"], obs["per_event"])
                if not lab.engines_info["wazuh"]["lab_rules_loaded_match"]:
                    problems.append("lab rule file in container differs from committed file")
                record(f, obs, problems)
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            lab.engines_info.setdefault("wazuh", {})["error"] = repr(exc)
    if "sigma" in selected:
        lab.engines_info["sigma"] = lab.sigma_versions()
        for f in by_engine["sigma"]:
            try:
                obs = lab.run_sigma(f)
            except OSError as exc:
                record(f, {"error": repr(exc)}, [repr(exc)], "error")
                continue
            record(f, obs, compare_sigma(f["expect"], obs))
    if "yara_x" in selected:
        lab.engines_info["yara_x"] = lab.yara_versions()
        for f in by_engine["yara_x"]:
            try:
                obs = lab.run_yara(f)
            except (ImportError, OSError) as exc:
                record(f, {"error": repr(exc)}, [repr(exc)], "error")
                continue
            record(f, obs, compare_yara(f["expect"], obs))

    for f in fixtures:
        if f["id"] not in results:
            engine_error = lab.engines_info.get(f["engine"], {}).get("error")
            if f["engine"] in selected:
                record(f, {"error": engine_error or "engine produced no result"},
                       [engine_error or "engine produced no result"], "error")
            else:
                record(f, None, [], "not-run")

    ordered = [results[f["id"]] for f in fixtures]
    counts = {s: sum(1 for r in ordered if r["status"] == s)
              for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok
    if args.require_complete and counts["not-run"]:
        ok = False
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    evidence = {
        "schema_version": 1,
        "lab": manifest["lab"],
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "evidence_origin": "ci-observed" if run_url else "local-observed",
        "scope_statement": ("Observed engine output for synthetic benign canary fixtures only. "
                            "Not evidence of production coverage, alert delivery, "
                            "dashboards, or analyst response."),
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform()},
        "engines_selected": sorted(selected),
        "engines": lab.engines_info,
        "inputs": hashes,
        "results": ordered,
        "summary": {**counts, "total": len(ordered), "input_hashes_match": hash_ok,
                    "complete": counts["not-run"] == 0, "overall": "pass" if ok else "fail"},
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2, sort_keys=False)
        handle.write("\n")
    for r in ordered:
        print(f"{r['status']:8} {r['engine']:9} {r['kind']:10} {r['id']}"
              + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    print(f"summary: {evidence['summary']}")
    shutil.rmtree(lab.workdir, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
