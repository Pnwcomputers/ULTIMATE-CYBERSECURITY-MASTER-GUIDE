#!/usr/bin/env python3
"""Run the backup-and-restore recovery lab with pinned restic and rest-server.

Every case in ``manifest.json`` runs against synthetic, illustrative files in
a temporary sandbox. Two rest-server instances listen on 127.0.0.1 only: one
with ``--append-only`` and one without, as a contrast. The cases take a
baseline backup, simulate a destructive event with the benign
``simulate_destructive_event.py`` (it overwrites the synthetic files with
random bytes and renames them; it is not ransomware), try to remove snapshots
from the append-only repository, restore the pre-event snapshot and check
every file against a SHA-256 manifest, run ``restic check --read-data``,
corrupt one pack file in the second repository as a negative control, and
record restore duration and data age as lab-only numbers.

The runner then writes an evidence manifest: tool versions, input SHA-256
hashes, expected and observed results per case, and timings. Exit status:

    0  every selected case matched and every input hash matched
    1  at least one mismatch, tool error, hash mismatch, tool version that
       differs from the pin, or (with --require-complete) a case not run
    2  usage error (bad manifest, evidence file already exists, ...)

With ``--isolate unshare`` (the default) the runner re-executes itself under
``unshare -rn``: a new network namespace where only the loopback interface is
brought up. The ``isolation-probe`` case checks that a connection to the
RFC 5737 address 192.0.2.1 fails there with ENETUNREACH.

Scope: tool behaviour on small synthetic files. It is not an assessment of any
real backup product, repository, retention policy or recovery objective.
"""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIMULATOR = HERE / "simulate_destructive_event.py"
SANDBOX_ENV = "PNWC_RECOVERY_SANDBOX"
SANDBOX_VALUE = "unshare -rn"
MARKER = ".pnwc-recovery-sandbox"
DAMAGED_SUFFIX = ".pnwc-damaged"
KINDS = ("isolation", "setup", "backup", "event", "append-only", "restore", "integrity", "measure")
TOOLS = ("restic", "rest-server")
VERSION_ARGS = {
    "restic": (["version"], r"\brestic\s+v?(\d+\.\d+\.\d+)"),
    "rest-server": (["--version"], r"rest-server\s+v?(\d+\.\d+\.\d+)"),
}
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
PROBE_TARGET = ("192.0.2.1", 443)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def tail(text: str, lines: int = 12) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


# --------------------------------------------------------------------------
# Pure helpers (unit-tested offline in tools/tests/test_recovery_lab.py)
# --------------------------------------------------------------------------

def generated_bytes(spec: dict) -> bytes:
    """Deterministic pseudo-random content: SHA-256 of seed||counter."""
    seed = spec["seed"].encode("utf-8")
    blocks = -(-spec["size"] // 32)
    data = b"".join(hashlib.sha256(seed + i.to_bytes(8, "big")).digest() for i in range(blocks))
    return data[: spec["size"]]


def expected_dataset(manifest: dict) -> dict[str, str]:
    """{relative path inside the dataset: sha256} for the baseline dataset."""
    ds = manifest["dataset"]
    prefix = ds["fixture_dir"].rstrip("/") + "/"
    rows = {rel[len(prefix):]: digest for rel, digest in manifest["sha256"].items() if rel.startswith(prefix)}
    rows[ds["generated"]["path"]] = ds["generated"]["sha256"]
    return dict(sorted(rows.items()))


def tree_hashes(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            out[path.relative_to(root).as_posix()] = sha256(path)
    return out


def verify_tree(expected: dict[str, str], actual: dict[str, str]) -> dict:
    """Compare a restored tree with the expected {path: sha256} manifest."""
    verified = sorted(p for p, d in expected.items() if actual.get(p) == d)
    mismatched = sorted(p for p in expected if p in actual and actual[p] != expected[p])
    missing = sorted(p for p in expected if p not in actual)
    extra = sorted(p for p in actual if p not in expected)
    return {"verified": len(verified), "expected": len(expected), "mismatched": mismatched,
            "missing": missing, "extra": extra}


def original_hashes_remaining(expected: dict[str, str], actual: dict[str, str]) -> int:
    wanted = set(expected.values())
    return sum(1 for d in actual.values() if d in wanted)


def check_output(expect: dict, observed: dict) -> list[str]:
    problems = []
    if "returncode" in expect and observed.get("returncode") != expect["returncode"]:
        problems.append(f"returncode {observed.get('returncode')} != expected {expect['returncode']}")
    out = observed.get("output", "")
    for needle in expect.get("output_contains", []):
        if needle not in out:
            problems.append(f"output lacks {needle!r}")
    return problems


def compare_fields(expect: dict, observed: dict, prefix: str = "") -> list[str]:
    problems = []
    for key, want in expect.items():
        got = observed.get(key)
        if isinstance(want, dict) and isinstance(got, dict):
            problems += compare_fields(want, got, f"{prefix}{key}.")
        elif got != want:
            problems.append(f"{prefix}{key}: {got!r} != expected {want!r}")
    return problems


def json_lines(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
    return rows


def backup_summary(stdout: str) -> dict | None:
    for row in reversed(json_lines(stdout)):
        if row.get("message_type") == "summary":
            return row
    return None


def snapshot_rows(stdout: str) -> list[dict]:
    try:
        doc = json.loads(stdout or "null")
    except ValueError:
        return []
    if not isinstance(doc, list):
        return []
    return [{"id": s.get("id"), "time": s.get("time"), "tags": s.get("tags") or []} for s in doc]


def listing_names(body: bytes) -> list[str]:
    """rest-server object listing: API v1 is a list of names, v2 a list of objects."""
    try:
        doc = json.loads(body.decode("utf-8") or "[]")
    except ValueError:
        return []
    return sorted(item["name"] if isinstance(item, dict) else str(item) for item in doc)


def parse_time(text: str) -> dt.datetime:
    # restic prints RFC 3339 with up to nanoseconds; Python 3.11+ truncates past microseconds.
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def parse_version(tool: str, text: str) -> str | None:
    match = re.search(VERSION_ARGS[tool][1], text or "")
    return match.group(1) if match else None


def bring_loopback_up() -> bool:
    """Set IFF_UP on lo in the current network namespace (needs CAP_NET_ADMIN there)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifr = fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack("16sH22x", b"lo", 0))
        flags = struct.unpack("16sH22x", ifr)[1]
        if not flags & IFF_UP:
            fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
        ifr = fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack("16sH22x", b"lo", 0))
        return bool(struct.unpack("16sH22x", ifr)[1] & IFF_UP)


def probe_external(target=PROBE_TARGET) -> str:
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(target)
    except OSError as exc:
        return errno.errorcode.get(exc.errno or 0, repr(exc))
    finally:
        s.close()
    return "connected"


def probe_loopback() -> bool:
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        try:
            with socket.create_connection(srv.getsockname(), timeout=3):
                return True
        except OSError:
            return False


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

class Lab:
    def __init__(self, manifest: dict, work: Path, bins: dict, sandboxed: bool):
        self.m = manifest
        self.work = work
        self.bins = bins
        self.sandboxed = sandboxed
        self.isolated = False
        self.state: dict = {}
        self.servers: dict[str, subprocess.Popen] = {}
        self.sandbox = work / "sandbox"
        self.data = self.sandbox / "data"
        self.expected = expected_dataset(manifest)
        (work / "home").mkdir(parents=True, exist_ok=True)
        self.sandbox.mkdir()
        (self.sandbox / MARKER).write_text("PNWC recovery lab sandbox\n", encoding="utf-8")
        password = work / "restic-password"
        password.write_text(secrets.token_hex(24) + "\n", encoding="utf-8")
        password.chmod(0o600)
        base = {k: v for k, v in os.environ.items() if not k.startswith("RESTIC_")}
        self.env = {**base, "HOME": str(work / "home"), "NO_COLOR": "1",
                    "RESTIC_PASSWORD_FILE": str(password), "RESTIC_CACHE_DIR": str(work / "restic-cache")}

    # -- plumbing ----------------------------------------------------------
    def run(self, tool: str, args: list[str], timeout: int = 300) -> dict:
        exe = self.bins.get(tool) or tool
        shown = [tool, *args]
        try:
            proc = subprocess.run([exe, *args], capture_output=True, text=True, check=False, cwd=self.work,
                                  env=self.env, stdin=subprocess.DEVNULL, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"command": shown, "error": repr(exc)}
        out = proc.stdout + proc.stderr
        return {"command": shown, "returncode": proc.returncode, "stdout": proc.stdout,
                "output": out, "output_tail": tail(out)}

    def url(self, server: str) -> str:
        return f"http://{self.m['servers'][server]['listen']}/"

    def restic(self, server: str, args: list[str], timeout: int = 300) -> dict:
        obs = self.run("restic", ["-r", "rest:" + self.url(server), *args], timeout=timeout)
        obs["command"] = ["restic", "-r", f"rest:{self.url(server)}", *args]
        return obs

    def http(self, server: str, method: str, path: str) -> tuple[int, bytes]:
        req = urllib.request.Request(self.url(server) + path.lstrip("/"), method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def snapshots(self, server: str) -> list[dict]:
        obs = self.restic(server, ["snapshots", "--json"])
        if obs.get("returncode") != 0:
            raise RuntimeError(f"snapshots failed: {obs.get('output_tail') or obs.get('error')}")
        return snapshot_rows(obs["stdout"])

    def need(self, *keys):
        missing = [k for k in keys if k not in self.state]
        if missing:
            raise RuntimeError(f"needs {', '.join(missing)} from an earlier case")
        return [self.state[k] for k in keys]

    @staticmethod
    def finish(obs: dict, problems: list[str]) -> tuple[dict, list[str]]:
        obs.pop("output", None)
        obs.pop("stdout", None)
        return obs, problems

    def tool_versions(self) -> dict:
        found = {}
        for tool in TOOLS:
            obs = self.run(tool, VERSION_ARGS[tool][0], timeout=30)
            found[tool] = parse_version(tool, obs.get("output", "")) if "error" not in obs else None
        return found

    def stop_servers(self) -> dict:
        logs = {}
        for name, proc in self.servers.items():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            log = self.work / f"{name}.log"
            logs[name] = {"returncode": proc.returncode,
                          "log_tail": tail(log.read_text(encoding="utf-8", errors="replace")) if log.exists() else ""}
        return logs

    # -- isolation ---------------------------------------------------------
    def isolation_probe(self, case):
        obs = {"sandbox": SANDBOX_VALUE if self.sandboxed else "none"}
        problems = []
        if self.sandboxed:
            try:
                obs["loopback_up"] = bring_loopback_up()
            except OSError as exc:
                obs["loopback_up"] = False
                problems.append(f"cannot bring lo up: {exc!r}")
        obs["external_connect"] = probe_external()
        obs["loopback_connect"] = probe_loopback()
        problems += compare_fields(case["expect"], obs)
        if not self.sandboxed:
            problems.append("runner started with --isolate none")
        self.isolated = not problems
        return obs, problems

    # -- setup ---------------------------------------------------------------
    def start_servers(self, case):
        obs: dict = {"servers": {}}
        for name, spec in self.m["servers"].items():
            path = self.work / spec["path"]
            path.mkdir()
            args = ["--path", str(path), "--listen", spec["listen"], *spec["args"]]
            log = (self.work / f"{name}.log").open("w", encoding="utf-8")
            try:
                proc = subprocess.Popen([self.bins.get("rest-server") or "rest-server", *args], cwd=self.work,
                                        env=self.env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            except OSError as exc:
                return {"error": repr(exc)}, [repr(exc)]
            finally:
                log.close()
            self.servers[name] = proc
            status = None
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    status, _ = self.http(name, "GET", "/healthz")
                    break
                except OSError:
                    time.sleep(0.2)
            obs["servers"][name] = {"command": ["rest-server", *args], "healthz": status,
                                    "running": proc.poll() is None}
        problems = compare_fields(case["expect"], {"healthz": {k: v["healthz"] for k, v in obs["servers"].items()}})
        return obs, problems

    # -- backup --------------------------------------------------------------
    def init_repo(self, case):
        obs = self.restic(case["server"], ["init"])
        if "error" in obs:
            return obs, [obs["error"]]
        return self.finish(obs, check_output(case["expect"], obs))

    def stage_dataset(self) -> dict[str, str]:
        ds = self.m["dataset"]
        shutil.copytree(HERE / ds["fixture_dir"], self.data)
        gen = self.data / ds["generated"]["path"]
        gen.parent.mkdir(parents=True, exist_ok=True)
        gen.write_bytes(generated_bytes(ds["generated"]))
        return tree_hashes(self.data)

    def _backup(self, case, source: Path, tag: str, server: str) -> tuple[dict, list[str], dict | None]:
        obs = self.restic(server, ["backup", str(source), "--json", "--tag", tag])
        if "error" in obs:
            return obs, [obs["error"]], None
        summary = backup_summary(obs["stdout"])
        obs["summary"] = {k: summary.get(k) for k in ("snapshot_id", "files_new", "files_changed",
                                                      "files_unmodified", "total_files_processed")} if summary else None
        problems = check_output(case["expect"], obs)
        if not summary or not summary.get("snapshot_id"):
            problems.append("no backup summary with snapshot_id")
        return obs, problems, summary

    def backup_baseline(self, case):
        actual = self.stage_dataset()
        staged = verify_tree(self.expected, actual)
        obs, problems, summary = self._backup(case, self.data, case["tag"], case["server"])
        obs["staged_dataset"] = staged
        if staged["verified"] != staged["expected"] or staged["extra"]:
            problems.append(f"staged dataset does not match the manifest: {staged}")
        if summary:
            self.state["baseline_id"] = summary["snapshot_id"]
            rows = self.snapshots(case["server"])
            obs["snapshots"] = rows
            match = [r for r in rows if r["id"] == summary["snapshot_id"]]
            if match:
                self.state["baseline_time"] = match[0]["time"]
            problems += compare_fields(case["expect"].get("fields", {}),
                                       {"snapshot_count": len(rows), "files_new": summary.get("files_new")})
        return self.finish(obs, problems)

    def backup_post_event(self, case):
        self.need("event_time")
        obs, problems, summary = self._backup(case, self.data, case["tag"], case["server"])
        if summary:
            self.state["post_event_id"] = summary["snapshot_id"]
            rows = self.snapshots(case["server"])
            obs["snapshots"] = rows
            problems += compare_fields(case["expect"].get("fields", {}), {"snapshot_count": len(rows)})
        return self.finish(obs, problems)

    # -- event ---------------------------------------------------------------
    def late_write(self, case):
        self.need("baseline_id")
        spec = self.m["dataset"]["late_file"]
        path = self.data / spec["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(spec["text"], encoding="utf-8")
        self.state["late_written_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        obs = {"path": spec["path"], "sha256": sha256(path), "written_at": self.state["late_written_at"]}
        return obs, compare_fields(case["expect"], {"exists": path.is_file()})

    def _simulate(self, sandbox: Path, data: Path) -> dict:
        obs = self.run("python3", ["-I", "-B", str(SIMULATOR), "--sandbox", str(sandbox), "--data", str(data)])
        obs["command"] = ["python3", "-I", "-B", "simulate_destructive_event.py",
                          "--sandbox", sandbox.relative_to(self.work).as_posix(),
                          "--data", data.relative_to(self.work).as_posix()]
        try:
            obs["report"] = json.loads(obs.get("stdout") or "null")
        except ValueError:
            obs["report"] = None
        return obs

    def destructive_event(self, case):
        self.need("baseline_id")
        before = tree_hashes(self.data)
        obs = self._simulate(self.sandbox, self.data)
        if "error" in obs:
            return obs, [obs["error"]]
        self.state["event_time"] = dt.datetime.now(dt.timezone.utc).isoformat()
        after = tree_hashes(self.data)
        report = obs.get("report") or {}
        damaged = report.get("damaged") or []
        fields = {
            "damaged_count": len(damaged),
            "original_hashes_remaining": original_hashes_remaining(before, after),
            "files_with_suffix": sum(1 for p in after if p.endswith(DAMAGED_SUFFIX)),
            "note_written": (self.data / "README-SIMULATED-EVENT.txt").is_file(),
        }
        obs.update({"fields": fields, "event_time": self.state["event_time"]})
        obs.pop("report", None)
        obs["damaged_sample"] = damaged[:3]
        problems = check_output(case["expect"], obs) + compare_fields(case["expect"].get("fields", {}), fields)
        return self.finish(obs, problems)

    def simulator_refuses(self, case):
        decoy = self.work / "decoy-outside-sandbox"
        decoy.mkdir(exist_ok=True)
        target = decoy / "keep-me.txt"
        target.write_text("decoy file outside the sandbox; must never change\n", encoding="utf-8")
        before = sha256(target)
        attempts = []
        for sandbox, data in ((self.sandbox, decoy), (decoy, decoy)):
            o = self._simulate(sandbox, data)
            attempts.append({"command": o.get("command"), "returncode": o.get("returncode"),
                             "refused": (o.get("report") or {}).get("refused"), "error": o.get("error")})
        obs = {"attempts": attempts, "decoy_unchanged": sha256(target) == before and not any(
            p.name.endswith(DAMAGED_SUFFIX) for p in decoy.iterdir())}
        problems = []
        for attempt, want in zip(attempts, case["expect"]["refusals"]):
            if attempt["returncode"] != case["expect"]["returncode"]:
                problems.append(f"returncode {attempt['returncode']} != {case['expect']['returncode']}")
            if want not in (attempt["refused"] or ""):
                problems.append(f"refusal lacks {want!r}: {attempt['refused']!r}")
        if not obs["decoy_unchanged"]:
            problems.append("decoy outside the sandbox changed")
        return obs, problems

    # -- append-only ---------------------------------------------------------
    def forget_refused(self, case):
        (baseline,) = self.need("baseline_id")
        args = [a.replace("@BASELINE@", baseline) for a in case["restic_args"]]
        obs = self.restic(case["server"], args)
        if "error" in obs:
            return obs, [obs["error"]]
        rows = self.snapshots(case["server"])
        obs["snapshots_after"] = [r["id"] for r in rows]
        problems = check_output(case["expect"], obs)
        problems += compare_fields(case["expect"].get("fields", {}),
                                   {"baseline_still_listed": baseline in obs["snapshots_after"],
                                    "snapshot_count": len(rows)})
        return self.finish(obs, problems)

    def http_delete_refused(self, case):
        (baseline,) = self.need("baseline_id")
        statuses = {}
        for path in case["paths"]:
            status, _ = self.http(case["server"], "DELETE", path.replace("@BASELINE@", baseline))
            statuses[path] = status
        status, body = self.http(case["server"], "GET", "/snapshots/")
        names = listing_names(body)
        obs = {"delete_status": statuses, "list_status": status, "snapshots_listed": names}
        problems = compare_fields(case["expect"], {"delete_status": statuses,
                                                   "baseline_still_listed": baseline in names})
        return obs, problems

    def forget_allowed(self, case):
        server = case["server"]
        source = self.sandbox / "restore-baseline"
        self.need("restored_baseline")
        steps = []
        for args in (["init"], ["backup", str(source), "--json", "--tag", "rw-first"],
                     ["backup", str(source), "--json", "--tag", "rw-second"]):
            o = self.restic(server, args)
            steps.append({"command": o.get("command"), "returncode": o.get("returncode"),
                          "output_tail": "" if "--json" in args else o.get("output_tail"), "error": o.get("error")})
            if o.get("returncode") != 0:
                return {"steps": steps}, [f"setup step failed: {o.get('output_tail') or o.get('error')}"]
        rows = self.snapshots(server)
        first = [r["id"] for r in rows if "rw-first" in r["tags"]]
        if not first:
            return {"steps": steps}, ["rw-first snapshot not found"]
        obs = self.restic(server, ["forget", first[0]])
        if "error" in obs:
            return obs, [obs["error"]]
        after = self.snapshots(server)
        obs.update({"setup": steps, "forgot": first[0], "snapshots_after": [r["id"] for r in after]})
        problems = check_output(case["expect"], obs)
        problems += compare_fields(case["expect"].get("fields", {}),
                                   {"snapshot_count": len(after), "forgotten_still_listed": first[0] in
                                    obs["snapshots_after"]})
        return self.finish(obs, problems)

    # -- restore -------------------------------------------------------------
    def _restore(self, snapshot_id: str, target: Path, server: str) -> tuple[dict, float]:
        start = time.monotonic()
        obs = self.restic(server, ["restore", f"{snapshot_id}:{self.data}", "--target", str(target)])
        return obs, time.monotonic() - start

    def restore_latest_damaged(self, case):
        (post,) = self.need("post_event_id")
        target = self.sandbox / "restore-latest"
        obs, _ = self._restore(post, target, case["server"])
        if "error" in obs:
            return obs, [obs["error"]]
        actual = tree_hashes(target) if target.is_dir() else {}
        result = verify_tree(self.expected, actual)
        fields = {"verified": result["verified"],
                  "damaged_files": sum(1 for p in actual if p.endswith(DAMAGED_SUFFIX))}
        obs["fields"] = fields
        problems = check_output(case["expect"], obs) + compare_fields(case["expect"].get("fields", {}), fields)
        return self.finish(obs, problems)

    def restore_baseline(self, case):
        (baseline,) = self.need("baseline_id")
        target = self.sandbox / "restore-baseline"
        started = dt.datetime.now(dt.timezone.utc)
        obs, seconds = self._restore(baseline, target, case["server"])
        if "error" in obs:
            return obs, [obs["error"]]
        finished = dt.datetime.now(dt.timezone.utc)
        actual = tree_hashes(target) if target.is_dir() else {}
        result = verify_tree(self.expected, actual)
        obs["verification"] = result
        obs["file_hashes"] = actual
        problems = check_output(case["expect"], obs)
        problems += compare_fields(case["expect"].get("fields", {}), {
            "verified": result["verified"], "mismatched": result["mismatched"],
            "missing": result["missing"], "extra": result["extra"]})
        if not problems:
            self.state["restored_baseline"] = True
        self.state.update({"restore_started": started.isoformat(), "restore_finished": finished.isoformat(),
                           "restore_seconds": round(seconds, 3), "restored_paths": sorted(actual)})
        return self.finish(obs, problems)

    # -- integrity -----------------------------------------------------------
    def check_repo(self, case):
        if case.get("needs"):
            self.need(case["needs"])
        obs = self.restic(case["server"], case["restic_args"], timeout=600)
        if "error" in obs:
            return obs, [obs["error"]]
        return self.finish(obs, check_output(case["expect"], obs))

    def corrupt_pack(self, case):
        self.need("restored_baseline")
        packs = sorted((p for p in (self.work / self.m["servers"][case["server"]]["path"] / "data").rglob("*")
                        if p.is_file()), key=lambda p: (-p.stat().st_size, p.name))
        if not packs:
            return {"error": "no pack files"}, ["no pack files in the read-write repository"]
        pack = packs[0]
        before = sha256(pack)
        data = bytearray(pack.read_bytes())
        offset = len(data) // 2
        data[offset] ^= 0xFF
        pack.chmod(0o600)
        pack.write_bytes(bytes(data))
        self.state["corrupted"] = True
        obs = self.restic(case["server"], case["restic_args"], timeout=600)
        if "error" in obs:
            return obs, [obs["error"]]
        obs["corruption"] = {"pack": pack.relative_to(self.work).as_posix(), "size": len(data),
                             "offset": offset, "sha256_before": before, "sha256_after": sha256(pack),
                             "packs_in_repo": len(packs)}
        return self.finish(obs, check_output(case["expect"], obs))

    # -- measure -------------------------------------------------------------
    def measure(self, case):
        baseline_time, event_time, seconds, paths = self.need(
            "baseline_time", "event_time", "restore_seconds", "restored_paths")
        snap = parse_time(baseline_time)
        event = parse_time(event_time)
        restore_done = parse_time(self.state["restore_finished"])
        late = self.m["dataset"]["late_file"]["path"]
        before_event = sorted([*self.expected, late])
        lost = sorted(set(before_event) - set(paths))
        obs = {
            "baseline_snapshot_time": baseline_time,
            "event_time": event_time,
            "restore_finished": self.state["restore_finished"],
            "restore_duration_seconds": seconds,
            "data_age_at_event_seconds": round((event - snap).total_seconds(), 3),
            "outage_to_restored_seconds": round((restore_done - event).total_seconds(), 3),
            "recovered_files": len([p for p in paths if p in self.expected]),
            "lost_files": lost,
            "label": "lab-only numbers on synthetic data; not an RPO or RTO for any real system",
        }
        want = case["expect"]
        problems = compare_fields({"lost_files": want["lost_files"], "recovered_files": want["recovered_files"]}, obs)
        for key in ("restore_duration_seconds", "data_age_at_event_seconds", "outage_to_restored_seconds"):
            if not 0 <= obs[key] <= want["max_seconds"]:
                problems.append(f"{key} {obs[key]} outside 0..{want['max_seconds']}")
        return obs, problems


ACTIONS = {
    "isolation-probe": Lab.isolation_probe,
    "start-servers": Lab.start_servers,
    "restic-init": Lab.init_repo,
    "backup-baseline": Lab.backup_baseline,
    "late-write": Lab.late_write,
    "destructive-event": Lab.destructive_event,
    "simulator-refuses": Lab.simulator_refuses,
    "backup-post-event": Lab.backup_post_event,
    "forget-refused": Lab.forget_refused,
    "http-delete-refused": Lab.http_delete_refused,
    "restore-latest": Lab.restore_latest_damaged,
    "restore-baseline": Lab.restore_baseline,
    "restic-check": Lab.check_repo,
    "forget-allowed": Lab.forget_allowed,
    "corrupt-pack": Lab.corrupt_pack,
    "measure": Lab.measure,
}


def tracked_inputs() -> list[str]:
    paths = {p.relative_to(HERE).as_posix() for p in (HERE / "fixtures").rglob("*") if p.is_file()}
    return sorted(paths | {SIMULATOR.name})


def input_hashes(manifest: dict) -> list[dict]:
    rows = []
    for rel, expected in sorted(manifest["sha256"].items()):
        path = HERE / rel
        actual = sha256(path) if path.is_file() else None
        rows.append({"path": rel, "sha256": actual, "expected_sha256": expected, "match": actual == expected})
    return rows


def find_bins(bin_dir: Path | None, overrides: dict) -> dict:
    bins = {}
    for tool in TOOLS:
        if overrides.get(tool):
            bins[tool] = overrides[tool]
        elif bin_dir is not None and (bin_dir / tool).is_file():
            bins[tool] = str(bin_dir / tool)
        else:
            bins[tool] = shutil.which(tool) or str((bin_dir or Path(".")) / tool)
    bins["python3"] = sys.executable
    return bins


def git_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        proc = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return None
    return proc.stdout.strip() or None


def reexec_in_sandbox(argv: list[str]) -> int:
    env = {**os.environ, SANDBOX_ENV: SANDBOX_VALUE}
    cmd = ["unshare", "-rn", sys.executable, "-B", str(Path(__file__).resolve()), *argv]
    try:
        return subprocess.run(cmd, env=env, check=False).returncode
    except OSError as exc:
        print(f"cannot start `unshare -rn`: {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=HERE / "manifest.json")
    parser.add_argument("--evidence", type=Path, help="evidence manifest to write (must not already exist)")
    parser.add_argument("--bin-dir", type=Path, help="directory holding restic and rest-server")
    for tool in TOOLS:
        parser.add_argument(f"--{tool}", help=f"{tool} executable (overrides --bin-dir and PATH)")
    parser.add_argument("--isolate", choices=("unshare", "none"), default="unshare",
                        help="re-run inside `unshare -rn` with only loopback up (default), or run unisolated")
    parser.add_argument("--kinds", default=",".join(KINDS), help=f"comma list from {','.join(KINDS)}")
    parser.add_argument("--require-complete", action="store_true", help="fail if any case was not run")
    args = parser.parse_args(argv)

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read manifest: {exc}", file=sys.stderr)
        return 2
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
    if args.isolate == "unshare" and os.environ.get(SANDBOX_ENV) != SANDBOX_VALUE:
        return reexec_in_sandbox(argv)
    sandboxed = args.isolate == "unshare"
    selected |= {"isolation", "setup"}  # the probe and the servers gate everything else

    hashes = input_hashes(manifest)
    bins = find_bins(args.bin_dir, {t: getattr(args, t.replace("-", "_")) for t in TOOLS})
    results = []
    with tempfile.TemporaryDirectory(prefix="pnwc-recovery-") as tmp:
        lab = Lab(manifest, Path(tmp), bins, sandboxed)
        installed = lab.tool_versions()
        try:
            for case in manifest["cases"]:
                row = {"id": case["id"], "kind": case["kind"], "action": case["action"],
                       "description": case["description"], "inputs": case.get("inputs", [])}
                if case["kind"] not in selected:
                    results.append({**row, "expected": None, "observed": None, "status": "not-run", "problems": []})
                    continue
                if case["kind"] != "isolation" and sandboxed and not lab.isolated:
                    results.append({**row, "expected": case["expect"], "observed": None, "status": "not-run",
                                    "problems": ["skipped: isolation-probe did not pass"]})
                    continue
                try:
                    obs, problems = ACTIONS[case["action"]](lab, case)
                except Exception as exc:  # a crash in one case must not hide the rest
                    obs, problems = {"error": repr(exc)}, [repr(exc)]
                obs.pop("output", None)
                obs.pop("stdout", None)
                status = "error" if "error" in obs else ("pass" if not problems else "fail")
                results.append({**row, "expected": case["expect"], "observed": obs,
                                "status": status, "problems": problems})
        finally:
            server_logs = lab.stop_servers()
        measurements = next((r["observed"] for r in results
                             if r["action"] == "measure" and r["status"] in ("pass", "fail")), None)

    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("pass", "fail", "error", "not-run")}
    hash_ok = all(h["match"] for h in hashes)
    pins_match = installed == manifest["tool_versions"]
    ok = counts["fail"] == 0 and counts["error"] == 0 and hash_ok and pins_match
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
        "scope_statement": manifest["scope_statement"],
        "git_commit": git_commit(),
        "ci_run_url": run_url,
        "runner": {"python": platform.python_version(), "platform": platform.platform(),
                   "isolation": SANDBOX_VALUE if sandboxed else "none"},
        "tools": {"pinned": manifest["tool_versions"], "installed": installed,
                  "assets": {k: {"url": v["url"], "sha256": v["sha256"]} for k, v in manifest["tools"].items()}},
        "servers": server_logs,
        "kinds_selected": sorted(selected),
        "inputs": hashes,
        "results": results,
        "measurements": measurements,
        "summary": {**counts, "total": len(results), "input_hashes_match": hash_ok,
                    "package_pins_match": pins_match, "complete": counts["not-run"] == 0,
                    "overall": "pass" if ok else "fail"},
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with args.evidence.open("x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")
    for r in results:
        print(f"{r['status']:8} {r['kind']:11} {r['id']}"
              + (f"  -> {'; '.join(r['problems'])}" if r["problems"] else ""))
    for h in hashes:
        if not h["match"]:
            print(f"hash mismatch: {h['path']}")
    if not pins_match:
        print(f"tool versions {installed} != pins {manifest['tool_versions']}")
    print(f"summary: {evidence['summary']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
