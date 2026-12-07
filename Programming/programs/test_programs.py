#!/usr/bin/env python3
"""Offline regression tests for the Programming section's programs and templates.

Run from the repository root or this folder:
    python3 -m unittest discover -s Programming/programs -p 'test_*.py' -v

Python programs are imported and called directly. Bash and Go parts run only
when their tools exist (they are skipped, not failed, otherwise). PowerShell
files are not executed here; see the README for how to lint them on Windows.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = HERE / "fixtures"
TEMPLATES = HERE.parent / "templates"
sys.path.insert(0, str(HERE))

import auth_log_triage as alt            # noqa: E402
import file_integrity_baseline as fib    # noqa: E402
import kev_inventory_match as kev        # noqa: E402
import tidy_folder as tidy               # noqa: E402


def capture(func, *args):
    """Run main(argv) and return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = func(list(args))
    return code, out.getvalue(), err.getvalue()


class AuthLogTriageTests(unittest.TestCase):
    def test_counts_and_flags(self):
        code, out, _ = capture(alt.main, "--format", "json", str(FIX / "auth.log"))
        self.assertEqual(code, 0)
        report = json.loads(out)
        by_ip = {r["source_ip"]: r for r in report["sources"]}
        self.assertEqual(by_ip["203.0.113.50"]["failed"], 5)
        self.assertEqual(by_ip["203.0.113.50"]["invalid_user"], 2)
        self.assertIn("failure_threshold", by_ip["203.0.113.50"]["flags"])
        self.assertIn("success_after_failures", by_ip["198.51.100.23"]["flags"])
        self.assertEqual(by_ip["192.168.10.5"]["flags"], [])
        self.assertNotIn("not-an-ip", by_ip)               # rejected, not counted
        self.assertIsNotNone(report["time_note"])

    def test_iso_timestamps_decide_order(self):
        code, out, _ = capture(alt.main, "--format", "json", "--threshold", "2", "--fail-on-flag",
                               str(FIX / "auth-iso.log"))
        self.assertEqual(code, 3)
        row = json.loads(out)["sources"][0]
        # The success (11:00Z) precedes the failures (11:14Z) despite file order.
        self.assertEqual(row["flags"], ["failure_threshold"])

    def test_overlong_line_ignored(self):
        self.assertIsNone(alt.parse_line("x" * (alt.MAX_LINE_CHARS + 1), 2026))


class FileIntegrityTests(unittest.TestCase):
    def test_baseline_then_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "tree")
            (root / "sub").mkdir(parents=True)
            (root / "a.txt").write_text("one")
            (root / "sub" / "b.txt").write_text("two")
            manifest = Path(tmp, "m.json")
            self.assertEqual(capture(fib.main, "baseline", str(root), "-o", str(manifest))[0], 0)
            self.assertEqual(capture(fib.main, "verify", str(root), str(manifest))[0], 0)
            (root / "sub" / "b.txt").write_text("changed")
            (root / "c.txt").write_text("new")
            code, out, _ = capture(fib.main, "verify", "--format", "json", str(root), str(manifest))
            self.assertEqual(code, 1)
            drift = json.loads(out)
            self.assertEqual(drift["modified"], ["sub/b.txt"])
            self.assertEqual(drift["added"], ["c.txt"])

    def test_refuses_manifest_inside_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = capture(fib.main, "baseline", tmp, "-o", str(Path(tmp, "m.json")))
            self.assertEqual(code, 2)
            self.assertIn("outside", err)


class KevMatchTests(unittest.TestCase):
    def test_offline_match_and_alias(self):
        args = [str(FIX / "inventory.csv"), "--feed-file", str(FIX / "kev-sample.json"), "--format", "json"]
        code, out, _ = capture(kev.main, *args)
        self.assertEqual(code, 3)
        self.assertEqual([m["cve"] for m in json.loads(out)["matches"]], ["CVE-2099-0001"])
        code, out, _ = capture(kev.main, *args, "--alias", "Synthetic Storage Co.=Synthetic Storage")
        cves = [m["cve"] for m in json.loads(out)["matches"]]
        self.assertEqual(cves, ["CVE-2099-0002", "CVE-2099-0001"])   # sorted by due date

    def test_rejects_malformed_feed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"vulnerabilities": [{"cveID": "CVE-2099-1"}]}, fh)
        try:
            code, _, err = capture(kev.main, str(FIX / "inventory.csv"), "--feed-file", fh.name)
            self.assertEqual(code, 1)
            self.assertIn("required keys", err)
        finally:
            os.unlink(fh.name)

    def test_refuses_plain_http(self):
        with self.assertRaises(ValueError):
            kev.fetch_feed("http://example.invalid/feed.json")


class TidyFolderTests(unittest.TestCase):
    def test_plan_apply_undo_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp, "in")
            (src / "Documents").mkdir(parents=True)
            for name in ("a.pdf", "b.jpg", "c.weird"):
                (src / name).write_text(name)
            (src / "Documents" / "a.pdf").write_text("existing")      # forces a "(2)" rename
            journal = Path(tmp, "j.csv")
            code, out, _ = capture(tidy.main, "plan", str(src))
            self.assertEqual(code, 0)
            self.assertIn("a (2).pdf", out)
            self.assertTrue((src / "a.pdf").exists())                  # dry run moved nothing
            self.assertEqual(capture(tidy.main, "plan", str(src), "--apply", "--journal", str(journal))[0], 0)
            self.assertEqual((src / "Documents" / "a.pdf").read_text(), "existing")
            self.assertTrue((src / "Other" / "c.weird").exists())
            self.assertEqual(capture(tidy.main, "undo", str(journal), "--apply")[0], 0)
            self.assertEqual(sorted(p.name for p in src.iterdir() if p.is_file()),
                             ["a.pdf", "b.jpg", "c.weird"])


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("jq") and shutil.which("bash"),
                     "needs Linux, bash and jq")
class HostSnapshotTests(unittest.TestCase):
    def test_emits_valid_json(self):
        proc = subprocess.run(["bash", str(HERE / "host_snapshot.sh"), "-w", "100"],
                              capture_output=True, text=True, timeout=60, check=False)
        self.assertIn(proc.returncode, (0, 1), proc.stderr)
        snap = json.loads(proc.stdout)
        self.assertEqual(snap["schema_version"], 1)
        for key in ("identity", "uptime", "memory", "disks", "listeners", "warnings"):
            self.assertIn(key, snap)

    def test_rejects_bad_threshold(self):
        proc = subprocess.run(["bash", str(HERE / "host_snapshot.sh"), "-w", "abc"],
                              capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, 2)


@unittest.skipUnless(shutil.which("go"), "needs Go toolchain")
class GoProgramTests(unittest.TestCase):
    def run_go_test(self, folder: Path):
        env = {**os.environ, "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"}
        proc = subprocess.run(["go", "test", "-count=1", "./..."], cwd=folder, capture_output=True,
                              text=True, timeout=300, env=env, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_port_policy_check(self):
        self.run_go_test(HERE / "port_policy_check")

    def test_go_template_builds(self):
        self.run_go_test(TEMPLATES / "go_cli_template")


class TemplateTests(unittest.TestCase):
    def test_python_template(self):
        sys.path.insert(0, str(TEMPLATES))
        import python_cli_template as tpl     # noqa: E402
        rec = tpl.analyze("x", ["a\n", "\n", "b\n"])
        self.assertEqual((rec.lines, rec.non_empty), (3, 2))
        code, out, _ = capture(tpl.main, "--format", "jsonl", str(FIX / "auth-iso.log"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["lines"], 3)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_bash_template_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, "out.tsv")
            proc = subprocess.run(["bash", str(TEMPLATES / "bash_template.sh"), "-n", "-o", str(target),
                                   str(FIX / "auth.log")], capture_output=True, text=True, timeout=30,
                                  check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("DRY-RUN:", proc.stdout)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
