"""Every known mistake is caught, its correction passes, and only safe swaps are applied."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import known_mistakes as km  # noqa: E402

ENTRIES = tomllib.loads((TOOLS / "known-mistakes.toml").read_text(encoding="utf-8"))["mistake"]
RULES, COMMENTED = km.load_rules()


def page(line, lang="bash", before=""):
    return f"# Title\n\n{before}```{lang}\n{line}\n```\n"


def check(text, path="Guide.md", fix=False):
    return km.check_text(path, text, RULES, COMMENTED, fix)


class EntryTests(unittest.TestCase):
    def test_each_entry_catches_its_bad_line_and_passes_its_good_one(self):
        self.assertEqual(len({e["id"] for e in ENTRIES}), len(ENTRIES))
        for entry in ENTRIES:
            with self.subTest(entry["id"]):
                lang = entry.get("langs", ["bash"])[0]
                found = {f.rule for f in check(page(entry["bad"], lang))[0]}
                self.assertIn(entry["id"], found)
                self.assertNotIn(entry["id"], {f.rule for f in check(page(entry["good"], lang))[0]})
                self.assertTrue(entry["source"].startswith("https://"))
                self.assertTrue(entry["why"].endswith("."))

    def test_fix_gives_the_good_line_and_is_stable(self):
        for entry in (e for e in ENTRIES if "fix" in e):
            with self.subTest(entry["id"]):
                lang = entry.get("langs", ["bash"])[0]
                fixed = check(page(entry["bad"], lang), fix=True)[1]
                self.assertEqual(fixed, page(entry["good"], lang))
                self.assertEqual(check(fixed, fix=True), ([], fixed))

    def test_entries_without_a_fix_are_never_changed(self):
        for entry in (e for e in ENTRIES if "fix" not in e):
            with self.subTest(entry["id"]):
                text = page(entry["bad"], entry.get("langs", ["bash"])[0])
                self.assertEqual(check(text, fix=True)[1], text)

    def test_a_deliberate_exception_is_respected_and_kept(self):
        note = "<!-- known-mistake-ok: lsusb-nn because the page explains the error -->\n"
        text = page("lsusb -nn", before=note)
        self.assertEqual(check(text, fix=True), ([], text))
        other = page("lsusb -nn", before=note.replace("lsusb-nn", "best64-rule"))
        self.assertEqual([f.rule for f in check(other)[0]], ["lsusb-nn"])

    def test_a_warning_on_the_page_is_enough(self):
        command = page("flashrom -p ch341a_spi -r dump.bin")
        self.assertEqual([f.rule for f in check(command)[0]], ["ch341a-voltage"])
        self.assertEqual(check("The CH341A drives the data lines at nearly 5 V.\n" + command)[0], [])

    def test_line_endings_survive_a_fix(self):
        self.assertEqual(check("x\r\nlsusb -nn\r\n", "a.sh", True)[1], "x\r\nlsusb\r\n")

    def test_kibana_searches_are_not_given_kusto_comments(self):
        self.assertEqual(check("Kibana\n" + page("# Failed logins", "kql"))[0], [])


class CommentedBlockTests(unittest.TestCase):
    def rules(self, body):
        return [f.rule for f in check(page(body))[0]]

    def test_only_blocks_that_would_run_nothing_are_reported(self):
        self.assertEqual(self.rules("# nmap -sn 192.168.1.0/24"), ["commented-commands"])
        self.assertEqual(self.rules("# airodump-ng wlan0mon\n# (saves nothing)"), ["commented-commands"])
        self.assertEqual(self.rules("# nmap finds live hosts\nnmap -sn 192.168.1.0/24"), [])
        self.assertEqual(self.rules("# nmap finds live hosts\n# Use the vendor's installer."), [])


class CopiedScriptTests(unittest.TestCase):
    BODY = "\n".join(f"value_{n} = compute_something({n})" for n in range(12)) + "\n"

    def findings(self, scripts, notice=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "NOTICE.md").write_text(notice)
            marks = sorted(km.fingerprint(self.BODY))
            (root / km.SOURCES).write_text(json.dumps({"projects": [
                {"name": "Other", "license": "MIT", "files": {"up.py": marks}}]}))
            for name, text in scripts.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            return [f.path for f in km.check_sources(root, list(scripts))]

    def test_copy_without_credit_is_reported_until_notice_lists_it(self):
        scripts = {"Scripts/a.py": "# my tool\n" + self.BODY, "Scripts/own.py": "print('hello world')\n"}
        self.assertEqual(self.findings(scripts), ["Scripts/a.py"])
        self.assertEqual(self.findings(scripts, "`Scripts/a.py`"), [])
        self.assertEqual(self.findings(scripts, "`Scripts/` - `a.py`"), [])
        self.assertEqual(self.findings(scripts, "`Other/` - `a.py`"), ["Scripts/a.py"])

    def test_outside_license_header_is_reported_but_our_own_is_not(self):
        self.assertEqual(self.findings({
            "a.sh": "#!/bin/bash\n# Copyright (c) 2020 Someone Else\n",
            "b.sh": "# Copyright 2026 Pacific Northwest Computers\n",
            "c.sh": "# Adapted from setup.sh v1.4 in this folder\n"}), ["a.sh"])


class RepositoryTests(unittest.TestCase):
    def test_repository_has_no_known_mistakes(self):
        self.assertEqual(km.run(km.ROOT), [])

    def test_archive_and_reports_are_left_out(self):
        self.assertFalse([p for p in km.tracked(km.ROOT) if p.startswith(("Scripts/GO/", "Repo-Reports/"))])

    def test_annotations_cannot_be_broken_by_a_file_name(self):
        self.assertEqual(km.clean("a\n::error::x%"), "a%0A::error::x%25")

    def test_command_line_exit_codes(self):
        done = subprocess.run([sys.executable, "-B", str(TOOLS / "known_mistakes.py")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout)


if __name__ == "__main__":
    unittest.main()
