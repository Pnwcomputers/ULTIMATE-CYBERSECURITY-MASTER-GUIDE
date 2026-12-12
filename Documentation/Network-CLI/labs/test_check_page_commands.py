"""Tests for check_page_commands.py. Nothing here starts a real process."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import check_page_commands as cpc

PAGE = """# Example

## Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Version |
| `show interface eth0` | One interface |
| `show route \\| match 0.0.0.0` | Escaped pipe stays in the cell |
| plain text, no command | Ignored |

## Commands That Change State

| Command | Effect |
|---|---|
| `clear everything` | Must never be read |
"""


def completed(stdout="ok\n", stderr="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


class Recorder:
    def __init__(self, reply=None):
        self.calls = []
        self.reply = reply or completed()

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


class InspectionCommands(unittest.TestCase):
    def test_reads_only_the_inspection_table(self):
        self.assertEqual(
            cpc.inspection_commands(PAGE),
            ["show version", "show interface eth0", "show route | match 0.0.0.0"],
        )

    def test_heading_match_ignores_case(self):
        page = PAGE.replace("Inspection Cheat Sheet", "Inspection cheat sheet")
        self.assertEqual(len(cpc.inspection_commands(page)), 3)

    def test_no_section_means_no_commands(self):
        self.assertEqual(cpc.inspection_commands("# Title\n\n| `reload` | x |\n"), [])


class Allowlist(unittest.TestCase):
    def test_pattern_must_match_the_whole_command(self):
        self.assertTrue(cpc.is_allowed("show version", ["show [a-z ]+"]))
        self.assertFalse(cpc.is_allowed("show version; reload", ["show [a-z ]+"]))
        self.assertFalse(cpc.is_allowed("no show version", ["show [a-z ]+"]))

    def test_refused_command_is_not_run(self):
        run = Recorder()
        profile = {"mode": "argv", "allow": ["ip -br link"]}
        result = cpc.check_command("ip link delete eth0", profile, [], run=run)
        self.assertEqual(result.status, "failed")
        self.assertIn("refused", result.detail)
        self.assertEqual(run.calls, [])


class Substitution(unittest.TestCase):
    def test_replaces_whole_words_only(self):
        subs = [["eth0", "lo"], ["br0", "nclabbr0"]]
        self.assertEqual(cpc.substitute("show interface eth0", subs), "show interface lo")
        self.assertEqual(cpc.substitute("ovs-ofctl show br0", subs), "ovs-ofctl show nclabbr0")
        self.assertEqual(cpc.substitute("show interface eth01", subs), "show interface eth01")
        self.assertEqual(cpc.substitute("cat /sys/class/net/eth0/mtu", subs),
                         "cat /sys/class/net/eth0/mtu")


class Running(unittest.TestCase):
    def test_argv_mode_splits_without_a_shell(self):
        run = Recorder()
        profile = {"mode": "argv", "allow": ["ip -br link"]}
        result = cpc.check_command("ip -br link", profile, ["sudo"], run=run)
        self.assertEqual(result.status, "ok")
        argv, kwargs = run.calls[0]
        self.assertEqual(argv, ["sudo", "ip", "-br", "link"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["timeout"], cpc.TIMEOUT_SECONDS)

    def test_single_argument_mode_passes_one_word(self):
        run = Recorder()
        profile = {"mode": "single-argument", "allow": ["show [a-z ]+"]}
        cpc.check_command("show ip route", profile, ["vtysh", "-c"], run=run)
        self.assertEqual(run.calls[0][0], ["vtysh", "-c", "show ip route"])

    def test_reject_marker_fails_even_with_exit_zero(self):
        run = Recorder(completed(stdout="% Unknown command: show nothing\n"))
        profile = {"mode": "single-argument", "allow": ["show [a-z ]+"],
                   "reject_output": ["% Unknown command"]}
        result = cpc.check_command("show nothing", profile, ["vtysh", "-c"], run=run)
        self.assertEqual(result.status, "failed")

    def test_nonzero_exit_fails(self):
        run = Recorder(completed(stdout="", stderr="no such bridge\n", returncode=2))
        profile = {"mode": "argv", "allow": ["ovs-ofctl show [a-z0-9]+"]}
        result = cpc.check_command("ovs-ofctl show br9", profile, [], run=run)
        self.assertEqual(result.status, "failed")
        self.assertIn("no such bridge", result.detail)

    def test_timeout_and_missing_binary_fail_cleanly(self):
        profile = {"mode": "argv", "allow": ["ss -lntup"]}
        timed_out = Recorder(subprocess.TimeoutExpired(cmd="ss", timeout=1))
        self.assertEqual(cpc.check_command("ss -lntup", profile, [], run=timed_out).status, "failed")
        missing = Recorder(FileNotFoundError("ss"))
        self.assertEqual(cpc.check_command("ss -lntup", profile, [], run=missing).status, "failed")

    def test_optional_binary_is_skipped_when_absent(self):
        run = Recorder()
        profile = {"mode": "argv", "allow": ["nmcli device status"], "optional_binaries": ["nmcli"]}
        result = cpc.check_command("nmcli device status", profile, [], run=run,
                                   which=lambda _name: None)
        self.assertEqual(result.status, "skipped")
        self.assertEqual(run.calls, [])

    def test_required_binary_is_not_skipped(self):
        run = Recorder(FileNotFoundError("ip"))
        profile = {"mode": "argv", "allow": ["ip -br link"]}
        result = cpc.check_command("ip -br link", profile, [], run=run, which=lambda _name: None)
        self.assertEqual(result.status, "failed")


class Profiles(unittest.TestCase):
    def test_shipped_profiles_load_and_cover_their_pages(self):
        profiles = cpc.load_profiles()
        self.assertEqual(sorted(profiles), ["frrouting", "linux", "open-vswitch"])
        for name, profile in profiles.items():
            page = (cpc.HERE / profile["page"]).read_text(encoding="utf-8")
            commands = cpc.inspection_commands(page)
            self.assertTrue(commands, name)
            refused = [c for c in commands if not cpc.is_allowed(c, profile["allow"])]
            self.assertEqual(refused, [], f"{name}: inspection commands outside the allowlist")

    def test_shipped_allowlists_refuse_state_changing_commands(self):
        profiles = cpc.load_profiles()
        dangerous = {
            "linux": ["ip link set eth0 down", "nft flush ruleset", "ip netns delete x",
                      "ip route del default", "sysctl -w net.ipv4.ip_forward=0"],
            "frrouting": ["configure terminal", "write memory", "clear bgp *",
                          "clear ip ospf process", "show version\nconfigure terminal"],
            "open-vswitch": ["ovs-vsctl add-port br0 eth0", "ovs-vsctl del-br br0",
                             "ovs-vsctl emer-reset", "ovs-ofctl del-flows br0",
                             "ovs-appctl fdb/flush", "ovs-appctl dpctl/flush-conntrack"],
        }
        for name, commands in dangerous.items():
            for command in commands:
                self.assertFalse(cpc.is_allowed(command, profiles[name]["allow"]),
                                 f"{name} would run {command!r}")

    def test_bad_profile_files_are_rejected(self):
        cases = [
            "not json",
            "[]",
            json.dumps({"x": {"page": "p.md", "mode": "argv"}}),
            json.dumps({"x": {"page": "p.md", "mode": "shell", "allow": ["a"]}}),
            json.dumps({"x": {"page": "p.md", "mode": "argv", "allow": []}}),
            json.dumps({"x": {"page": "p.md", "mode": "argv", "allow": ["("]}}),
            json.dumps({"x": {"page": "p.md", "mode": "argv", "allow": ["a"],
                              "substitutions": [["only-one"]]}}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            for text in cases:
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(cpc.ProfileError, msg=text):
                    cpc.load_profiles(path)

    def test_run_profile_reports_each_command(self):
        run = Recorder()
        profile = {"page": "../frrouting.md", "mode": "single-argument",
                   "allow": ["show [A-Za-z0-9 ./:-]+"], "substitutions": [["eth0", "lo"]]}
        results = cpc.run_profile("frrouting", profile, ["vtysh", "-c"], run=run)
        self.assertEqual(len(results), len(run.calls))
        self.assertTrue(all(r.status == "ok" for r in results))
        self.assertIn(["vtysh", "-c", "show interface lo"], [c[0] for c in run.calls])


class Cli(unittest.TestCase):
    def test_default_lists_and_runs_nothing(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cpc.main([]), 0)
        self.assertIn("linux (linux-networking.md", out.getvalue())
        self.assertNotIn("REFUSE", out.getvalue())

    def test_unknown_profile_is_an_error(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cpc.main(["--profile", "nope"]), 2)
        self.assertIn("unknown profile", err.getvalue())


if __name__ == "__main__":
    unittest.main()
