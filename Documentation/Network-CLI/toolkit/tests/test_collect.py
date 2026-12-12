"""The collector is exercised only through a mocked runner; no network is used."""
import json
import subprocess
from types import SimpleNamespace
from unittest import mock

from netkit import collect
from netkit.platforms import CISCO_IOS, LINUX, Command
from netkit.snapshots import load_snapshot
from netkit.util import InputError

from .helpers import NOW, SNAPSHOTS, TempCase

SWITCH = {"name": "lab-sw1", "platform": "cisco_ios", "mgmt_address": "192.0.2.11", "collection": "ssh"}
WRITE_WORDS = {"configure", "conf", "write", "copy", "reload", "erase", "delete", "clear", "debug", "set", "no",
               "commit", "shutdown", "install", "format", "rm", "tee", "add", "del", "replace", "change", "flush"}
SHELL_CHARS = set(">|;&$`\n\\\"'(){}<*?~")


def fake_runner(fail=()):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        command = argv[-1]
        if command in fail:
            return SimpleNamespace(returncode=255, stdout=b"")
        name = next(c.filename for c in CISCO_IOS if c.text == command)
        return SimpleNamespace(returncode=0, stdout=(SNAPSHOTS / "lab-sw1" / name).read_bytes())

    return run, calls


class AllowlistTests(TempCase):
    def test_every_allowlisted_command_is_a_plain_display_command(self):
        for command in CISCO_IOS + LINUX:
            with self.subTest(command.text):
                self.assertFalse(WRITE_WORDS & set(command.text.split()))
                self.assertFalse(SHELL_CHARS & set(command.text))
                self.assertRegex(command.text, r"^(show |ip -json |bridge -json |uname )")
                self.assertRegex(command.filename, r"^[A-Za-z0-9_.-]+$")

    def test_ssh_argv_is_fixed_and_strict(self):
        argv = collect.ssh_argv(SWITCH, CISCO_IOS[0], user="netops")
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[-3:], ["--", "192.0.2.11", "show version"])
        joined = " ".join(argv)
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ClearAllForwardings=yes"):
            self.assertIn(option, joined)
        self.assertEqual(argv[argv.index("-l") + 1], "netops")

    def test_unsafe_inputs_are_refused(self):
        with self.assertRaises(InputError):
            collect.ssh_argv(SWITCH, Command("configure terminal", "x.txt", "version"))
        with self.assertRaises(InputError):
            collect.ssh_argv(dict(SWITCH, mgmt_address="-oProxyCommand=calc"), CISCO_IOS[0])
        with self.assertRaises(InputError):
            collect.ssh_argv(dict(SWITCH, mgmt_address="host.example"), CISCO_IOS[0])
        for user in ("-oProxyCommand=x", "root;id", "a b", ""):
            with self.assertRaises(InputError):
                collect.ssh_argv(SWITCH, CISCO_IOS[0], user=user)
        with self.assertRaises(InputError):
            collect.plan({"name": "x", "platform": "normalized", "mgmt_address": "192.0.2.1"})


class CollectRunTests(TempCase):
    def test_default_is_a_dry_run_that_never_calls_the_runner(self):
        runner = mock.Mock(side_effect=AssertionError("dry run must not execute anything"))
        with mock.patch("subprocess.run", runner):
            result = collect.run(SWITCH, self.tmp / "out", runner=runner)
        runner.assert_not_called()
        self.assertFalse(result["live"])
        self.assertNotIn("show running-config", result["commands"])
        self.assertFalse((self.tmp / "out").exists())

    def test_live_requires_inventory_opt_in(self):
        runner, calls = fake_runner()
        with self.assertRaises(InputError):
            collect.run(dict(SWITCH, collection="offline"), self.tmp / "out", live=True, runner=runner)
        self.assertEqual(calls, [])

    def test_live_run_sends_only_allowlisted_commands_and_writes_a_loadable_snapshot(self):
        runner, calls = fake_runner()
        result = collect.run(SWITCH, self.tmp / "out", live=True, runner=runner, now=NOW)
        allowed = {c.text for c in CISCO_IOS if not c.sensitive}
        self.assertEqual({argv[-1] for argv, _ in calls}, allowed)
        for argv, kwargs in calls:
            self.assertIsInstance(argv, list)
            self.assertNotIn("shell", kwargs)
            self.assertEqual(kwargs["timeout"], collect.TIMEOUT_SECONDS)
        self.assertEqual(result["failed"], [])
        snapshot = load_snapshot(self.tmp / "out" / "lab-sw1")
        self.assertTrue(snapshot.complete)
        self.assertEqual(snapshot.collected_at, "2026-12-02T00:00:00Z")
        self.assertEqual(len(snapshot.fact("interfaces")), 7)
        self.assertFalse((self.tmp / "out" / "lab-sw1" / "show_running-config.txt").exists())

    def test_config_needs_explicit_opt_in(self):
        runner, calls = fake_runner()
        collect.run(SWITCH, self.tmp / "out", live=True, include_config=True, runner=runner, now=NOW)
        self.assertIn("show running-config", [argv[-1] for argv, _ in calls])

    def test_failures_mark_the_snapshot_incomplete(self):
        runner, _calls = fake_runner(fail={"show vlan brief"})
        result = collect.run(SWITCH, self.tmp / "out", live=True, runner=runner, now=NOW)
        self.assertEqual(result["failed"], ["show vlan brief"])
        manifest = json.loads((self.tmp / "out" / "lab-sw1" / "manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["complete"])
        self.assertNotIn("show vlan brief", manifest["outputs"])

    def test_timeouts_and_empty_output_count_as_failures(self):
        def runner(argv, **kwargs):
            if argv[-1] == "show version":
                raise subprocess.TimeoutExpired(argv, 1)
            return SimpleNamespace(returncode=0, stdout=b"")

        result = collect.run(SWITCH, self.tmp / "out", live=True, runner=runner, now=NOW)
        self.assertEqual(len(result["failed"]), len(result["commands"]))

    def test_existing_evidence_is_never_overwritten(self):
        runner, calls = fake_runner()
        (self.tmp / "out" / "lab-sw1").mkdir(parents=True)
        with self.assertRaises(InputError):
            collect.run(SWITCH, self.tmp / "out", live=True, runner=runner)
        self.assertEqual(calls, [])
