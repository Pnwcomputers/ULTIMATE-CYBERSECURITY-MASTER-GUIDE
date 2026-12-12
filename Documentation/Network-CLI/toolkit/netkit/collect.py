"""Optional read-only collection over the system OpenSSH client.

Default behaviour is a dry run that only prints the command plan. A live run
needs `--live`, an inventory entry with `"collection": "ssh"`, and an SSH
setup that already works non-interactively (agent or key, known host key).

Safety properties, all covered by mocked tests:
* only exact commands from the platform allowlist are ever sent;
* nothing from the inventory is interpolated into a device command;
* host key checking is strict and password prompts are disabled (BatchMode);
* configuration text is collected only with an explicit opt-in;
* a failed command marks the snapshot incomplete instead of looking healthy.

This path has been exercised against one real target, an OpenSSH server on
Linux in the namespace lab (labs/netns-routed/collect-with-netkit.sh), and
against no vendor equipment.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .backups import _private
from .platforms import Command, commands_for
from .util import SAFE_NAME, InputError

USER = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
TIMEOUT_SECONDS = 30
MAX_OUTPUT_BYTES = 8 * 1024 * 1024


def plan(device: dict, include_config: bool = False) -> list[Command]:
    commands = commands_for(device["platform"])
    if not commands:
        raise InputError(f"no read-only command set for platform {device['platform']!r}")
    return [c for c in commands if include_config or not c.sensitive]


def ssh_argv(device: dict, command: Command, user: str | None = None) -> list[str]:
    """Build the argument vector; no shell is involved on the local side."""
    if command not in commands_for(device["platform"]):
        raise InputError("command is not on the read-only allowlist for this platform")
    try:
        host = str(ipaddress.ip_address(device["mgmt_address"]))
    except ValueError as exc:
        raise InputError("mgmt_address must be an IP address") from exc
    argv = ["ssh", "-T",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ForwardAgent=no",
            "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes"]
    if user is not None:
        if not USER.match(user):
            raise InputError("unsafe SSH user name")
        argv += ["-l", user]
    return argv + ["--", host, command.text]


def run(device: dict, out_dir: Path, *, live: bool = False, include_config: bool = False,
        user: str | None = None, runner=subprocess.run, now: datetime | None = None) -> dict:
    """Plan (default) or perform a read-only collection into a new snapshot."""
    name = device["name"]
    if not SAFE_NAME.match(name):
        raise InputError("unsafe device name")
    commands = plan(device, include_config)
    result = {"device": name, "live": live, "commands": [c.text for c in commands], "failed": [], "written": None}
    if not live:
        return result
    if device.get("collection") != "ssh":
        raise InputError(f'{name}: inventory entry is not marked "collection": "ssh"')

    target = out_dir / name
    if target.exists():
        raise InputError(f"{name}: snapshot directory already exists; refusing to overwrite evidence")
    argvs = [ssh_argv(device, command, user) for command in commands]  # validate everything first
    target.mkdir(parents=True)
    _private(target, directory=True)
    outputs = {}
    for command, argv in zip(commands, argvs):
        try:
            done = runner(argv, capture_output=True, timeout=TIMEOUT_SECONDS, check=False)
            ok = done.returncode == 0 and 0 < len(done.stdout) <= MAX_OUTPUT_BYTES
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        if not ok:
            result["failed"].append(command.text)
            continue
        path = target / command.filename
        path.write_bytes(done.stdout)
        _private(path)
        outputs[command.text] = command.filename
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {"schema": 1, "device": name, "platform": device["platform"], "collected_at": stamp,
                "complete": not result["failed"], "source": "netkit collect --live", "outputs": outputs}
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result["written"] = str(target)
    return result
