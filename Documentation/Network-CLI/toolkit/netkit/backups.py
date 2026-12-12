"""Hash-indexed local configuration backups built from saved snapshots.

`create` copies the configuration text already present in a snapshot into a
store directory. It does not contact devices and does not push anything back.
Restoring a device from a backup is a separate, platform-specific, approved
change and is intentionally not implemented here.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .redact import redact_lines
from .snapshots import Snapshot, config_path
from .util import SAFE_NAME, Finding, InputError, load_json, read_text

META = "meta.json"
CONFIG = "config.txt"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _private(path: Path, directory: bool = False) -> None:
    """Restrict permissions where the OS supports POSIX modes (best effort)."""
    try:
        os.chmod(path, 0o700 if directory else 0o600)
    except OSError:
        pass


def entries(store: Path, device: str) -> list[dict]:
    """Backups for one device, oldest first, as recorded in each meta.json."""
    if not SAFE_NAME.match(device):
        raise InputError("unsafe device name")
    root = store / device
    found = []
    if root.is_dir():
        for child in sorted(p for p in root.iterdir() if p.is_dir()):
            try:
                meta = load_json(child / META)
            except InputError:
                meta = {}
            found.append({"id": child.name, "path": child, "meta": meta if isinstance(meta, dict) else {}})
    return found


def create(snapshots: dict[str, Snapshot], store: Path, now: datetime | None = None) -> list[Finding]:
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    findings = []
    for device, snapshot in sorted(snapshots.items()):
        source = config_path(snapshot)
        if source is None:
            findings.append(Finding("unknown", device, "backup-no-config",
                                    "snapshot holds no configuration text; nothing was backed up"))
            continue
        try:
            text = read_text(source)
        except InputError as exc:
            findings.append(Finding("unknown", device, "backup-unreadable", str(exc)))
            continue
        if not text.strip():
            findings.append(Finding("unknown", device, "backup-empty",
                                    "configuration text is empty; refusing to record it as a backup"))
            continue
        data = text.encode("utf-8")
        digest = _sha(data)
        previous = entries(store, device)
        if previous and previous[-1]["meta"].get("sha256") == digest:
            findings.append(Finding("info", device, "backup-unchanged",
                                    f"identical to {previous[-1]['id']}; no new copy written"))
            continue
        target = store / device / f"{stamp}-{digest[:12]}"
        target.mkdir(parents=True, exist_ok=False)
        _private(store / device, directory=True)
        _private(target, directory=True)
        (target / CONFIG).write_bytes(data)
        _private(target / CONFIG)
        meta = {"schema": 1, "device": device, "platform": snapshot.platform, "sha256": digest,
                "bytes": len(data), "lines": len(text.splitlines()), "stored_at": stamp,
                "collected_at": snapshot.collected_at, "snapshot_complete": snapshot.complete}
        (target / META).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _private(target / META)
        severity = "warn" if previous else "info"
        note = "configuration changed since the previous backup" if previous else "first backup recorded"
        findings.append(Finding(severity, device, "backup-created", f"{target.name}: {note}"))
    return findings


def verify(store: Path) -> list[Finding]:
    if not store.is_dir():
        raise InputError("backup store not found")
    findings, checked = [], 0
    for device_dir in sorted(p for p in store.iterdir() if p.is_dir()):
        if not SAFE_NAME.match(device_dir.name):
            continue
        for entry in entries(store, device_dir.name):
            checked += 1
            expected = entry["meta"].get("sha256")
            try:
                actual = _sha((entry["path"] / CONFIG).read_bytes())
            except OSError:
                findings.append(Finding("fail", device_dir.name, "backup-missing-file",
                                        f"{entry['id']}: configuration file cannot be read"))
                continue
            if not isinstance(expected, str):
                findings.append(Finding("fail", device_dir.name, "backup-missing-meta",
                                        f"{entry['id']}: no recorded hash to verify against"))
            elif actual != expected:
                findings.append(Finding("fail", device_dir.name, "backup-hash-mismatch",
                                        f"{entry['id']}: content no longer matches its recorded SHA-256"))
    if not checked:
        findings.append(Finding("unknown", "-", "backup-store-empty", "no backups found to verify"))
    return findings


def diff(store: Path, device: str, older: str | None = None, newer: str | None = None) -> list[str]:
    """Redacted unified diff between two stored backups (default: latest two)."""
    available = entries(store, device)
    by_id = {entry["id"]: entry for entry in available}
    if older is None and newer is None:
        if len(available) < 2:
            raise InputError("need at least two backups to compare")
        first, second = available[-2], available[-1]
    else:
        if older not in by_id or newer not in by_id:
            raise InputError("backup id not found for this device")
        first, second = by_id[older], by_id[newer]
    before = redact_lines(read_text(first["path"] / CONFIG).splitlines())
    after = redact_lines(read_text(second["path"] / CONFIG).splitlines())
    return list(difflib.unified_diff(before, after, fromfile=first["id"], tofile=second["id"], lineterm=""))
