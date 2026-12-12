"""Validate a device inventory file. Inventories never hold credentials."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from .platforms import PLATFORMS
from .util import SAFE_NAME, Finding, InputError, load_json

ALLOWED_KEYS = {"name", "platform", "mgmt_address", "site", "role", "owner", "collection", "notes"}
REQUIRED_KEYS = ("name", "platform", "mgmt_address")
SECRET_KEY = re.compile(r"pass|secret|token|credential|community|private|api_?key|psk", re.I)
COLLECTION_MODES = {"offline", "ssh"}


def load(path: Path) -> tuple[list[dict], list[Finding]]:
    """Return (usable devices, findings). Raises InputError for an unusable file."""
    data = load_json(path)
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("devices"), list):
        raise InputError('inventory must be {"schema": 1, "devices": [...]}')

    devices: list[dict] = []
    findings: list[Finding] = []
    names: set[str] = set()
    addresses: dict[str, str] = {}

    for index, raw in enumerate(data["devices"], 1):
        label = f"entry {index}"
        if not isinstance(raw, dict):
            findings.append(Finding("fail", label, "inventory-shape", "entry is not an object"))
            continue
        name = raw.get("name")
        if not isinstance(name, str) or not SAFE_NAME.match(name):
            findings.append(Finding("fail", label, "inventory-name",
                                    "name must be 1-63 characters of letters, digits, dot, dash or underscore"))
            continue

        problems = False
        secret_keys = sorted(k for k in raw if isinstance(k, str) and SECRET_KEY.search(k))
        if secret_keys:
            # Report the key names only; the values are never echoed.
            findings.append(Finding("fail", name, "inventory-credentials",
                                    "credential-like keys are not allowed: " + ", ".join(secret_keys)))
            problems = True
        unknown = sorted(str(k) for k in raw if k not in ALLOWED_KEYS and k not in secret_keys)
        if unknown:
            findings.append(Finding("warn", name, "inventory-unknown-key", "ignored keys: " + ", ".join(unknown)))
        for key in REQUIRED_KEYS:
            if not isinstance(raw.get(key), str) or not raw[key].strip():
                findings.append(Finding("fail", name, "inventory-required", f"missing {key}"))
                problems = True
        if name in names:
            findings.append(Finding("fail", name, "inventory-duplicate-name", "device name is used more than once"))
            problems = True
        names.add(name)

        address = raw.get("mgmt_address")
        if isinstance(address, str) and address.strip():
            try:
                parsed = str(ipaddress.ip_address(address.strip()))
            except ValueError:
                findings.append(Finding("fail", name, "inventory-address", "mgmt_address is not an IP address"))
                problems = True
            else:
                if parsed in addresses:
                    findings.append(Finding("fail", name, "inventory-duplicate-address",
                                            f"mgmt_address also used by {addresses[parsed]}"))
                    problems = True
                addresses.setdefault(parsed, name)

        platform = raw.get("platform")
        if isinstance(platform, str) and platform.strip() and platform not in PLATFORMS:
            findings.append(Finding("warn", name, "inventory-platform",
                                    f"no adapter for platform {platform!r}; supply a normalized snapshot"))
        collection = raw.get("collection", "offline")
        if collection not in COLLECTION_MODES:
            findings.append(Finding("fail", name, "inventory-collection", "collection must be offline or ssh"))
            problems = True

        if not problems:
            device = {k: raw[k] for k in ALLOWED_KEYS if k in raw}
            device["collection"] = collection
            devices.append(device)

    if not data["devices"]:
        findings.append(Finding("unknown", "-", "inventory-empty", "inventory lists no devices"))
    return devices, findings


def rows(devices: list[dict]) -> list[list[str]]:
    return [[d["name"], d["platform"], d["mgmt_address"], d.get("site", "-"), d.get("role", "-"), d["collection"]]
            for d in sorted(devices, key=lambda item: item["name"])]
