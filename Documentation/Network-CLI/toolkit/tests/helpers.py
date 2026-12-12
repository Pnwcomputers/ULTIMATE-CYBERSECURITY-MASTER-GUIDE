"""Shared helpers for the offline netkit tests."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
SNAPSHOTS = FIXTURES / "snapshots"
INVENTORY = FIXTURES / "inventory.json"
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


class TempCase(unittest.TestCase):
    """Test case with a private temporary directory."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="netkit-test-")
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)

    def write_json(self, relative: str, data) -> Path:
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def normalized(self, device: str, complete: bool = True, collected: str = "2026-12-01T18:00:00Z", **facts) -> Path:
        """Create a normalized snapshot holding the given facts."""
        root = self.tmp / "snapshots" / device
        root.mkdir(parents=True, exist_ok=True)
        outputs = {}
        for name, value in facts.items():
            outputs[name] = f"{name}.json"
            (root / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
        manifest = {"schema": 1, "device": device, "platform": "normalized", "collected_at": collected,
                    "complete": complete, "outputs": outputs}
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return self.tmp / "snapshots"


def checks_of(findings, severity=None):
    return sorted(f.check for f in findings if severity is None or f.severity == severity)
