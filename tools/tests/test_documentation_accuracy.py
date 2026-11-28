"""Regression checks for high-risk documentation defects found in the 2026-11-28 audit."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


class DocumentationAccuracyTests(unittest.TestCase):
    def test_active_examples_use_reserved_domains(self):
        unsafe = re.compile(
            r"(?<![A-Za-z0-9-])(?:target|attacker|evil|test|company|yourcompany|acme)\.com\b"
            r"|suspicious-url\.com\b|Target Corp(?:oration)?\b|targetorg\b",
            re.IGNORECASE,
        )
        findings: list[str] = []
        for path in ROOT.rglob("*.md"):
            for line_number, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                if unsafe.search(line):
                    findings.append(f"{path.relative_to(ROOT)}:{line_number}")
        self.assertEqual([], findings, "real public domains remain in examples")

    def test_osint_python_floor_matches_pinned_toolset(self):
        compatibility = text("OSINT/docs/COMPATIBILITY.md")
        self.assertIn("requires **Python 3.10+**", compatibility)
        self.assertNotIn("✅ Fully Tested", compatibility)
        self.assertIn("compatibility **targets**", compatibility)

    def test_corrected_cli_examples(self):
        playbook = text("PlayBooks/cybersecurity_playbooks.md")
        self.assertIn(
            'hydra -l admin -P passwords.txt example.test https-post-form '
            '"/login:username=^USER^&password=^PASS^:F=incorrect"',
            playbook,
        )
        self.assertNotRegex(playbook, r"(?m)^builtwith\.com\s*$")

        enhanced = text("ENHANCED_MASTER_GUIDE.md")
        self.assertIn("github.com/projectdiscovery/httpx/cmd/httpx@latest", enhanced)
        self.assertNotIn("github.com/projectdiscovery/httpx/v2/cmd/httpx", enhanced)

    def test_phoneinfoga_is_not_installed_as_an_incomplete_go_binary(self):
        offenders: list[str] = []
        pattern = re.compile(r"go install[^\n]*phoneinfoga", re.IGNORECASE)
        for path in ROOT.rglob("*.md"):
            if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual([], offenders)

    def test_current_wazuh_guide_uses_one_release(self):
        guide = text("IncidentResponse/SIEM/wazuh.md")
        self.assertIn("4.14.11 (2026-11-25)", guide)
        self.assertNotIn("4.14.10", guide)
        self.assertIn("--branch v4.14.11 --single-branch", guide)
        self.assertIn("wazuh-agent-4.14.11-1.msi", guide)

    def test_nethunter_guide_preserves_both_official_base_choices(self):
        guide = text("Mobile/OnePlus_A6003/Kali_NetHunter.md")
        rooting = text("Mobile/OnePlus_A6003/Rooting.md")
        self.assertIn("LineageOS 19.1 or LineageOS 22.2", guide)
        self.assertIn("22.2 is not the only base listed by Kali", guide)
        self.assertIn("one of the bases currently listed", rooting)
        self.assertNotIn("the exact base the NetHunter image", rooting)

    def test_flare_vm_installer_is_immutable_and_hash_checked(self):
        guide = text("Tradecraft/av-edr-evasion.md")
        self.assertNotIn("flare-vm/main/install.ps1", guide)
        self.assertIn("5dc321d336f2d1b0c77343bdfd8cd3ac01ba1b37", guide)
        self.assertIn("Get-FileHash -LiteralPath $flareInstaller -Algorithm SHA256", guide)
        self.assertIn("restore the recorded CurrentUser policy", guide)

    def test_hardware_support_is_not_universal(self):
        guide = text("HardwareTesting/py/README.md")
        self.assertNotIn("works on any modern PC hardware", guide)
        self.assertIn("support on other hardware depends", guide)


if __name__ == "__main__":
    unittest.main()
