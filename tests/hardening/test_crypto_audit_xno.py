"""crypto_audit.sh: Nano (XNO) addresses are detected and audited through the node RPC,
and raw amounts (1 XNO = 10^30 raw) are converted without losing precision."""
import json
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "OSINT" / "Playbook" / "scripts" / "crypto_audit.sh"
TEXT = SCRIPT.read_text()
BASH = shutil.which("bash")

GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
BURN = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"


def func(name):
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", TEXT, re.S | re.M)
    assert m, name
    return m.group(0)


def run(code, env=None):
    return subprocess.run([BASH, "-c", code], capture_output=True, text=True, env=env)


class DetectChainTests(unittest.TestCase):
    def detect(self, addr):
        r = run(func("detect_chain") + f'\ndetect_chain "{addr}"')
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_nano_addresses(self):
        self.assertEqual(self.detect(GENESIS), "XNO")
        self.assertEqual(self.detect(BURN), "XNO")
        self.assertEqual(self.detect("xrb_" + GENESIS[5:]), "XNO")

    def test_malformed_nano_addresses_are_unknown(self):
        self.assertEqual(self.detect(GENESIS[:-1]), "UNKNOWN")      # 59 chars after prefix
        self.assertEqual(self.detect(GENESIS + "1"), "UNKNOWN")     # 61 chars
        self.assertEqual(self.detect("nano_2" + GENESIS[6:]), "UNKNOWN")  # must start 1 or 3
        self.assertEqual(self.detect(GENESIS[:-1] + "l"), "UNKNOWN")  # 'l' is not in the alphabet

    def test_existing_chains_unchanged(self):
        self.assertEqual(self.detect("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"), "BTC")
        self.assertEqual(self.detect("0x" + "ab" * 20), "ETH")
        self.assertEqual(self.detect("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"), "XRP")


class RawToXnoTests(unittest.TestCase):
    def conv(self, raw):
        r = run(func("raw_to_xno") + f'\nraw_to_xno "{raw}"')
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_conversions(self):
        self.assertEqual(self.conv("1" + "0" * 30), "1")
        self.assertEqual(self.conv("0"), "0")
        self.assertEqual(self.conv("1"), "0.000000000000000000000000000001")
        self.assertEqual(self.conv("325586539664609129644855132177"), "0.325586539664609129644855132177")
        self.assertEqual(self.conv("205676479000000000000000000000000000000"), "205676479")
        self.assertEqual(self.conv("1500000000000000000000000000000"), "1.5")
        self.assertEqual(self.conv("abc"), "N/A")
        self.assertEqual(self.conv(""), "N/A")


class AuditXnoTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = Path(self._t.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.rep = self.root / "rep"
        self.rep.mkdir()

    def tearDown(self):
        self._t.cleanup()

    def stub_curl(self, info, history, code="200"):
        """curl stub: answers account_info / account_history from fixtures, records request bodies."""
        (self.root / "info.json").write_text(json.dumps(info))
        (self.root / "hist.json").write_text(json.dumps(history))
        p = self.bin / "curl"
        p.write_text(
            "#!/bin/bash\n"
            f'body=$(cat); echo "$body" >> "{self.root}/bodies.txt"; echo "$@" >> "{self.root}/args.txt"\n'
            'out=""; while [[ $# -gt 0 ]]; do [[ "$1" == "-o" ]] && out="$2"; shift; done\n'
            f'case "$body" in *account_info*) cp "{self.root}/info.json" "$out";; '
            f'*account_history*) cp "{self.root}/hist.json" "$out";; esac\n'
            f'printf "{code}"\n'
        )
        p.chmod(p.stat().st_mode | stat.S_IEXEC)

    def audit(self, addr):
        code = (
            'NANO_RPC_URL="https://rpc.example.test/api"\nLOG_FILE=/dev/null\n'
            'log() { printf "[%s] %s\\n" "$1" "$2"; }\n'
            'info() { log INFO "$1"; }\nwarn() { log WARN "$1"; }\ndata() { log DATA "$1"; }\n'
            + func("jq_or_grep") + func("raw_to_xno") + func("nano_rpc") + func("audit_xno")
            + f'\naudit_xno "{addr}" "{self.rep}"'
        )
        env = {"PATH": f"{self.bin}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}
        r = run(code, env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r, (self.rep / "report.txt").read_text()

    def test_open_account_report(self):
        self.stub_curl(
            {"balance": "325586539664609129644855132177", "block_count": "44",
             "representative": GENESIS, "open_block": "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948"},
            {"history": [{"type": "send", "account": BURN, "amount": "205676479000000000000000000000000000000",
                          "local_timestamp": "1575912871",
                          "hash": "ECCB8CB65CD3106EDA8CE9AA893FEAD497A91BCA903890CBD7A5C59F06AB9113"}]},
        )
        r, report = self.audit(GENESIS)
        self.assertIn("NANO (XNO) ADDRESS AUDIT", report)
        self.assertIn(f"https://nanexplorer.com/nano/accounts/{GENESIS}", report)
        self.assertIn("Current Balance:  0.325586539664609129644855132177 XNO", report)
        self.assertIn("Block Count:      44", report)
        self.assertIn("991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948", report)
        if shutil.which("jq"):
            self.assertIn("BlockHash: ECCB8CB65CD3106EDA8CE9AA893FEAD497A91BCA903890CBD7A5C59F06AB9113", report)
            self.assertIn("Amount:    205676479 XNO", report)
            self.assertIn("2019-12-09T17:34:31Z", report)
        bodies = (self.root / "bodies.txt").read_text()
        self.assertIn('"action":"account_info"', bodies)
        self.assertIn('"action":"account_history"', bodies)
        # the address travels in the POST body, not in curl's arguments
        self.assertNotIn(GENESIS, (self.root / "args.txt").read_text())

    def test_unopened_account_is_reported_not_crashed(self):
        self.stub_curl({"error": "Account not found"}, {})
        r, report = self.audit(BURN)
        self.assertIn("Account not found", report)
        self.assertNotIn("RECENT BLOCKS", report)
        self.assertNotIn("account_history", (self.root / "bodies.txt").read_text())

    def test_http_failure_is_reported(self):
        self.stub_curl({}, {}, code="503")
        r, report = self.audit(GENESIS)
        self.assertIn("Nano RPC query failed (HTTP 503)", report)


if __name__ == "__main__":
    unittest.main()
