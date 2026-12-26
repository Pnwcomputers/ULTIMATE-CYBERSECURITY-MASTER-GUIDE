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
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", TEXT, re.DOTALL | re.MULTILINE)
    assert m, name
    return m.group(0)


def run(code, env=None):
    return subprocess.run([BASH, "-c", code], capture_output=True, text=True, env=env, check=False)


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


INFO_OPEN = {
    "frontier": "023B94B7D27B311666C8636954FE17F1FD2EAA97A8BAC27DE5084FBBD5C6B02C",
    "open_block": "991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948",
    "balance": "325586539664609129644855132177",
    "confirmed_balance": "325586539664609129644855132177",
    "block_count": "44",
    "confirmed_height": "44",
    "representative": GENESIS,
}
SEND_HASH = "ECCB8CB65CD3106EDA8CE9AA893FEAD497A91BCA903890CBD7A5C59F06AB9113"
HIST_OPEN = {"account": GENESIS, "history": [
    {"type": "send", "account": BURN, "amount": "205676479000000000000000000000000000000",
     "local_timestamp": "1575912871", "height": "42", "hash": SEND_HASH, "confirmed": "true"},
]}

# curl stub: answers by the RPC action in the POST body (or the CryptoScamDB URL), records
# request bodies and argument lists. Each answer is "<exit code> <http code> <fixture file>".
CURL_STUB = r"""#!/bin/bash
root="__ROOT__"
body=""; out=""; url=""
for a in "$@"; do [[ "$a" == "--data-binary" ]] && body=$(cat); done
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift
done
echo "$body" >> "$root/bodies.txt"; echo "$url" >> "$root/urls.txt"
case "$body" in
  *account_info*) key=info ;;
  *account_history*) key=history ;;
  *) key=scamdb ;;
esac
read -r rc code file < "$root/$key.answer"
[[ -n "$out" && -f "$root/$file" ]] && cp "$root/$file" "$out"
printf "%s" "$code"
exit "$rc"
"""


class RpcDisplayTests(unittest.TestCase):
    def show(self, url):
        r = run(func("nano_rpc_display") + f"\nnano_rpc_display '{url}'")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_plain_urls_unchanged(self):
        self.assertEqual(self.show("https://rainstorm.city/api"), "https://rainstorm.city/api")
        self.assertEqual(self.show("http://127.0.0.1:7076"), "http://127.0.0.1:7076")
        self.assertEqual(self.show("http://[::1]:7076/"), "http://[::1]:7076/")

    def test_credentials_query_and_fragment_redacted(self):
        self.assertEqual(self.show("https://alice:pw@node.example/api"), "https://<redacted>@node.example/api")
        self.assertEqual(self.show("https://node.example/api?key=abc"), "https://node.example/api?<redacted>")
        self.assertEqual(self.show("https://node.example?key=abc"), "https://node.example?<redacted>")
        self.assertEqual(self.show("https://node.example/api#tok"), "https://node.example/api?<redacted>")
        self.assertEqual(self.show("https://u:p@ss@node.example:7076/x?t=1"),
                         "https://<redacted>@node.example:7076/x?<redacted>")

    def test_unsplittable_at_sign_hides_everything(self):
        for url in ("https://u:pa/ss@node.example/api", "https://u:p?ss@node.example/api",
                    "https://u:p#ss@node.example/api", "https://node.example/api/user@x"):
            with self.subTest(url=url):
                self.assertEqual(self.show(url), "<redacted URL>")


class CryptoAuditXnoEndToEndTests(unittest.TestCase):
    """Runs crypto_audit.sh through its real entry point with a stubbed curl."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = Path(self._t.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.root / "home").mkdir()
        stub = self.bin / "curl"
        stub.write_text(CURL_STUB.replace("__ROOT__", str(self.root)))
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        self.answer("scamdb", 0, "200", {"success": True, "result": {"status": "neutral"}})

    def tearDown(self):
        self._t.cleanup()

    def answer(self, key, rc, code, payload=None, raw=None):
        name = f"{key}.json"
        if raw is not None:
            (self.root / name).write_text(raw)
        elif payload is not None:
            # pretty-printed on purpose: valid JSON with whitespace must be read correctly
            (self.root / name).write_text(json.dumps(payload, indent=2))
        else:
            name = "missing.json"
        (self.root / f"{key}.answer").write_text(f"{rc} {code} {name}\n")

    def path_without(self, *names):
        """A PATH holding the system tools except the given names (and the stub curl)."""
        shadow = self.root / "shadow"
        shadow.mkdir(exist_ok=True)
        for d in ("/usr/local/bin", "/usr/bin", "/bin", "/opt/homebrew/bin"):
            dp = Path(d)
            if not dp.is_dir():
                continue
            for f in dp.iterdir():
                if f.name in names or f.name == "curl" or (shadow / f.name).exists():
                    continue
                try:
                    (shadow / f.name).symlink_to(f)
                except OSError:
                    pass
        return f"{self.bin}:{shadow}"

    def run_script(self, addr, path=None, url="https://rpc.example.test/api"):
        out = self.root / "out"
        env = {
            "PATH": path or f"{self.bin}:/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin",
            "HOME": str(self.root / "home"),
            "NANO_RPC_URL": url,
        }
        r = subprocess.run([BASH, str(SCRIPT), "-a", addr, "-o", str(out)],
                           capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        report = (out / addr / "report.txt").read_text()
        return r, report

    def bodies(self):
        p = self.root / "bodies.txt"
        return p.read_text() if p.exists() else ""

    def test_open_account_report(self):
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", HIST_OPEN)
        _, report = self.run_script(GENESIS)
        self.assertIn("Chain: XNO", report)
        self.assertIn("NANO (XNO) ADDRESS AUDIT", report)
        self.assertIn(f"https://nanexplorer.com/nano/accounts/{GENESIS}", report)
        self.assertIn("RPC Endpoint:     https://rpc.example.test/api", report)
        self.assertIn("Node Balance:     0.325586539664609129644855132177 XNO (as the node reports it; "
                      "may include unconfirmed blocks)", report)
        self.assertIn("Confirmed Bal.:   0.325586539664609129644855132177 XNO", report)
        self.assertIn("Block Count:      44", report)
        self.assertIn("Confirmed Height: 44", report)
        self.assertIn("Open Block:       991CF190094C00F0B68E2E5F75F6BEE95A2E0BD93CEAA4A6734DB9F19B728948", report)
        self.assertIn("RECENT SEND/RECEIVE ENTRIES", report)
        self.assertIn(f"BlockHash:  {SEND_HASH}", report)
        self.assertIn("Amount:     205676479 XNO", report)
        self.assertIn("Confirmed:  yes (node-reported)", report)
        # the node's value is printed as reported, with the header saying how to read it
        self.assertIn("Local Time: 2019-12-09T17:34:31Z (node-local record, not the block's creation time)", report)
        self.assertIn("a block may be older than the time shown", report)
        bodies = self.bodies()
        self.assertIn('"action":"account_info"', bodies)
        self.assertIn('"include_confirmed":"true"', bodies)
        self.assertIn('"action":"account_history"', bodies)
        # the address travels in the POST body, not in the RPC URL
        self.assertNotIn(GENESIS, "".join(u for u in (self.root / "urls.txt").read_text().splitlines()
                                          if "example.test" in u))

    def test_unconfirmed_and_unknown_confirmation(self):
        info = dict(INFO_OPEN, balance="1500000000000000000000000000000", block_count="46")
        info.pop("confirmed_balance")
        hist = {"history": [
            {"type": "receive", "account": BURN, "amount": "1000000000000000000000000000000",
             "local_timestamp": "0", "height": "46", "hash": "A" * 64, "confirmed": "false"},
            {"type": "send", "account": BURN, "amount": "1", "height": "45", "hash": "B" * 64},
            {"type": "send", "account": BURN, "amount": "1", "height": "43", "hash": "C" * 64},
        ]}
        info["confirmed_height"] = "44"
        self.answer("info", 0, "200", info)
        self.answer("history", 0, "200", hist)
        _, report = self.run_script(GENESIS)
        self.assertIn("Node Balance:     1.5 XNO", report)
        self.assertIn("Confirmed Bal.:   unknown (the node did not report a confirmed balance)", report)
        self.assertIn("Confirmed:  NO (unconfirmed on this node)", report)
        self.assertIn("Confirmed:  NO (height 45 > confirmed height 44)", report)
        self.assertIn("Confirmed:  yes (height 43 <= confirmed height 44)", report)
        self.assertIn("Local Time: not recorded by this node", report)

    def test_local_time_printed_as_reported_for_any_date(self):
        hist = {"history": [
            {"type": "send", "account": BURN, "amount": "1", "height": "44", "hash": "E" * 64,
             "local_timestamp": "1782000000", "confirmed": "true"},
            {"type": "send", "account": BURN, "amount": "1", "height": "43", "hash": "F" * 64,
             "local_timestamp": "1575915459", "confirmed": "true"},
            {"type": "send", "account": BURN, "amount": "1", "height": "42", "hash": "9" * 64,
             "local_timestamp": "1550844495", "confirmed": "true"},
        ]}
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", hist)
        _, report = self.run_script(GENESIS)
        label = "(node-local record, not the block's creation time)"
        self.assertIn(f"Local Time: 2026-06-21T00:00:00Z {label}", report)
        self.assertIn(f"Local Time: 2019-12-09T18:17:39Z {label}", report)
        self.assertIn(f"Local Time: 2019-02-22T14:08:15Z {label}", report)
        self.assertNotIn("Local Time: unknown", report)

    def test_confirmation_unknown_without_heights(self):
        info = dict(INFO_OPEN)
        info.pop("confirmed_height")
        self.answer("info", 0, "200", info)
        self.answer("history", 0, "200", {"history": [{"type": "send", "amount": "1", "hash": "D" * 64}]})
        _, report = self.run_script(GENESIS)
        self.assertIn("Confirmed Height: unknown", report)
        self.assertIn("Confirmed:  unknown", report)

    def test_unopened_account(self):
        self.answer("info", 0, "200", {"error": "Account not found"})
        self.answer("history", 0, "200", {})
        _, report = self.run_script(BURN)
        self.assertIn('Account Status:   NOT OPENED (node answered "Account not found"', report)
        self.assertNotIn("RECENT SEND/RECEIVE", report)
        self.assertNotIn("account_history", self.bodies())

    def test_other_rpc_error_is_unavailable_not_unopened(self):
        self.answer("info", 0, "200", {"error": "Bad account number"})
        self.answer("history", 0, "200", {})
        _, report = self.run_script(GENESIS)
        self.assertIn("Account Info:     UNAVAILABLE (node returned an RPC error: Bad account number)", report)
        self.assertNotIn("NOT OPENED", report)

    def test_http_failure(self):
        self.answer("info", 0, "503", raw="Service Unavailable")
        self.answer("history", 0, "200", {})
        _, report = self.run_script(GENESIS)
        self.assertIn("Account Info:     UNAVAILABLE (HTTP 503)", report)

    def test_transport_failure(self):
        self.answer("info", 28, "000")
        self.answer("history", 0, "200", {})
        _, report = self.run_script(GENESIS)
        self.assertIn("Account Info:     UNAVAILABLE (no answer from https://rpc.example.test/api "
                      "(connection error or timeout))", report)

    def test_malformed_json(self):
        self.answer("info", 0, "200", raw="<html>gateway</html>")
        self.answer("history", 0, "200", {})
        _, report = self.run_script(GENESIS)
        self.assertIn("Account Info:     UNAVAILABLE (the answer is not a JSON object)", report)

    def test_schema_error(self):
        self.answer("info", 0, "200", {"balance": 12, "block_count": "x"})
        self.answer("history", 0, "200", {})
        _, report = self.run_script(GENESIS)
        self.assertIn("Account Info:     UNAVAILABLE (unexpected answer: no numeric balance and block_count)", report)

    def test_history_rpc_error_in_http_200(self):
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", {"error": "Internal server error"})
        _, report = self.run_script(GENESIS)
        self.assertIn("Node Balance:", report)
        self.assertIn("UNAVAILABLE (node returned an RPC error: Internal server error)", report)
        self.assertNotIn("BlockHash:", report)

    def test_history_failures(self):
        for answer, expected in [
            ((0, "502", None), "UNAVAILABLE (HTTP 502)"),
            ((7, "000", None), "UNAVAILABLE (no answer from"),
            ((0, "200", "not json"), "UNAVAILABLE (the answer is not a JSON object)"),
            ((0, "200", json.dumps({"history": [{"type": "send"}]})),
             "UNAVAILABLE (unexpected answer: no list of entries with block hashes)"),
        ]:
            with self.subTest(answer=answer):
                self.answer("info", 0, "200", INFO_OPEN)
                rc, code, raw = answer
                self.answer("history", rc, code, raw=raw)
                _, report = self.run_script(GENESIS)
                self.assertIn(expected, report)
                self.assertNotIn("BlockHash:", report)

    def test_empty_history(self):
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", {"account": GENESIS, "history": ""})
        _, report = self.run_script(GENESIS)
        self.assertIn("  (none)", report)

    def test_without_jq_reports_missing_dependency(self):
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", HIST_OPEN)
        _, report = self.run_script(GENESIS, path=self.path_without("jq"))
        self.assertIn("Nano RPC:         UNAVAILABLE (jq is required to read the node's JSON answers)", report)
        self.assertNotIn("Node Balance:", report)
        self.assertNotIn("account_info", self.bodies())

    def test_usage_documents_the_endpoint(self):
        r = subprocess.run([BASH, str(SCRIPT), "-h"], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(self.root / "home")}, check=False)
        self.assertIn("NANO_RPC_URL", r.stdout)
        self.assertIn("trusted or self-hosted node", r.stdout)
        self.assertIn("api.cryptoscamdb.org", r.stdout)
        self.assertIn("https://rainstorm.city/api", r.stdout)

    def test_usage_shows_the_endpoint_set_in_api_keys_conf(self):
        conf = self.root / "home" / ".config" / "osint-investigator" / "api_keys.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text('NANO_RPC_URL="https://node.example.test/rpc"\n')
        conf.chmod(0o600)
        r = subprocess.run([BASH, str(SCRIPT), "-h"], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(self.root / "home")}, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("(now: https://node.example.test/rpc)", r.stdout)
        self.assertNotIn("rainstorm.city", r.stdout)

    def test_report_says_the_scam_check_still_sends_the_address(self):
        self.answer("info", 0, "200", INFO_OPEN)
        self.answer("history", 0, "200", HIST_OPEN)
        _, report = self.run_script(GENESIS)
        self.assertIn("Scam DB Lookup:   the address is also sent to api.cryptoscamdb.org", report)
        self.assertTrue(any("cryptoscamdb" in u for u in (self.root / "urls.txt").read_text().split()))

    SECRET_URL = "https://alice:S3cretPass@rpc.example.test/api?token=T0kenValue#FragSecret"
    SECRETS = ("alice", "S3cretPass", "T0kenValue", "FragSecret")

    def output_texts(self, r):
        texts = [r.stdout, r.stderr]
        texts += [f.read_text(errors="replace") for f in (self.root / "out").rglob("*") if f.is_file()]
        return texts

    def assert_no_secret(self, texts):
        for text in texts:
            for secret in self.SECRETS:
                self.assertNotIn(secret, text)

    def test_credentials_in_endpoint_never_printed(self):
        for info in ((0, "200", INFO_OPEN), (28, "000", None)):   # a normal run and a connection error
            with self.subTest(info=info[:2]):
                self.answer("info", *info)
                self.answer("history", 0, "200", HIST_OPEN)
                r, report = self.run_script(GENESIS, url=self.SECRET_URL)
                self.assertIn("RPC Endpoint:     https://<redacted>@rpc.example.test/api?<redacted>", report)
                self.assert_no_secret(self.output_texts(r))
                # the real URL still reaches curl
                self.assertIn(self.SECRET_URL, (self.root / "urls.txt").read_text())
        h = subprocess.run([BASH, str(SCRIPT), "-h"], capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(self.root / "home"),
                                "NANO_RPC_URL": self.SECRET_URL}, check=False)
        self.assertIn("https://<redacted>@rpc.example.test/api?<redacted>", h.stdout)
        self.assert_no_secret([h.stdout, h.stderr])


if __name__ == "__main__":
    unittest.main()
