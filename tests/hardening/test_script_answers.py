"""Scripts must not give a wrong answer: open ports called closed, plain pages called
directory listings, known hosts skipped by a partial match, or files silently left out."""
import importlib.util
import io
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "Scripts"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


def stub(folder, name, body):
    path = folder / name
    path.write_text("#!/bin/bash\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


class PortScanTests(unittest.TestCase):
    def setUp(self):
        self.mod = load(SCRIPTS / "Python" / "port_scan.py")
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.3)
        self.addCleanup(socket.setdefaulttimeout, old)
        self.addCleanup(self.server.close)

    def scan(self, port):
        out = io.StringIO()
        with redirect_stdout(out):
            self.mod.conn_scan("127.0.0.1", port)
        return out.getvalue()

    def test_quiet_open_port_is_open(self):
        text = self.scan(self.port)
        self.assertIn(f"{self.port}/tcp open", text)
        self.assertIn("(no banner)", text)

    def test_banner_that_is_not_utf8_is_still_open(self):
        def serve():
            conn, _ = self.server.accept()
            conn.recv(100)
            conn.sendall(b"\xff\xfebanner")
            conn.close()
        worker = threading.Thread(target=serve)
        worker.start()
        text = self.scan(self.port)
        worker.join()
        self.assertIn("tcp open", text)
        self.assertIn("banner", text)

    def test_refused_port_is_closed(self):
        self.server.close()
        self.assertIn(f"{self.port}/tcp closed", self.scan(self.port))

    def test_no_answer_is_filtered_not_closed(self):
        with mock.patch.object(socket.socket, "connect", side_effect=TimeoutError):
            self.assertIn("filtered", self.scan(9))


class DirectoryScannerTests(unittest.TestCase):
    def run_scanner(self, script, page):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "page").write_text(page)
            (root / "hosts").write_text("http://example.test/\n")
            stub(root, "curl", f"cat {root}/page")
            stub(root, "wget", f"touch {root}/downloaded")
            result = subprocess.run(
                ["bash", str(SCRIPTS / "Bash" / script), "hosts", "data"], cwd=root,
                env={"PATH": f"{root}:/usr/bin:/bin"}, capture_output=True, text=True, check=True, timeout=30)
            return "Found Directory" in result.stdout, (root / "downloaded").exists()

    def test_only_real_listings_match(self):
        for script in ("directory_indexing_scanner.sh", "server_site_DIR_scan.sh"):
            with self.subTest(script=script):
                self.assertEqual(self.run_scanner(script, "<!DOCTYPE html><p>PARENT PAGE</p>"), (False, False))
                self.assertEqual(self.run_scanner(script, "<title>Index of /files</title>"), (True, True))
                self.assertEqual(self.run_scanner(script, '<img alt="[PARENTDIR]">'), (True, True))


class HostNotifyTests(unittest.TestCase):
    def test_address_that_starts_like_a_known_one_is_still_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            known = root / "172-16-10-hosts.txt"
            known.write_text("172.16.10.10\n")
            stub(root, "sudo", 'printf "172.16.10.1\\taa\\n172.16.10.10\\tbb\\n"')
            stub(root, "sendemail", "true")
            stub(root, "sleep", "kill $PPID")
            result = subprocess.run(
                ["bash", str(SCRIPTS / "Bash" / "host_notify.sh")], cwd=root,
                env={"PATH": f"{root}:/usr/bin:/bin"}, capture_output=True, text=True, timeout=30)
            self.assertIn("Found a new host: 172.16.10.1!", result.stdout)
            self.assertNotIn("172.16.10.10!", result.stdout)
            self.assertEqual(known.read_text(), "172.16.10.10\n172.16.10.1\n")


class AnonBrowserTests(unittest.TestCase):
    def test_header_and_both_proxy_schemes_are_set(self):
        class StatefulBrowser:
            def __init__(self):
                self.session = types.SimpleNamespace(proxies={}, headers={})

            def set_cookiejar(self, jar):
                self.session.cookies = jar

            def set_user_agent(self, value):
                self.session.headers["User-agent"] = value

        fake = types.SimpleNamespace(StatefulBrowser=StatefulBrowser)
        with mock.patch.dict(sys.modules, {"mechanicalsoup": fake}):
            browser = load(SCRIPTS / "Python" / "anon_browser.py").AnonBrowser(
                proxies=["http://192.0.2.1:8080"], user_agents=["Test/1.0"])
        self.assertIn(browser.session.headers["User-agent"], browser.user_agents)
        self.assertIn("Test/1.0", browser.user_agents)
        self.assertEqual(set(browser.session.proxies), {"http", "https"})


class MetadataStripperTests(unittest.TestCase):
    SCRIPT = ROOT / "OSINT" / "Playbook" / "scripts" / "metadata_stripper.sh"

    def test_same_name_in_two_folders_gives_two_copies_and_pdf_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("one", "two"):
                (root / "in" / name).mkdir(parents=True)
                (root / "in" / name / "a.jpg").write_text(name)
            (root / "in" / "b.pdf").write_text("pdf")
            (root / "bin").mkdir()
            stub(root / "bin", "exiftool", 'if [[ "$1" == "-all=" ]]; then cp "$4" "$3"; else echo "File Name : x"; fi')
            result = subprocess.run(
                ["bash", str(self.SCRIPT), "-d", str(root / "in"), "-o", str(root / "out")], cwd=root,
                env={"PATH": f"{root / 'bin'}:/usr/bin:/bin", "HOME": str(root)},
                capture_output=True, text=True, timeout=60)
            stripped = root / "out" / "stripped"
            self.assertEqual((stripped / "one" / "a.jpg").read_text(), "one", result.stdout + result.stderr)
            self.assertEqual((stripped / "two" / "a.jpg").read_text(), "two")
            self.assertIn("PDF NOT FINAL", (root / "out" / "metadata_report.txt").read_text())


class InstallerPackageTests(unittest.TestCase):
    TEXT = (SCRIPTS / "pnwc_install_tools.sh").read_text(encoding="utf-8")

    def function(self, name):
        return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", self.TEXT, re.S | re.M).group(0)

    def test_failed_package_is_not_called_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub(root, "apt-get", "exit 100")
            stub(root, "apt-cache", '[[ "$2" == real ]]')
            code = ("info(){ :; }; ok(){ :; }; warn(){ :; }\nPKG_MGR=apt LOGFILE=/dev/null\n"
                    "FAILED_TOOLS=(); SKIPPED_TOOLS=()\n"
                    + self.function("pkg_not_installed") + self.function("pkg_install")
                    + 'pkg_install real absent\necho "F=${FAILED_TOOLS[*]} S=${SKIPPED_TOOLS[*]}"')
            result = subprocess.run(["bash", "-c", code], env={"PATH": f"{root}:/usr/bin:/bin"},
                                    capture_output=True, text=True, check=True, timeout=30)
            self.assertEqual(result.stdout.strip(), "F=real (apt install failed) S=absent")

    def test_ufw_and_iptables_persistent_are_never_installed_together(self):
        for call in re.findall(r"pkg_install (?:[^\n]*\\\n)*[^\n]*", self.TEXT):
            self.assertFalse("ufw" in call.split() and "iptables-persistent" in call.split(), call)


if __name__ == "__main__":
    unittest.main()
