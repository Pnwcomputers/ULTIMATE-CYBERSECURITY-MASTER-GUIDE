"""Offline installer fixtures: no real downloads, installs, or GPU commands."""
import hashlib
import io
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SHELL = ("C:/Program Files/Git/bin/bash.exe" if os.name == "nt"
         else shutil.which("sh"))


def shell_path(path):
    value = path.as_posix()
    if os.name == "nt" and path.drive:
        return "/" + path.drive[0].lower() + value[2:]
    return value


@unittest.skipUnless(SHELL and Path(SHELL).exists(), "POSIX shell required")
class AnythingLLMInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="anythingllm-test-", dir=ROOT.parent)
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.home = self.folder / "home with spaces"
        self.home.mkdir()
        self.app = self.folder / "appimage"
        self.app.write_bytes(b"\x7fELFfixture")
        self.apphash = hashlib.sha256(self.app.read_bytes()).hexdigest()

    def shell(self, body, input_text=""):
        prefix = "ANYTHINGLLM_SOURCE_ONLY=1\n. " + shlex.quote(shell_path(ROOT / "installer.sh")) + "\n"
        prefix += "INSTALL_DIR=" + shlex.quote(shell_path(self.folder)) + "\n"
        prefix += "APPIMAGE_NAME=AnythingLLMDesktop.AppImage\nAPPIMAGE_FILE=installed.AppImage\n"
        prefix += "APPIMAGE_URL=https://cdn.anythingllm.com/latest/AnythingLLMDesktop.AppImage\nAPPIMAGE_SHA256=\n"
        env = dict(os.environ, HOME=shell_path(self.home))
        return subprocess.run([SHELL, "-c", prefix + body], input=input_text,
                              capture_output=True, text=True, env=env, cwd=ROOT)

    def curl_fixture(self, digest=None):
        checksum = (digest if digest is not None else self.apphash) + "  AnythingLLMDesktop.AppImage"
        return """curl() {
    output=
    while [ "$#" -gt 0 ]; do
        case "$1" in -o) output=$2; shift 2 ;; *) request=$1; shift ;; esac
    done
    case "$request" in
        https://github.com/Mintplex-Labs/anything-llm/releases/latest/download/AnythingLLMDesktop.AppImage.sha256)
            printf '%%s\\n' %s ;;
        https://cdn.anythingllm.com/latest/AnythingLLMDesktop.AppImage)
            cp %s "$output" ;;
        *) return 99 ;;
    esac
}
""" % (shlex.quote(checksum), shlex.quote(shell_path(self.app)))

    def archive(self, members):
        archive = self.folder / "engine.tar.gz"
        with tarfile.open(archive, "w:gz") as target:
            for name, data in members.items():
                record = tarfile.TarInfo(name)
                record.size = len(data)
                record.mode = 0o755
                target.addfile(record, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        mock = "curl() { while [ \"$1\" != -o ]; do shift; done; shift; cp "
        mock += shlex.quote(shell_path(archive)) + ' "$1"; };\n'
        return digest, mock

    def test_published_checksum_accepts_exact_artifact_only(self):
        for name in ("AnythingLLMDesktop.AppImage", "AnythingLLMDesktop-Arm64.AppImage"):
            for manifest, expected in ((self.apphash.upper() + "  " + name, True),
                                       (self.apphash, True),
                                       (self.apphash + " *" + name, True),
                                       (self.apphash + " wrong.AppImage", False),
                                       (self.apphash + "\n" + self.apphash, False),
                                       ("<html>unavailable</html>", False)):
                with self.subTest(name=name, manifest=manifest):
                    result = self.shell("APPIMAGE_NAME=" + name + "\ncurl() { printf '%s\\n' "
                                        + shlex.quote(manifest) + "; }; fetch_appimage_sha256")
                    self.assertEqual(result.returncode == 0, expected, result.stderr)
                    if expected:
                        self.assertEqual(result.stdout.strip(), self.apphash)

    def test_default_download_uses_published_checksum_and_atomic_install(self):
        result = self.shell(self.curl_fixture() + "download_appimage")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.folder / "installed.AppImage").read_bytes(), self.app.read_bytes())
        self.assertFalse(list(self.folder.glob(".anythingllm.*")))

    def test_missing_or_wrong_checksum_preserves_existing_appimage(self):
        destination = self.folder / "installed.AppImage"
        destination.write_text("previous")
        for mock in ("curl() { return 22; };\n", self.curl_fixture("0" * 64)):
            with self.subTest(mock=mock):
                result = self.shell(mock + "download_appimage")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(destination.read_text(), "previous")
                self.assertFalse(list(self.folder.glob(".anythingllm.*")))

    def test_manual_digest_bypasses_metadata_but_still_verifies(self):
        result = self.shell("APPIMAGE_SHA256=" + self.apphash + "\n"
                            + "fetch_appimage_sha256() { return 99; };\n"
                            + self.curl_fixture() + "download_appimage")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_engine_digest_does_not_download(self):
        result = self.shell('curl() { printf UNEXPECTED; return 99; };\n'
                            'install_verified_engine lemond fixture https://vendor.test/archive "" '
                            '"$INSTALL_DIR/engine" lemond .lemond-version 1')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("UNEXPECTED", result.stdout)
        self.assertFalse((self.folder / "engine").exists())

    def test_verified_engine_installs_and_failed_publication_rolls_back(self):
        digest, mock = self.archive({"package/lemond": b"new engine"})
        for fail in (False, True):
            engine = self.folder / "engine"
            if engine.exists():
                shutil.rmtree(engine)
            engine.mkdir()
            (engine / "sentinel").write_text("previous")
            rename = ('mv() { case "$1" in */new) return 1 ;; esac; command mv "$@"; };\n'
                      if fail else "")
            result = self.shell(mock + rename + 'install_verified_engine lemond fixture '
                                'https://vendor.test/archive ' + digest
                                + ' "$INSTALL_DIR/engine" lemond .lemond-version 1')
            self.assertEqual(result.returncode == 0, not fail, result.stderr)
            if fail:
                self.assertEqual((engine / "sentinel").read_text(), "previous")
            else:
                self.assertEqual((engine / "lemond").read_text(), "new engine")
                self.assertEqual((engine / ".lemond-version").read_text(), "fixture")
            self.assertFalse(list(self.folder.glob(".engine-*")))

    def test_archive_traversal_and_missing_flm_wrapper_are_rejected(self):
        for members, extra in (({"../escaped": b"bad"}, ""), ({"flm-real": b"engine"}, "flm")):
            digest, mock = self.archive(members)
            result = self.shell(mock + 'install_verified_engine FastFlowLM fixture '
                                'https://vendor.test/archive ' + digest
                                + ' "$INSTALL_DIR/engine" flm-real .flm-version 0 ' + extra)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.folder / "engine").exists())
            self.assertFalse((self.folder / "escaped").exists())

    def test_cpu_only_update_works_and_existing_gpu_backend_is_preserved(self):
        digest, mock = self.archive({"llama-server": b"new CPU engine"})
        for gpu in (False, True):
            engine = self.folder / "llamacpp"
            if engine.exists():
                shutil.rmtree(engine)
            (engine / "cpu").mkdir(parents=True)
            (engine / "cpu/llama-server").write_text("previous CPU")
            if gpu:
                (engine / "cuda").mkdir()
                (engine / "cuda/llama-server").write_text("previous CUDA")
            result = self.shell(mock + "ANYTHINGLLM_LLAMACPP_SHA256=" + digest + "\n"
                                'LLAMACPP_ENGINE_DIR="$INSTALL_DIR/llamacpp"\n'
                                'LEMOND_VERSION=fixture\nLLAMACPP_VERSION=fixture\n'
                                'LLAMACPP_PLATFORM=linux-x64\nLLAMACPP_CUDA=\ninstall_llamacpp_engine')
            self.assertEqual(result.returncode == 0, not gpu, result.stderr)
            self.assertEqual((engine / "cpu/llama-server").read_text(),
                             "previous CPU" if gpu else "new CPU engine")
            if gpu:
                self.assertEqual((engine / "cuda/llama-server").read_text(), "previous CUDA")

    def test_model_detection_requires_actual_ollama_blobs(self):
        models = self.home / ".config/anythingllm-desktop/storage/models/ollama/blobs"
        models.mkdir(parents=True)
        self.assertNotEqual(self.shell("has_ollama_models").returncode, 0)
        (models / "sha256-fixture").write_text("model")
        self.assertEqual(self.shell("has_ollama_models").returncode, 0)

    def test_cuda_selection_respects_architecture_driver_and_glibc(self):
        commands = self.folder / "bin"
        commands.mkdir()
        nvidia_smi = commands / "nvidia-smi"
        for platform, driver, compute, glibc, expected in (
                ("linux-x64", "580.0", "8.6", True, "cuda-13.4"),
                ("linux-x64", "570.0", "8.6", True, "cuda-12.8"),
                ("linux-arm64", "570.0", "8.6", True, ""),
                ("linux-x64", "580.0", "7.0", True, ""),
                ("linux-x64", "580.0", "8.6", False, "")):
            nvidia_smi.write_text("#!/bin/sh\nprintf '%s\\n' " + shlex.quote(driver + ", " + compute) + "\n",
                                  encoding="utf-8")
            nvidia_smi.chmod(0o755)
            result = self.shell("LLAMACPP_PLATFORM=" + platform + "\n"
                                + "PATH=" + shlex.quote(shell_path(commands)) + ':"$PATH"\n'
                                + "glibc_at_least() { return " + ("0" if glibc else "1") + "; };\n"
                                + "select_llamacpp_cuda")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)

    def test_launcher_quotes_spaces_and_updates_only_managed_entries(self):
        result = self.shell('INSTALL_DIR="$HOME/Apps 100%"\ncheck_or_create_desktop_profile')
        self.assertEqual(result.returncode, 0, result.stderr)
        desktop = self.home / ".local/share/applications/anythingllmdesktop.desktop"
        self.assertIn('Exec="' + shell_path(self.home) + '/Apps 100%%/AnythingLLMDesktop.AppImage"', desktop.read_text())
        result = self.shell('INSTALL_DIR="$HOME/Moved Apps"\ncheck_or_create_desktop_profile')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("/Moved Apps/", desktop.read_text())
        desktop.write_text("[Desktop Entry]\nExec=my-custom-wrapper\n")
        result = self.shell("check_or_create_desktop_profile")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(desktop.read_text(), "[Desktop Entry]\nExec=my-custom-wrapper\n")

    def test_desktop_exec_reserved_characters_are_escaped(self):
        result = self.shell("desktop_exec_path " + shlex.quote('/tmp/a"$`\\b%/AppImage'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '"/tmp/a' + '\\\\"' + '\\\\$' + '\\\\`' + '\\\\\\\\' + 'b%%/AppImage"')

    def test_normal_install_auto_verifies_and_skip_engines_is_respected(self):
        mock = self.curl_fixture()
        mock += 'uname() { case "${1:-}" in -s) printf Linux ;; *) printf x86_64 ;; esac; };\n'
        mock += 'id() { printf 1000; }; install_local_engines() { printf UNEXPECTED; };\n'
        mock += 'ANYTHING_LLM_INSTALL_DIR="$HOME/Apps"\nmain --skip-engines'
        result = self.shell(mock, "n\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UNEXPECTED", result.stdout)
        self.assertEqual((self.home / "Apps/AnythingLLMDesktop.AppImage").read_bytes(), self.app.read_bytes())


if __name__ == "__main__":
    unittest.main()
