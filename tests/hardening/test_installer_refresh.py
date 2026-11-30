"""Offline regressions for installer source gates, launchers and pin handling."""
import stat
import unittest

import test_installer_checks as toolkit
import test_osint_installer as osint


class ToolkitRefreshTests(toolkit.InstallerBase):
    def test_missing_pins_reach_summary_under_errexit(self):
        result = self.run_script('set -e; go_install "github.com/x/y/cmd/z"; '
                                 'git_clone_tool tool "https://example.invalid/t.git"; echo CONTINUED')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CONTINUED", result.stdout)
        self.assertEqual(self.calls_text(), "")

    def test_version_release_does_not_abort_when_commit_pin_is_absent(self):
        self.pins.write_text("dl:tool:version=v1.0.0\n")
        result = self.run_script('set -e; release_prereqs tool any; echo "VERSION=$REL_VER"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VERSION=v1.0.0", result.stdout)

    def test_ready_flag_rejects_dirty_tree_at_correct_commit(self):
        commit = toolkit.GitCloneTests.make_repo(self, "tool")
        self.pins.write_text(f"git:tool={commit}\n")
        clean = self.run_script('git_clone_tool tool "https://example.invalid/t.git"; echo "READY=$GIT_TOOL_READY"')
        self.assertIn("READY=1", clean.stdout)
        (self.install_dir / "tool" / "f").write_text("changed")
        dirty = self.run_script('GIT_TOOL_READY=1; git_clone_tool tool "https://example.invalid/t.git"; echo "READY=$GIT_TOOL_READY"')
        self.assertIn("READY=0", dirty.stdout)

    def test_ready_flag_rejects_existing_unpinned_tree_without_opt_in(self):
        toolkit.GitCloneTests.make_repo(self, "tool")
        result = self.run_script('git_clone_tool tool "https://example.invalid/t.git"; echo "READY=$GIT_TOOL_READY"')
        self.assertIn("READY=0", result.stdout)

    def test_recon_does_not_consume_rejected_source_trees(self):
        result = self.run_script('''
PKG_MGR=apt
pkg_install() { :; }; pip_install() { :; }; pipx_install() { :; }; go_install() { :; }
git_clone_tool() { GIT_TOOL_READY=0; }
command() { if [[ "$1" == -v ]]; then return 0; else builtin command "$@"; fi; }
make_python_launcher() { echo UNSAFE_LAUNCHER; }
install_recon
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UNSAFE_LAUNCHER", result.stdout)
        self.assertEqual(self.calls_text(), "")

    def test_malformed_gem_pin_cannot_use_unpinned_override(self):
        self.pins.write_text("gem:evil-winrm=\n")
        result = self.run_script('''
PKG_MGR=apt
pkg_install() { :; }; git_clone_tool() { GIT_TOOL_READY=0; }
command() { if [[ "$1" == -v ]]; then return 0; else builtin command "$@"; fi; }
gem() { echo UNSAFE_GEM; }
install_network
echo "F=${FAILED_TOOLS[*]}"
''', env={"PNWC_ALLOW_UNPINNED": "1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gem:evil-winrm (invalid pin)", result.stdout)
        self.assertNotIn("UNSAFE_GEM", result.stdout)

    def test_python_launcher_replaces_symlink_without_changing_source(self):
        entry = self.install_dir / "entry with spaces.py"
        entry.write_text("original source")
        entry.chmod(0o644)
        launcher = self.bin / "fixture"
        launcher.symlink_to(entry)
        result = self.run_script('make_python_launcher fixture "$ENTRY" "$BINDIR"; '
                                 '"$BINDIR/fixture" "argument with spaces"',
                                 env={"ENTRY": str(entry), "BINDIR": str(self.bin)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(entry.read_text(), "original source")
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o644)
        self.assertFalse(launcher.is_symlink())
        self.assertIn(f"python {entry} argument with spaces", self.calls_text())


class OsintRefreshTests(osint.OsintInstallerBase):
    def test_rejected_git_tree_never_prepares_an_environment(self):
        result = self.run_script('''
git_clone_tool() { GIT_TOOL_READY=0; }
ensure_venv() { echo UNSAFE_ENVIRONMENT; }
TOOLS_DIR="$HOME/tools"; OSINT_HOME="$HOME/osint"; BIN_DIR="$HOME/bin"
mkdir -p "$TOOLS_DIR/spiderfoot/.git"
touch "$TOOLS_DIR/spiderfoot/requirements.txt" "$TOOLS_DIR/spiderfoot/sf.py"
python_app_from_git spiderfoot https://example.invalid/s.git requirements.txt sf.py spiderfoot
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("UNSAFE_ENVIRONMENT", result.stdout)

    def test_malformed_cargo_pin_cannot_use_unpinned_override(self):
        self.pins.write_text("cargo:monolith=\n")
        self.shim("cargo", 'echo UNSAFE_CARGO\n')
        result = self.run_script('command() { if [[ "$1" == -v && "$2" == monolith ]]; then return 1; '
                                 'else builtin command "$@"; fi; }; '
                                 'install_monolith; echo "F=${FAILED_TOOLS[*]}"',
                                 env={"PNWC_ALLOW_UNPINNED": "1"})
        self.assertIn("cargo:monolith (invalid pin)", result.stdout)
        self.assertNotIn("UNSAFE_CARGO", result.stdout)


if __name__ == "__main__":
    unittest.main()
