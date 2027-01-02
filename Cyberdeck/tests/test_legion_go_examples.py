"""Offline checks for the Legion Go examples. Nothing is installed or started."""
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1] / "examples" / "legion-go-kali"
spec = importlib.util.spec_from_file_location("touch_menu", HERE / "touch_menu.py")
touch_menu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(touch_menu)


class LegionGoExamples(unittest.TestCase):
    def test_shell_syntax(self):
        scripts = sorted(HERE.glob("*.sh"))
        self.assertEqual(5, len(scripts))
        for script in scripts:
            self.assertEqual(0, subprocess.run(["bash", "-n", str(script)]).returncode, script.name)

    def test_failed_login_settings_leave_sddm_folder(self):
        """SDDM reads every file in its folder whatever the name, so renaming one there does not disable it."""
        text = (HERE / "setup-screen.sh").read_text(encoding="utf-8")
        self.assertIn('mv "$CONF" /var/lib/legion-go/', text)
        self.assertNotIn('mv "$CONF" "$CONF.', text)

    def test_setup_refuses_without_root(self):
        text = (HERE / "setup.sh").read_text(encoding="utf-8")
        self.assertLess(text.index('id -u'), text.index("systemctl"))

    def test_menu_loads_and_every_command_parses(self):
        for buttons in touch_menu.load(HERE / "menu.json").values():
            for button in buttons:
                self.assertEqual(0, subprocess.run(["bash", "-n", "-c", button["run"]]).returncode, button["label"])
                self.assertTrue(touch_menu.command(button))

    def test_bad_menus_are_refused(self):
        for bad in ({}, {"Page": [{"label": "x", "run": " ", "terminal": True}]}, {"Page": [{"label": "x", "run": "ls"}]},
                    {"Page": [{"label": "x", "run": "ls", "terminal": "no"}]}):
            with tempfile.TemporaryDirectory() as folder:
                path = pathlib.Path(folder) / "menu.json"
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    touch_menu.load(path)


if __name__ == "__main__":
    unittest.main()
