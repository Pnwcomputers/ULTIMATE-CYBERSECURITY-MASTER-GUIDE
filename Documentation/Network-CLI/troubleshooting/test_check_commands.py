"""Tests for check_commands.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_commands as c  # noqa: E402

PLATFORM = """# Example Platform

| Command | Purpose |
|---|---|
| `show version` | Version |
| `show log \\| last 5` | Recent log |

```text
test policy-match from a to b
```
"""

PLAYBOOK = """# Example Playbook

## Commands by Platform

| Platform | State | More |
|---|---|---|
| [Example](../example.md) | {state} | {more} |
| [Linux](../linux-networking.md) | `anything goes here` | `host tools are exempt` |
| Plain text platform | `not checked without a link` | Text |

## In a Capture

| Filter | Tells You |
|---|---|
| `not a command` | Outside the checked section |
"""


class CheckCommands(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.playbooks = self.root / "troubleshooting"
        self.playbooks.mkdir()
        (self.root / "example.md").write_text(PLATFORM, encoding="utf-8")
        (self.root / "linux-networking.md").write_text("# Linux\n", encoding="utf-8")
        (self.playbooks / "README.md").write_text("# Index\n\n## Commands by Platform\n\n"
                                                  "| [X](../example.md) | `ignored in index` |\n",
                                                  encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self, state: str, more: str = "Text") -> list[str]:
        (self.playbooks / "sample.md").write_text(
            PLAYBOOK.format(state=state, more=more), encoding="utf-8")
        count, problems = c.check_all(self.playbooks)
        self.assertEqual(count, 1)
        return problems

    def test_backed_command_passes(self) -> None:
        self.assertEqual(self.run_check("`show version`"), [])

    def test_unbacked_command_is_reported_with_location(self) -> None:
        problems = self.run_check("`show version`, `show everything`")
        self.assertEqual(len(problems), 1)
        self.assertIn("sample.md:7", problems[0])
        self.assertIn("`show everything` is not on example.md", problems[0])

    def test_prefix_of_a_documented_command_is_not_enough(self) -> None:
        self.assertEqual(len(self.run_check("`show`")), 1)

    def test_escaped_pipe_matches(self) -> None:
        self.assertEqual(self.run_check("`show log \\| last 5`"), [])

    def test_fenced_block_lines_count_as_sources(self) -> None:
        self.assertEqual(self.run_check("Text", "`test policy-match from a to b`"), [])

    def test_missing_linked_page_is_reported(self) -> None:
        (self.root / "example.md").unlink()
        problems = self.run_check("`show version`")
        self.assertTrue(any("does not exist" in item for item in problems))

    def test_shipped_playbooks_are_fully_backed(self) -> None:
        count, problems = c.check_all(HERE)
        self.assertEqual(count, 10)
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
