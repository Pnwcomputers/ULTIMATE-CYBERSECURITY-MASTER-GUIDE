"""Page layout checker: a valid page passes and each rule catches its own mistake."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_page_layout as layout  # noqa: E402

PAGE = """# 🧪 Example

<!-- section-navigation -->
[Master Index](../README.md)
<!-- /section-navigation -->

<div align="center">

**One-line tagline**

*Part of the [GUIDE](../README.md)*

![Type](https://img.shields.io/badge/Type-Reference-green)

</div>

---

_Last reviewed: 2026-12-27_

## 🎯 Purpose

Text.

## ⚙️ Function

Text.

## 🏆 Goal

Text.

## 📋 When To Use

- Now

## 📑 Table Of Contents

- [Topic & More](#-topic--more)
  - [A guide](./guide.md)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [See Also](#-see-also)

<a id="topic"></a>
## 📂 Topic & More

```text
## not a heading
```

## 🤝 Contributing

Text.

## 📚 Resources

Text.

## 📎 See Also

- [Guide](./guide.md)

---

<!-- section-footer -->
[Master Index](../README.md)
<!-- /section-footer -->
"""
GUIDE = """# 🧪 Guide

**⚡ Jump to:** [Commands](#️-commands) · [Troubleshooting](#-troubleshooting)

## 🎯 Purpose

Text.

## ⌨️ Commands

### First

Text.

## 🩹 Troubleshooting

Text.

## 📎 See Also

- [Other](./other.md)

---

<!-- guide-footer -->
[Master Index](../README.md)
<!-- /guide-footer -->
"""


class SectionPageTests(unittest.TestCase):
    def assertFlags(self, old, new, message):
        self.assertIn(old, PAGE)
        found = "\n".join(text for _, text in layout.check_section(PAGE.replace(old, new)))
        self.assertIn(message, found)

    def test_valid_page_passes(self):
        self.assertEqual(layout.check_section(PAGE), [])

    def test_each_rule(self):
        self.assertFlags("# 🧪 Example", "# Example", "title needs an emoji")
        self.assertFlags("**One-line tagline**\n", "", "needs a tagline")
        self.assertFlags("_Last reviewed", "**More:** [link](x.md)\n\n_Last reviewed", "only the review line")
        self.assertFlags("## 🏆 Goal\n\nText.\n\n", "", "must open with")
        self.assertFlags("## 📂 Topic", "## Topic", "needs an emoji")
        self.assertFlags("## 📎 See Also", "## Related Files", "should be '📎 See Also'")
        self.assertFlags("- [Resources](#-resources)\n", "", "contents list differs")
        self.assertFlags("## 📚 Resources", "---\n\n## 📚 Resources", "remove the rule")

    def test_closing_order(self):
        swapped = PAGE.replace("🤝 Contributing", "X").replace("📚 Resources", "🤝 Contributing").replace("X", "📚 Resources")
        self.assertIn("closing headings out of order", str(layout.check_section(swapped)))

    def test_fix_contents_keeps_indented_entries(self):
        stale = PAGE.replace("- [Contributing](#-contributing)\n- [Resources](#-resources)\n", "")
        self.assertEqual(layout.fix_contents(stale), PAGE)

    def test_fragment_keeps_variation_selector(self):
        self.assertEqual(layout.fragment("⚠️ Limitations & Notes"), "\ufe0f-limitations--notes")


class GuideTests(unittest.TestCase):
    def assertFlags(self, old, new, message, path="Area/guide.md"):
        self.assertIn(old, GUIDE)
        self.assertIn(message, "\n".join(text for _, text in layout.check(path, GUIDE.replace(old, new))))

    def test_valid_guide_passes(self):
        self.assertEqual(layout.check("Area/guide.md", GUIDE), [])

    def test_guide_rules(self):
        self.assertFlags("# 🧪 Guide", "# Guide", "title needs an emoji")
        self.assertFlags("# 🧪 Guide", "\n# 🧪 Guide", "must start with its '#' title")
        self.assertFlags("## ⌨️ Commands", "# ⌨️ Commands", "one '#' title")
        self.assertFlags("### First", "### First of All", "write 'Of' instead of 'of'")
        self.assertFlags("### First", "### First and Last", "write '&' instead of 'and'")
        self.assertFlags("### First", "#### First", "skips a heading level")
        self.assertFlags("## 🎯 Purpose\n\nText.\n\n", "", "first heading must be")
        self.assertFlags("## ⌨️ Commands", "## Commands", "needs an emoji")
        self.assertFlags("## 🩹 Troubleshooting", "---\n\n## 🩹 Troubleshooting", "remove the rule")
        self.assertFlags("**⚡ Jump to:** [Commands]", "**⚡ Jump to:** [Old]", "'Jump to' line")
        self.assertFlags("📎 See Also", "See also", "should be '📎 See Also'")
        self.assertFlags("---\n\n<!--", "## 🧭 Overview\n\n---\n\n<!--", "last heading must be")
        self.assertFlags("guide-footer", "x", "guide footer")
        self.assertFlags("Text.\n\n## 🩹", "Text.\n" * 300 + "\n## 🩹", "needs '📑 Table Of Contents'")

    def test_literal_text_in_a_heading_keeps_its_case(self):
        self.assertEqual(layout.check("Area/guide.md", GUIDE.replace("### First", "### Run `cp a to b`")), [])

    def test_field_pages_put_the_working_part_first(self):
        early = "## ⚙️ Function\n\nText.\n\n## ⌨️ Commands"
        self.assertEqual(layout.check("Area/guide.md", GUIDE.replace("## ⌨️ Commands", early)), [])
        self.assertFlags("## ⌨️ Commands", early, "go after the working part", "Checklists/guide.md")

    def test_fix_jump(self):
        line = GUIDE.split("\n")[2]
        self.assertEqual(layout.fix_jump(GUIDE.replace(line, "**⚡ Jump to:** old")), GUIDE)
        self.assertEqual(layout.fix_jump(GUIDE.replace(line + "\n\n", "")), GUIDE)
        plain = GUIDE.replace("⌨️ Commands", "⌨️ Topic").replace("🩹 Troubleshooting", "🩹 Other")
        self.assertNotIn("Jump to", layout.fix_jump(plain))

    def test_descriptions_in_a_contents_list_are_kept(self):
        page = GUIDE.replace("## ⌨️ Commands", "## 📑 Table Of Contents\n\n- [Commands](#️-commands): the daily ones\n"
                             "- [Troubleshooting](#-troubleshooting)\n- [See Also](#-see-also)\n\n## ⌨️ Commands")
        self.assertEqual(layout.check("Area/guide.md", page), [])
        self.assertEqual(layout.fix_contents(page), page)

    def test_repeated_headings_get_numbered_addresses(self):
        lines = ["## 🧪 A", "### B", "### B"]
        self.assertEqual(list(layout.addresses(lines).values()), ["-a", "b", "b-1"])

    def test_the_main_readme_keeps_its_own_layout(self):
        self.assertEqual(layout.check("README.md", "# Anything\n"), [])

    def test_forms_records_and_generated_pages_are_skipped(self):
        for path in ("Templates/report.md", "Repo-Reports/audits/old.md", "CHANGELOG.md", "Programming/script-index.md"):
            self.assertEqual(layout.check(path, "# Anything\n"), [])


if __name__ == "__main__":
    unittest.main()
