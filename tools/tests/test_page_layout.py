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
GUIDE = """# Guide

## 📎 See Also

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
    def test_guide_rules(self):
        self.assertEqual(layout.check("Area/guide.md", GUIDE), [])
        self.assertIn("should be '📎 See Also'", str(layout.check("Area/guide.md", GUIDE.replace("📎 See Also", "See also"))))
        self.assertIn("guide footer", str(layout.check("Area/guide.md", GUIDE.replace("guide-footer", "x"))))

    def test_forms_records_and_generated_pages_are_skipped(self):
        for path in ("Templates/report.md", "Repo-Reports/audits/old.md", "CHANGELOG.md", "Programming/script-index.md"):
            self.assertEqual(layout.check(path, "# Anything\n"), [])


if __name__ == "__main__":
    unittest.main()
