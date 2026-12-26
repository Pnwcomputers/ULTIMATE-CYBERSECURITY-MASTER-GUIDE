import json
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import guide_metadata as meta  # noqa: E402
import update_attack_reference as attack  # noqa: E402

VOCABULARY = {"roles": {"blue": {}}, "levels": {"beginner": {}}, "evidence": {"source": {}, "lab": {}},
              "section_roles": {"A/": ["blue"], "A/sub/": []}}
TECHNIQUES = {"version": "1.0", "techniques": {
    "T1001": {"name": "One", "status": "active"},
    "T1002": {"name": "Old", "status": "revoked", "replaced_by": "T1001"}}}


class ParseTests(unittest.TestCase):
    def test_reads_plain_list_and_quoted_values(self):
        pages, errors = meta.parse('# note\nA/IDS&IPS/x.md:\n  level: beginner\n  roles: [a, b]\n  evidence_quote: "it\'s: \\"ok\\" # here"\n')
        self.assertEqual(errors, [])
        self.assertEqual(pages, {"A/IDS&IPS/x.md": {"level": "beginner", "roles": ["a", "b"],
                                                  "evidence_quote": 'it\'s: "ok" # here'}})

    def test_rejects_mistakes(self):
        cases = {
            "a.md:\n  colour: red\n": "unknown field",
            "a.md:\n  level: x\n  level: y\n": "repeated",
            "a.md:\n  level: x\na.md:\n  level: x\n": "listed twice",
            "b.md:\n  level: x\na.md:\n  level: x\n": "alphabetical",
            "  level: x\n": "expected",
            "a.md:\n  roles: blue\n": "should be a list",
            "a.md:\n  roles: [blue\n": "one-line list",
            "a.md:\n  evidence_quote: one: two\n": "double quotes",
            'a.md:\n  evidence_quote: "open\n': "broken quoted",
        }
        for text, message in cases.items():
            with self.subTest(text=text):
                self.assertIn(message, " ".join(meta.parse(text)[1]))


class LintTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.write("A/sub/x.md", "# X\n")

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def lint(self, **pages):
        return " ".join(meta.lint(self.root, {"A/a.md": pages}, VOCABULARY, TECHNIQUES))

    def test_supported_entry_passes(self):
        self.write("A/a.md", "# A\nNot executed. See T1001.\n")
        self.assertEqual(self.lint(level="beginner", evidence="source", evidence_quote="Not executed", attack=["T1001"], time="2-4 h"), "")

    def test_claims_need_support_on_the_page(self):
        self.write("A/a.md", "# A\nRan it. T1002 AML.T1001\n")
        self.assertIn("no longer on the page", self.lint(evidence="source", evidence_quote="Tested"))
        self.assertIn("go together", self.lint(evidence="source"))
        self.assertIn("needs a Verification Record", self.lint(evidence="lab", evidence_quote="Ran it"))
        self.assertIn("not cited", self.lint(attack=["T1001"]))
        self.assertIn("now T1001", self.lint(attack=["T1002"]))
        self.assertIn("unknown level", self.lint(level="expert"))
        self.assertIn("time should look like", self.lint(time="a while"))

    def test_variants_must_link_both_ways(self):
        self.write("A/a.md", "# A\n[b](./b.md)\n")
        self.write("A/b.md", "# B\n")
        self.assertIn("should link back", self.lint(variants=["A/b.md"]))
        self.write("A/b.md", "# B\n[a](a.md#top)\n")
        self.assertEqual(self.lint(variants=["A/b.md"]), "")

    def test_longest_folder_sets_roles(self):
        self.assertEqual(meta.section_roles("A/a.md", VOCABULARY), ["blue"])
        self.assertEqual(meta.section_roles("A/sub/x.md", VOCABULARY), [])


class AttackReferenceTests(unittest.TestCase):
    def test_revoked_technique_names_its_replacement(self):
        def pattern(key, ident, **extra):
            return {"type": "attack-pattern", "id": key, "name": ident, **extra,
                    "external_references": [{"source_name": "mitre-attack", "external_id": ident}]}
        bundle = {"objects": [pattern("p1", "T1001"), pattern("p2", "T1002", revoked=True),
                              {"type": "relationship", "id": "r", "relationship_type": "revoked-by",
                               "source_ref": "p2", "target_ref": "p1"}]}
        self.assertEqual(attack.collect([bundle])["T1002"],
                         {"name": "T1002", "status": "revoked", "replaced_by": "T1001"})


class RepositoryDataTests(unittest.TestCase):
    def test_export_is_json_and_covers_labelled_guides(self):
        root = TOOLS.parent
        exported = {p["path"]: p for p in json.loads((root / meta.EXPORT).read_text(encoding="utf-8"))["pages"]}
        pages, errors = meta.parse((root / meta.DATA).read_text(encoding="utf-8"))
        self.assertEqual(errors, [])
        self.assertLessEqual(set(pages), set(exported))


if __name__ == "__main__":
    unittest.main()
