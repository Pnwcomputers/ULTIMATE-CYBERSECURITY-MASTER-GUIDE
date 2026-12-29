"""Central evidence-link regressions; no lab engine or service is executed."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import validate_lab_matrix as checker

ROOT = Path(__file__).resolve().parents[2]


class CurrentMatrixTests(unittest.TestCase):
    def test_current_committed_matrix_is_consistent(self):
        report = checker.validate(ROOT)
        self.assertGreater(report['procedures'], 0)
        self.assertGreater(report['tiers']['ci-lab'], 0)
        self.assertGreater(report['tiers']['blocked-hardware'], 0)
        self.assertGreater(report['tiers']['blocked-provider'], 0)
        for field in ('runtime_executed', 'hardware_verified', 'provider_verified', 'issue_190_ready_to_close'):
            self.assertIs(False, report[field])

    def committed_ci_records(self):
        matrix = ROOT / checker.MATRIX
        for row in checker.procedure_rows(checker.read_text(matrix)):
            if checker.STATUSES[row[3]] != 'ci-lab':
                continue
            evidence_link = next(h for h in checker.LINK.findall(row[1])
                                 if '/evidence/' in h and h.endswith('.json'))
            path = checker.local_file(ROOT.resolve(), matrix.parent, evidence_link)
            manifest = checker.read_json(path.parent.parent / 'manifest.json')
            yield row[3], manifest, checker.read_json(path)

    def test_every_committed_ci_status_rejects_other_lab_scope_labels(self):
        statuses = [label for label, tier in checker.STATUSES.items() if tier == 'ci-lab']
        for current, manifest, record in self.committed_ci_records():
            checker.check_ci_scope(manifest, record, current)
            for different in statuses:
                if different != current:
                    with self.subTest(lab=manifest['lab'], unsupported_status=different):
                        with self.assertRaises(ValueError):
                            checker.check_ci_scope(manifest, record, different)

    def test_status_needs_its_recorded_engine_cluster_or_isolation_context(self):
        for status, manifest, record in self.committed_ci_records():
            changed = deepcopy(record)
            if 'engines' in manifest:
                changed['engines_selected'] = changed['engines_selected'][:-1]
            elif status.startswith('Cluster-verified'):
                changed['cluster']['nodes'] *= 2
            else:
                changed['runner']['isolation'] = 'not-isolated'
            with self.subTest(lab=manifest['lab']):
                with self.assertRaises(ValueError):
                    checker.check_ci_scope(manifest, changed, status)

    def test_recorded_scope_cannot_drift_from_manifest_limits(self):
        for status, manifest, record in self.committed_ci_records():
            if 'scope_statement' in manifest:
                changed = deepcopy(record)
                changed['scope_statement'] = 'Production and live provider outcomes verified.'
                with self.subTest(lab=manifest['lab']):
                    with self.assertRaises(ValueError):
                        checker.check_ci_scope(manifest, changed, status)


class MatrixMutationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.matrix = self.root / checker.MATRIX
        self.matrix.parent.mkdir()
        self.lab = self.root / 'labs' / 'demo'
        (self.lab / 'evidence').mkdir(parents=True)
        (self.lab / 'README.md').write_text('# Synthetic Lab\n', encoding='utf-8')
        (self.lab.parent / 'hardware.md').write_text('# Hardware Procedure\n', encoding='utf-8')
        # The checker must never import or run this deliberately inert sentinel.
        (self.lab / 'run_lab.py').write_text('raise AssertionError("Do not execute lab runners")\n', encoding='utf-8')
        self.manifest_path = self.lab / 'manifest.json'
        self.evidence_path = self.lab / 'evidence' / 'ci-run-123.json'
        scope = 'Synthetic illustrative fixture only; no production coverage.'
        self.manifest = {'schema_version': 1, 'lab': 'synthetic-lab', 'scope_statement': scope,
                         'tool_versions': {'fixture-tool': '1.0'},
                         'cases': [{'id': 'positive'}, {'id': 'negative'}], 'sha256': {'fixture.txt': 'a' * 64}}
        self.evidence = {
            'schema_version': 1, 'lab': 'synthetic-lab', 'evidence_origin': 'ci-observed',
            'git_commit': '1' * 40, 'generated_at': '2026-11-29T00:00:00+00:00',
            'ci_run_url': 'https://github.com/' + checker.REPOSITORY + '/actions/runs/123',
            'scope_statement': scope, 'tools': {'installed': {'fixture-tool': '1.0'}},
            'runner': {'isolation': 'unshare -rn'},
            'inputs': [{'path': 'fixture.txt', 'sha256': 'a' * 64, 'expected_sha256': 'a' * 64, 'match': True}],
            'results': [{'id': 'positive', 'status': 'pass', 'observed': {'returncode': 0}},
                        {'id': 'negative', 'status': 'pass', 'observed': {'returncode': 1}}],
            'summary': {'overall': 'pass', 'complete': True, 'input_hashes_match': True,
                        'total': 2, 'pass': 2, 'fail': 0, 'error': 0, 'not-run': 0},
        }
        self.write_json()
        self.text = (
            '# Lab Matrix\n\n## 🔄 Initial Procedure Inventory\n\n'
            '| Canonical Procedure | Evidence Available | Unverified Condition / Acceptance Experiment | Current Status |\n'
            '|---|---|---|---|\n'
            '| [Demo](../labs/demo/README.md) | [CI run](https://github.com/' + checker.REPOSITORY +
            '/actions/runs/123) at `1111111`: 2 of 2 cases passed '
            '([record](../labs/demo/evidence/ci-run-123.json)) | Actual provider outcomes remain untested | '
            'Tool-verified in CI (synthetic fixtures only) |\n'
            '| [Hardware](../labs/hardware.md) | Documentation only | Exact model and firmware require owned hardware | Hardware blocked |\n'
            '\n## Repeatable Test Sequence\n\nNo runtime is authorized by this fixture.\n'
        )
        self.write_matrix()

    def tearDown(self):
        self.temp.cleanup()

    def write_json(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding='utf-8')
        self.evidence_path.write_text(json.dumps(self.evidence), encoding='utf-8')

    def write_matrix(self):
        self.matrix.write_text(self.text, encoding='utf-8')

    def reject(self):
        with self.assertRaises(ValueError):
            checker.validate(self.root)

    def test_supported_control_counts_negative_case_as_pass_without_execution(self):
        report = checker.validate(self.root)
        self.assertEqual(2, report['recorded_ci_cases'])
        self.assertEqual({'blocked-hardware': 1, 'ci-lab': 1}, report['tiers'])
        self.assertFalse(report['runtime_executed'])

    def test_not_run_and_blocked_records_do_not_require_runtime_evidence(self):
        self.text = self.text.replace('Hardware blocked', 'Not run')
        self.write_matrix()
        report = checker.validate(self.root)
        self.assertEqual(1, report['tiers']['not-run'])
        self.assertFalse(report['issue_190_ready_to_close'])

    def test_hardware_status_cannot_be_promoted_without_scoped_evidence(self):
        self.text = self.text.replace('Hardware blocked', 'Tool-verified in CI (synthetic fixtures only)')
        self.write_matrix()
        self.reject()

    def test_production_or_unscoped_status_is_rejected(self):
        self.text = self.text.replace('Hardware blocked', 'Verified: production')
        self.write_matrix()
        self.reject()

    def test_tool_fixture_cannot_claim_cluster_or_engine_verification(self):
        original = self.text
        for status in ('Cluster-verified in CI (disposable single-node kind cluster, synthetic workloads only)',
                       'Engine-verified in CI (synthetic canaries only); ingestion and delivery lab blocked'):
            with self.subTest(status=status):
                self.text = original.replace('Tool-verified in CI (synthetic fixtures only)', status)
                self.write_matrix()
                self.reject()

    def test_unsupported_ci_scope_schema_is_rejected(self):
        del self.manifest['tool_versions']
        self.write_json()
        self.reject()

    def test_missing_or_repeated_canonical_guide_is_rejected(self):
        (self.lab.parent / 'hardware.md').unlink()
        self.reject()
        (self.lab.parent / 'hardware.md').write_text('# Restored Synthetic Guide\n', encoding='utf-8')
        self.text = self.text.replace('../labs/hardware.md', '../labs/demo/README.md')
        self.write_matrix()
        self.reject()

    def test_link_cannot_escape_checkout(self):
        self.text = self.text.replace('../labs/hardware.md', '../../../outside.md')
        self.write_matrix()
        self.reject()

    def test_matrix_run_commit_count_and_experiment_drift_is_rejected(self):
        original = self.text
        for before, after in (('/actions/runs/123)', '/actions/runs/456)'), ('`1111111`', '`2222222`'),
                              ('2 of 2 cases passed', '3 of 3 cases passed'),
                              ('Actual provider outcomes remain untested', 'None')):
            with self.subTest(change=before):
                self.text = original.replace(before, after)
                self.write_matrix()
                self.reject()

    def test_wrong_evidence_path_or_missing_record_is_rejected(self):
        self.evidence_path.unlink()
        self.reject()
        self.write_json()
        self.text = self.text.replace('../labs/demo/README.md', '../labs/hardware.md', 1)
        self.write_matrix()
        self.reject()

    def test_evidence_must_use_supported_schema_and_identity(self):
        for field, value in (('schema_version', 2), ('schema_version', True), ('lab', 'wrong-lab'),
                             ('evidence_origin', 'local-observed'), ('generated_at', None),
                             ('generated_at', '2026-11-29T00:00:00'), ('scope_statement', '')):
            with self.subTest(field=field, value=value):
                old = self.evidence[field]
                self.evidence[field] = value
                self.write_json()
                self.reject()
                self.evidence[field] = old

    def test_manifest_fixture_schema_is_supported_without_assuming_case_count(self):
        self.manifest['fixtures'] = self.manifest.pop('cases')
        self.write_json()
        self.assertEqual(2, checker.validate(self.root)['recorded_ci_cases'])
        self.manifest['schema_version'] = 2
        self.write_json()
        self.reject()

    def test_missing_duplicate_and_unpassed_cases_are_rejected(self):
        original = self.evidence['results']
        for results in (original[:1], [original[0], original[0]],
                        [original[0], dict(original[1], status='not-run')]):
            with self.subTest(results=results):
                self.evidence['results'] = results
                self.write_json()
                self.reject()

    def test_partial_or_inconsistent_summary_is_rejected(self):
        for field, value in (('complete', False), ('overall', 'fail'), ('input_hashes_match', False),
                             ('pass', 1), ('total', True), ('not-run', 1)):
            with self.subTest(field=field):
                old = self.evidence['summary'][field]
                self.evidence['summary'][field] = value
                self.write_json()
                self.reject()
                self.evidence['summary'][field] = old

    def test_manifest_and_evidence_hash_table_drift_is_rejected(self):
        self.manifest['sha256']['fixture.txt'] = 'b' * 64
        self.write_json()
        self.reject()

    def test_duplicate_json_keys_are_rejected(self):
        self.evidence_path.write_text('{"schema_version":1,"schema_version":2}', encoding='utf-8')
        self.reject()

    def test_cli_reports_static_scope_and_returns_failure_on_drift(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(0, checker.main(['--root', str(self.root), '--format', 'json']))
        self.assertFalse(json.loads(output.getvalue())['provider_verified'])
        self.text = self.text.replace('2 of 2 cases passed', '9 of 9 cases passed')
        self.write_matrix()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(1, checker.main(['--root', str(self.root)]))


if __name__ == '__main__':
    unittest.main()
