# 🧪 Specification-Driven & Test-Driven AI Development

_Last source review: 2026-12-08._

[Handbook](README.md) · [AI operating model](ai-development-operating-model.md) · [Multi-agent workflows](multi-agent-development.md) · [Templates](project-templates.md)

## 🎯 Purpose

Drive AI-written code with specifications and failing tests, so that results can be checked.

Specification-driven development (SDD) records what software must do and carries requirements into design, tasks and acceptance. Test-driven development (TDD) uses a failing test, minimal implementation and refactoring. They complement each other; neither guarantees correctness, and AI-generated tests require independent review.

<a id="workflow"></a>
## 🔄 Workflow

1. Write current behavior, desired behavior, non-goals, assumptions, interfaces, security and performance constraints.
2. Assign stable requirement IDs and a test/evidence mapping.
3. Ask the agent to inspect the code and propose a scoped plan without editing.
4. Add a regression test and show that it fails for the intended reason (red).
5. Implement the smallest change; rerun the test (green).
6. Refactor while preserving passing tests, then run broader regression and security checks.
7. Independently review the diff, validate acceptance, record skipped checks and release only after approval.

GitHub Spec Kit is one optional open-source harness for structured SDD; follow its current documentation for existing projects and commands. A plain Markdown spec and ordinary test runner also work. Do not install or overwrite project scaffolding without reviewing changes.

<a id="worked-lab-deterministic-deployment-plan"></a>
## 🧪 Worked Lab: Deterministic Deployment Plan

Requirement R1: return missing package names in sorted order. R2: duplicates do not produce repeated actions. R3: empty or already-satisfied desired state returns an empty list. R4: inputs are not mutated; no package installation occurs. Non-goal: resolving package versions or making system changes.

Save as test_plan.py in a new disposable directory:

~~~python
import unittest
from plan import missing_packages

class PlanTests(unittest.TestCase):
    def test_sorted(self):
        self.assertEqual(missing_packages(["git"], ["z", "git", "a"]), ["a", "z"])

    def test_duplicates(self):
        self.assertEqual(missing_packages([], ["git", "git"]), ["git"])

    def test_satisfied(self):
        self.assertEqual(missing_packages(["git"], ["git"]), [])
        self.assertEqual(missing_packages([], []), [])

    def test_no_mutation(self):
        installed, desired = ["git"], ["z", "git"]
        missing_packages(installed, desired)
        self.assertEqual(installed, ["git"])
        self.assertEqual(desired, ["z", "git"])

if __name__ == "__main__":
    unittest.main()
~~~

First create plan.py with a deliberately incomplete implementation:

~~~python
def missing_packages(installed, desired):
    return []
~~~

Run python3 -m unittest -v test_plan; the sorted and duplicate cases should fail. Replace plan.py with:

~~~python
def missing_packages(installed, desired):
    return sorted(set(desired) - set(installed))
~~~

Rerun the same test command; all four test methods should pass. This contract assumes iterable collections of strings and does not validate package names; a real installer must validate data at the input boundary. A separate adapter owns privileged operations. The example is not an installer.

| Requirement | Test |
|---|---|
| R1 | test_sorted |
| R2 | test_duplicates |
| R3 | test_satisfied |
| R4 | test_no_mutation plus inspection of the pure function |

<a id="guard-against-ai-test-gaming"></a>
## 🧪 Guard Against AI Test Gaming

Freeze acceptance criteria and independently written tests before implementation; review test changes as carefully as production code. Keep holdout fixtures separate from the implementation agent where practical. Reject deleted assertions, disabled checks, overbroad exception swallowing or hardcoded outputs for known examples. Test negative cases, malformed inputs, permission denial and partial failures. Test coverage is a signal, not a correctness guarantee.

If an acceptance criterion changes, document who approved it and why, update the spec and tests, then rerun affected gates. Never call a test passing if it was only suggested or skipped.

<a id="apply-to-firmware-and-business-automation"></a>
## 🤖 Apply To Firmware & Business Automation

Firmware: specify locked/read-only/read-write transitions and invalid transitions; host logic tests plus real board tests. Business API: specify duplicate event, timeout-after-acceptance, timezone and draft-only behavior; use synthetic fixtures and mocks, then approved integration tests. For each, distinguish logical success from hardware/provider success.

[Spec Kit documentation](https://github.github.com/spec-kit/) · [SDD quickstart](https://github.github.com/spec-kit/quickstart) · [Python unittest](https://docs.python.org/3/library/unittest.html) · [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)

[Testing and delivery](../testing-and-delivery.md) · [AI acceptance criteria](../../AI/milestones-and-acceptance-criteria.md) · [AI evaluations](../../AI/ai-evaluation-and-regression-testing.md) · [Project playbooks](project-playbooks.md)

**Lab verification (2026-12-08):** Python 3.13.5: the stub implementation failed exactly two of four test methods (sorting and duplicates); the corrected implementation passed all four.

<a id="see-also"></a>
## 📎 See Also

- [Agent Loops, Graphs & Self-Improving Systems](../../AI/agent-loops-and-graphs.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
