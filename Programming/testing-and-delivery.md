# 🧪 Debugging, Testing, Secure Delivery & Maintenance

**Advanced developer handbook:** [Automated release engineering](Handbook/release-engineering.md) · [Specification & test-driven AI](Handbook/spec-and-test-driven-ai.md).

**Developer handbook:** [Software Engineering & Developer Productivity Handbook](Handbook/README.md) · [Applied reference](Handbook/project-playbooks.md).

[Programming Hub](./README.md) · [Development Techniques](./development-techniques.md) · [Development Environment](./development-environment.md) · [AI Coding](./ai-assisted-development.md)

## 🎯 Purpose

Make changes measurable, reviewable and reversible for IT scripts, firmware, documentation and AI-generated patches. This reference expands the testing and delivery gates in the [issue-to-release workflow](./development-workflow.md).

<a id="tests-that-catch-different-defects"></a>
## 🧪 Tests That Catch Different Defects

| Method | Example | Limitation |
|---|---|---|
| Unit | Parse valid records and reject missing fields | Does not prove integration |
| Integration | Collector output matches consumer schema | Requires representative environment |
| Regression | Reproduce reported failure before fixing | Only protects covered behavior |
| Property-based | Encoding and decoding round-trip | Meaningful properties and generators required |
| Fuzz | Bounded malformed synthetic parser input | Coverage and sanitizers matter |
| Contract | Verify exit codes, schema and failure behavior | Maintain version compatibility |
| Performance | Compare same workload and baseline | Synthetic workload may differ from production |
| Differential | Compare equivalent implementations on the same input | Shared assumptions can hide defects |
| Metamorphic | Check that permuting input records preserves order-independent counts | Only valid where the specified relationship holds |
| Fault injection | Simulate publication failure and verify the previous report survives | Simulated failures do not cover every real-world failure |
| Hardware-in-loop | Verify peripheral behavior and recovery | Simulation cannot prove physical behavior |

Use [pytest](https://docs.pytest.org/en/stable/) fixtures and parametrization, [Hypothesis](https://hypothesis.readthedocs.io/en/latest/) for property-based testing, or language equivalents. Exclude customer records and credentials.

<a id="debugging-systematically"></a>
## 🩹 Debugging Systematically

Reproduce, record a redacted error, isolate a minimal input, test a hypothesis, fix the cause and add a regression test. Record OS, runtime, dependency versions, commit and expected versus actual results. Use a debugger for state and a profiler for performance.

Git bisect narrows a regression between known good and bad commits. In a clean disposable worktree start with `git bisect start`, mark the bad revision with `git bisect bad` and mark a known good revision using `git bisect good COMMIT` (replace COMMIT). Test each selected revision, mark it good/bad based on the result, or `git bisect skip` if untestable. Finish with `git bisect reset`. See [git bisect](https://git-scm.com/docs/git-bisect).

<a id="secure-delivery-pipeline"></a>
## 🛡️ Secure Delivery Pipeline

| Gate | Evidence |
|---|---|
| Format and lint | Tool output |
| Unit and integration tests | Command, exit code, platform and fixture scope |
| Static and dependency analysis | Reviewed findings and exceptions |
| Secret detection | Rotate leaked credentials even after removal |
| Reproducible dependency resolution | Committed lock or reviewed pinned inputs |
| Artifact provenance and SBOM | Build identity, artifact digest and dependency inventory |
| Human review | Reviewed diff and acceptance criteria |
| Release and rollback | Tested update path and recovery procedure |

CI runners executing untrusted code must not expose production secrets. Restrict token permissions, review workflow triggers, and pin third-party GitHub Actions to reviewed full commit SHAs. Verify upstream ownership and review updates. See [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use) and [SLSA](https://slsa.dev/spec/).

Local hooks can be bypassed; enforce essential gates in CI and branch protection. SBOMs and clean scanners do not prove security. Signatures are meaningful only when verification checks the intended trust policy.

<a id="operational-definition-of-done"></a>
## ✅ Operational Definition Of Done

- Scope, authorization and affected files are documented.
- Dependencies and setup steps are reproducible for the intended environment.
- Tests cover normal, empty, invalid and failure cases as applicable.
- Errors produce meaningful exit codes and redacted diagnostics.
- Privileged or destructive changes require explicit approval and recovery plans.
- Update and rollback instructions address data migration.
- Documentation, reciprocal links and review evidence are updated.
- Untested hardware, platforms and integrations are explicitly recorded.

The [offline lifecycle lab](./labs/README.md) demonstrates fault injection, deterministic output and repeat-run tests with Python's standard-library `unittest` and `unittest.mock`. See [unittest.mock](https://docs.python.org/3/library/unittest.mock.html).

<a id="repository-specific-checks"></a>
## 💻 Repository-Specific Checks

From the master guide root:

```bash
python3 -m unittest discover -s Programming/programs -p 'test_*.py' -v
python tools/audit_documentation_reachability.py --require-discovery
```

These commands are documented in the [Programming Hub](./README.md) and [Style Guide](../STYLE_GUIDE.md). Inspect CI for internal links, Markdown lint and code quality. Do not report unexecuted tests as passing.

<a id="primary-references"></a>
## 📚 References

- [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)
- [Git bisect](https://git-scm.com/docs/git-bisect)
- [pytest](https://docs.pytest.org/en/stable/)
- [Hypothesis](https://hypothesis.readthedocs.io/en/latest/)
- [pre-commit](https://pre-commit.com/)
- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)
- [SLSA specification](https://slsa.dev/spec/)

**Verification status (2026-12-07):** Primary references and existing repository commands checked; runtime and CI verification are separate.

<a id="related-guides"></a>
## 📎 See Also

- [Program Lifecycle & Self-Cleanup](./program-lifecycle-and-cleanup.md)
- [GitHub Security Playbooks & DevSecOps Resources](../PlayBooks/GitHubPlaybooks.md)

- [Container security](../ContainerSecurity/README.md)
- [Supply-chain assessment](../ContainerSecurity/software-supply-chain-assessment.md)
- [Web application security](../WebAppSecurity/README.md)
- [Rust](Rust/README.md)
- [Algorithms](../Algorithms/README.md)
- [Cyberdeck reference](../Cyberdeck/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
