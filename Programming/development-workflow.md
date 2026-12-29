# 🧪 Efficient Development, Testing & Release Workflow

_Source review: December 7, 2026. This is a recommended workflow, not a claim of CI or production validation._

**Developer handbook:** [Software Engineering & Developer Productivity Handbook](Handbook/README.md) · [Applied reference](Handbook/project-templates.md).

[Programming Hub](README.md) · [Techniques](development-techniques.md) · [Environment](development-environment.md) · [AI Coding](ai-assisted-development.md)

## 🎯 Purpose

Give a practical path from issue to release for one developer or a small team.

<a id="issue-to-release"></a>
## 🆕 Issue To Release

```mermaid
flowchart TD
    A[Issue and acceptance criteria] --> B[Small branch or worktree]
    B --> C[Reproduce and add test]
    C --> D[Implement focused change]
    D --> E[Local checks and tests]
    E --> F[Pull request and CI]
    F --> G{Review and checks pass?}
    G -->|No| C
    G -->|Yes| H[Merge and staged release]
    H --> I[Monitor and record evidence]
    I --> J{Regression?}
    J -->|Yes| K[Rollback or forward fix]
    J -->|No| L[Close issue]
```

| Phase | Deliverable |
|---|---|
| Plan | Scope, non-goals, risk, acceptance criteria and reproduction. |
| Develop | Focused diff, tests, docs, migration and recovery steps. |
| Verify | Exact commands, sanitized logs, observed results and untested cases. |
| Review | Human inspection of trust boundaries, errors and dependency changes. |
| Release | Versioned artifacts, release notes, provenance and staged deployment. |
| Operate | Health checks, crash reports, actionable errors and recovery. |

<a id="git-productivity"></a>
## 💻 Git Productivity

From a trusted checkout with a reviewed base:

```bash
git status --short
git worktree add -b fix/report-parser ../report-parser HEAD
git worktree list
```

Worktrees share objects and many refs; they are not security sandboxes. Remove finished clean worktrees with Git's documented removal command. Use git bisect with known-good and known-bad revisions to locate reproducible regressions, then reset the bisect session. Keep commits small; revert shared history with corrective commits rather than rewriting it. Inspect staged changes and use git diff --check for whitespace issues.

<a id="testing-strategy"></a>
## 🧪 Testing Strategy

For specific test evidence, debugging steps, delivery gates and operational acceptance criteria, use the companion [Debugging, Testing & Secure Delivery](testing-and-delivery.md) reference. For scratch resource lifetimes and interruption behavior, see [Program Lifecycle & Self-Cleanup](program-lifecycle-and-cleanup.md).

| Type | Purpose |
|---|---|
| Unit | Test pure functions and edge cases. |
| Integration | Verify real interfaces, storage and permissions in disposable environments. |
| Contract | Check compatibility between producer and consumer. |
| Property-based / fuzz | Explore invariants and parser errors using varied inputs and bounded resources. |
| End-to-end | Exercise actual workflows on supported platforms. |
| Fault injection | Simulate disk full, interrupted install, network loss and bad configuration. |
| Regression | Create repeatable failing-before/passing-after tests for defects. |

Use documented project commands; see [Programming Hub](README.md) for existing tests. Use language-native formatters, type checkers and linters. Coverage percentage does not prove correctness.

<a id="security--reproducibility"></a>
## 🛡️ Security & Reproducibility

- Require appropriate reviews and passing required checks on the default branch.
- Use least-privilege CI tokens and reviewed actions pinned to full commit SHAs. Never expose secrets to untrusted PRs.
- Scan for leaked secrets, vulnerable dependencies and static code issues; triage results.
- Produce a software bill of materials (SBOM) and provenance where appropriate. Signatures do not guarantee an artifact is safe.
- Keep commit IDs, tool versions, test commands, results and gaps as evidence.
- Plan rollback or forward recovery; some firmware/database changes cannot be reversed.

<a id="solo-developer-organization"></a>
## 💼 Solo Developer Organization

Track verification evidence and separate lifecycle-specific cleanup from the release process; see the companion guides above.

Maintain one backlog, short architecture decision records (ADRs), issue templates and a definition of done. Keep a progress note with branch, decisions, verification commands and unresolved blockers. Measure cycle time, defects and user outcomes, not lines generated.

For installers, check OS/architecture, dependencies, permissions and free space; preserve config, log steps, support safe reruns and verify each component. For diagnostics use read-only defaults and sanitized reports. For firmware, test real hardware, power-loss behavior, fail-safe state and recovery before calling a release ready.

<a id="primary-sources"></a>
## 📚 References

- [Git worktree](https://git-scm.com/docs/git-worktree)
- [Git bisect](https://git-scm.com/docs/git-bisect.html)
- [pre-commit](https://pre-commit.com/)
- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)
- [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)

<a id="see-also"></a>
## 📎 See Also

- [CI/CD threat model](../ContainerSecurity/ci-cd-threat-model-and-github-actions.md)
- [SBOM & dependency analysis](../ContainerSecurity/sbom-and-dependency-analysis.md)
- [Signing & provenance](../ContainerSecurity/signing-and-provenance.md)
- [AI verification](../AI/verification-and-ai-audits.md)
- [Repository verification protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)
- [Script templates](templates/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
