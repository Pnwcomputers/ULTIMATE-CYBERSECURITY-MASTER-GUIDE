# 📝 Copyable Developer Productivity Templates

**⚡ Jump to:** [Release Checklist](#️-release-checklist)

**Advanced handbook:** [Reusable AI skills & instructions](reusable-ai-development-skills.md) · [Automated release engineering](release-engineering.md).

[Handbook](README.md) · [Playbooks](project-playbooks.md) · [AI operating model](ai-development-operating-model.md) · [Script templates](../templates/README.md)

## 🎯 Purpose

Provide templates for issues, decisions, agent instructions, handoffs and releases.

Copy into a project and replace placeholders. These are examples, not active GitHub configuration or executable skills.

<a id="issue--task-specification"></a>
## 💻 Issue / Task Specification

~~~markdown
## Outcome
What should change and why?
## Current behavior and reproduction
Environment, version, synthetic input, actual result.
## Scope / non-goals
Allowed files, interfaces to preserve, exclusions.
## Acceptance criteria
- [ ] Expected behavior
- [ ] Failure and edge cases
- [ ] Regression and platform tests
- [ ] Security, privacy and recovery constraints
## Verification
Commands, fixtures, expected results.
## Risks / rollback
Limitations, approvals, fallback.
~~~

<a id="architecture-decision-record"></a>
## 🏗️ Architecture Decision Record

~~~markdown
# ADR: [decision]
Status: proposed / accepted / superseded
Context: [problem and constraints]
Options: [alternatives with tradeoffs]
Decision: [choice and reason]
Consequences: [benefits, costs, risks]
Validation: [test or measurement]
Revisit when: [trigger]
~~~

<a id="agent-instruction--reusable-skill-specification"></a>
## 🤖 Agent Instruction / Reusable Skill Specification

~~~text
Name: focused-change-review
Goal: verify the issue's acceptance criteria.
Inputs: issue, allowed paths, branch, test commands.
Procedure:
1. Inspect actual branch state, relevant files and diff.
2. Check requirements and failure paths.
3. Run permitted checks in an isolated workspace.
4. Report observed evidence and remaining gaps.
Boundaries: no secrets, unrelated edits, privilege changes or deployment.
Escalate: destructive actions, missing approvals or inconsistent tests.
Output: findings by severity, file references, actual checks, next step.
~~~

Adapt to the current client's skill/instruction specification; this is not an installable skill.

<a id="task-handoff"></a>
## 📝 Task Handoff

~~~markdown
# Handoff
Goal / issue:
Repository and branch:
Current commit:
Completed:
Changed files:
Commands actually run and results:
Remaining failures / risks:
Next smallest task:
Required approval:
~~~

<a id="release-checklist"></a>
## ☑️ Release Checklist

- [ ] Criteria met and linked to evidence.
- [ ] Correct platform/toolchain and dependency versions recorded.
- [ ] Unit, integration and target tests completed.
- [ ] Security findings triaged; permissions and secrets reviewed.
- [ ] Existing configuration and migration tested.
- [ ] Install, rerun, failure reporting and recovery tested.
- [ ] Version, artifact digest, provenance when supported, changelog recorded.
- [ ] Release approved; recovery limits documented.
- [ ] Post-release smoke test and monitoring owner identified.

<a id="benchmark-record"></a>
## 🛠️ Benchmark Record

~~~text
Task / fixture:
Baseline commit:
Candidate commit or model/runtime:
Hardware / OS / toolchain:
Cold or warm run:
Input size / context / concurrency:
Elapsed time / peak memory:
Passed checks / total checks:
Review and rework time:
Errors or unexpected effects:
Conclusion and limitations:
~~~

[Development workflow](../development-workflow.md) · [Testing and delivery](../testing-and-delivery.md) · [AI acceptance criteria](../../AI/milestones-and-acceptance-criteria.md) · [AI reliability](../../AI/agent-reliability-and-recovery.md)

## 📎 See Also

- [Reusable AI Skills, Prompts & Project Instructions](reusable-ai-development-skills.md)
- [Automated Release Engineering & Software Distribution](release-engineering.md)
- [Applied Engineering Playbooks: Security, IT Automation, Firmware & Repositories](project-playbooks.md)
- [AI Development Operating Model](ai-development-operating-model.md)
- [Efficient Development, Testing & Release Workflow](../development-workflow.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
