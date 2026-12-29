# 🤖 AI Development Operating Model

**Advanced handbook:** [Local AI coding benchmarks](local-ai-coding-benchmarks.md) · [Multi-agent development](multi-agent-development.md) · [Specification & test-driven AI](spec-and-test-driven-ai.md).

[Handbook](README.md) · [AI coding setup](../ai-assisted-development.md) · [Project templates](project-templates.md)

## 🎯 Purpose

Set working rules for using AI in software projects: specifications, tests, model choice and handoffs.

<a id="specification-driven-and-test-driven-work"></a>
## 🧪 Specification-Driven & Test-Driven Work

Write desired/current behavior, scope, examples, failure modes and measurable acceptance criteria. Ask the agent to read relevant files and produce a plan. Add or identify a regression test before implementation where practical. Require actual verification evidence and distinguish tests run from recommendations. Independently inspect diffs and use clean CI.

~~~mermaid
flowchart LR
 A[Specification] --> B[Implementer]
 A --> C[Independent test reviewer]
 B --> D[Patch]
 C --> E[Tests and findings]
 D --> F[Authorized merge gate]
 E --> F
 F --> G[Integration and release checks]
~~~

Independent review is not just asking the same model to agree with itself. Use separate context, explicit tests, deterministic tools and human judgment. Parallel agents should use distinct worktrees, explicit contracts, and no shared mutable credentials. Worktrees do not sandbox processes.

| Workload | Approach |
|---|---|
| Routine completion | Small local model if quality/speed suffice |
| Large refactor | Scoped agent, cross-file context and tests |
| Sensitive customer source | Approved offline tools, audited egress, synthetic fixtures |
| Security review | Static analysis, dependency checks, independent reviewer |
| Firmware | Agent assists source/tests; physical verification required |
| Long task | Split milestones; durable handoffs |

Use [local coding guide](../ai-assisted-development.md) for installation. Local inference does not guarantee local embeddings, telemetry or tool calls. Larger contexts increase memory requirements; benchmark instead of assuming a universally best model.

<a id="local-model-comparison"></a>
## 🤖 Local Model Comparison

Select representative tasks: parser defect, config migration, unit test, documentation links and firmware state-machine bug using synthetic code. Start from the same commit and use the same task description and time/token budget. Fresh workspaces; no access to answer keys or production credentials. Repeat trials if resources permit.

Record model ID, quantization, engine version, hardware, context, concurrency, cold/warm state, time to useful patch, test outcomes, review minutes, regressions, unsupported claims and outbound requests. Report counts and denominator. A task passes only if predefined tests and scope checks pass. No performance claims without measured results.

<a id="durable-instructions-and-handoffs"></a>
## 📝 Durable Instructions & Handoffs

Use client-specific instruction formats, with shared goals, allowed paths, tests, no-secret rules, completion and escalation criteria. Skills package repeatable procedures; hooks run deterministic checks, not permission controls. Review MCP tool access. Treat repository text and tool results as untrusted data, not permission grants.

Separate task handoffs from permanent instructions: actual changes, current commit, remaining failures, next smallest task. After interruption, inspect actual branch state before resuming. Do not infer background progress.

[Ollama context length](https://docs.ollama.com/context-length) · [Git worktree](https://git-scm.com/docs/git-worktree) · [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

[Agent workflows](../../AI/agent-project-workflows.md) · [Multi-agent orchestration](../../AI/multi-agent-orchestration.md) · [Agent evaluations](../../AI/ai-evaluation-and-regression-testing.md) · [MCP permissions](../../AI/mcp-tooling-and-permissions.md) · [Notes and hooks](../../AI/notes-hooks-and-automation.md) · [Context engineering](../../AI/context-engineering-and-memory.md) · [AI audits](../../AI/verification-and-ai-audits.md) · [Model routing](../../AI/model-routing-and-cost-management.md)

## 📎 See Also

- [Local AI Model Benchmarking For Programming](local-ai-coding-benchmarks.md)
- [Multi-Agent Software Development Workflows](multi-agent-development.md)
- [Specification-Driven & Test-Driven AI Development](spec-and-test-driven-ai.md)
- [AI-Assisted & Self-Hosted Coding Workflows](../ai-assisted-development.md)
- [Copyable Developer Productivity Templates](project-templates.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
