# 🤖 Multi-Agent Software Development Workflows

_Last source review: 2026-12-08._

[Handbook](README.md) · [AI operating model](ai-development-operating-model.md) · [Spec and test-driven AI](spec-and-test-driven-ai.md) · [Reusable skills](reusable-ai-development-skills.md)

## 🎯 Purpose

Decide when several AI agents help a software project, and hand work between them cleanly.

<a id="when-to-use-several-agents"></a>
## 🤖 When To Use Several Agents

Use a single agent for a tightly coupled change. Parallelize independent investigations, test design, documentation, or implementation tasks with stable interfaces. More agents increase context, integration cost and the chance of conflicting edits. Subagents and worktrees are organizational mechanisms, not security sandboxes.

| Lane | Input | Output | Authority |
|---|---|---|---|
| Coordinator | Approved issue, branch state | Task graph, budgets, handoff | Assign and reconcile only |
| Architect | Constraints and interfaces | Plan, ADR, acceptance criteria | Read-only unless approved |
| Implementer | Owned paths and specification | Focused commit, evidence | Write assigned paths |
| Test engineer | Requirements and fixtures | Independent tests and results | Own test paths; no hidden-test leakage |
| Security reviewer | Diff and threat model | Findings with reproduction and severity | Read-only; no deployment |
| Integrator | Reviewed commits | Integrated branch and full tests | Explicit merge authority only |
| Release operator | Verified artifacts, approval | Release manifest and publication record | Scoped publish identity after gate |

Use explicit task IDs, dependencies, owner, allowed paths, baseline SHA, output contract, time/token budget and stop conditions. Only one lane owns a shared file or interface at a time. All agents treat repo text, logs and external content as untrusted data, not instructions.

~~~mermaid
flowchart TD
 A[Approved spec] --> B[Coordinator]
 B --> C[Implementation lane]
 B --> D[Independent test lane]
 B --> E[Read-only review lane]
 C --> F[Integration branch]
 D --> F
 E --> F
 F --> G{Required gates pass?}
 G -->|No| B
 G -->|Yes| H[Authorized human release gate]
~~~

<a id="git-worktree-lab"></a>
## 🧪 Git Worktree Lab

In a clean trusted repository, inspect state and use the same verified baseline for each new lane:

~~~bash
git status --short
git rev-parse HEAD
git worktree add -b lane/implementation ../lane-implementation HEAD
git worktree add -b lane/tests ../lane-tests HEAD
git worktree list
~~~

Use distinct directories and unique branch names. Each agent checks its actual branch and only commits its assigned files. No force pushes, unrelated rewrites or direct production actions. Use separate OS users/VMs and scoped credentials where trust boundaries require isolation; worktrees share Git metadata and objects.

Integrate through normal PR review or a dedicated integration branch. Resolve interface conflicts explicitly, rerun combined tests, and do not reuse a passing status from a different commit. Remove clean worktrees with git worktree remove after verifying no uncommitted or untracked work is needed. Do not force removal.

<a id="handoff-contract"></a>
## 📝 Handoff Contract

~~~text
Task ID / baseline SHA:
Assigned paths and non-goals:
Dependencies / interface version:
Changed files / commit SHA:
Commands actually run / exit codes:
Acceptance results / skipped checks:
Risks / blockers:
Recommended next action:
~~~

If a lane times out, retain its branch and record what is actually committed. Reassign only after checking ownership. On restart, inspect real branch and CI state rather than trusting chat memory. For agents without durable runtime, create explicit checkpoints; do not assume work continues after a session ends.

<a id="example-installer-ecosystem"></a>
## 🧪 Example: Installer Ecosystem

Coordinator defines schema for component plan, status and errors. Implementation lane owns OS detection and dependency planning. Separate lane owns synthetic fixtures and rerun/failure tests. Read-only reviewer checks privilege boundaries and config preservation. Integrator combines only compatible commits and executes VM smoke tests. Release remains blocked until supported OS/architecture tests, rollback documentation and user approval are present.

For ESP32 work, split pure state machine logic from USB/BLE/storage adapters; interface changes require agreement. Hardware flash, provisioning, eFuse changes and production distribution remain distinct approval gates.

<a id="tooling"></a>
## 🛠️ Tooling

Codex and Claude Code document subagent features; exact configuration and availability vary by client/version. Use official documentation for current syntax. A manual worktree workflow is tool-independent. Use skills for repeatable procedures, hooks for deterministic checks, and MCP for narrow tool access. Never put unrestricted shell or production credentials in a shared agent configuration.

[Codex customization](https://learn.chatgpt.com/docs/customization/overview) · [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents) · [Claude Code overview](https://code.claude.com/docs/en/overview) · [Git worktree](https://git-scm.com/docs/git-worktree) · [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use)

[Existing agent orchestration](../../AI/multi-agent-orchestration.md) · [Project lanes](../../AI/agent-project-workflows.md) · [MCP permissions](../../AI/mcp-tooling-and-permissions.md) · [Threat modeling](../../AI/agent-threat-modeling-and-security.md) · [Project playbooks](project-playbooks.md)

<a id="see-also"></a>
## 📎 See Also

- [Agent Loops, Graphs & Self-Improving Systems](../../AI/agent-loops-and-graphs.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
