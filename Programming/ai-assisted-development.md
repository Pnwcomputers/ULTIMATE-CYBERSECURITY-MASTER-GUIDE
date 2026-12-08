# AI-Assisted & Self-Hosted Coding Workflows

Use hosted or local coding assistants while retaining ownership of design, privacy, testing and release decisions.

[Programming Hub](./README.md) · [AI Engineering Resources](../AI/README.md) · [Development Environment](./development-environment.md) · [Testing & Delivery](./testing-and-delivery.md)

## Select A Coding Workflow

| Tool / layer | Best fit | Official documentation |
|---|---|---|
| OpenAI Codex | Agentic repository work with sandbox and approval controls | [Security](https://learn.chatgpt.com/docs/agent-approvals-security) |
| Claude Code | Terminal coding agent with configurable permissions | [Permissions](https://code.claude.com/docs/en/permissions) |
| Aider | Git-oriented terminal pair programming, including local models | [Ollama integration](https://aider.chat/docs/llms/ollama.html) |
| OpenCode | Provider-configurable coding agent | [Providers](https://opencode.ai/docs/providers/) |
| Ollama | Local inference runtime and API | [Local FAQ](https://docs.ollama.com/faq) |
| llama.cpp | Local inference engine and server | [Project](https://github.com/ggml-org/llama.cpp) |

The coding agent and model runtime are distinct layers. Local inference does not automatically make an agent offline, private, trustworthy or sandboxed. Check telemetry, network, permissions and fallback configuration.

## Effective Agent Workflow

Specify goal, affected paths, current behavior, constraints, test commands and acceptance criteria. Ask for a narrow plan for nontrivial changes.

```text
Goal: Fix incorrect parsing of empty inventory records.
Context: Parser in src/inventory.py; synthetic fixtures.
Constraints: No network, new dependencies or schema change.
Allowed changes: Parser and focused tests only.
Acceptance: Existing fixtures pass; empty and malformed records tested.
Output: Patch, executed commands/results, risks and limitations.
```

Use small tasks, worktrees, checkpoints and a human-authored task ledger. Record model and tool versions, scope, commit, tests, review and limitations. A context reset does not prove data was erased from logs or service storage.

## Instructions, Skills & Tools

Use [AGENTS.md](https://agents.md/) for supported coding agents to communicate setup, architecture, tests and conventions. Tool-specific files and precedence vary. Instructions are not permission enforcement.

Reusable skills and prompts should describe bounded workflows and verification. Plugins and Model Context Protocol (MCP) servers are dependencies: inspect provenance, code and configuration, scope permissions, and require approval for privileged or irreversible operations. Never place credentials in instruction files.

## Self-Hosted Coding Lab

```text
Developer / agent (restricted user)
  |-- project workspace
  |-- local inference API (loopback)
  |     +-- reviewed model weights
  |-- isolated test runner (synthetic data)
  +-- independent human review -> release credentials
```

1. Install Ollama from its official distribution or deploy a reviewed llama.cpp build in a dedicated lab.
2. Select a coding-capable model that fits your hardware, licensing and context needs. Review its model card and record its identity or digest.
3. With Ollama running locally, check the installed model inventory:

   ```bash
   ollama list
   curl --fail --silent --show-error http://127.0.0.1:11434/api/tags
   ```

4. Install Aider from its upstream instructions. Substitute the actual model name in the documented provider form `aider --model ollama_chat/MODEL_NAME`. Review Git and auto-commit behavior before editing a real repository.
5. Start in a toy repository with a failing synthetic test; inspect the diff and run independent tests.
6. Review actual outbound connections, fallback routes, telemetry and update checks before claiming the setup is offline.

Ollama documents loopback as the default local bind address. Verify your configuration; do not expose the raw API publicly. Remote access requires an appropriate private network, authentication and TLS. Loopback does not prevent other local processes from accessing the service. See [Ollama FAQ](https://docs.ollama.com/faq) and [model inventory API](https://docs.ollama.com/api/tags).

## Hardware & Evaluation

Parameter count, weight quantization, context length, KV cache, runtime overhead and concurrency affect memory. Seven billion parameters at four bits is approximately 3.5 GB of raw weight data before overhead. Actual files and memory usage vary. Benchmark CPU and GPU options on representative tasks instead of assuming a fixed hardware requirement.

Compare models with identical synthetic tasks: passing regression tests, invalid patches, review time, time to solution, memory use and policy violations. Tokens per second alone do not measure developer effectiveness.

## Security Boundaries

| Risk | Control |
|---|---|
| Prompt injection in issues, comments and retrieved docs | Treat content as untrusted data; review tool actions |
| Excessive shell or filesystem privileges | Restricted account, sandbox, action-specific approvals |
| Secret disclosure | Exclude sensitive files, scope credentials, restrict egress |
| Malicious package suggestions | Verify upstream identity and lockfile changes |
| Unsafe generated code | Tests, analysis and independent review |
| Untrusted MCP / plugins | Inspect provenance, tool permissions and network routes |
| Agent self-approval | Protected branch and separate reviewer/release credentials |

Prompt instructions alone cannot reliably enforce security. Use OS and repository controls; do not let an agent independently merge its own changes or deploy to production.

## Related Guides

- [AI engineering handbook](../AI/README.md#ai-engineering--agent-operations-handbook)
- [AI evaluation and regression testing](../AI/ai-evaluation-and-regression-testing.md)
- [Homelab](../Homelab/README.md)
- [Container security](../ContainerSecurity/README.md)
- [Development techniques](./development-techniques.md)

## Primary References

- [OWASP secure coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html)
- [OWASP agent and MCP security](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security/)
- [OWASP prompt injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [NIST SSDF AI community profile](https://csrc.nist.gov/pubs/sp/800/218/a/final) (foundation-model development scope)

**Verification status (2026-12-07):** Official documentation checked. No local model downloaded, benchmarked or deployed; compatibility, permissions and egress require validation on the target host.


---

[Programming Hub](./README.md) | [Master Index](../README.md) | [Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
