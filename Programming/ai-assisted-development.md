# AI Coding & Self-Hosted Development Agents

_Source review: December 7, 2026. Provider capabilities change; examples are documentation-checked, not end-to-end benchmarked._

[Programming Hub](README.md) · [Environment](development-environment.md) · [Techniques](development-techniques.md) · [Workflow](development-workflow.md)

## Tool Selection

| Tool | Best Fit & Documentation |
|---|---|
| OpenAI Codex CLI | Terminal coding and repository review; [official CLI](https://developers.openai.com/codex/cli). |
| Claude Code | Terminal coding agent with configurable [permissions](https://code.claude.com/docs/en/permissions). |
| GitHub Copilot CLI | Coding and GitHub workflows; [official guide](https://docs.github.com/en/copilot/how-tos/copilot-cli). |
| Aider | Git-oriented coding collaboration; [Ollama setup](https://aider.chat/docs/llms/ollama.html). |
| OpenCode | Terminal agent with local/hosted models; [Ollama integration](https://docs.ollama.com/integrations/opencode). |
| Ollama | Inference runtime with local model management and optional cloud features; [local FAQ](https://docs.ollama.com/faq). |
| llama.cpp | C/C++ inference runtime for quantized models and serving; [upstream](https://github.com/ggml-org/llama.cpp). |

An inference runtime serves model requests; a coding agent manages context, edits and tools. An IDE assistant may provide completion. Model context, tool support and structured output vary; test candidates on real representative tasks.

## Self-Hosted Architecture

```mermaid
flowchart LR
    D[Developer] --> A[Restricted coding agent]
    A --> M[Local inference runtime]
    M --> W[Approved model weights]
    A --> T[Sandboxed tools and tests]
    T --> R[Diff and evidence]
    R --> H[Human review]
    H --> G[Git pull request]
```

Start on a workstation, then consider a dedicated inference server on a private network. Bind to loopback for same-host use; remote access requires authentication, appropriate TLS and firewall restrictions. Never expose an unauthenticated model endpoint publicly. Local inference does not guarantee offline operation: check agent telemetry, web tools, downloads, cloud fallback and embeddings. Verify network egress controls before introducing sensitive code.

## Local Setup

1. Install Ollama and an approved coding client using publisher documentation; record versions.
2. Select a locally available, suitably licensed coding or tool-capable model; check if the tag denotes cloud inference.
3. Download it in an approved network environment and record model digest, context and memory requirements.
4. Test on a synthetic repository first. Measure latency, tool-call success, invalid edits, RAM/VRAM and test results.
5. Start the agent with minimal permissions and no production credentials.

For a running local installation:

```bash
ollama list
ollama ps
```

With the respective clients installed, Ollama documents these launch commands:

```bash
ollama launch opencode
ollama launch codex
```

Explicitly select an installed local model and verify routing; both integrations can offer cloud models. Ollama recommends at least 64k context for Codex, but model and hardware support vary. Aider documents a local Ollama configuration; use version-specific instructions rather than copying stale settings.

## Model & Hardware Evaluation

Smaller quantized models may fit consumer GPUs or CPU-only machines. Weights, context key/value cache, concurrency and runtime overhead all contribute to memory needs. Quantization trades memory and sometimes quality; a model that fits RAM may still be too slow. Benchmark task success, invalid edits, test pass rate, latency, tokens, peak memory, cost and correction time. Do not rely on parameter count or vendor rankings alone. Keep fallback explicit to prevent private data leaving the host.

## Effective AI Workflow

1. Specify goal, affected files, environment, non-goals and acceptance criteria.
2. Ask for a repository inspection and plan before broad edits.
3. Require reproducible failure cases and regression tests.
4. Use a dedicated worktree, small commits and restricted tools; a worktree is not a sandbox.
5. Independently inspect actual diff and test output.
6. Record commit, evidence, assumptions and manual tests; require approval for merge, deployment, secrets, network expansion and destructive actions.

Example instructions for a client supporting AGENTS.md:

```markdown
# Repository Instructions
- Read the README and existing tests.
- Keep changes within the approved scope.
- Do not read secrets or change CI permissions.
- Run documented checks and report exact outcomes.
- List anything untested.
- Do not deploy or merge without explicit authorization.
```

Clients may use different instruction formats. Prompts, skills and instruction files are not security boundaries. Review hooks, plugins and Model Context Protocol (MCP) servers as executable dependencies.

### Reusable Task Prompt

Goal: fix report parser behavior on malformed synthetic input. Context: existing parser and tests. Boundaries: no unrelated refactor, new dependencies, secret access or deployment. Output: focused diff, regression test and explanation. Verification: exact commands, exit codes, actual results and untested cases.

## Secure AI Development

Treat repository text, issue comments, web pages, dependencies and tool outputs as untrusted data: embedded prompt injections can steer an agent. Use restricted non-admin execution, minimal filesystem/credential/network access and human approvals. Never grant access to production credentials or customer data unnecessarily. Verify dependencies and licenses, check for fabricated APIs/packages, and preserve redacted logs. Use independent tests; a second AI opinion is not proof.

## Primary Sources

- [Ollama Codex integration](https://docs.ollama.com/integrations/codex)
- [Ollama OpenCode integration](https://docs.ollama.com/integrations/opencode)
- [AGENTS.md](https://agents.md/)
- [OWASP Secure Coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html)
- [OWASP LLM prompt injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [NIST SSDF](https://csrc.nist.gov/projects/ssdf)

## See Also

- [AI hub](../AI/README.md) and [offline LLMs](../AI/offline-llm.md)
- [Agent/project workflows](../AI/agent-project-workflows.md) and [AI verification](../AI/verification-and-ai-audits.md)
- [MCP permissions](../AI/mcp-tooling-and-permissions.md) and [agent threat modeling](../AI/agent-threat-modeling-and-security.md)
- [Context engineering](../AI/context-engineering-and-memory.md) and [model routing](../AI/model-routing-and-cost-management.md)
- [Homelab](../Homelab/README.md)

---
[⬅️ Back to Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
