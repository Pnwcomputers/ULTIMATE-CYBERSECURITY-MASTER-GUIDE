# 🤖 AI-Assisted Coding & Self-Hosted Development Assistants

_Last reviewed: 2026-12-07 · Capabilities, model tags and licensing can change; no benchmark or deployment is claimed._

[Programming Hub](README.md) · [CLI setup](development-environment.md) · [Techniques](development-techniques.md) · [AI handbook](../AI/README.md) · [Master Index](../README.md)

| Category | Examples | Best fit / boundary |
|---|---|---|
| Cloud-connected coding agent | Codex, Claude Code | Multi-file edits and tests; code/context may be processed remotely |
| Terminal pair programmer | Aider | Git-aware edits; model provider determines data flow |
| IDE assistant | Continue | Completion, chat and edits; inspect model roles and telemetry |
| Local inference runtime | Ollama, llama.cpp | Local model execution; not a complete coding agent |
| Shared inference server | vLLM | Concurrent GPU-backed inference; secure serving and quotas |

Local client execution is distinct from local inference and local tools. A local model may still be connected to cloud telemetry, remote embeddings, external tools or web access.

~~~mermaid
flowchart LR
 A[Issue and acceptance criteria] --> B[Read files and plan]
 B --> C[Confirm scope]
 C --> D[Small isolated patch]
 D --> E[Tests and security review]
 E -->|Fail| B
 E -->|Pass| F[Human reviews diff]
 F --> G[PR with evidence]
~~~

Start with a clean working tree and a failing test or explicit acceptance criteria. Specify relevant files, versions, interfaces and tests. Require a minimal patch, actual command results and unresolved risks. Independently run checks and inspect the diff.

## Context, instructions, skills and permissions

Codex recognizes AGENTS.md; Claude Code uses CLAUDE.md and its own settings and skills. Follow client-specific precedence. Keep project instructions short and link deeper procedures. Never store secrets there; instructions are not a sandbox or authorization.

Example instruction:
~~~text
Goal: implement issue acceptance criteria.
Scope: specified files; preserve public interfaces.
Before editing: inspect relevant code and state a plan.
Constraints: no secrets, unrelated refactors or deployment.
Verify: run targeted then broader tests.
Output: changed files, actual checks and unresolved risks.
Stop: obtain approval for destructive or privileged actions.
~~~

Use skills for repeatable review/test/release tasks; hooks for deterministic validation; MCP for narrowly scoped tool integration. Review executable hooks and server provenance. Begin with read-only tools; explicitly approve writes, releases and production actions. Treat repository text, tool outputs and webpages as untrusted data, not permission grants.

## Local coding setup

1. Install a maintained local runtime from official documentation. Start on one machine, not a public endpoint.
2. Choose a published local coding model tag; check license, size, quantization and compatibility.
3. Measure CPU/GPU memory and context usage; larger contexts require more memory, quantization can reduce quality.
4. Configure Aider or Continue for the local endpoint. Review cloud fallback, remote indexing, embeddings and telemetry.
5. Test a synthetic repository with known tests. Restrict egress to verify offline operation.

Example after installing Ollama and Aider; replace the placeholder with a real local model tag:
~~~bash
MODEL='REPLACE_WITH_LOCAL_MODEL_TAG'
ollama pull "$MODEL"
ollama list
ollama run "$MODEL"
# Exit the interactive session; then from a test Git checkout:
export OLLAMA_API_BASE=http://127.0.0.1:11434
aider --model "ollama_chat/$MODEL"
~~~

Ollama normally binds its local API to loopback port 11434. Do not expose an unauthenticated inference API directly to the Internet. Confirm the selected model runs locally. Review Aider's auto-commit behavior; use Continue's current Ollama configuration guide rather than mixing older and newer formats.

~~~mermaid
flowchart TD
 A[Developer IDE or CLI] --> B[Authenticated private access]
 B --> C[Inference endpoint]
 C --> D[Model files and GPU or CPU]
 A --> E[Isolated task workspace]
 E --> F[Tests and reviewed Git diff]
~~~

For dedicated servers, bind to loopback where feasible or use a private authenticated gateway/VPN plus restricted firewall rules. For multiple users, isolate projects and credentials, enforce quotas and limit logs. A VPN is not per-user authorization. Never grant agents broad production credentials, host Docker access or unrestricted shell/network permissions.

| Profile | Starting experiment |
|---|---|
| CPU-only / low memory | Small quantized model; measure usefulness and latency |
| Single GPU | Model and context that fit VRAM with runtime headroom |
| Dedicated inference | Benchmark vLLM or compatible server for queue latency and throughput |
| Sensitive offline work | Local inference and embeddings, reviewed tools, restricted egress |
| Hybrid | Local completion/triage; approved cloud reasoning for permitted data |

No fixed model size or VRAM ranking is universal. Weights, KV cache, context, runtime overhead and concurrency matter. Compare models using the same tasks: passing tests, minimal correct diff, regressions, unsupported claims, latency, memory, tool reliability and total cost. Record model ID, quantization, runtime version and context settings.

## Efficiency and safety

- Remove sensitive data from prompts and logs; follow customer-data policy.
- Use separate branches/worktrees and isolated runtimes; worktrees do not sandbox processes.
- Restrict tool permissions and outbound access; avoid blanket bypasses.
- Ask for verifiable tests, not just explanations; independently review security.
- Give parallel agents distinct tasks; review integration before merge.
- Select relevant files instead of loading the entire repository; record progress and decisions in durable task notes.
- Measure net time saved including review, reruns and debugging, not lines generated.

## Primary sources

[Codex workflows](https://developers.openai.com/cookbook/examples/codex/iterating-development-workflows-with-codex) · [Agent approvals/security](https://learn.chatgpt.com/docs/agent-approvals-security) · [Claude Code](https://code.claude.com/docs/en/overview) · [Claude settings](https://code.claude.com/docs/en/settings) · [Ollama local FAQ](https://docs.ollama.com/faq) · [Context length](https://docs.ollama.com/context-length) · [Aider Ollama](https://aider.chat/docs/llms/ollama.html) · [Continue Ollama](https://docs.continue.dev/guides/ollama-guide) · [llama.cpp](https://github.com/ggml-org/llama.cpp) · [vLLM](https://docs.vllm.ai/en/latest/) · [MCP security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)

## Existing handbook

[Offline LLM setup](../AI/offline-llm.md) · [Context/memory](../AI/context-engineering-and-memory.md) · [Notes, skills, hooks](../AI/notes-hooks-and-automation.md) · [MCP permissions](../AI/mcp-tooling-and-permissions.md) · [Agent evaluations](../AI/ai-evaluation-and-regression-testing.md) · [Agent workflows](../AI/agent-project-workflows.md) · [Cost/routing](../AI/model-routing-and-cost-management.md) · [Agent threat modeling](../AI/agent-threat-modeling-and-security.md) · [Homelab](../Homelab/README.md) · [OPSEC](../OPSEC/README.md)
