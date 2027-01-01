# 💻 AI-Assisted & Self-Hosted Coding Workflows

**Advanced developer handbook:** [Local AI coding benchmarks](Handbook/local-ai-coding-benchmarks.md) · [Multi-agent development](Handbook/multi-agent-development.md) · [Reusable AI skills & instructions](Handbook/reusable-ai-development-skills.md).

**Developer handbook:** [Software Engineering & Developer Productivity Handbook](Handbook/README.md) · [Applied reference](Handbook/ai-development-operating-model.md).

[Programming Hub](./README.md) · [AI Engineering Resources](../AI/README.md) · [Development Environment](./development-environment.md) · [Testing & Delivery](./testing-and-delivery.md)

## 🎯 Purpose

Use hosted or local coding assistants while retaining ownership of design, privacy, testing and release decisions.

<a id="select-a-coding-workflow"></a>
## 💻 Select A Coding Workflow

| Tool / layer | Best fit | Official documentation |
|---|---|---|
| OpenAI Codex | Agentic repository work with sandbox and approval controls | [Security](https://learn.chatgpt.com/docs/agent-approvals-security) |
| GitHub Copilot CLI | Terminal coding and GitHub workflows | [Official guide](https://docs.github.com/en/copilot/how-tos/copilot-cli) |
| Claude Code | Terminal coding agent with configurable permissions | [Permissions](https://code.claude.com/docs/en/permissions) |
| Aider | Git-oriented terminal pair programming, including local models | [Ollama integration](https://aider.chat/docs/llms/ollama.html) |
| OpenCode | Provider-configurable coding agent | [Providers](https://opencode.ai/docs/providers/) |
| Continue | IDE chat, completion and edits; review model roles and telemetry | [Ollama setup](https://docs.continue.dev/guides/ollama-guide) |
| vLLM | Concurrent GPU-backed inference; secure serving and quotas | [Documentation](https://docs.vllm.ai/en/latest/) |
| Ollama | Local inference runtime and API | [Local FAQ](https://docs.ollama.com/faq) |
| llama.cpp | Local inference engine and server | [Project](https://github.com/ggml-org/llama.cpp) |

The coding agent and model runtime are distinct layers. Local inference does not automatically make an agent offline, private, trustworthy or sandboxed. Check telemetry, network, permissions and fallback configuration.

<a id="effective-agent-workflow"></a>
## 🤖 Effective Agent Workflow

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

```mermaid
flowchart LR
 A[Issue and acceptance criteria] --> B[Read files and plan]
 B --> C[Confirm scope]
 C --> D[Small isolated patch]
 D --> E[Tests and security review]
 E -->|Fail| B
 E -->|Pass| F[Human reviews diff]
 F --> G[PR with evidence]
```

Select relevant files rather than loading the entire repository. Assign parallel agents disjoint tasks and review integration. Measure net time saved, including review, reruns and debugging, rather than lines generated.

<a id="instructions-skills--tools"></a>
## 🛠️ Instructions, Skills & Tools

Use [AGENTS.md](https://agents.md/) for supported coding agents to communicate setup, architecture, tests and conventions. Claude Code uses `CLAUDE.md` and its own [settings and skills](https://code.claude.com/docs/en/settings); tool-specific files and precedence vary. Keep instructions short and link deeper procedures. Use reviewed deterministic hooks for checks; begin MCP access read-only. Instructions are not permission enforcement.

Reusable skills and prompts should describe bounded workflows and verification. Plugins and Model Context Protocol (MCP) servers are dependencies: inspect provenance, code and configuration, scope permissions, and require approval for privileged or irreversible operations. Never place credentials in instruction files.

<a id="self-hosted-coding-lab"></a>
## 🧪 Self-Hosted Coding Lab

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

### Local Model Bootstrap Example

After installing Ollama and Aider, replace the placeholder with an actual local model tag. Download only on an approved network; exit the interactive model session before invoking Aider in a synthetic Git checkout.

```bash
MODEL='REPLACE_WITH_LOCAL_MODEL_TAG'
ollama pull "$MODEL"
ollama list
ollama run "$MODEL"
export OLLAMA_API_BASE=http://127.0.0.1:11434
aider --model "ollama_chat/$MODEL"
```

```mermaid
flowchart TD
 A[Developer IDE or CLI] --> B[Authenticated private access]
 B --> C[Inference endpoint]
 C --> D[Model files and GPU or CPU]
 A --> E[Isolated task workspace]
 E --> F[Tests and reviewed Git diff]
```

For shared servers, use an authenticated private gateway, restricted firewall rules, per-user project/credential isolation, quotas and limited logs. A VPN alone is not per-user authorization. Review remote embeddings, indexing and telemetry. See [Continue's Ollama setup](https://docs.continue.dev/guides/ollama-guide) and [vLLM](https://docs.vllm.ai/en/latest/).

### Ollama Integrations

With the corresponding clients installed, Ollama documents `ollama launch opencode` and `ollama launch codex`. Choose a locally installed model explicitly; these integrations can also offer cloud models. Confirm actual routing and tool support. `ollama ps` reports running models and processor/context information. Ollama recommends at least 64k context for coding/agent workflows, but model and hardware limits vary. See [Codex integration](https://docs.ollama.com/integrations/codex), [OpenCode integration](https://docs.ollama.com/integrations/opencode), and [Codex CLI](https://developers.openai.com/codex/cli).

<a id="hardware--evaluation"></a>
## 🔌 Hardware & Evaluation

Parameter count, weight quantization, context length, KV cache, runtime overhead and concurrency affect memory. Seven billion parameters at four bits is approximately 3.5 GB of raw weight data before overhead. Actual files and memory usage vary. Benchmark CPU and GPU options on representative tasks instead of assuming a fixed hardware requirement.

Compare models with identical synthetic tasks: passing regression tests, invalid patches, review time, time to solution, memory use and policy violations. Tokens per second alone do not measure developer effectiveness.

| Deployment profile | Starting experiment |
|---|---|
| CPU-only / low memory | Small quantized model, measure latency |
| Single GPU | Fit weights and context with headroom |
| Shared inference | Benchmark queue latency and throughput |
| Sensitive offline | Local inference and embeddings, restricted egress |
| Hybrid | Local completion, approved cloud reasoning for permitted data |

Quantization can reduce quality. Record model ID, quantization, runtime version and context settings; see [Ollama context length](https://docs.ollama.com/context-length).

<a id="security-boundaries"></a>
## ⚠️ Security Boundaries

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

A useful first agent exercise is the [offline lifecycle lab](./labs/README.md): ask an agent to explain the invariant, review the code, run the existing tests and propose one additional test without changing behavior. Keep edits in a reviewed worktree and verify the actual test output.

<a id="primary-references"></a>
## 📚 References

- [Codex workflows](https://developers.openai.com/cookbook/examples/codex/iterating-development-workflows-with-codex)
- [MCP security documentation](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
- [OWASP secure coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html)
- [OWASP agent and MCP security](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security/)
- [OWASP prompt injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [NIST SSDF AI community profile](https://csrc.nist.gov/pubs/sp/800/218/a/final) (foundation-model development scope)

**Verification status (2026-12-07):** Official documentation checked. No local model downloaded, benchmarked or deployed; compatibility, permissions and egress require validation on the target host.

Before drafting coding instructions, use [Domain Vocabulary & Terminology-Driven Prompting](../AI/domain-vocabulary-and-terminology-driven-prompting.md) to turn terms such as interface contract, minimal reproduction, regression test and acceptance criteria into concrete requirements. Evaluate the result against the original prompt. See the [source-checked Python pull request review preflight](../AI/domain-vocabulary-and-terminology-driven-prompting.md#preflight-python-review) for a concrete application to testing and review.

<a id="related-guides"></a>
## 📎 See Also

- [Unsloth model training](../AI/unsloth-model-training.md) — fine-tuning versus retrieval, evaluation and export
- [Hugging Face model acquisition and safety](../AI/hugging-face-guide.md) — inspect artifacts before using them in local coding workflows
- [Agent Loops, Graphs & Self-Improving Systems](../AI/agent-loops-and-graphs.md)

- [Issue-to-release workflow](./development-workflow.md)
- [AI verification and audits](../AI/verification-and-ai-audits.md)

- [AI engineering handbook](../AI/README.md#ai-engineering--agent-operations-handbook)
- [Offline LLM setup](../AI/offline-llm.md)
- [Context and memory](../AI/context-engineering-and-memory.md)
- [Notes, skills and hooks](../AI/notes-hooks-and-automation.md)
- [MCP tooling and permissions](../AI/mcp-tooling-and-permissions.md)
- [Agent project workflows](../AI/agent-project-workflows.md)
- [Model routing and cost](../AI/model-routing-and-cost-management.md)
- [Agent threat modeling](../AI/agent-threat-modeling-and-security.md)
- [OPSEC](../OPSEC/README.md)
- [Documentation resources](../Documentation/README.md)
- [AI evaluation and regression testing](../AI/ai-evaluation-and-regression-testing.md)
- [Homelab](../Homelab/README.md)
- [Container security](../ContainerSecurity/README.md)
- [Development techniques](./development-techniques.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
