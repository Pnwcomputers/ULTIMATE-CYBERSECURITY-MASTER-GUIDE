# 🤖 AI Cybersecurity Resources

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**AI, Machine Learning, and Generative Intelligence resources applied to cybersecurity**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![AI Agents](https://img.shields.io/badge/AI_Agents-OpenClaw_|_AnythingLLM-red?style=for-the-badge)
![LLM Providers](https://img.shields.io/badge/LLM_Providers-Anthropic_|_Groq_|_Ollama-purple?style=for-the-badge)
![Deployment](https://img.shields.io/badge/Deployment-Self--Hosted_|_TrueNAS_SCALE-blue?style=for-the-badge)

</div>

---

## 🎯 Purpose

Index and entry point for AI/ML resources applied to cybersecurity - self-hosted agent frameworks (OpenClaw, AnythingLLM), prompt engineering, offline/air-gapped LLM deployment, and adversarial AI (`offensive_ai.md`). Distinct from `offensive_ai.md`'s narrow scope (attacking AI systems as a target) - this README indexes the broader "use AI as a tool" side: agents, prompting, and self-hosted deployment.

## ⚙️ Function

Six resource categories (self-hosted agent frameworks, GenAI/LLM security applications, offline/air-gapped deployment, red team, blue team, and governance), each linking to the relevant file/subfolder. `AnythingLLM/` and `OpenClaw/` are the two agent-framework subdirectories; `ai_prompts.md`, `offline-llm.md`, and `offensive_ai.md` are standalone deep-dives at this level.

## 🏆 Goal

Get a self-hosted AI agent running (OpenClaw or AnythingLLM) with role-appropriate personas and skills, and know which file to reference for prompt engineering, offline deployment, or adversarial AI security work.

## 📋 When To Use

- Deploying a self-hosted AI agent (OpenClaw/AnythingLLM) for IT support, blue team, red team, or OSINT automation
- Setting up an air-gapped LLM for sensitive engagement work (`offline-llm.md`)
- Red-teaming an AI/ML system itself, as opposed to using AI as a tool (`offensive_ai.md`)

## 📑 Table Of Contents

- [Overview](#-overview)
- [Practical AI Usage, Project Planning/Management & Provided Data Verification](#-practical-ai-usage-project-planningmanagement--provided-data-verification)
- [AI Development & Model Engineering Roadmap](#️-ai-development--model-engineering-roadmap)
- [AI Engineering & Agent Operations Handbook](#-ai-engineering--agent-operations-handbook)
- [Recommended Reading Flow](#️-recommended-reading-flow)
- [Folder Contents](#-folder-contents)
- [Resource Categories](#️-resource-categories)
- [How To Use These Resources](#-how-to-use-these-resources)
- [Security & Legal Disclaimer](#️-security--legal-disclaimer)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [See Also](#-see-also)

## 🧭 Overview

![Conceptual file-system-first AI agent architecture](../assets/ai_agent_arch.png)

*Conceptual AI agent architecture showing the orchestration and data/tool boundaries. Specific OpenClaw and AnythingLLM deployments may use different components, permissions and isolation.*

This directory contains **resources, configurations, guides, and methodologies** focused on the intersection of artificial intelligence (AI), machine learning (ML), generative AI (GenAI), and cybersecurity - with an emphasis on **self-hostable, privacy-conscious deployments**. Whether data stays on your hardware depends on model routing, channels, tools, telemetry, storage and connected services.

**What You'll Find Here:**
- Self-hosted AI agent frameworks (OpenClaw, AnythingLLM) with full setup guides for TrueNAS SCALE
- Multi-provider LLM routing - Anthropic Claude, Google Gemini, Groq, and local Ollama models
- AI-powered workflows for blue team, red team, purple team, OSINT, and IT support operations
- Prompt engineering cheat sheets and templates for security practitioners
- AgentFlow configurations for automating incident response, OSINT collection, and security audits
- Offline/air-gapped LLM deployment guides for sensitive environments
- End-to-end agent engineering covering context, MCP, orchestration, security, evaluations, observability, cost, and authorized security operations

<a id="practical-ai-usage-project-planning-and-independent-verification"></a>
<a id="practical-ai-usage-project-planningmanagement--provided-data-verification"></a>
## ✅ Practical AI Usage, Project Planning/Management & Provided Data Verification

| File/Folder | Description |
|-------------|-------------|
| **[ai-usage-interaction-guide.md](ai-usage-interaction-guide.md)** | Practical AI interaction guide with prompt templates, how to operate a project, context loading, privacy, approval boundaries and completion checks |
| **[domain-vocabulary-and-terminology-driven-prompting.md](domain-vocabulary-and-terminology-driven-prompting.md)** | Discover and verify 10–20 domain terms; [automatically research, apply and execute](domain-vocabulary-and-terminology-driven-prompting.md#automatic-pre-task-research) using reusable prompts and [worked scenarios](domain-vocabulary-and-terminology-driven-prompting.md#automatic-preflight-examples) |
| **[notes-hooks-and-automation.md](notes-hooks-and-automation.md)** | Full practical guide to notes vs memory vs instructions vs hooks, skills, cron and webhooks; note templates, Git pre-commit / Claude Code / OpenClaw hook setup, audit and troubleshooting |
| **[milestones-and-acceptance-criteria.md](milestones-and-acceptance-criteria.md)** | End-to-end milestone methodology with acceptance criteria, approvals, evidence, status/handoff templates, a complete defensive-security example, progress, rollback and resuming work |
| **[agent-project-workflows.md](agent-project-workflows.md)** | Apply goals, milestones and evidence to project and agent lanes, delegate scoped tasks, track blockers, review and resume checkpoints |
| **[verification-and-ai-audits.md](verification-and-ai-audits.md)** | Fact-check AI responses and supplied information; independently audit sources, claims, tool actions, security boundaries, and agent results |
| **[ai-workspaces-notebooks-and-assistants.md](ai-workspaces-notebooks-and-assistants.md)** | Choose and organize projects, notebooks, custom GPTs, plugins, reusable assistants, and multi-step agents |

<a id="ai-development--model-engineering-roadmap"></a>
## 🛣️ AI Development & Model Engineering Roadmap

**Planned work:** [Track the phased handbook expansion and runtime validation in issue #894](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/894). Begin with the published [Unsloth training guide](unsloth-model-training.md), [Hugging Face guide](hugging-face-guide.md) and [Hermes Agent learning guide](hermes-agent-learning-and-training.md). The roadmap covers validation of those examples, model foundations, dataset engineering, training and optimization, security evaluation, serving and lifecycle management, and end-to-end defensive IT projects. Planned items are not implemented or validated until their acceptance evidence is recorded in the issue.

**External engineering reference:** [Machine Learning Systems (MLSysBook) reading map](mlsysbook-machine-learning-systems.md) pairs Harvard's open textbook series and TinyTorch with each roadmap phase and handbook guide, with a security-first reading order. It is linked, not mirrored; see its reuse rules before copying anything.

<a id="ai-engineering--agent-operations-handbook"></a>
## 🤖 AI Engineering & Agent Operations Handbook

For this repository's **actual GitHub Actions worker lanes, audit tasks, release checks, owner controls and monthly review**, follow [Repository Maintenance & Automation](../Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md) and [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md). These implemented CI tasks are distinct from conceptual autonomous-agent architectures.

These detailed chapters turn a working AI chat or self-hosted model into a **measurable, permissioned, maintainable system**. Read by stage, or use the task-focused table to navigate directly. Every guide contains workflows, implementation examples, verification, failure modes and related references.

| Learning Stage | Detailed Guide | What You Will Build or Verify |
|---|---|---|
| **1. Foundations** | [Domain Vocabulary & Automatic Prompt Preflight](domain-vocabulary-and-terminology-driven-prompting.md#terminology-quick-start) | Research and verify 10–20 useful terms, choose a prompt mode, apply the terminology to the task and evaluate the result |
| **1. Foundations** | [Context Engineering & Memory Management](context-engineering-and-memory.md) | Trusted source hierarchy, durable notes, retrieval budgets, safe context compaction, session resume and memory-poisoning defenses |
| **1. Foundations** | [Hugging Face Hub & Model Security](hugging-face-guide.md) | Model and dataset discovery, safe downloads, licenses, tokens, local inference and publication |
| **1. Foundations** | [Unsloth & Training Your Own AI](unsloth-model-training.md) | SFT, LoRA/QLoRA, dataset preparation, local training lab, evaluation and deployment |
| **2. Agent Execution** | [Hermes Agent Learning & Weight Training](hermes-agent-learning-and-training.md) | /learn, /refine, skills, memory, model routing, reviewed learning prompts, trajectories and external fine-tuning |
| **2. Agent Execution** | [Hermes Kanban Agent Team](hermes-kanban-agent-team.md) | Planner, researcher, worker and auditor; terminology preflight, approved task board, same-card review and evidence handoff |
| **1. Foundations** | [RAG & Knowledge Engineering](rag-and-knowledge-engineering.md) | Authorized ingestion, semantic/keyword retrieval, versioned chunks, ACL-aware search, citation checking and freshness testing |
| **2. Agent Execution** | [MCP, Tool Integration & Secure Permissions](mcp-tooling-and-permissions.md) | Tool/server contracts, OAuth and credentials, approval gates, least privilege, denied-call tests and safe integrations |
| **2. Agent Execution** | [Structured Outputs & Data Contracts](structured-outputs-and-data-contracts.md) | JSON Schema, typed tool requests, versioned payloads, independent server-side authorization and readback |
| **2. Agent Execution** | [Multi-Agent Orchestration & Delegation](multi-agent-orchestration.md) | Coordinator/worker patterns, scoped lanes, dependency graphs, conflict resolution, acceptance handoffs and loop control |
| **2. Agent Execution** | [Agent Loops, Graphs & Self-Improving Systems](agent-loops-and-graphs.md) | Loop contract, turn/goal/time/proactive loops, Claude Code `/goal`, `/loop`, `/schedule` and dynamic workflows, stop conditions, budgets, human gates and worked security, development and research loops |
| **2. Agent Execution** | [ARTEX Agent Architecture & Hermes Equivalents](artex-agent-architecture.md) | How ARTEX's planner, workers, shared state, loop and goals work, and how to build them in Hermes with local and cloud models for active defense and development |
| **2. Agent Execution** | [Agent Reliability & Failure Recovery](agent-reliability-and-recovery.md) | Timeouts, retry budgets, idempotency, partial writes, checkpoints, reconciliation, rollback and failure-state handling |
| **3. Verification & Security** | [AI Evaluation, Regression Testing & Quality Gates](ai-evaluation-and-regression-testing.md) | Versioned fixtures, pass/fail scoring, security test cases, trace grading, CI release gates and test coverage |
| **3. Verification & Security** | [AI Agent Threat Modeling & Security](agent-threat-modeling-and-security.md) | Prompt-injection defense, identity boundaries, memory poisoning, tool misuse prevention and incident response |
| **3. Verification & Security** | [AI Observability, Tracing & Auditing](ai-observability-and-auditing.md) | Structured traces, evidence records, metrics, privacy-safe telemetry and Wazuh/SIEM detection integration |
| **4. Deployment & Operations** | [Model Selection, Routing & Cost Management](model-routing-and-cost-management.md) | Local vs cloud selection, [top-down, bottom-up & hybrid orchestration](model-routing-and-cost-management.md#model-orchestration-patterns), privacy-safe fallback, quality benchmarks and cost per accepted task |
| **4. Deployment & Operations** | [AI-Augmented Security Operations](ai-security-operations-workflows.md) | Complete authorized Wazuh-style intake → source-linked triage → evaluation → human approval → reporting → handoff workflow |

### How To Apply The Handbook

1. **Choose an authorized use case.** Define assets, users, data classes, owner and acceptance criteria before connecting tools.
2. **Build the context layer.** Register sources and create the smallest approved RAG or document-loading process that retrieves relevant evidence.
3. **Constrain execution.** Select MCP/tools with least privilege, typed contracts, agent roles and human approvals. Test denial paths.
4. **Make it resilient.** Add stable task IDs, idempotency keys, bounded retries, checkpoints and actual target readbacks.
5. **Prove behavior.** Run deterministic validation plus model/agent evaluations with positive, benign, malformed and adversarial cases.
6. **Operate safely.** Capture sanitized traces and metrics, define rollback, and gate any rollout on verified milestones and owner acceptance.

**Suggested first lab:** follow [AI-Augmented Security Operations](ai-security-operations-workflows.md) with **synthetic** Wazuh events and a read-only triage identity. This connects all four stages without exposing production client data or giving a model unsupervised response powers.

### Working Example: Build & Resume A Verifiable AI Project

1. **Define the mission and permission boundaries:** Create `PROJECT.md` with assets in scope, authorized actions, exclusions and approval requirements.
2. **Plan evidence-backed milestones:** Use `MILESTONES.md` to specify outputs, tests, owner and release gate. Work from the [milestone tutorial](milestones-and-acceptance-criteria.md).
3. **Capture context:** Record verified sources, observed notes, decisions, status and the next safe step using the [notes guide](notes-hooks-and-automation.md).
4. **Add automation only where justified:** Choose a hook for a supported event, cron for a scheduled action, or a secured webhook for an external event. Begin in observe-only mode and test failure cases.
5. **Execute, verify and review:** Separate an AI's claims from real file diffs, tool results, test logs and approved actions.
6. **Record the handoff:** Update `STATUS.md` / `HANDOFF.md` with the exact commit, gaps and active milestone; recheck live state on resume.

<a id="recommended-reading-flow"></a>
## 🗺️ Recommended Reading Flow

| Goal | Suggested Sequence |
|---|---|
| Build a complete AI security-operations workflow | [Engineering Handbook](#ai-engineering--agent-operations-handbook) → [Security Operations](ai-security-operations-workflows.md) → [Testing & Evals](ai-evaluation-and-regression-testing.md) |
| Get useful, verifiable AI answers | [AI Usage](ai-usage-interaction-guide.md) → [Prompt Engineering](ai_prompts.md) → [Domain Vocabulary & Terminology-Driven Prompting](domain-vocabulary-and-terminology-driven-prompting.md) → [AI Audits](verification-and-ai-audits.md) |
| Understand notes, memory, hooks and automation | [Notes, Memory, Hooks & Automation](notes-hooks-and-automation.md) → [OpenClaw Hooks](OpenClaw/agent_skill_config.md#hooks--triggers) |
| Develop a secure agent integration | [MCP Permissions](mcp-tooling-and-permissions.md) → [Structured Outputs](structured-outputs-and-data-contracts.md) → [Agent Security](agent-threat-modeling-and-security.md) |
| Run a planner and workers in Hermes | [Multi-Agent Orchestration](multi-agent-orchestration.md) → [Agent Loops & Graphs](agent-loops-and-graphs.md) → [ARTEX Architecture & Hermes](artex-agent-architecture.md) |
| Build an approved four-role Kanban team | [Hermes Kanban Agent Team](hermes-kanban-agent-team.md#quick-start) → [Role Prompts](hermes-kanban-agent-team.md#planner-intake-prompt) → [Native Review](hermes-kanban-agent-team.md#native-review-lifecycle) |
| Build a long-running AI project | [Milestones & Acceptance Criteria](milestones-and-acceptance-criteria.md) → [Project & Agent Workflows](agent-project-workflows.md) → [Projects & Notebooks](ai-workspaces-notebooks-and-assistants.md) |
| Review AI claims and behavior | [Fact-Checking & AI Audits](verification-and-ai-audits.md) → [LLM Security Evaluation](llm-security-evaluation-promptfoo.md) |
| Host or deploy an AI assistant | [Offline LLMs](offline-llm.md) → [AnythingLLM](AnythingLLM/README.md) or [OpenClaw](OpenClaw/README.md) |

## 📂 Folder Contents

| File/Folder | Description |
|-------------|-------------|
| **[mlsysbook-machine-learning-systems.md](mlsysbook-machine-learning-systems.md)** | Security reading map and crosswalk from this section's guides to Harvard's open *Machine Learning Systems* textbook series, TinyTorch and companion tools; licensing and reuse rules |
| **[hugging-face-guide.md](hugging-face-guide.md)** | Model/dataset registry, secure acquisition, local inference and responsible publishing |
| **[unsloth-model-training.md](unsloth-model-training.md)** | Fine-tune a local language model, evaluate and export an adapter |
| **[hermes-kanban-agent-team.md](hermes-kanban-agent-team.md)** | Practical four-agent team, verified terminology preflight, explicit human approval, role prompts, durable Kanban tasks and revision gates |
| **[offline-llm.md](offline-llm.md)** | Create a completely offline LLM system - hardware selection, model deployment, air-gapped setup, and operational security for sensitive environments |
| **[ai_prompts.md](ai_prompts.md)** | Master resource and cheat sheet for high-performance AI prompting - templates, patterns, and techniques for security and IT workflows |
| **[domain-vocabulary-and-terminology-driven-prompting.md](domain-vocabulary-and-terminology-driven-prompting.md)** | Research terminology by task, role or industry; turn verified terms into useful instructions and evaluate prompt return |
| **[AnythingLLM/](AnythingLLM/)** | Generative AI configuration and AgentFlows for automating incident response, OSINT data collection, and security audits using a self-hosted AnythingLLM instance |
| **[OpenClaw/](OpenClaw/)** | Complete setup guide and configurations for deploying OpenClaw on TrueNAS SCALE - multi-provider LLM routing, homelab integration, and cybersecurity agent workflows |
| └ [README.md](OpenClaw/README.md) | TrueNAS SCALE installation guide - ixVolume setup, provider config, NPMplus HTTPS proxy, device pairing, and troubleshooting |
| └ [use_cases.md](OpenClaw/use_cases.md) | Real-world prompt examples for IT support, blue team, red team, purple team, OSINT, homelab, and business operations |
| └ [agent_skill_config.md](OpenClaw/agent_skill_config.md) | Pre-built agent personas, skill configurations, cron jobs, and multi-agent workflow setups |

## 🗂️ Resource Categories

### 1. 🦞 Self-Hosted AI Agent Frameworks

**Purpose**: Deploy persistent AI agents on your own hardware that connect to messaging platforms, tools, and services.

**What's included:**
- **OpenClaw on TrueNAS SCALE** - Full deployment guide for a multi-provider AI agent framework running as a TrueNAS community app. Connects to Telegram, Discord, Slack, and 50+ channels. Can route tasks across configured hosted providers and local Ollama models; verify model IDs, data handling, fallback routes and spending controls before enabling each provider.
- **AnythingLLM AgentFlows** - Custom automation flows for incident response, OSINT collection, log analysis, and security audits running inside a self-hosted AnythingLLM instance.

**Key capabilities:**
- Run on a homelab without a cloud model provider when models, channels, tools, telemetry, and delivery paths are also kept local
- Hosted-provider no-cost access may be available, but models, quotas, eligibility, pricing and data-use terms change; verify them before use
- Local inference with Ollama can keep prompts on-device when models, tools, telemetry and routing remain local; verify the full data path before using sensitive data
- Scheduled automations, cron jobs, and event-driven hooks

---

### 2. 🧠 GenAI / LLM Applications For Security

**Purpose**: Apply large language models to security operations tasks - report generation, log analysis, threat hunting, and SOC automation.

**Key focus areas:**
- Prompt engineering for security workflows - triage, IR, pentest reporting
- RAG (retrieval-augmented generation) for threat intelligence and knowledge bases
- Multi-agent workflows for complex security assessments
- Model routing strategy - knowing when to use local vs. cloud models

**Included resources:**
- `ai_prompts.md` - Comprehensive prompt cheat sheet organized by security domain
- OpenClaw `use_cases.md` - 50+ real-world example prompts covering blue team, red team, OSINT, IT support, and business ops
- OpenClaw `agent_skill_config.md` - Pre-built agent personas for field tech, security analyst, pentester, OSINT researcher, and homelab monitor roles

---

### 3. 📴 Offline & Air-Gapped AI Deployment

**Purpose**: Run AI inference in environments where internet connectivity is restricted or prohibited - classified networks, air-gapped labs, sensitive client engagements.

**Key focus areas:**
- Hardware selection for local inference (GPU/CPU requirements by model size)
- Ollama deployment for offline model serving
- Air-gapped setup and model transfer procedures
- OPSEC considerations for AI in sensitive environments

**Included resources:**
- `offline-llm.md` - Complete guide to building a fully offline LLM system

---

### 4. 🔴 Red Team / Offensive AI Applications

**Purpose**: Use AI to enhance authorized penetration testing and offensive security research.

**Key capabilities (authorized engagements only):**
- Methodology assistance and attack chain planning
- Report writing and finding documentation
- OSINT automation and passive recon
- Payload research and exploit documentation
- CTF assistance and lab environment support

**Included resources:**
- OpenClaw `red-team` and `osint` workspace role ideas (`agent_skill_config.md`) - define persona and scope rules in each workspace's `SOUL.md`/`AGENTS.md`
- `use_cases.md` red team and OSINT sections
- `offensive_ai.md` - treats AI/ML systems themselves as the attack surface (data poisoning, evasion, prompt injection, model extraction), distinct from using AI as an offensive tool

---

### 5. 🔵 Blue Team / Defensive AI Applications

**Purpose**: Augment defensive security operations with AI-assisted detection, analysis, and response.

**Key capabilities:**
- Log analysis and alert triage
- SIEM rule and detection engineering (Wazuh/Sigma)
- Threat intelligence summarization
- Incident response playbook generation
- Security awareness training content

**Included resources:**
- OpenClaw `blue-team` workspace role idea; schedule any digest with `openclaw cron` (see `agent_skill_config.md` › scheduled work)
- `use_cases.md` blue team section

---

### 6. 📊 Assessment & Governance

**Purpose**: Ensure AI/ML components in security are deployed responsibly and effectively.

**Key focus areas:**
- Model risk assessment and validation
- Data privacy and bias mitigation
- Monitoring, drift detection, and retraining
- Ethical and legal compliance for AI in security contexts

## 📖 How To Use These Resources

### For IT & Security Practitioners
1. Start with **OpenClaw README.md** to deploy a self-hosted AI agent on TrueNAS SCALE
2. Once running, apply the **agent_skill_config.md** configurations for your role (IT support, blue team, red team, etc.)
3. Use **use_cases.md** as a daily reference for prompts relevant to your current work
4. Reference **ai_prompts.md** for prompt engineering techniques to improve output quality

### For Blue Teamers & SOC Analysts
- Create a `blue-team` agent (`openclaw agents add <id>`) and put its persona in the workspace `SOUL.md`/`AGENTS.md`
- Schedule a security digest with `openclaw cron` if you want automated CVE and threat briefings
- Use the log analysis and SIEM rule writing prompts in `use_cases.md`
- Connect OpenClaw to Telegram for mobile alert notifications

### For Penetration Testers
- Create `red-team` and `osint` agents (`openclaw agents add <id>`) with scope rules in each workspace's `SOUL.md`/`AGENTS.md`
- Reference `use_cases.md` red team section for methodology, reporting, and tool reference
- Use local Ollama models for sensitive engagement data (select them by the provider/model reference configured on your Gateway; aliases such as `@ollama` exist only if you configured them)

### For Sensitive / Air-Gapped Environments
- Follow `offline-llm.md` for fully offline deployment
- For an air-gapped setup, follow `offline-llm.md` to disable Ollama cloud features and verify the UI, telemetry, embeddings, tools, storage, backups, and network paths; a local inference backend alone does not prove that no data leaves the machine
- Create a `homelab` agent for infrastructure management, following `agent_skill_config.md`

### Customization Tips
- **Adapt agent personas**: edit each workspace's `SOUL.md` / `AGENTS.md`, not JSON config keys (per-agent persona keys are unsupported and can make the gateway reject the config)
- **Adjust model routing**: set each agent's `model` reference; fallback chains belong in the defaults model configuration (`fallbacks` array) for your installed release
- **Modify schedules**: use `openclaw cron` and its version-specific help
- **Extend skill prompts**: Each skill's prompt template is plain text - customize it to reference your specific environment

## ⚠️ Security & Legal Disclaimer

> These resources are provided for **authorized, ethical, and supervised use only.**
>
> Unauthorized use, misuse, or deployment of AI in security testing or operations without proper authorization, governance, and oversight is strictly prohibited.

Always comply with:
- ✅ Written authorization for all security engagements
- ✅ Local, state, federal, and international laws
- ✅ Ethical guidelines for AI usage in security contexts
- ✅ Your organization's governance, privacy, and data-handling standards
- ✅ Platform terms of service for all AI providers used

## 🤝 Contributing

### To Submit New Resources:
1. Fork the repository
2. Add your document, configuration, or guide in the appropriate subfolder
3. Update this README's Folder Contents table with your new file
4. Submit a pull request with a description of the contribution

### Good Contributions Include:
- ✅ Clear naming and consistent file structure
- ✅ Purpose statement and description at the top of each file
- ✅ Reusable and modular configurations/templates
- ✅ Governance and ethical sections where relevant
- ✅ Version history (e.g., `v1.0 – 2026-04-21 – JP`)
- ✅ Tested configurations - note the version/environment it was tested on

## 📚 Resources

**AI Frameworks & Tools:**
- **OpenClaw** - https://openclaw.ai
- **AnythingLLM** - https://anythingllm.com
- **Ollama** - https://ollama.com
- **Hugging Face Models** - https://huggingface.co/models

**AI Systems Engineering:**
- **Machine Learning Systems (MLSysBook)** - https://mlsysbook.ai ([PNWC reading map](mlsysbook-machine-learning-systems.md))

**AI Security Research:**
- **MITRE ATLAS** (AI threat matrix) - https://atlas.mitre.org
- **NIST AI Risk Management Framework** - https://airc.nist.gov/
- **OWASP LLM Top 10** - https://owasp.org/www-project-top-10-for-large-language-model-applications

**LLM Providers:**
- **Groq** - [models](https://console.groq.com/docs/models), [rate limits](https://console.groq.com/docs/rate-limits), and [deprecations](https://console.groq.com/docs/deprecations)
- **Google Gemini API** - [models and context windows](https://ai.google.dev/gemini-api/docs/models), [pricing and data-use terms](https://ai.google.dev/gemini-api/docs/pricing), and [Google AI Studio](https://aistudio.google.com)
- **Anthropic Claude** - [models](https://docs.anthropic.com/en/docs/about-claude/models) and [pricing](https://www.anthropic.com/pricing)

Provider model availability, context limits, quotas, pricing and data-use terms vary by plan and change over time. Google states that content submitted on the Gemini API Free tier may be used to improve its products; do not send sensitive security or client data through a no-cost tier without reviewing its current terms and obtaining the required approval.

## 🔗 Quick Links

- [🏠 Main Repository](../README.md)
- [🔍 OSINT Resources](../OSINT/OSINT_GUIDE.md)
- [📑 PDF Library](../PDF/)
- [📋 Checklists](../Checklists/)

<a id="related-files"></a>
## 📎 See Also

- [WebAppSecurity/owasp-cheat-sheet-series.md](../WebAppSecurity/owasp-cheat-sheet-series.md#ai-llm--agent-security) - OWASP prompt injection, AI agent, MCP and RAG cheat sheets
- [offensive_ai.md](offensive_ai.md) - Adversarial ML and offensive AI techniques
- [offline-llm.md](offline-llm.md) - Air-gapped LLM deployment with Ollama + AnythingLLM
- [ai_prompts.md](ai_prompts.md) - Prompt engineering cheat sheet for security workflows
- [Domain Vocabulary & Terminology-Driven Prompting](domain-vocabulary-and-terminology-driven-prompting.md) - task-specific professional vocabulary discovery and prompt comparison.
- [OpenClaw/README.md](OpenClaw/README.md) - OpenClaw agent framework on TrueNAS SCALE
- [AnythingLLM/README.md](AnythingLLM/README.md) - AnythingLLM AgentFlow configurations
- [../OSINT/OSINT_GUIDE.md](../OSINT/OSINT_GUIDE.md) - OSINT workflows that AI automates
- [../Tradecraft/av-edr-evasion.md](../Tradecraft/av-edr-evasion.md) - AV/EDR evasion context for offensive AI research
- **Advanced developer handbook:** [Local AI coding benchmarks](../Programming/Handbook/local-ai-coding-benchmarks.md) · [Multi-agent development](../Programming/Handbook/multi-agent-development.md) · [Specification & test-driven AI](../Programming/Handbook/spec-and-test-driven-ai.md) · [Reusable AI skills & instructions](../Programming/Handbook/reusable-ai-development-skills.md).
- **Developer handbook:** [Software Engineering & Developer Productivity Handbook](../Programming/Handbook/README.md) · [Applied reference](../Programming/Handbook/ai-development-operating-model.md).
- **Additional development resources:** [CLI & Reproducible Development Environments](../Programming/development-environment.md).
- **Development reference:** [AI Coding & Self-Hosted Agents](../Programming/ai-assisted-development.md).
- **Algorithm fundamentals for AI & ranking:** [Algorithms & Computational Foundations](../Algorithms/README.md) connects similarity/recommendation, graph ranking, statistical anomaly detection, decision thresholds, data poisoning, and resource complexity. Start with [Detection & Recommendation Algorithms](../Algorithms/detection-and-recommendations.md) and [Search & Ranking](../Algorithms/search-sorting-and-indexing.md) before translating a model score into an operational decision.
- **Related Research:** [h4cker AI-security resources](https://github.com/The-Art-of-Hacking/h4cker/tree/master/ai/ai-security), [prompt-injection research](https://github.com/Joe-B-Security/awesome-prompt-injection) and [PNWC's curated project map](../Documentation/awesome-hacking-collections-integration.md).
- **External enrichment and privacy:** The [Security API Catalog](../Documentation/security-public-api-catalog.md) documents threat feeds, provenance and safer handling of API responses for agent workflows. Check customer-data transfer restrictions before feeding third-party services or LLMs.
- **Security evals:** [Promptfoo LLM and agent security testing](llm-security-evaluation-promptfoo.md) adds synthetic prompt-injection, retrieval and privileged-tool boundary testing, plus provider privacy cautions.

---

<div align="center">

**🤖 Use These Resources Responsibly: Authorization is MANDATORY**

*AI tools are powerful - use them ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **CRITICAL: These are ATTACK TECHNIQUES - Written authorization is REQUIRED** ⚠️

⚠️ **Unauthorized activity may violate law, contract, or policy depending on conduct, authorization, and jurisdiction. Obtain the authorization required for your activity and follow the agreed scope.** ⚠️

⚠️ **ALWAYS obtain explicit written authorization before using any technique** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
