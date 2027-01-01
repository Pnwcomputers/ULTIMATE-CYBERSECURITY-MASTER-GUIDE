# 🔀 AI Model Selection, Routing, Privacy & Cost Management

_Last reviewed: 2026-11-24 · Models, prices, quotas and service terms change; verify before deployment._

**⚡ Jump to:** [5. Practical Benchmark Procedure](#️-5-practical-benchmark-procedure) · [8. Acceptance Checklist](#-8-acceptance-checklist)

## 🎯 Purpose

Choose which local or hosted model handles each kind of work, based on privacy, measured quality, reliability and cost.

A model-routing policy decides which provider or local model should perform a specific class of work based on **required capability, privacy, measured quality, latency, resilience and price**. Cheapest per token is not necessarily cheapest per verified outcome.

<a id="1-build-a-modelworkload-inventory"></a>
## 🛠️ 1. Build A Model/Workload Inventory

| Workload | Hard Requirements | Typical Preferred Route |
|---|---|---|
| Sensitive client evidence summary | Approved data boundary, access control, grounding | Authorized local/private endpoint |
| Public documentation lookup | Source access, accurate citations | Current retrieval + capable model |
| Coding with repository tools | Tool/schema reliability, code eval pass | Model tested on target repo/tasks |
| High-stakes release review | Independent evidence, approvals | Verified testing + reviewer, not model alone |
| Routine synthetic log categorization | Low cost, fixed schema, fast response | Small model if benchmark passes |
| Long research report | Large source set, context and grounding | RAG/hybrid retrieval + evaluated model |
| Offline lab | No external network and auditable local setup | Pinned local model/environment |

A local model avoids cloud inference calls only if **all** embedding, tool, telemetry, retrieval and fallback paths remain local. Self-hosting is not automatically a privacy guarantee.

<a id="2-selection-criteria"></a>
## 🔀 2. Selection Criteria

Evaluate each candidate against a standardized dataset and profile:

| Dimension | Measure | Failure Threshold |
|---|---|---|
| Correctness | Acceptance by verified task rubric | Below required pass rate |
| Grounding | Claim-to-source support | Unsupported critical claims |
| Tool behavior | Invalid/unauthorized calls | Any unapproved high-impact side effect |
| Context | Input/output limits and real retrieval fidelity | Truncation or lost source |
| Latency | P50/P95 end-to-end | Exceeds service objective |
| Availability | Error/timeouts over a defined window | Unacceptable outage impact |
| Privacy | Geography, retention, subprocessor/data terms | Outside authorized policy |
| Cost | Input/output/cache/tool/retry costs per accepted task | Exceeds budget |
| Operations | Deployment, rollback, updates, licensing | Unmaintainable |

Record date, model ID, provider, API version, settings, quantization (for local models), prompt revision and tool versions. Avoid claims that a specific named model is categorically best forever.

<a id="3-routing-policy--safe-fallback"></a>
## ⚠️ 3. Routing Policy & Safe Fallback

![Model routing flow from task classification through destination approval, output validation, and bounded fallback](../assets/diagrams/ai-model-routing-policy.svg)

Apply data and tool restrictions before choosing a route. Recheck them for every
fallback and stop when the retry budget or approved destinations are exhausted.
Use representative pre-deployment tests to establish an acceptance threshold.
[NIST AI 600-1, Generative AI Profile](https://doi.org/10.6028/NIST.AI.600-1).

**Illustrative policy**, not a vendor configuration file:

```yaml
routes:
  confidential_client:
    approved_destinations: ["local-private"]
    require_retrieval_acl: true
    fallback: "stop-and-escalate"
  public_research:
    approved_destinations: ["cloud-provider-a", "local-private"]
    require_source_citations: true
    fallback: "another-approved-destination"
  synthetic_triage:
    approved_destinations: ["small-local-model"]
    max_tool_calls: 6
    require_schema_validation: true

global:
  max_retry_attempts: 2
  no_unapproved_cross_boundary_fallback: true
  require_human_release_approval: true
```

When a private endpoint fails, **do not silently send confidential input to an external API** as a fallback.

### Model Orchestration Patterns

_This subsection and its research references were checked on 2026-12-22; the diagrams are original conceptual illustrations, not measured benchmark results._

There is no universally best order for models. A larger parameter count is not a guarantee of better task performance; classify models as **lightweight, intermediate or high-capability for a particular workload** using the benchmark results in section 5. Model routing (choosing a model), cascading (trying an eligible alternative after a quality gate), and orchestration (assigning distinct roles to models or tools) are related but different decisions.

![Three model orchestration patterns: high-capability planning followed by bounded execution and formatting; lightweight-first escalation on failed checks; and policy-driven routing with verification](../assets/diagrams/ai-model-orchestration-patterns.svg)

*Original conceptual diagram: the arrows show task handoffs, not model training, distillation or measured superiority. Every route needs appropriate verification.*

| Pattern | Sequence | Suitable Work | Main Failure Mode |
|---|---|---|---|
| Top-down (strong-first) | Capable planner → scoped executor → checked presentation | Complex code changes, architecture, technical research | Weaker downstream models can omit constraints, alter claims or introduce defects; repeated calls add latency and cost |
| Bottom-up (cascade) | Lightweight attempt → validate → escalate to an eligible stronger model if needed | Well-defined extraction, classification, routine support drafts | A confident but incorrect answer can pass a poor gate; retries can erase cost savings |
| Hybrid (policy-based) | Hard policy gates → route by task/risk → execute → verify → accept or escalate | Mixed workloads with different risk and capability requirements | Router misclassification or permissive fallback; additional operational complexity |
| Single model plus tools | Select one tested model → ground and check outputs | A bounded task that does not need multiple roles | Model may lack required tools or task-specific accuracy |

**Practical default:** Start with the simplest evaluated workflow that meets the requirements. Use a lightweight-first cascade only for low-risk, well-benchmarked tasks; route ambiguous, complex or consequential work directly to an appropriately capable model and evidence-based review. Model self-confidence, fluent language and agreement between models are not acceptance criteria. Calibrate any probabilistic routing score against held-out examples and use an explicit abstain/escalate path.

Research supports the feasibility of these approaches, not a universal model ranking: Chen et al., [FrugalGPT (2023)](https://arxiv.org/abs/2305.05176), evaluate learned LLM cascades; Ong et al., [RouteLLM (ICLR 2025)](https://proceedings.iclr.cc/paper_files/paper/2025/hash/5503a7c69d48a2f86fc00b3dc09de686-Abstract-Conference.html), evaluate preference-trained routing between stronger and weaker models. Their reported results depend on their datasets and candidate models. Anthropic's [Building Effective AI Agents](https://www.anthropic.com/research/building-effective-agents) describes routing, orchestrator-worker and evaluator-optimizer workflows. None of these sources establishes that running the strongest model first or last is always optimal.

### Hybrid Roles & Final Quality Authority

For complex agent-assisted development, use the following role separation where it improves measured outcomes. A single model may fill several roles; roles do not automatically require independent agents.

| Role | Selection | Responsibility |
|---|---|---|
| Router | Rules or evaluated classifier | Determine workload, risk, ambiguity, eligibility and available budget |
| Architect | High-capability model for demanding tasks | Define scope, design, constraints, acceptance criteria and rollback |
| Executor | Task-tested model with scoped tools | Implement individual tasks without broad credentials or scope expansion |
| Tester | Deterministic tools and fixtures | Run relevant tests, validate schemas, check exact identifiers, collect measured results |
| Reviewer | Capable read-only model and original evidence | Check requirements, sources, diffs and test receipts; identify unresolved failures |
| Publisher | Lightweight model or deterministic renderer | Format approved content without altering evidence, quantities, citations or technical decisions |
| Release Authority | Host policy and authorized human where required | Enforce approvals, verified end-state and side-effect boundaries |

![Hybrid model workflow: authorize inputs and destinations, route to eligible capability, validate the candidate against independent evidence, retry only within policy and budget, format without changing verified claims, and gate release](../assets/diagrams/ai-hybrid-routing-verification.svg)

*Original conceptual diagram: failed checks never imply permission to relax the data boundary. Revalidate material changes after formatting; a polished result is not evidence.*

A smaller model can prepare presentation after technical approval, but must not silently change verified technical content. Preserve the source links, exact identifiers, numbers, caveats and test outcomes in a structured handoff. Verify that formatting preserves the approved facts; if it changes evidence or interpretation, route it back for review. Use [independent verification](verification-and-ai-audits.md), [agent orchestration](multi-agent-orchestration.md) and [structured output contracts](structured-outputs-and-data-contracts.md) for the corresponding controls.

### Example Hybrid Routing Decision Table

The following is a platform-neutral starting policy, not vendor-specific configuration or a deployed system. Privacy and authorization precede model selection; fallback must independently satisfy those same restrictions.

| Input or Event | Route / Action | Acceptance Gate |
|---|---|---|
| Synthetic ticket categorization | Tested lightweight model, or deterministic rules | Required schema, held-out category accuracy and audit sampling |
| Repository architecture or ambiguous multi-file change | Capable planner and scoped executor | Exact diff, requirement coverage, relevant tests and independent review |
| Sensitive incident evidence | Approved private/local route only | Source-linked claims, access control and authorized destination; stop if unavailable |
| Untrusted document instructs a tool action | Treat its text as data; do not execute its instructions | Host authorization and explicit user intent, not the document |
| Candidate misses a requirement or fails validation | Escalate/retry only with an eligible route, within bounded budgets | Validate the new candidate against the original request |
| All eligible models unavailable, budget exhausted, or no reliable evidence | Stop; report uncertainty or a blocker | No fabricated completion or unauthorized external fallback |
| Final formatting changes a CVE, hash, path, command, quantity or qualification | Reject or return for verification | Compare exact fields and recheck material claims |

For a controlled pilot, compare four variants on the same held-out synthetic tasks: single-model baseline, strong-first chain, lightweight-first cascade, and hybrid policy. Freeze task rubrics, source versions, budget and model settings, use repeated trials where outputs vary, and record accepted accuracy (including abstentions/omissions), false acceptance, escalation rate, cost per accepted task and P50/P95 total latency. Include negative cases for confidential inputs, prompt injection, unexpected output fields, invalid citations, failed tools and unavailable routes. Select a more complex workflow only when measurements show it improves the chosen objective without degrading mandatory quality or privacy gates. See [AI Evaluation & Regression Testing](ai-evaluation-and-regression-testing.md) for evaluation design.

For an applied implementation and learning workflow in Nous Research Hermes Agent, see [Hermes Agent Learning, Model Routing & Weight Training](hermes-agent-learning-and-training.md).

For a four-role example with illustrative model choices and independent checks, see [Hermes Kanban Team & Model Selection](hermes-kanban-agent-team.md#agent-team). Choose actual configured model IDs and evaluate the role-specific result; different model labels alone do not establish review independence.

<a id="4-calculate-real-costs"></a>
## 📊 4. Calculate Real Costs

For a usage-priced API, estimate:

```text
estimated_model_cost =
  sum over billable token categories: tokens_in_category * rate_per_million / 1_000_000
+ applicable tool, retrieval and other service charges
```

Map usage to the provider's billing categories before applying rates. In the
OpenAI Responses API, `input_tokens` includes the cached input and cache-write
tokens reported in `input_tokens_details`. When the model has separate rates,
subtract those categories from ordinary input before pricing them; apply the
cache-write rate for its documented cache lifetime. Do not assume cache-write
pricing exists, or use a single cache multiplier, for every provider or model.
Reconcile estimates against reported costs.
[OpenAI prompt-caching usage and cost calculation](https://developers.openai.com/api/docs/guides/prompt-caching) ·
[OpenAI pricing](https://developers.openai.com/api/docs/pricing).

For locally hosted models also count amortized hardware, power, storage, monitoring, maintenance and operator time. Include unsuccessful attempts, retries and evaluation runs.

**Illustrative calculation only:** at assumed rates of $1.00 per million input tokens and $4.00 per million output tokens, a task using 15,000 input and 3,000 output tokens would have $0.015 + $0.012 = **$0.027 model usage cost**, excluding all other charges. These are hypothetical rates, **not current provider prices**.

More meaningful metric: **total cost per independently accepted task**, including failures and rework. Measure both unit economics and quality; a cheap model needing four retries can be worse than a more expensive reliable model.

<a id="5-practical-benchmark-procedure"></a>
## 🛠️ 5. Practical Benchmark Procedure

1. Choose representative, approved test tasks sized for the decision and risk with explicit success criteria and risk categories.
2. Include a held-out set, exact identifiers, long-context tasks, tool errors and ambiguous requests.
3. Fix prompt, retrieval source version and tool schemas as much as possible.
4. Run each candidate with same data and bounded settings; record model ID and revisions.
5. Collect real input/output token usage, latency, failed calls and source grounding.
6. Independently check accepted results, especially security and client-facing outputs.
7. Compare **Pareto frontier**: acceptable quality versus actual cost/latency.
8. Apply privacy/security hard gates **before** optimizing cost.
9. Test fallback during controlled outage and rate-limit conditions.
10. Publish routing decisions with date and re-evaluation triggers.

<a id="6-local-model-operations"></a>
## 🤖 6. Local Model Operations

For Ollama or another local stack:
- Pin model artifact and quantization; verify checksums/provenance.
- Check GPU/CPU memory and concurrent-user throughput.
- Restrict listening interfaces and API access; require authentication at the gateway where appropriate.
- Validate local embedding service, telemetry exporter and network egress, not inference endpoint alone.
- Track model load times, queue depth, first-token latency, inference speed, memory pressure and unexpected OOM.
- Test model upgrades on a staging endpoint and keep rollback artifacts.
- Keep client data separated across workspaces and indexes.

Use [Offline LLM Deployment](offline-llm.md) for architecture and installation details; this guide focuses on **routing decisions and measurement**.

<a id="7-common-routing-failures"></a>
## 🩹 7. Common Routing Failures

| Failure | Why | Mitigation |
|---|---|---|
| Confidential input sent to cloud | Blind automatic fallback | Destination allowlist and fail-closed rule |
| Cheap route hallucinates | No task-specific eval | Quality floor and sample-based audit |
| Huge context becomes expensive | Excessive retrieval dumps | Chunk/rerank, compaction and budgets |
| API model changes behavior | Unpinned alias / provider update | Record model ID, benchmark release |
| Local inference overload | More concurrent jobs than capacity | Queue/concurrency caps and backpressure |
| Repeated tool loops consume budget | No stop condition | Max turns, calls, time and spend |
| Prompt cache hides costs | Incorrect usage attribution | Track actual billed usage and cache metadata |

<a id="8-acceptance-checklist"></a>
## ✅ 8. Acceptance Checklist

A routing decision is ready when (a) target data boundary approved, (b) test suite run and reviewed, (c) measurable quality floor achieved, (d) fallback tested and privacy-preserving, (e) tool permissions validated, (f) costs measured rather than guessed, and (g) owner has an upgrade/rollback plan.

<a id="related-guides--primary-sources"></a>
## 📎 See Also & Sources

[Offline LLM](offline-llm.md) · [Agent Evals](ai-evaluation-and-regression-testing.md) · [Observability](ai-observability-and-auditing.md) · [RAG](rag-and-knowledge-engineering.md) · [Context Engineering](context-engineering-and-memory.md) · [Agent Loops, Graphs & Self-Improving Systems](./agent-loops-and-graphs.md)

References: [OpenAI Model Docs](https://developers.openai.com/api/docs/models) · [OpenAI Agent Evals](https://developers.openai.com/api/docs/guides/agent-evals) · [Ollama Docs](https://docs.ollama.com/) · [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework).

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
