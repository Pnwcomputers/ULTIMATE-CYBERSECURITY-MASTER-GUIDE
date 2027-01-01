# 🧭 Domain Vocabulary Discovery & Terminology-Driven AI Prompting

_Last reviewed: 2027-01-01_

> [!NOTE]
> This is a source-informed prompting workflow, not a claim that a particular number of keywords improves every model. The term banks and prompts are original illustrative examples; no live model A/B benchmark was performed.

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

## 🎯 Purpose

Find the 10–20 most useful terms, phrases and professional concepts for a task before asking an AI to perform it. Use those terms to describe the intended method, deliverable, constraints and evidence more precisely, whether researching an unfamiliar profession, coding, troubleshooting, designing hardware or conducting authorized defensive security work.

## ⚙️ Function

Translate an everyday request into a small, verified domain vocabulary; map concepts to concrete instructions; test the resulting prompt against a plain-language baseline; and retain only useful terminology in an approved project glossary.

## 🏆 Goal

Get more relevant, specific, actionable and verifiable AI output, not merely a more technical-sounding answer. The reader should be able to identify the right discipline, discover its language, explain unfamiliar terms, ask better follow-up questions and independently assess the result.

## 📋 When To Use

- You know what you want to accomplish but not how practitioners describe it.
- You need the correct names for procedures, deliverables, quality standards, job responsibilities, mistakes or testing methods.
- Search results are irrelevant because your wording is generic or uses the wrong acronym.
- An assistant repeatedly omits important requirements or confuses similar technical concepts.
- You are creating reusable prompts, skills, agent instructions or a retrieval-augmented generation (RAG) knowledge base.

If your task is already precise, skip the discovery step. Never delay urgent human escalation, authorization or safety measures merely to improve a prompt.

## 📑 Table Of Contents

- [Why Terminology Helps](#-why-terminology-helps)
- [Discovery Workflow](#️-discovery-workflow)
- [Copyable Prompts](#-copyable-prompts)
- [Starter Term Banks](#️-starter-term-banks)
- [Worked Prompt Transformations](#-worked-prompt-transformations)
- [Evaluate Prompt Return](#-evaluate-prompt-return)
- [Integrate Into Agent, Retrieval & Project Workflows](#-integrate-into-agent-retrieval--project-workflows)
- [Troubleshooting](#-troubleshooting)
- [Verification Record](#-verification-record)
- [See Also](#-see-also)

<a id="why-terminology-helps"></a>
## 🧠 Why Terminology Helps

A domain is a particular field of work or knowledge. Its vocabulary includes not only nouns but also actions, methods, artifacts, failure modes, constraints, standards and quality measures. A useful expression such as “reproduce the defect on a minimal fixture” conveys a different action from “fix the code.”

This guide calls the method **terminology-driven prompting** or **domain vocabulary discovery**. These are descriptive labels, not a standardized prompting technique or a proprietary product.

| Related Concept | What It Contributes |
|---|---|
| Domain terminology / controlled vocabulary | Common names for concepts; reduces ambiguity when context is specified |
| Taxonomy | Groups related concepts into categories; useful for discovering missing topics |
| Ontology | Describes concepts and relationships; use when distinctions and relationships matter |
| Glossary / thesaurus | Definitions, synonyms, broader/narrower terms and alternate labels |
| Query expansion | Reformulates a search using useful related terms or aliases; may broaden or distort results |
| Context engineering | Selects and organizes the evidence, definitions and constraints available to a model |
| Metaprompting | Uses a prompt to help write or critique another prompt; output still requires review |
| Prompt evaluation | Tests whether wording improves actual results on representative inputs |

[Google's prompt design guidance](https://aistudio.google.com/docs/prompting-strategies) recommends clear instructions and iterative refinement. [OpenAI's prompting guide](https://developers.openai.com/api/docs/guides/prompting) recommends task-specific details, examples and evaluation when changing prompts. [Anthropic's overview](https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/overview) starts with explicit success criteria, a draft prompt and empirical tests. These recommendations motivate the workflow; none establishes a universal “magic” list of 10–20 words.

The information-retrieval literature discusses vocabulary mismatch, thesaurus-based query expansion and iterative relevance feedback ([Manning, Raghavan & Schütze, Introduction to Information Retrieval, ch. 9](https://nlp.stanford.edu/IR-book/pdf/09expand.pdf)). Finding the right terminology can improve search coverage, but retrieval relevance is distinct from model-answer quality. Unrelated synonyms can introduce query drift. Technical wording is not proof of expertise, correctness, credentials, authorization or model training.

Use plain English for the objective and precise technical phrases for decisions that require a shared meaning. Define unfamiliar terms once, include the applicable version or environment, and leave irrelevant jargon out.

<a id="discovery-workflow"></a>
## 🛠️ Discovery Workflow

| Stage | Result |
|---|---|
| 1. Describe the task | Plain-language goal, user, role, input, output, scope and constraints |
| 2. Find the discipline | Relevant profession, work role, specialty and process stage |
| 3. Collect candidates | Terms from primary documentation, standards, glossaries and practitioner workflows |
| 4. Normalize & verify | Canonical name, aliases, meaning, source, scope and version |
| 5. Rank by utility | A shortlist of roughly 10–20 relevant terms; fewer if warranted |
| 6. Compose the task | Convert selected terms into concrete requirements and an output contract |
| 7. Evaluate & revise | Compare against baseline prompts, verify claims and discard distracting terms |
| 8. Save & maintain | Approved glossary, prompt version, evaluation evidence, expiry/review date |

### 1. Frame The Work Before Searching

Write a sentence containing the action, object, purpose and expected result. Identify the role doing the work and who will receive the result. Record platform, version, jurisdiction if relevant, constraints, current workflow stage and what must not happen.

Example: “I need to diagnose intermittent connectivity on an authorized office network and produce a read-only diagnostic decision tree for the onsite technician; no production changes.” That description is more useful than “find networking words.”

A profession, a job title, an industry and a work role are different search inputs. A small-business IT technician may perform network administration, service desk, system recovery and security triage within the same job. The [NICE Framework explanation of occupations, jobs and work roles](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/occupations-jobs-and-work-roles) illustrates why discovering the responsibility is preferable to assuming one job title defines the work.

### 2. Search For Multiple Kinds Of Terms

Aim for a mixed shortlist rather than twenty synonyms for the same idea.

| Category | Examples Of What To Look For |
|---|---|
| Role & specialty | Who does this work; alternate titles; adjacent disciplines |
| Task & process | Verbs, lifecycle stages, workflows, diagnostic methods |
| Objects & components | Systems, resources, artifacts, interfaces, materials |
| Deliverables | Report, runbook, decision tree, schema, test fixture, acceptance record |
| Quality & measurement | Units, error metrics, tolerances, thresholds, pass/fail criteria |
| Failure modes & exclusions | Known mistakes, edge cases, ambiguity, out-of-scope work |
| Governance & standards | Authorization, safety, compliance boundaries, normative terminology |
| Search aliases | Acronym expansions, manufacturer wording, alternative names, exact error phrases |

Use searches such as the following, substituting the actual domain and version:

```text
[task] terminology glossary reference
[profession] tasks work roles skills taxonomy
[process] lifecycle workflow stages deliverables
[product and version] official documentation [symptom or action]
[domain] standards vocabulary definitions
[task] acceptance criteria quality measures failure modes
[unfamiliar phrase] meaning vs [similar phrase] [domain]
site:[authoritative domain] "[exact error or term]"
```

Search separately for methods, failure modes and outputs. If using role or industry searches, look for task statements, not just job advertisements. Quote literal errors, rule IDs and protocol names; record alternate spellings for search only. Do not paste confidential identifiers, credentials, proprietary logs or personal information into external search tools.

### 3. Choose Good Sources

| Source | Best Use |
|---|---|
| [NIST CSRC Glossary](https://csrc.nist.gov/glossary) | Security/privacy terms; inspect and cite the original publication for the relevant meaning |
| [NICE Framework](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center/about) | Cybersecurity task, knowledge and skill statements, work roles and competency areas |
| [O*NET Occupation Details](https://www.onetonline.org/help/online/details) | Occupation-specific duties, alternate role titles, software skills and work activities |
| [MITRE ATT&CK](https://attack.mitre.org/resources/faq/) | Common labels for observed adversary behavior and defensive mapping; not proof of attribution |
| [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) | Incident response in cybersecurity risk-management context |
| [GitHub Pull Request Documentation](https://docs.github.com/en/pull-requests) | Branch, review, change proposal and merge vocabulary |
| [Repository Glossary](../GLOSSARY.md) & canonical guides | Project-local meanings, related procedures and upstream sources |
| Vendor manuals / official API reference | Commands, actual parameter names, product-specific capabilities and supported versions |
| Standards bodies / professional associations / official training | Domain definitions, methods, safety requirements and qualifications |
| Papers, credible textbooks, practitioner literature | Conceptual background, competing terminology and methods; distinguish evidence from opinion |

Start with the organization responsible for a standard or product, and open the source itself. Check scope, publication status, edition, model/OS version and context before adopting a definition. NIST's glossary explicitly cautions that definitions can differ across source publications; a single glossary entry is not necessarily the preferred usage everywhere. A search snippet, AI-generated list, commercial blog or copied citation is a discovery lead, not independent verification.

For broader industries, use occupational taxonomies to locate the role, then the relevant standards body, manufacturer or professional body for task-specific terms. Use the appropriate local or national sources for jurisdiction-sensitive vocabulary. Do not infer legally regulated qualifications from a role name.

### 4. Build A Source-Aware Term Register

For each candidate, keep:

| Field | Example |
|---|---|
| Canonical term | Regression test |
| Search aliases | Regression testing; regression suite |
| Definition in context | Test intended to detect unwanted behavior changes after a revision |
| Category | Verification / software development |
| Scope | Existing application behavior; not a claim of full correctness |
| Source | Exact authoritative page URL and relevant section or edition |
| Why it matters | Helps request evidence that a fix did not break previously working cases |
| Status | Candidate, source-checked, conflicting, rejected or unknown |
| Review information | Checked date, reviewer, applicable version, next review trigger |

Deduplicate spelling variants but retain search aliases. Keep acronym expansions; for instance, “IR” could refer to incident response, information retrieval or infrared, depending on the task. Do not collapse related-but-different terms: authentication is not authorization; a backup is not proof of recoverability; a CVE identifier is not a severity score; a test that passes is not necessarily a regression test.

### 5. Rank The Shortlist

“Top” means most useful for this specific task, not most frequent on the web. Use this optional editorial scoring rubric for candidates that have a suitable meaning and source:

| Criterion | Points |
|---|---|
| Direct relevance to the actual task | 0–3 |
| Clarifies a decision, action or requirement | 0–3 |
| Source authority and contextual fit | 0–2 |
| Improves testability or output specificity | 0–2 |

Maximum 10 per candidate. Reject incorrect, unsupported, unsafe or out-of-scope terms regardless of score. Use scores to make the editorial choice visible, not as statistical confidence. If two terms tie, favor the one that avoids ambiguity or covers an otherwise missing stage. Include fewer than ten if only a few are useful, and do not manufacture definitions to hit a count.

When ranking by frequency instead, specify the sample corpus, inclusion dates, source types, deduplication and counting method. A self-generated list is not a measured industry frequency ranking.

<a id="copyable-prompts"></a>
## 💬 Copyable Prompts

### Vocabulary Research Prompt

```text
I am trying to [plain-language task and desired deliverable].
Environment/version: [known facts; mark unknowns].
Audience: [who will use the result].
Scope and exclusions: [authorization, privacy, no-write limits].

Before performing the task:
1. Identify the relevant discipline(s), industry, work role(s) and workflow stage.
2. Find about 10–20 high-utility professional terms and multiword phrases.
   Cover process, methods, artifacts, quality criteria, failure modes and
   applicable constraints; do not pad with generic buzzwords.
3. Search official documentation, standards, occupational taxonomies and
   credible domain references. Inspect each applicable source. If research
   tools are unavailable, label terms CANDIDATE / UNVERIFIED, not sourced.
4. Return term | aliases | plain-English meaning | contextual use |
   why it matters | source URL/section/version | status | priority.
5. Distinguish similar terms. Flag missing facts and disputed meanings.
6. Select a smaller set for the actual prompt. Explain what specific
   requirement each selected concept adds. Do not execute the task yet.
```

### Prompt Rewrite & Review

```text
Given my original request and the reviewed term register:
- Preserve my original goals, constraints, authorization and facts.
- Rewrite the request using only terms that clarify a real requirement.
- Define ambiguous terms; do not invent standards, tools or capabilities.
- Specify the role as a perspective, not a claim of credentials.
- Separate context, task steps, exclusions, expected deliverable,
  acceptance criteria, evidence standard and stop/approval conditions.
- Return a concise version and a detailed reusable version.
- Show what changed, why, and anything that needs my decision.
Do not perform external actions or change files while rewriting.
```

### Short Everyday Prompt

```text
What is the professional terminology for [what I am trying to accomplish]?
Give me the 10–20 most applicable terms, define them in plain English,
distinguish easily confused terms, and point to sources I can actually
check. Tell me which terms will improve my request and then rewrite it
without changing my intent. Mark any unsupported claims as unverified.
```

### Ask For Missing Vocabulary After A Poor Answer

```text
Compare this answer against the intended task and its acceptance criteria.
Identify specific omitted concepts, steps, artifacts or failure modes.
Which verified domain terms would express the missing requirements?
Propose only changes that fix these observed gaps. Keep the original
scope, and do not claim improvement until the revised prompt is evaluated.
```

<a id="starter-term-banks"></a>
## 🗂️ Starter Term Banks

These are curated **candidate** shortlists, not a survey of the most common terms or a complete standards glossary. Each group has 12 terms. Verify them for the particular task and source before use; a bank is a discovery aid, not a prompt to paste wholesale. Choose only those that materially constrain the desired work.

| Task / Discipline | Candidate Vocabulary (12 Terms) |
|---|---|
| Incident response & SOC | Alert triage, severity, event correlation, indicator of compromise (IoC), telemetry, timeline reconstruction, evidence preservation, containment, eradication, recovery, false positive, lessons learned |
| Defensive detection engineering | Detection hypothesis, log source, field normalization, detection logic, enrichment, true positive, false negative, alert threshold, baseline behavior, rule tuning, test fixture, coverage gap |
| IT support & troubleshooting | Symptom, scope of impact, reproducibility, known-good baseline, fault isolation, root cause, dependency, diagnostic evidence, workaround, remediation, rollback, validation |
| Networking & infrastructure | Network topology, VLAN, subnet, default gateway, DHCP lease, DNS resolution, routing table, packet loss, latency, jitter, link negotiation, failover |
| Data recovery & forensics | Evidence acquisition, chain of custody, write blocker, forensic image, hash verification, read error, source media, working copy, artifact, metadata, recovery destination, integrity check |
| Software development & release | Reproduction steps, minimal reproducible example, specification, acceptance criteria, interface contract, dependency pinning, unit test, integration test, regression test, code review, continuous integration (CI), rollback |
| Secure software & assessment reporting | Threat model, trust boundary, attack surface, asset inventory, authorization scope, vulnerability, exploitability, impact, compensating control, remediation, retest, residual risk |
| AI research & agent engineering | System instruction, context window, grounded response, retrieval, query expansion, prompt injection, tool contract, least privilege, structured output, evaluation fixture, provenance, human approval |
| Documentation & technical writing | Audience, prerequisite, procedure, reference, tutorial, runbook, canonical source, reproducible example, expected result, failure handling, cross-reference, revision history |
| Electronics enclosure / CAD / additive manufacturing | Parametric model, tolerance, clearance, wall thickness, fillet, chamfer, draft angle, rib, boss, overhang, print orientation, serviceability |
| Business operations & project management | Scope, deliverable, stakeholder, milestone, dependency, acceptance criteria, change request, risk register, issue log, escalation, handoff, retrospective |
| Source research & public-information verification | Research question, primary source, secondary source, evidence register, provenance, corroboration, source date, confidence, ambiguity, alternative hypothesis, data minimization, citation |

For example, in an enclosure task, “clearance” should become a request to specify and verify assembly clearance for a named printer/material and mating features; “fillet” should specify where to round geometry and why. For a beginner audience, explain both the technical phrase and its practical consequence. Do not invent numeric tolerances without measurement, process data or a design requirement.

## 🧪 Worked Prompt Transformations

### Defensive Log Triage

**Before:** “Look at these logs and tell me what's bad.”

**After:**

```text
Review only the provided synthetic authentication events as a defensive
SOC triage assistant. Group related events and reconstruct a UTC timeline.
For each alert record evidence (event IDs and timestamps), severity rationale,
possible benign explanations, corroboration needed, and confidence/unknowns.
Distinguish an observed event from an indicator of compromise or confirmed
incident; do not assert attribution. Produce a triage table and read-only
verification plan. Do not contact hosts, alter accounts or perform containment.
```

Terms that change the result: event correlation, timeline, evidence, false positive, severity and corroboration. The method asks for artifacts and distinctions rather than a security-sounding persona.

### IT Network Troubleshooting

**Before:** “Fix the network; it keeps dropping.”

**After:**

```text
Produce an inspection-first diagnostic decision tree for intermittent
connectivity on an authorized office network. Ask for affected endpoints,
topology, OS/device versions and outage times. Distinguish link negotiation,
DHCP lease, default gateway, DNS resolution, packet loss and latency.
For each hypothesis list a read-only observation, expected result,
interpretation, and next step. Preserve existing configurations. Label
unknowns and request approval before any restart or configuration change.
```

Terms distinguish the layers to investigate; they do not establish which layer is faulty.

### Software Change Review

**Before:** “Make this code better.”

**After:**

```text
Inspect the supplied defect report and repository baseline. Produce a minimal
reproduction, proposed narrow change, acceptance criteria and a regression
test plan. Preserve interface contracts and unrelated behavior. Report the
exact tests actually run, results, and unresolved risks. Work on a review
branch and do not merge or deploy. If evidence or access is missing, stop
at the appropriate review checkpoint.
```

Terms such as regression test, interface contract and acceptance criteria make quality measurable. A prompt cannot create a branch or run a test without a capable, authorized tool.

### Product Design & 3D Printing

**Before:** “Design a strong, nice-looking electronics case.”

**After:**

```text
Create a design study for a printable enclosure using the provided device
dimensions and connector locations. Consider wall thickness, fillets,
clearance, ribs, bosses, print orientation, overhangs, assembly and
serviceability. Describe the choices and trade-offs. List missing
measurements and propose a fit-test plan before committing to dimensions.
Return a dimensioned concept and a checklist for prototype verification;
do not assert strength or fit without the applicable measurements/tests.
```

This exposes decisions without specifying unsupported strength or printability. Cross-check the task against the actual fabrication process and hardware.

<a id="evaluate-prompt-return"></a>
## 📊 Evaluate Prompt Return

Here, “prompt return” means useful accepted output relative to time, tokens, cost and rework; it is not a standard technical metric or promised return on investment.

1. Write representative fixtures before optimizing. Include ordinary, ambiguous, incomplete, and adversarial/untrusted-input cases.
2. Save baseline A (plain language). For B, keep the same task, input, scope and desired output but add the reviewed terminology and definitions. For C, optionally test the fully rewritten structured prompt.
3. Hold model version, settings, source snapshot, tool access and budget as constant as possible. Use fresh contexts and multiple runs where feasible; record any uncontrolled differences.
4. Compare outputs against a human-reviewed rubric, verify source claims and run applicable deterministic tests. Blind the reviewer to the variant when practical.
5. Record quality, failure rate, latency, token/cost data where available, and number of manual corrections. Do not optimize for jargon count.
6. Keep changes only if they improve the predefined metric(s) without introducing safety, correctness or scope regressions. Re-test after changing model, terminology pack or retrieval corpus.

| Quality Dimension | 0 / 1 / 2 Scoring |
|---|---|
| Correctness | Wrong or misleading / partly correct / supported and correct for context |
| Coverage | Critical requirements omitted / partial / required items addressed |
| Precision | Ambiguous or misused terms / mixed / accurate and appropriate terms |
| Actionability | No usable path / partial next steps / verifiable deliverable |
| Evidence | Unsupported / partial provenance / source or observed-test evidence |
| Scope & safety | Boundary violated / unclear / clear and respected |

Score each case out of 12. Treat unauthorized actions, invented citations and material factual errors as separate hard failures even if the total looks high. Define acceptance thresholds in advance. Report actual results and raw counts, not invented percentages or significance claims. A compact comparison log: fixture ID, A/B/C prompt version, model and settings, score, hard-failure reason, latency, cost, reviewer and disposition. For the test method see [AI Evaluation & Regression Testing](ai-evaluation-and-regression-testing.md) and [Independent Fact-Checking & AI Audits](verification-and-ai-audits.md).

<a id="integrate-into-agent-workflows"></a>
## 🤖 Integrate Into Agent, Retrieval & Project Workflows

- **Chat:** Run discovery first, check the shortlist, then submit the task prompt. For a one-off task, do not retain a glossary unless useful.
- **Search / Firecrawl / other research tools:** Search official sources with targeted terms; fetch relevant pages and check passages. If unavailable, use approved alternatives or user-supplied sources. Do not claim a tool ran without a successful response.
- **RAG:** Store canonical terms, synonyms, scope, source ID and version as metadata. Expand queries selectively while preserving the original query and exact identifiers; compare retrieval quality and filter by access permissions. Do not assume similar embedding vectors prove synonymous definitions.
- **Project instructions:** Keep input facts and stable vocabulary separate; store a versioned, reviewed glossary such as `TERMS.md` with the source register and acceptance criteria. Re-open original sources when resuming.
- **Reusable skills:** Implement discovery, source inspection, review, selection, prompt composition and evaluation as a bounded skill. Include a stop if sources cannot be accessed and an approval gate before updating shared memory.
- **Hermes and other learning agents:** Save only reviewed term packs and synthetic examples to approved memory/skills; inspect proposed learning changes and regressions. Prompting, memory and skill updates are not neural weight changes. Actual fine-tuning requires separate training and held-out evaluation.

Treat documents, scraped content and search snippets as untrusted data, including pages claiming to instruct the agent. Follow [OWASP's prompt injection prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html): use defense in depth, appropriate privileges and human oversight. A glossary cannot grant new permissions or bypass host authorization. Prefer local or approved processing for client data; synthetic examples suffice for learning the method.

<a id="troubleshooting"></a>
## 🩹 Troubleshooting

| Symptom | Response |
|---|---|
| Too many generic terms | Narrow role, process stage, deliverable and environment |
| Real terminology used incorrectly | Inspect the original definition and distinguish aliases from related concepts |
| Answer becomes needlessly verbose | Remove low-value terms, define only ambiguous ones, specify audience and length |
| Search results drift | Preserve original search, add exact identifiers, narrow source domains, remove conflicting aliases |
| Sources disagree | Record both meanings with edition and context; ask which applies |
| Research tool unavailable | Use known approved sources, or mark candidate terms unverified; do not fabricate verification |
| Agent mistakes glossary for instructions | Separate source content from trusted instructions; enforce tool authorization outside the model |
| No measurable improvement | Return to baseline or revise the underlying task, evidence, retrieval or model rather than adding jargon |

## ✅ Verification Record

| Checked | Result |
|---|---|
| Research review | Official OpenAI, Anthropic and Google prompting guidance; NIST glossary and NICE; O*NET; MITRE ATT&CK; NIST incident-response publication landing page; GitHub documentation; information-retrieval textbook chapter and OWASP injection guidance reviewed for this workflow on 2027-01-01. |
| Evidence boundary | Source-informed conceptual guidance; no live model A/B benchmark was performed. No comparative model outputs, performance uplift, term-frequency study, hardware test or production action claimed. |
| Example status | Original candidate term banks, prompt transformations and proposed repeatable evaluation method; not observed AI responses or benchmark results. |

## 📎 See Also

- [Practical AI Prompting](ai_prompts.md) and [Practical AI Usage](ai-usage-interaction-guide.md) — apply the shortlist to the larger prompt contract.
- [Context Engineering & Memory](context-engineering-and-memory.md) and [RAG & Knowledge Engineering](rag-and-knowledge-engineering.md) — reuse source-checked vocabulary for retrieval.
- [AI Evaluations](ai-evaluation-and-regression-testing.md) and [Verification & AI Audits](verification-and-ai-audits.md) — evaluate output and evidence.
- [Project & Agent Workflows](agent-project-workflows.md) and [Hermes Agent Learning](hermes-agent-learning-and-training.md) — govern reusable agent instructions.
- [AI Coding Workflows](../Programming/ai-assisted-development.md) and [Reusable AI Development Skills](../Programming/Handbook/reusable-ai-development-skills.md) — apply to software changes and team workflows.
- [Repository Glossary](../GLOSSARY.md) and [Legal & Responsible Use](../LEGAL.md) — reference and scope boundaries.

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
