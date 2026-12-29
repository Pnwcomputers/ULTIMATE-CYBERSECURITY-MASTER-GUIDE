# 🎓 Machine Learning Systems (MLSysBook): Security Reading Map & Handbook Crosswalk

_Last reviewed: 2026-12-27_

**⚡ Jump to:** [The Series At A Glance](#-the-series-at-a-glance)

> [!NOTE]
> **Linked, not mirrored.** The textbook text is licensed CC BY-NC-ND 4.0, which does not permit adapted or excerpted copies in this CC BY 4.0 repository. Everything below is an original PNWC summary with links to the upstream source. See [Reuse Rules](#reuse-rules-by-component).

[AI Hub](README.md) · [Offensive AI](offensive_ai.md) · [Agent Security](agent-threat-modeling-and-security.md) · [Hugging Face](hugging-face-guide.md) · [Unsloth Training](unsloth-model-training.md)

**Evidence status:** Upstream repository structure, chapter titles, component license files and the published chapter addresses were read on 2026-12-27 from [harvard-edge/cs249r_book](https://github.com/harvard-edge/cs249r_book) (`dev` branch, commit `a2b12ce`, dated 2026-12-25) and the mlsysbook.ai sitemaps. No TinyTorch module, MLSys·im model, lab or hardware kit was installed or run for this page. This is documentation integration, not a tested installation.

## 🎯 Purpose

Route readers of this AI section to the matching chapters of Harvard's open *Machine Learning Systems* textbook series and its companion tools, so the handbook guides here have a first-principles engineering reference behind them.

## 📋 When To Use

- You want the underlying engineering explanation for a topic one of the AI handbook guides covers operationally.
- You are planning work under the [AI Development & Model Engineering roadmap](README.md#ai-development--model-engineering-roadmap) and need a vetted external reference for a phase.
- You need a procedure, configuration or checklist: use the PNWC guide in the right-hand column of the tables below instead. The textbook explains principles; it is not a runbook for this repository's tools.

## 🎯 Why This Belongs In A Cybersecurity Guide

Most AI security material starts at the prompt or the API. This series starts one layer down: how data pipelines, training, compression, serving, operations and agent runtimes are built, and what constrains them. That is the system an assessor has to understand before threat modeling it, and the system a defender has to operate.

| If You Are | Use The Series For |
|---|---|
| Assessing or red-teaming an AI system | The architecture behind each attack surface in [Offensive AI](offensive_ai.md): data paths, training jobs, model artifacts, serving nodes, agent tools |
| Defending or operating AI | Monitoring, release, rollback, incident response and governance practices to compare against your own deployment |
| Building agents | The runtime view of sandboxes, tool boundaries, credentials and information flow behind the [Agent Operations Handbook](README.md#ai-engineering--agent-operations-handbook) |
| Training or serving local models | The reasoning behind quantization, serving and hardware limits that the [Unsloth](unsloth-model-training.md) and [offline LLM](offline-llm.md) guides apply |

<a id="the-series-at-a-glance"></a>
## ⚡ The Series At A Glance

| Volume | Scope | Status (2026-12-27) | Read |
|---|---|---|---|
| **I. Introduction to Machine Learning Systems** | One machine: data, training, compression, acceleration, benchmarking, serving, operations | Released; in print from MIT Press | [mlsysbook.ai/vol1](https://mlsysbook.ai/vol1/) |
| **II. Scaling Machine Learning Systems** | Fleets and datacenters, plus the security, privacy, robustness and governance chapters | Preview, in active revision | [mlsysbook.ai/vol2](https://mlsysbook.ai/vol2/) |
| **III. Agentic Machine Learning Systems** | Agent memory, tools, sandboxes, security, runtime, evaluation and learning from trajectories | In development; source only | [books/vol3](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3) |
| **IV. Physical AI** | Systems that sense and act on the physical world | In development; source only | [books/vol4](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol4) |

> [!WARNING]
> The author asks readers not to cite or teach from Volumes III and IV yet because chapters are still being added, reorganized and rewritten. Treat links into those volumes as pointers to a moving draft: chapter names and paths can change, and Volume II can also change while it is in preview.

<a id="security-first-reading-path"></a>
## 🛡️ Security-First Reading Path

Read in this order if your goal is securing or assessing AI systems. Each step pairs one upstream chapter with the PNWC guide that turns it into practice.

| Step | Upstream Chapter | What It Gives A Security Reader | PNWC Guide |
|---|---|---|---|
| 1 | [Vol I · System Paradigms](https://mlsysbook.ai/vol1/02_system_paradigms/02_system_paradigms.html) | Where models run (cloud, edge, mobile, microcontroller) and what each placement exposes | [Offensive AI](offensive_ai.md) · [Model Routing](model-routing-and-cost-management.md) |
| 2 | [Vol I · ML Lifecycle](https://mlsysbook.ai/vol1/03_ml_lifecycle/03_ml_lifecycle.html) | The stages an assessment has to scope, from data collection to monitoring | [Milestones & Acceptance Criteria](milestones-and-acceptance-criteria.md) |
| 3 | [Vol I · Data Engineering](https://mlsysbook.ai/vol1/04_data_engineering/04_data_engineering.html) | Acquisition, validation, labeling and release: the pipeline that poisoning targets | [RAG & Knowledge Engineering](rag-and-knowledge-engineering.md) · [Data Engineering](../Data-Engineering/README.md) |
| 4 | [Vol II · Security & Privacy](https://mlsysbook.ai/vol2/13_security_privacy/13_security_privacy.html) | Threat modeling, model-specific attacks, hardware-level weaknesses, layered defenses and differential privacy | [Offensive AI](offensive_ai.md) · [Hugging Face Hub & Model Security](hugging-face-guide.md) |
| 5 | [Vol II · Robust AI](https://mlsysbook.ai/vol2/14_robust_ai/14_robust_ai.html) | Adversarial examples and defenses, poisoning defenses, distribution shift and hardware faults | [Offensive AI](offensive_ai.md) · [AI Evaluation & Regression Testing](ai-evaluation-and-regression-testing.md) |
| 6 | [Vol I · ML Operations](https://mlsysbook.ai/vol1/14_ml_ops/14_ml_ops.html) | Release, production monitoring, retraining decisions and incident response for models | [AI Observability & Auditing](ai-observability-and-auditing.md) · [AI Security Operations](ai-security-operations-workflows.md) |
| 7 | [Vol II · Responsible AI](https://mlsysbook.ai/vol2/16_responsible_ai/16_responsible_ai.html) | Governance and assurance lifecycle, privacy and data governance, accountability | [Verification & AI Audits](verification-and-ai-audits.md) · [Compliance](../Compliance/README.md) |
| 8 | [Vol III · Agent Sandboxes](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/08_sandboxes) (draft) | Agent threat model, isolation choices, credentials and egress control | [MCP, Tooling & Permissions](mcp-tooling-and-permissions.md) |
| 9 | [Vol III · Agent Security](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/09_security) (draft) | Confused-deputy problems, disclosure through permitted tools, ingestion isolation, information-flow policy, red-teaming | [Agent Threat Modeling & Security](agent-threat-modeling-and-security.md) · [Promptfoo Security Evals](llm-security-evaluation-promptfoo.md) |

<a id="crosswalk-pnwc-ai-guides-to-upstream-chapters"></a>
## 🤖 Crosswalk: PNWC AI Guides To Upstream Chapters

Volume III entries link to draft source folders on GitHub because that volume is not published on the book site.

| PNWC Guide | Upstream Chapter(s) |
|---|---|
| [Context Engineering & Memory](context-engineering-and-memory.md) | Vol III: [Context Engineering](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/04_context_engineering) · [KV Cache Management](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/05_kv_cache) · [Long-Term Memory](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/06_long_term_memory) |
| [MCP, Tool Integration & Permissions](mcp-tooling-and-permissions.md) | Vol III: [Tool Calling](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/07_tool_calling) · [Agent Sandboxes](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/08_sandboxes) |
| [Agent Threat Modeling & Security](agent-threat-modeling-and-security.md) | Vol III: [Agent Security](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/09_security) · Vol II: [Security & Privacy](https://mlsysbook.ai/vol2/13_security_privacy/13_security_privacy.html) |
| [Agent Loops, Graphs & Self-Improving Systems](agent-loops-and-graphs.md) | Vol III: [The Agent Harness](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/10_agent_harness) · [Test-Time Compute](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/03_test_time_compute) |
| [Agent Reliability & Failure Recovery](agent-reliability-and-recovery.md) | Vol III: [Durable Execution](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/11_durable_execution) · [Failure Recovery](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/12_failure_recovery) · Vol II: [Fault Tolerance](https://mlsysbook.ai/vol2/07_fault_tolerance/07_fault_tolerance.html) |
| [AI Evaluation & Regression Testing](ai-evaluation-and-regression-testing.md) | Vol III: [Agent Evaluation](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/13_evaluation) · Vol I: [Benchmarking](https://mlsysbook.ai/vol1/12_benchmarking/12_benchmarking.html) |
| [AI Observability, Tracing & Auditing](ai-observability-and-auditing.md) | Vol III: [Operating Agents](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/14_agent_operations) · Vol II: [ML Operations at Scale](https://mlsysbook.ai/vol2/12_ops_scale/12_ops_scale.html) |
| [Multi-Agent Orchestration](multi-agent-orchestration.md) | Vol III: [Multi-Agent Coordination](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/18_multi_agent) |
| [Model Routing & Cost Management](model-routing-and-cost-management.md) | Vol III: [Agent Economics](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/19_agent_economics) · Vol I: [Model Serving](https://mlsysbook.ai/vol1/13_model_serving/13_model_serving.html) |
| [Hermes Agent Learning & Weight Training](hermes-agent-learning-and-training.md) | Vol III: [Trajectory Curation](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/15_trajectory_curation) · [Trajectory Fine-Tuning](https://github.com/harvard-edge/cs249r_book/tree/dev/books/vol3/16_fine_tuning) |
| [Unsloth & Training Your Own AI](unsloth-model-training.md) | Vol I: [Model Training](https://mlsysbook.ai/vol1/08_training/08_training.html) · [Model Compression](https://mlsysbook.ai/vol1/10_model_compression/10_model_compression.html) · [ML Frameworks](https://mlsysbook.ai/vol1/07_frameworks/07_frameworks.html) |
| [Offline LLMs](offline-llm.md) | Vol I: [Hardware Acceleration](https://mlsysbook.ai/vol1/11_hw_acceleration/11_hw_acceleration.html) · [Model Serving](https://mlsysbook.ai/vol1/13_model_serving/13_model_serving.html) |
| [Offensive AI](offensive_ai.md) | Vol II: [Security & Privacy](https://mlsysbook.ai/vol2/13_security_privacy/13_security_privacy.html) · [Robust AI](https://mlsysbook.ai/vol2/14_robust_ai/14_robust_ai.html) · [Edge Intelligence](https://mlsysbook.ai/vol2/11_edge_intelligence/11_edge_intelligence.html) (federated learning) |

<a id="roadmap-fit"></a>
## 🖨️ Roadmap Fit

How the series lines up with the phases in [issue #894](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/894). A reference for a phase does not complete it; each phase still needs its own acceptance evidence.

| Roadmap Phase | Upstream Reference |
|---|---|
| 1. Foundations & model architecture | Vol I: [Neural Computation](https://mlsysbook.ai/vol1/05_nn_computation/05_nn_computation.html) · [Network Architectures](https://mlsysbook.ai/vol1/06_nn_architectures/06_nn_architectures.html) · [ML Frameworks](https://mlsysbook.ai/vol1/07_frameworks/07_frameworks.html) · TinyTorch modules 01–13 |
| 2. Dataset & knowledge engineering | Vol I: [Data Engineering](https://mlsysbook.ai/vol1/04_data_engineering/04_data_engineering.html) · [Data Selection](https://mlsysbook.ai/vol1/09_data_selection/09_data_selection.html) |
| 3. Practical training & optimization | Vol I: [Model Training](https://mlsysbook.ai/vol1/08_training/08_training.html) · [Model Compression](https://mlsysbook.ai/vol1/10_model_compression/10_model_compression.html) · Vol II: [Distributed Training](https://mlsysbook.ai/vol2/06_distributed_training/06_distributed_training.html) · TinyTorch modules 14–18 |
| 4. Evaluation, security & reproducibility | Vol I: [Benchmarking](https://mlsysbook.ai/vol1/12_benchmarking/12_benchmarking.html) · Vol II: [Security & Privacy](https://mlsysbook.ai/vol2/13_security_privacy/13_security_privacy.html) · [Robust AI](https://mlsysbook.ai/vol2/14_robust_ai/14_robust_ai.html) |
| 5. Serving, deployment & lifecycle | Vol I: [Model Serving](https://mlsysbook.ai/vol1/13_model_serving/13_model_serving.html) · [ML Operations](https://mlsysbook.ai/vol1/14_ml_ops/14_ml_ops.html) · Vol II: [Serving at Scale](https://mlsysbook.ai/vol2/10_inference/10_inference.html) · [Edge Intelligence](https://mlsysbook.ai/vol2/11_edge_intelligence/11_edge_intelligence.html) |

<a id="hands-on-companions"></a>
## 🤖 Hands-On Companions

| Component | What It Is | Where It Helps Here |
|---|---|---|
| [TinyTorch](https://mlsysbook.ai/tinytorch/) ([source](https://github.com/harvard-edge/cs249r_book/tree/dev/tinytorch)) | Build an ML framework from scratch in 20 modules: tensors, activations, layers, losses, data loading, autograd, optimizers, training, convolutions, tokenization, embeddings, attention, transformers, profiling, quantization, compression, acceleration, memoization, benchmarking and a capstone | CPU-friendly route to the roadmap's "tiny educational language model" goal; the only component whose code may be reused under MIT |
| [MLSys·im](https://mlsysbook.ai/mlsysim/) | Simulator for memory, compute, network and energy limits | Sizing questions before buying or repurposing hardware for [local inference](offline-llm.md) |
| [Hardware Kits](https://mlsysbook.ai/kits/) | Deployment labs for Arduino, Seeed, Grove and Raspberry Pi devices | Background for on-device ML on the boards covered in [Hardware Hacking](../HardwareHacking/README.md) |
| Study Sheets ([Vol I](https://mlsysbook.ai/vol1/backmatter/studysheets.html) · [Vol II](https://mlsysbook.ai/vol2/backmatter/studysheets.html)) | Printable per-chapter summary and practice sheets | Quick review after a chapter |
| [StaffML](https://mlsysbook.ai/staffml/) | Systems-design question bank and mock interviews (early release) | Self-testing; not security-specific |

Follow the upstream setup instructions for each component at the version you install. Review code before running it, use an isolated environment, and do not connect a learning environment to client data or credentials.

<a id="reuse-rules-by-component"></a>
## 🔌 Reuse Rules By Component

Licenses were read from the upstream license files on 2026-12-27. Upstream states that each directory's license file is authoritative, so recheck before reusing anything.

| Upstream Component | License | What That Means For This Repository |
|---|---|---|
| Textbook text (`books/`) | CC BY-NC-ND 4.0 (published by MIT Press) | Link and cite only. No excerpts beyond brief quotation, no adapted or translated copies, no commercial use |
| Labs, kits, slides, instructor material | CC BY-NC-SA 4.0 | Not compatible with this repository's CC BY 4.0 content: non-commercial and share-alike terms would attach. Link only |
| TinyTorch code | MIT | May be reused with its copyright notice kept; record it in [NOTICE.md](../NOTICE.md) if any is ever copied in |
| MLSys·im | Apache-2.0 | May be reused under Apache-2.0 terms with attribution and notices |
| StaffML application | AGPL-3.0 (question corpus CC BY-NC 4.0) | Link only |
| TinyTorch bundled datasets | Per-dataset (for example TinyDigits BSD 3-Clause, TinyTalks CC BY 4.0) | Check the dataset's own license file |

Nothing from the upstream repository is copied into this one. If that changes, update [NOTICE.md](../NOTICE.md) and the [source register](../Documentation/upstream-security-projects-register.md) in the same pull request.

<a id="how-to-cite"></a>
## 🔄 How To Cite

Cite Volume I as the MIT Press edition. The upstream [CITATION.bib](https://github.com/harvard-edge/cs249r_book/blob/dev/CITATION.bib) is the authoritative record; as of this review it lists:

```bibtex
@book{reddi2027intromlsys,
  title = {Introduction to Machine Learning Systems},
  author = {Janapa Reddi, Vijay},
  year = {2027},
  publisher = {MIT Press},
  isbn = {978-0-262-05888-9},
  url = {https://mlsysbook.ai/vol1/},
}
```

Do not cite Volumes III or IV while the author's do-not-cite notice stands.

<a id="limits-of-this-page"></a>
## ⚠️ Limits Of This Page

- The pairings above are editorial judgments about related subject matter, not a claim that an upstream chapter and a PNWC guide teach the same procedure or agree on every point.
- Chapter addresses were confirmed against the Volume I and II sitemaps on the review date. Volume III and IV links point to source folders on the `dev` branch and will break if upstream renames them.
- The textbook is an engineering reference, not a security standard. For threat taxonomies and control requirements use [MITRE ATLAS](https://atlas.mitre.org) and the NIST and OWASP material linked from the [AI hub](README.md#-resources).

<a id="references"></a>
## 📚 References

- [harvard-edge/cs249r_book](https://github.com/harvard-edge/cs249r_book) - source repository, license files and component guides
- [mlsysbook.ai](https://mlsysbook.ai) - published volumes and companion sites
- [MIT Press: Introduction to Machine Learning Systems](https://mitpress.mit.edu/9780262058889/introduction-to-machine-learning-systems/) - print edition of Volume I

<a id="see-also"></a>
## 📎 See Also

- [AI Hub](README.md) - section index and the AI Development & Model Engineering roadmap
- [Offensive AI](offensive_ai.md) - AI systems as an attack surface
- [Agent Threat Modeling & Security](agent-threat-modeling-and-security.md) - agent-specific threats and controls
- [Hugging Face Hub & Model Security](hugging-face-guide.md) - model and dataset supply chain
- [Source register](../Documentation/upstream-security-projects-register.md) - provenance for integrated upstream projects
- [Algorithms & Computational Foundations](../Algorithms/README.md) - prerequisites for the math in Volume I

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
