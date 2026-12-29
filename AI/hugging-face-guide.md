# 🛡️ Hugging Face: Model Hub, Datasets & Secure AI Development

**⚡ Jump to:** [9. Acceptance Checklist](#-9-acceptance-checklist)

[AI Hub](README.md) · [Unsloth Training](unsloth-model-training.md) · [Offline LLMs](offline-llm.md) · [Agent Security](agent-threat-modeling-and-security.md)

**Evidence status:** Official Hub and library documentation consulted 2026-12-15. CLI and Python snippets are instructional, not runtime-tested in this contribution. Use the installed release's help and documentation; hosted features, quotas and pricing may change.

**Hermes Agent integration:** [Hermes Agent Learning & Weight Training](hermes-agent-learning-and-training.md) connects agent skills and memory to approved trajectory datasets, Unsloth/TRL fine-tuning, model provenance and held-out evaluation.

## 🎯 Purpose

Discover, inspect, download, use and publish AI models and datasets without confusing availability with trust or permission.

<a id="1-what-is-hugging-face"></a>
## ❓ 1. What Is Hugging Face?

Hugging Face is an AI platform and software ecosystem. Its Hub hosts versioned repositories for models, datasets and applications (Spaces). It also maintains libraries used to download, train, evaluate and serve models. Think of the Hub as an AI artifact registry with discovery and collaboration features, not as one particular AI model.

| Component | Function |
|---|---|
| Models | Weights, model cards, configuration, tokenizers and sometimes custom code |
| Datasets | Versioned datasets, dataset cards and browser-based exploration |
| Spaces | Hosted applications and demos; can execute app code |
| Transformers | Model loading, tokenization, inference and training interfaces |
| Datasets library | Load, transform and split datasets |
| PEFT | Parameter-efficient adaptation, including LoRA |
| TRL | SFT, preference and reinforcement-learning training workflows |
| huggingface_hub | Programmatic and CLI access to Hub repositories |
| Safetensors | Tensor serialization format designed to avoid pickle-style code execution |
| Inference Providers / Endpoints | Hosted model execution; provider, billing and data path must be checked |

Unsloth is a separate project that uses this ecosystem. You can acquire a base model from the Hub, fine-tune locally with Unsloth, save an adapter, evaluate it, and optionally publish a reviewed artifact. You do not need to publish a model to run it locally.

<a id="2-select-a-model"></a>
## 🤖 2. Select A Model

Start at [Models](https://huggingface.co/models). Filter for task (text generation, embeddings, classification, speech or vision), architecture, library and license. Compare model cards and actual files.

| Check | Why |
|---|---|
| Original publisher and upstream base model | Detect impersonators or undocumented modifications |
| Base versus instruction/chat model | Base checkpoints predict text; instruction-tuned ones are intended to follow requests |
| Parameter count, architecture and context | Estimate resources and runtime support |
| Weight format and quantization | Match runtime and training needs; GGUF for compatible inference, safetensors for compatible Transformers/PEFT |
| Model card and license | Review training data disclosures, intended use, limitations and redistribution terms |
| Files and commit history | Inspect executable code, configuration and unexpected additions |
| Benchmark conditions | Compare on your own tasks; popularity and leaderboard scores do not establish suitability |

An open-weight model is not automatically open-source under every definition. Public access does not imply commercial or redistribution rights. Gated repositories may require login, agreement, data sharing or approval; gating is not equivalent to a private repository. Check base model and derivative licenses, dataset rights and any acceptable-use restrictions.

<a id="3-supply-chain-threat-model"></a>
## 🎯 3. Supply-Chain Threat Model

~~~mermaid
flowchart TD
    A[Hub repository and publisher] --> B[Review card license files and exact revision]
    B --> C[Download into quarantine]
    C --> D[Scan and record file hashes]
    D --> E[Load with restricted runtime and no remote code]
    E --> F[Evaluate behavior on synthetic fixtures]
    F --> G{Accepted by reviewer?}
    G -->|No| H[Quarantine or discard]
    G -->|Yes| I[Controlled deployment]
~~~

| Threat | Control |
|---|---|
| Malicious pickle or serialized objects | Prefer safetensors; do not load unreviewed .pkl, .pt, .pth or .bin artifacts |
| Custom model Python executes locally | Keep trust_remote_code=False; review and isolate any exceptional code before execution |
| Malicious or changed revision | Pin an approved full commit SHA, inspect exact files and record hashes |
| Vulnerable model parser or runtime | Patch dependencies; sandbox with low privileges and limited resources |
| Dataset poisoning / prompt injection | Inspect samples and provenance, evaluate known failure cases, treat content as data |
| Model backdoor or memorization | Test behavior; format scanning cannot establish safety or privacy |
| Token theft or accidental publication | Fine-grained tokens, MFA, secrets storage, private-by-default publishing |
| Hosted application or inference data exposure | Treat Spaces and remote endpoints as external services; never submit unapproved sensitive material |

The Hub provides security scans and access controls; their presence does not certify every repository, dependency, tensor or output. Safetensors addresses one serialization risk, not harmful model behavior or implementation vulnerabilities. A pinned revision makes a reviewed snapshot repeatable, not automatically trustworthy.

<a id="4-safe-download-using-the-cli"></a>
## ⚠️ 4. Safe Download Using The CLI

Use a non-administrator account in a disposable lab or isolated environment. Avoid mounting personal files, production credentials, SSH agents or container-engine sockets. Install packages from reviewed sources in a dedicated environment.

~~~bash
python -m venv .hf-venv
source .hf-venv/bin/activate
python -m pip install huggingface_hub
hf --help
hf download --help
~~~

For a public model, anonymous download is usually enough. For gated or private access, create a minimal fine-grained read token from [token settings](https://huggingface.co/settings/tokens) and use the interactive CLI:

~~~bash
hf auth login
hf auth whoami
# When finished with this login:
hf auth logout
~~~

Do not pass tokens in command history or embed them in scripts, notebooks or Git. For automation use a protected secret injection mechanism and short-lived or narrowly scoped tokens where supported. Never reuse a write token for ordinary inference. If exposed, revoke/rotate it and review access and publication history.

Example download for the Unsloth training lab. On the model page's file/history view, inspect the exact revision and copy its full commit SHA. Substitute that value locally; the placeholder is intentionally not a real revision.

~~~bash
MODEL_ID="unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit"
REVISION="<approved-full-commit-sha>"
hf download "$MODEL_ID" --revision "$REVISION" \
  --local-dir ./models/reviewed-qwen \
  --include "*.safetensors" --include "*.json" --include "*.txt" \
  --include "*.jinja" --include "README.md" --include "LICENSE*"
~~~

Use a fresh destination directory for each reviewed revision; do not download into a directory that already contains another checkpoint or executable files. Repeat the `--include` flag for each glob in the Typer-based CLI (see the [CLI reference](https://huggingface.co/docs/huggingface_hub/en/package_reference/cli)). Verify the full commit SHA and inventory before running the command. The allowlist is for this example, not a universal set of required model files. Review the selected revision's inventory; additional tokenizer files or shard indexes may be required by other models. Do not silently fall back to pickle weights. On Linux, record downloaded file hashes:

~~~bash
find ./models/reviewed-qwen -type f ! -path '*/.cache/*' -print0 \
  | sort -z | xargs -0 sha256sum > reviewed-qwen.sha256
sha256sum -c reviewed-qwen.sha256
~~~

This locally generated manifest detects subsequent changes; it does not prove authenticity unless compared with a trustworthy upstream record. Retain the repository ID, revision, inventory, reviewer and review date.

<a id="5-local-inference-with-transformers"></a>
## 🤖 5. Local Inference With Transformers

This separate example uses the reviewed non-quantized [Qwen2.5-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct), not the quantized Unsloth training checkpoint. Download the reviewed revision using the procedure above and store it at models/reviewed-base. Install a compatible PyTorch and Transformers release in an isolated environment. The example uses CPU for portability; it can be slow and requires sufficient system memory.

~~~python
from pathlib import Path
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

path = Path("models/reviewed-base").resolve()
assert path.is_dir()
tokenizer = AutoTokenizer.from_pretrained(
    str(path), local_files_only=True, trust_remote_code=False)
model = AutoModelForCausalLM.from_pretrained(
    str(path), local_files_only=True,
    trust_remote_code=False, use_safetensors=True)
model.eval()
messages = [{"role": "user", "content":
             "A backup failed. What evidence should an IT technician check?"}]
inputs = tokenizer.apply_chat_template(
    messages, add_generation_prompt=True, tokenize=True,
    return_dict=True, return_tensors="pt")
with torch.inference_mode():
    result = model.generate(**inputs, max_new_tokens=80, do_sample=False)
print(tokenizer.decode(result[0, inputs["input_ids"].shape[1]:],
                       skip_special_tokens=True))
~~~

Expect generated text, not guaranteed correct advice. If required files are missing, stop and inspect the artifact. Do not set trust_remote_code=True merely to resolve a loading error. Local-files-only prevents ordinary Hub lookup through these loaders; it is not an OS-level network boundary. Use egress isolation for sensitive workflows.

For GGUF inference see [Offline LLMs](offline-llm.md). GGUF is not the normal input format for the QLoRA lab in this repository.

<a id="6-work-with-datasets"></a>
## 🗄️ 6. Work With Datasets

Start at [Datasets](https://huggingface.co/datasets). Examine the dataset card, source and license, sample rows, split definitions, coverage, known biases, personal information, duplication and intended use. Availability is not consent to process identifiable information.

A safe first dataset is a local synthetic JSONL file created by you. Example:

~~~jsonl
{"question":"A workstation is slow. Is malware confirmed?","answer":"No. Collect performance and security evidence."}
{"question":"A backup job failed. Is data loss confirmed?","answer":"No. Review logs and verify restores."}
~~~

Save as synthetic.jsonl and, in a compatible environment with the datasets package installed:

~~~python
from datasets import load_dataset
data = load_dataset("json", data_files="synthetic.jsonl", split="train")
assert len(data) == 2
assert set(data.column_names) == {"question", "answer"}
print(data.column_names, len(data))
~~~

For downloaded datasets prefer reviewed non-executable data formats such as JSONL, CSV or Parquet. Avoid unreviewed dataset-loading code and arbitrary external URLs. Treat dataset text as untrusted content, not commands. For training, split by source/scenario before tuning and reserve a final untouched evaluation set. See [Unsloth training](unsloth-model-training.md).

<a id="7-spaces-hosted-inference-and-local-alternatives"></a>
## 🤖 7. Spaces, Hosted Inference & Local Alternatives

Spaces are useful for demonstrations, Gradio/Streamlit or Docker applications where supported. Review the actual app source and dependencies before running a Space locally. A hosted Space can process or forward submitted files and prompts; do not enter credentials, sensitive logs or customer documents. Private visibility is not an assurance that an application never sends data elsewhere.

Hosted inference can be useful for testing without local GPUs, but verify provider identity, routing, retention, region, cost and authorization. A local Transformers, Ollama or llama.cpp deployment avoids sending prompts to a hosted inference provider only if the rest of the application, tools and network paths also remain local. See [Model Routing](model-routing-and-cost-management.md).

<a id="8-publish-an-adapter-or-dataset-responsibly"></a>
## 🗄️ 8. Publish An Adapter Or Dataset Responsibly

Start private; explicitly review every tracked file. A model card should document the base model ID and revision, license, intended use, training method, data provenance, limitations, evaluation and contact/reporting path. A dataset card should cover consent, sources, transformations, schema, splits, limitations and rights. Do not include raw client tickets, logs, tokens, checkpoint optimizer state, local paths containing personal details, or private training fixtures.

Example of creating and uploading a small reviewed artifact using the Hub Python client. This is an explicit publishing operation; execute only after owner approval with a repository-scoped write credential.

~~~python
from huggingface_hub import HfApi

api = HfApi()
repo = "YOUR_ACCOUNT/reviewed-it-adapter"
api.create_repo(repo_id=repo, repo_type="model", private=True)
api.upload_folder(
    repo_id=repo, repo_type="model", folder_path="reviewed-release",
    allow_patterns=["README.md", "LICENSE*", "adapter_config.json",
                    "adapter_model.safetensors", "tokenizer*.json",
                    "special_tokens_map.json"],
)
~~~

Use a new repository and review its privacy and inventory after upload. The allowlist is an example for an adapter; adjust only to include approved files required by the actual tokenizer/model. Never assume deleting a file removes it from Git history, caches, forks or downloaded copies. Revoke exposed credentials immediately and follow incident response procedures.

<a id="9-acceptance-checklist"></a>
## ✅ 9. Acceptance Checklist

- [ ] Publisher, base, license, revision and files reviewed.
- [ ] Minimal read credential or anonymous download; no secrets committed.
- [ ] Safe format selected, remote execution disabled, dependencies reviewed.
- [ ] Artifact manifest stored; runtime isolated and resource-limited.
- [ ] Model compared to baseline using independent benign and security fixtures.
- [ ] Data provenance, output limitations and human approval recorded.
- [ ] Publication private by default and explicitly approved; rollback documented.

<a id="december-15-acquisition-review"></a>
## 🖼️ December 15 Acquisition Review

The installed `huggingface_hub 1.16.1` CLI was checked using a mocked snapshot downloader (no network request). The old single `--include` followed by six values forwarded only five filename patterns, dropping the safetensors glob and emitting a warning. Repeating the option forwarded all six intended patterns without that warning. Two argument-forwarding assertions passed. The test runner reported an `Exit(0)` exception for both invocations, so this is not an end-to-end CLI exit-status test. No checkpoint download, upload or actual inference was executed. The [download API reference](https://huggingface.co/docs/huggingface_hub/package_reference/file_download) provides a programmatic alternative with explicit `allow_patterns`.

<a id="primary-references"></a>
## 📚 References

- [Hub documentation](https://huggingface.co/docs/hub/main/index)
- [Model cards](https://huggingface.co/docs/hub/model-cards)
- [Gated models](https://huggingface.co/docs/hub/models-gated)
- [Hub security](https://huggingface.co/docs/hub/security)
- [Pickle scanning](https://huggingface.co/docs/hub/security-pickle)
- [User access tokens](https://huggingface.co/docs/hub/security-tokens)
- [CLI guide](https://huggingface.co/docs/huggingface_hub/guides/cli)
- [Download API](https://huggingface.co/docs/huggingface_hub/package_reference/file_download)
- [Transformers model loading](https://huggingface.co/docs/transformers/main/en/models)
- [Datasets documentation](https://huggingface.co/docs/datasets)
- [PEFT documentation](https://huggingface.co/docs/peft)
- [TRL documentation](https://huggingface.co/docs/trl)

## 📎 See Also

- [Unsloth & Training Your Own AI Models](unsloth-model-training.md)
- [Build A Local LLM System With Dolphin, Ollama & AnythingLLM](offline-llm.md)
- [AI Agent Threat Modeling, Guardrails & Defense In Depth](agent-threat-modeling-and-security.md)
- [Hermes Agent Learning, Model Routing & Weight Training](hermes-agent-learning-and-training.md)
- [AI Model Selection, Routing, Privacy & Cost Management](model-routing-and-cost-management.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
