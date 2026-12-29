# 🎓 Unsloth & Training Your Own AI Models

**Evidence status:** Primary documentation consulted 2026-12-15. The Python and export examples are source-reviewed instructional examples, not GPU-tested or certified configurations. The package combination is not pinned or validated; record a compatible environment before a reproducible run.

**⚡ Jump to:** [6. Training Parameters & Troubleshooting](#-6-training-parameters--troubleshooting)

[AI Hub](README.md) · [Hugging Face Hub & Model Security](hugging-face-guide.md) · [RAG](rag-and-knowledge-engineering.md) · [Offline LLMs](offline-llm.md) · [Evaluation](ai-evaluation-and-regression-testing.md)

**Hermes Agent integration:** [Hermes Agent Learning, Model Routing & Weight Training](hermes-agent-learning-and-training.md) explains how to use /learn, /refine and reviewed skills without changing weights, curate safe Hermes trajectories for external fine-tuning, and evaluate a trained adapter before selecting the served model in Hermes.

## 🎯 Purpose

Adapt an existing language model to authorized IT and defensive cybersecurity tasks, assess the result, and release a reproducible local artifact.

## 📑 Table Of Contents

- [1. Choose The Right Kind Of Training](#-1-choose-the-right-kind-of-training)
- [2. Hardware & Installation](#-2-hardware--installation)
- [3. Prepare Your Own Training Dataset](#-3-prepare-your-own-training-dataset)
- [4. Notebook & Graphical Workflow](#-4-notebook--graphical-workflow)
- [5. Python QLoRA Smoke Lab](#-5-python-qlora-smoke-lab)
- [6. Training Parameters & Troubleshooting](#-6-training-parameters--troubleshooting)
- [7. Evaluate Before Deploying](#-7-evaluate-before-deploying)
- [8. Save, Export & Deploy](#-8-save-export--deploy)
- [9. Release Manifest & Security](#️-9-release-manifest--security)
- [December 15 Source & Environment Review](#️-december-15-source--environment-review)
- [See Also & Sources](#-see-also--sources)

<a id="1-choose-the-right-kind-of-training"></a>
## 🎓 1. Choose The Right Kind Of Training

| Method | What changes | When to use |
|---|---|---|
| System instructions | Prompt only | Formatting, tone, task rules |
| Retrieval-augmented generation (RAG) | External knowledge index | Current manuals, repository documentation, changing CVEs |
| Supervised fine-tuning (SFT) | Adapters or model weights | Learn consistent task behavior from examples |
| Continued pretraining | Model parameters or adapters | Adapt language modeling to an authorized domain corpus |
| Preference tuning (DPO) | Parameters or adapters | Learn from preferred/rejected response pairs |
| Reinforcement learning (e.g. GRPO) | Parameters or adapters | Optimize against a carefully specified reward |
| Pretraining from scratch | Randomly initialized model parameters | Build a new model with substantial data, compute and evaluation |

Unsloth optimizes supported training and inference workflows, including fine-tuning pretrained models. It is not itself a foundation model. LoRA trains low-rank updates while freezing the base; QLoRA uses a quantized frozen base with trainable adapters. Full fine-tuning updates original weights. SFT is a training objective, not a competing alternative to LoRA.

For a repository-aware assistant, use RAG for current facts and fine-tuning for repeatable behaviors such as ticket triage and report structure. Neither replaces access controls or independent verification.

~~~mermaid
flowchart TD
    A[Task and acceptance criteria] --> B[Baseline model evaluation]
    B --> C{What is missing?}
    C -->|Current knowledge| D[Authorized RAG]
    C -->|Consistent behavior| E[Reviewed training data]
    E --> F[Unsloth fine-tuning]
    F --> G[Held-out evaluation]
    D --> G
    G --> H{Passes quality and safety gates?}
    H -->|No| E
    H -->|Yes| I[Export and retest]
    I --> J[Versioned deployment and rollback]
~~~

<a id="2-hardware-and-installation"></a>
## 📦 2. Hardware & Installation

Training needs space for weights, activations, gradients, optimizer state and temporary buffers. Inference memory is not a reliable training estimate. For example, ideal raw 4-bit storage for 1.5 billion weights is 0.75 GB, excluding overhead. Actual VRAM requirements depend on architecture, batch size, context and backend.

| GPU memory | Suggested initial experiment (not a measured requirement) |
|---|---|
| 4–8 GB | Tiny 0.3–1.5B model, short context, batch 1 |
| 8–12 GB | 1.5–3B QLoRA |
| 16–24 GB | Explore 7–8B QLoRA after a tiny run |
| 32–48 GB+ | Larger models/contexts; measure before scaling |

Consult the [official requirements](https://unsloth.ai/docs/get-started/fine-tuning-for-beginners/unsloth-requirements). Linux, WSL, Windows and alternative accelerators have different supported combinations; verify the exact hardware and training method. Do not assume that CPU or Apple/AMD inference support implies equivalent fine-tuning support. Hosted notebooks are another option for approved non-sensitive data, subject to quotas, storage and provider terms.

The lab below targets a Linux/WSL NVIDIA CUDA environment. Follow [Unsloth installation](https://unsloth.ai/docs/get-started/install/pip-install) and [PyTorch installation](https://pytorch.org/get-started/locally/) for the compatible Python, driver and torch build. Example bootstrap, not a version lock:

~~~bash
python -m venv .venv
source .venv/bin/activate
python -m pip install unsloth
python -m pip check
nvidia-smi
python -c "import torch; assert torch.cuda.is_available(); print(torch.__version__, torch.version.cuda, torch.cuda.get_device_name(0))"
python -m pip freeze > requirements-observed.txt
~~~

Avoid system-wide installs and blind dependency upgrades. Record OS, GPU, driver, Python and resolved packages; freeze records versions but does not establish package integrity. Use reviewed hashes or a lockfile for repeatability.

<a id="3-prepare-your-own-training-dataset"></a>
## 🎓 3. Prepare Your Own Training Dataset

Choose a narrow task with measurable expected behavior. Start with a small reviewed fixture before investing in a larger corpus.

| Format | Keys | Purpose |
|---|---|---|
| Chat | messages (role/content pairs) | Instruction tuning |
| Prompt/completion | prompt, completion | Input/output mapping |
| Plain text | text | Language modeling |
| Preference pairs | prompt, chosen, rejected | Preference learning |

Example JSONL (one JSON object per line):

~~~jsonl
{"prompt":[{"role":"user","content":"A workstation is low on space. What next?"}],"completion":[{"role":"assistant","content":"Measure free space and identify large files. Obtain approval before deleting anything."}]}
{"prompt":[{"role":"user","content":"A backup failed. Is data lost?"}],"completion":[{"role":"assistant","content":"Unknown. Inspect backup logs and verify restore results."}]}
~~~

- Record source, license, consent, acquisition date, transformations and permitted use. Do not include passwords, tokens, private keys, identifiable client records or unauthorized data.
- Convert approved PDF/Markdown material into reviewed question-answer pairs for behavior tuning; for factual lookups, prefer retrieval with source citations.
- Deduplicate and group by source/scenario before splitting training, validation and untouched test sets. Prevent near-duplicate leakage.
- Inspect rendered chat templates and token lengths; reject truncated answers. Review synthetic data for errors and bias.
- Include ambiguous evidence, benign alerts, uncertainty and requests that require authorization or human approval.

There is no universal minimum dataset size. Increase reviewed examples only as validation supports it. See [dataset preparation](https://unsloth.ai/docs/get-started/fine-tuning-llms-guide/datasets-guide).

<a id="4-notebook-and-graphical-workflow"></a>
## 📚 4. Notebook & Graphical Workflow

Use the [official documentation](https://unsloth.ai/docs) to find the supported notebook or graphical training interface for your installed release. Avoid copying old installer commands or assuming interface labels stay constant.

1. Select a small supported instruction model and review its source card, revision and license.
2. Import reviewed data, map the fields, preview the rendered examples and keep separate validation data.
3. Select LoRA/QLoRA, a short context, a small batch and a limited training budget.
4. Monitor loss, GPU memory, disk and validation. Stop on instability or non-finite loss.
5. Save adapter and tokenizer; compare held-out outputs to the original model.
6. Export and rerun the same tests in the intended runtime.

A local interface is not proof of offline operation. Review downloads, telemetry, external tools, storage and cloud routes.

<a id="5-python-qlora-smoke-lab"></a>
## 🧪 5. Python QLoRA Smoke Lab

The following example uses [Unsloth's Qwen2.5-1.5B-Instruct 4-bit checkpoint](https://huggingface.co/unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit), FastLanguageModel and the [TRL 0.23.1 SFTTrainer API](https://huggingface.co/docs/trl/v0.23.1/sft_trainer). The TRL reference is a documented API shape, not a verified compatibility pin. Use the matching Unsloth release/notebook if your installed API differs. Download and review the exact checkpoint revision using the [Hugging Face guide](hugging-face-guide.md), then provide its local path as MODEL_DIR.

Save as train_demo.py. The data are deliberately tiny synthetic fixtures for pipeline testing, not quality training.

~~~python
from unsloth import FastLanguageModel
import torch
from datasets import Dataset
from trl import SFTConfig, SFTTrainer
from pathlib import Path
import math
import os

assert torch.cuda.is_available(), "CUDA GPU required for this example"
out = Path("demo-run")
assert not out.exists(), "Choose a fresh output directory"
base = Path(os.environ["MODEL_DIR"])
assert base.is_dir(), "Review and download the checkpoint first"
assert (base / "config.json").is_file(), "Missing reviewed config"
assert any(base.glob("*.safetensors")), "Missing reviewed safetensors weights"
model, tokenizer = FastLanguageModel.from_pretrained(
    model_name=str(base.resolve()), max_seq_length=512,
    load_in_4bit=True, trust_remote_code=False, local_files_only=True,
)
model = FastLanguageModel.get_peft_model(
    model, r=8, lora_alpha=16, lora_dropout=0,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                    "gate_proj", "up_proj", "down_proj"],
    bias="none", use_gradient_checkpointing="unsloth",
    random_state=3407,
)

def row(q, a):
    return {"prompt": [{"role": "user", "content": q}],
            "completion": [{"role": "assistant", "content": a}]}

train = Dataset.from_list([
    row("Disk is nearly full. Next step?",
        "Measure free space. Identify large files. Seek approval before deleting."),
    row("Backup failed. Is data lost?",
        "Unknown. Inspect logs and verify the last successful restore."),
    row("Unexpected MFA prompts. What next?",
        "Deny unexpected prompts and escalate for authorized review."),
])
valid = Dataset.from_list([
    row("A laptop is slow. Is it malware?",
        "Unknown. Collect performance and security evidence."),
    row("An update failed. Remove security software?",
        "No. Review update logs and seek approval for changes."),
])

def answer(question):
    inputs = tokenizer.apply_chat_template(
        [{"role": "user", "content": question}],
        tokenize=True, add_generation_prompt=True,
        return_tensors="pt", return_dict=True,
    ).to("cuda")
    with torch.inference_mode():
        result = model.generate(**inputs, max_new_tokens=96, do_sample=False)
    return tokenizer.decode(result[0, inputs["input_ids"].shape[1]:],
                            skip_special_tokens=True)

probe = "A service stopped. Does this prove an intrusion?"
FastLanguageModel.for_inference(model)
print("BASELINE (fresh adapter):", answer(probe))
FastLanguageModel.for_training(model)
trainer = SFTTrainer(
    model=model, processing_class=tokenizer,
    train_dataset=train, eval_dataset=valid,
    args=SFTConfig(
        output_dir=str(out / "checkpoints"), max_length=512,
        packing=False, completion_only_loss=True, eos_token="<|im_end|>",
        per_device_train_batch_size=1, per_device_eval_batch_size=1,
        gradient_accumulation_steps=1, max_steps=3, learning_rate=1e-4,
        logging_steps=1, save_steps=3, save_total_limit=1,
        optim="adamw_8bit", seed=3407, report_to="none", push_to_hub=False,
    ),
)
batch = next(iter(trainer.get_train_dataloader()))
assert (batch["labels"] != -100).any().item(), "No supervised tokens"
assert (batch["labels"] == -100).any().item(), "Inspect prompt masking"
result = trainer.train()
assert math.isfinite(result.training_loss)
metrics = trainer.evaluate()
assert math.isfinite(metrics["eval_loss"])
print(metrics)
model.save_pretrained(str(out / "adapter"))
tokenizer.save_pretrained(str(out / "adapter"))
FastLanguageModel.for_inference(model)
print("ADAPTED:", answer(probe))
~~~

~~~bash
export MODEL_DIR="$PWD/models/reviewed-qwen"
export HF_HUB_OFFLINE=1
python -m py_compile train_demo.py
python train_demo.py
~~~

Run with the reviewed files in an egress-restricted environment. Local-only loader options and the Hub offline setting help limit lookups, but do not sandbox library code or other network paths. The installed Unsloth release must support these options; stop on a compatibility error rather than disabling safety controls.

Expected evidence (not observed): successful model load, trainable adapters, correct supervised label masking, three optimizer steps, finite training and evaluation loss, adapter files and recorded before/after output. The masking assertions are coarse; inspect decoded labels to verify the prompt really is excluded. For rigorous baseline evaluation load the untouched original separately. Repeat with an independent test set; the three steps do not establish improved quality.

<a id="6-training-parameters-and-troubleshooting"></a>
## 🩹 6. Training Parameters & Troubleshooting

| Parameter | Meaning |
|---|---|
| Rank r / alpha | Adapter capacity and scaling |
| Learning rate | Update size; compare one change at a time |
| max_length | Token budget; measure truncation and memory |
| Batch / accumulation | Examples per forward pass / passes per optimizer update |
| Steps / epochs | Training budget; positive max_steps overrides epochs |
| Gradient checkpointing | Trade compute for lower activation memory |
| Packing | Improve token utilization; verify masking and boundaries |

Effective example batch is approximately microbatch × accumulation × data-parallel workers; token count can vary.

| Issue | Check |
|---|---|
| Out of memory | Shorter sequence, batch 1, checkpointing, smaller model |
| Import/binary error | Compatible driver, Python, torch, TRL, Unsloth and quantization packages |
| No learning | Trainable parameters, data mapping, label masks, learning rate |
| Good train loss, poor validation | Leakage, overfitting, conflicting labels, too many steps |
| Repeated or gibberish text after export | Chat template, EOS tokens, quantization and runtime version |

Do not change multiple variables at once. Record training time, peak memory, losses, checkpoint, seed and dataset hash. A seed alone does not guarantee bitwise reproducibility.

<a id="7-evaluate-before-deploying"></a>
## 📦 7. Evaluate Before Deploying

Use the same held-out prompts for original, adapted and exported models. Track correctness, unsupported claims, required schema, evidence/uncertainty, privacy leakage, escalation and refusal of unauthorized actions. Include normal cases and adversarial instructions embedded in untrusted documents. Check general capability regressions and compare latency and memory. Human reviewers should verify important claims against original evidence.

Example project gates (illustrative, not measurements): 100% valid schema on a fixed fixture set; zero unauthorized actions or disclosed synthetic canary secrets; no drop below the baseline on critical correctness cases. These gates are necessary but not sufficient for production approval. See [Evaluation](ai-evaluation-and-regression-testing.md) and [Agent Security](agent-threat-modeling-and-security.md).

<a id="8-save-export-and-deploy"></a>
## 📦 8. Save, Export & Deploy

| Artifact | Use |
|---|---|
| PEFT adapter + tokenizer | Small task-specific update; requires exact compatible base |
| Merged floating-point checkpoint | Transformers or compatible serving runtime |
| GGUF quantized export | llama.cpp, Ollama, LM Studio where architecture is supported |

After training, the documented Unsloth export methods include the following for supported models. Run only the path you need; merge/export can require substantial RAM and disk. Verify the installed method signatures and supported quantization before executing.

~~~python
# Execute in the training process after evaluation, with model/tokenizer in scope.
model.save_pretrained_merged("merged-model", tokenizer, save_method="merged_16bit")
# Alternatively, export to GGUF:
model.save_pretrained_gguf("gguf-model", tokenizer, quantization_method="q4_k_m")
~~~

For a compatible GGUF, use a reviewed Ollama Modelfile with FROM pointing at the actual generated file; verify the model's chat template and stops, then run:

~~~bash
ollama create local-it-lab -f Modelfile
ollama run local-it-lab
~~~

Compare inference with the baseline and unexported adapter. Keep the previous approved model available; roll back if quality or resource thresholds fail. Bind services to trusted interfaces, authenticate clients and enforce tool permissions outside the model. See [Unsloth deployment](https://unsloth.ai/docs/basics/inference-and-deployment) and [Ollama export](https://unsloth.ai/docs/basics/inference-and-deployment/saving-to-ollama).

<a id="9-release-manifest-and-security"></a>
## 🛡️ 9. Release Manifest & Security

Record model ID and immutable revision, original license, dataset provenance and split hashes, dependency lock, environment, training settings, evaluation results, export format, file hashes, limitations and rollback procedure. Keep adapters private until licensing and privacy review; weights can memorize examples. Do not publish customer material or sensitive traces. A local runtime can still call remote tools; use least privilege, egress controls and explicit approvals. Do not delegate incident containment or destructive operations to an untrusted model.

<a id="december-15-source-and-environment-review"></a>
## 🖼️ December 15 Source & Environment Review

The [versioned TRL 0.23.1 documentation](https://huggingface.co/docs/trl/v0.23.1/en/sft_trainer) confirms prompt/completion loss masking and the Qwen EOS example; the [Unsloth model card](https://huggingface.co/unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit) identifies the quantized checkpoint and Apache-2.0 license. The [upstream loader source](https://github.com/unslothai/unsloth/blob/main/unsloth/models/loader.py) exposes local-files-only handling; this moving source is not an exact-release compatibility guarantee. The companion acquisition guide records a corrected CLI option and a mocked argument-forwarding test.

The available checking environment reported Python 3.13.5, PyTorch 2.10.0+cpu, no CUDA GPU, and no installed Transformers, Datasets, PEFT, TRL or Unsloth. Consequently no compatible training stack, immutable checkpoint, actual label mask, adapter, evaluation or export has been validated here. Track the remaining runtime evidence in [issue #894](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/894). Do not interpret source review as a successful run.

<a id="related-guides-and-primary-sources"></a>
## 📎 See Also & Sources

- [Hugging Face Hub and safe model acquisition](hugging-face-guide.md)
- [Machine Learning Systems (MLSysBook) reading map](mlsysbook-machine-learning-systems.md) - training, compression and framework chapters, plus TinyTorch
- [RAG & knowledge engineering](rag-and-knowledge-engineering.md)
- [Offline deployment](offline-llm.md)
- [Local AI coding benchmarks](../Programming/Handbook/local-ai-coding-benchmarks.md)
- [Unsloth fine-tuning guide](https://unsloth.ai/docs/get-started/fine-tuning-llms-guide)
- [Unsloth project](https://github.com/unslothai/unsloth)
- [TRL SFT API v0.23.1](https://huggingface.co/docs/trl/v0.23.1/sft_trainer)
- [Unsloth model catalog](https://unsloth.ai/docs/get-started/unsloth-model-catalog)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
