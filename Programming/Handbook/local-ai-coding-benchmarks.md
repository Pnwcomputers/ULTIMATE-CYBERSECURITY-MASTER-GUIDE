# 🛠️ Local AI Model Benchmarking For Programming

_Last source review: 2026-12-08. No model performance results are claimed._

[Handbook](README.md) · [AI setup](../ai-assisted-development.md) · [AI operating model](ai-development-operating-model.md) · [Spec and test workflow](spec-and-test-driven-ai.md)

## 🎯 Purpose

Compare local AI models for coding by speed and by the quality of the code they write.

<a id="separate-speed-from-software-quality"></a>
## 💻 Separate Speed From Software Quality

Inference throughput measures token generation. Coding quality measures a valid change against independent acceptance tests. Agent performance additionally depends on tools, retrieval, prompts, scaffold, budgets and environment. Do not rank models by tokens per second or parameter count alone.

| Metric | Method |
|---|---|
| Wall latency | Monotonic elapsed time around request/task |
| Prompt throughput | prompt_eval_count / prompt_eval_duration × 1e9, when duration > 0 |
| Generation throughput | eval_count / eval_duration × 1e9, when duration > 0 |
| Task resolution | Number passing independent gates / all attempted tasks |
| First-attempt resolution | Passing first attempts / all first attempts |
| Regressions | Previously passing tests that now fail |
| Resource use | Peak system RAM/VRAM, power if measured, CPU/GPU load |
| Net productivity | Task wall time plus human review and rework |
| Cost | Actual electricity/API/hosting costs if measured; distinguish sunk hardware cost |

Ollama durations are nanoseconds. Wall time includes work outside token generation. Prompt-cache hits, model loading and parallel requests can change observed throughput.

<a id="lab-measure-local-inference-without-executing-generated-code"></a>
## 🧪 Lab: Measure Local Inference Without Executing Generated Code

Use an installed Ollama runtime and a verified locally stored model tag (not a cloud model). Inspect installed models with ollama list and the runtime version with ollama --version. Keep the endpoint loopback-only, and restrict network egress for an offline experiment. The following standalone Python 3 example uses the standard library and makes only local API requests. Save as bench_local.py in a disposable workspace.

~~~python
import argparse
import json
import statistics
import time
import urllib.request

def rate(count, duration_ns):
    if isinstance(count, (int, float)) and isinstance(duration_ns, (int, float)) and duration_ns > 0:
        return count * 1_000_000_000 / duration_ns
    return None

def sample(model, prompt):
    payload = json.dumps({
        "model": model, "prompt": prompt, "stream": False,
        "options": {"temperature": 0, "num_predict": 256, "num_ctx": 2048}
    }).encode("utf-8")
    request = urllib.request.Request(
        "http://127.0.0.1:11434/api/generate", data=payload,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    start = time.monotonic()
    # Disable proxy discovery; refuse redirects to a different endpoint.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=180) as response:
        data = json.loads(response.read(2_000_000))
    if not data.get("done"):
        raise RuntimeError("incomplete response")
    return {
        "wall_seconds": time.monotonic() - start,
        "prompt_tps": rate(data.get("prompt_eval_count"), data.get("prompt_eval_duration")),
        "generation_tps": rate(data.get("eval_count"), data.get("eval_duration")),
        "load_seconds": data.get("load_duration", 0) / 1e9,
        "done_reason": data.get("done_reason")
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("model", help="installed local model tag")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if not 1 <= args.runs <= 10:
        parser.error("--runs must be between 1 and 10")
    prompt = "Write a Python function to normalize whitespace in a string. Do not use external packages."
    rows = [sample(args.model, prompt) for _ in range(args.runs)]
    print(json.dumps({"model": args.model, "runs": rows,
        "median_wall_seconds": statistics.median(r["wall_seconds"] for r in rows)}, indent=2))

if __name__ == "__main__":
    main()
~~~

~~~bash
python3 bench_local.py YOUR_INSTALLED_LOCAL_TAG --runs 3
~~~

Replace the placeholder. Record first-run load separately; subsequent runs may reuse model and prompt caches. Temperature zero is not a guarantee of identical outputs. The socket timeout is not an absolute task deadline; enforce an external wall-clock limit if needed. This lab deliberately discards generated code, so it measures speed only. Verify local model identity and runtime egress independently; a loopback URL alone does not prove offline inference.

<a id="coding-quality-evaluation-protocol"></a>
## 💻 Coding-Quality Evaluation Protocol

Create a synthetic fixture repository with frozen baseline commits and independent acceptance tests. Run every candidate from the same initial state with the same prompt, agent scaffold, allowed tools and budget. Use an isolated VM/container with restricted privileges and network, no production keys, no access to hidden tests during implementation. Do not execute model-generated code on the host.

| Fixture | Required evidence |
|---|---|
| Parser bug | Correct malformed/empty handling and stable output |
| CLI feature | Help, exit status, dry-run and output schema |
| Config migration | Old config preserved, second run idempotent |
| Firmware logic | Host state-transition tests; physical tests separate |
| Documentation | Link destinations and accurate claims |
| Regression fix | Fail-to-pass test plus pass-to-pass suite |

For each task, save model ID/digest, quantization, runtime and agent versions, context limit, settings, hardware, baseline SHA, seed if supported, prompts, budget, diff, tests, time and outcome. Keep sensitive content out of logs. Score timeout, invalid patch and agent failure as failed attempts; do not silently drop them. Report repetitions and denominators. Compare local and hosted systems only under documented equivalent constraints or disclose differences.

SWE-bench provides real issue tasks, but public benchmarks can be contaminated and their test suites imperfect. OpenAI published an audit explaining why it stopped using SWE-bench Verified for frontier-model measurement. Treat leaderboard scores as context, not proof of performance on your projects. Use fresh private synthetic fixtures and deterministic tests.

<a id="sources"></a>
## 📚 References

[Ollama API usage metrics](https://github.com/ollama/ollama/blob/main/docs/api/usage.mdx) · [Ollama generate API](https://docs.ollama.com/api/generate) · [SWE-bench Verified](https://www.swebench.com/verified.html) · [Benchmark audit](https://openai.com/index/why-we-no-longer-evaluate-swe-bench-verified/)

[Offline LLM](../../AI/offline-llm.md) · [Agent evaluation](../../AI/ai-evaluation-and-regression-testing.md) · [Cost and routing](../../AI/model-routing-and-cost-management.md) · [Benchmark template](project-templates.md)

**Verification boundary:** Ollama was not installed in the editorial test environment. The local API example was not exercised against a model; no speed, accuracy or memory numbers are presented.

## 📎 See Also

- [AI-Assisted & Self-Hosted Coding Workflows](../ai-assisted-development.md)
- [AI Development Operating Model](ai-development-operating-model.md)
- [Specification-Driven & Test-Driven AI Development](spec-and-test-driven-ai.md)
- [Build A Local LLM System With Dolphin, Ollama & AnythingLLM](../../AI/offline-llm.md)
- [AI Evaluation, Regression Testing & Quality Gates](../../AI/ai-evaluation-and-regression-testing.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
