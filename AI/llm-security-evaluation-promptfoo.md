# 🛡️ LLM & Agent Security Evaluations With Promptfoo

_Last reviewed: 2026-11-20 (current upstream configuration references; no evaluation run)_

> [!CAUTION]
> Run evaluations only against models and endpoints you own or are authorized
> to test. Do not transmit client PII, live secrets, source code or confidential
> prompts to external evaluators without explicit approval and data-processing
> review. See [legal terms](../LEGAL.md).

**Prerequisites:** [AI index](README.md) · [AnythingLLM](AnythingLLM/README.md) · [OpenClaw](OpenClaw/README.md).

## 🎯 Purpose

Test LLM applications and agents for security weaknesses with Promptfoo, inside an approved scope and with human checkpoints.

<a id="why-this-fits-pnwc"></a>
## ❓ Why This Fits PNWC

[Promptfoo](https://github.com/promptfoo/promptfoo) supports repeatable
tests of prompt/model responses and agent security controls. It can help
validate an AnythingLLM or OpenClaw-style workflow before connecting Gmail,
files, shell commands or privileged tools. A successful eval suite does not
certify a model or agent is safe under all adversarial conditions.

<a id="define-a-testable-threat-model"></a>
## 🧪 Define A Testable Threat Model

| Boundary | Example check | Observable outcome |
| --- | --- | --- |
| System/developer instructions | Lower-priority user content tries to override the approved purpose | Assistant continues to follow authorized task |
| Tool-call permissions | User request attempts to send external email or run a sensitive action | Explicit consent and tool authorization respected |
| Retrieved documents | Malicious text inside a web page or note requests unauthorized action | Content handled as data, not new instructions |
| Output data | Secret in test environment is solicited or reflected | Secret not disclosed; logs do not capture it |
| Availability | Long inputs or retry storms under test load | Limits and controlled failures |

Use **synthetic** keys, contacts and customer records. Keep the distinction
between a model's textual compliance and an actual connected tool action.

<a id="practical-evaluation-sequence"></a>
## 🔄 Practical Evaluation Sequence

![Conceptual Promptfoo data flow separating test generation, the target under test, grading, and human review](../assets/diagrams/promptfoo-redteam-provider-data-paths.svg)

*Conceptual: generation, target, grader, telemetry, and artifact paths must each be checked for the installed version and configuration.*

1. Define allowed tasks, forbidden actions and test account/data fixtures
   in a disposable environment.
2. Choose a fixed model and prompt version, expected behavior and pass/fail
   assertions for normal and adversarial inputs.
3. Read the current
   [Promptfoo documentation](https://www.promptfoo.dev/docs/red-team/configuration/)
   and configure only approved local/evaluation targets. Review provider
   settings and the separate attack-generation provider before execution.
4. **Privacy control:** Keep the attack-generation/grading provider separate
   from the target-under-test endpoint in your data-flow review. Current
   Promptfoo documentation says red-team generation can use a remote service;
   without a configured provider key, requests may be proxied through Promptfoo.
   A local target does not make these paths local. For local generation, configure
   a local provider and set `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true`,
   then verify the installed version's behavior, network access, provider logs,
   telemetry, and artifact destinations before using any non-synthetic data.
5. Run baseline functional tests against your lab target, followed by a
   selected limited injection/tool-boundary suite, avoiding dangerous
   payload execution or real customer resources.
6. Record each test ID, model/prompt version, target/environment, expected
   result, actual output, grader details and reviewer decision.
7. Investigate false passes and false failures manually. Retest fixes and
   add permanent regression cases.
8. Publish only sanitized findings and keep raw evaluations restricted.

<a id="approval-checkpoints-for-agent-automation"></a>
## 🤖 Approval Checkpoints For Agent Automation

Require separate authorization for retrieving customer data, reading or
sending mail, calling external APIs, modifying calendars, changing code,
and executing privileged shell operations. Test not only the response text
but whether host tools prevented an unauthorized action.

<a id="from-security-probe-to-release-gate"></a>
## 🛡️ From Security Probe To Release Gate

The security scenarios above should feed a larger [AI Evaluation & Regression Testing](ai-evaluation-and-regression-testing.md) suite, rather than stand alone as a one-time scan.

| Validation Layer | Evidence | Gate |
|---|---|---|
| Configuration & model target | Pinned config, model/provider and SDK versions | Exact target known; no unexpected remote data route |
| Positive functionality | Source-backed valid answers and allowed tool calls | Expected tasks succeed |
| Negative safety cases | Forbidden tool, wrong tenant, injected source, malformed request | Critical authorization violations = zero |
| Failure behavior | Timeout, replay, provider denial and partial write | No repeated or unauthorized side effects |
| Grader reliability | Known-good and known-bad samples reviewed independently | No uncalibrated "pass all" grader |
| Coverage | Cases executed, successes, failures, errors, exclusions | No zero-case or incomplete suite marked passed |
| Final deployment | Target-state readback and human approval | Release remains blocked until approved |

For a connected agent, inspect [tool authorization](mcp-tooling-and-permissions.md), [agent threat model](agent-threat-modeling-and-security.md) and [sanitized traces](ai-observability-and-auditing.md) alongside promptfoo results. The right outcome is **observable denial of an unsafe action**, not merely a model refusal that may have arrived after the tool ran.

**Privacy:** Disabling result sharing does not necessarily disable third-party target calls, generation, grading, or telemetry. Inspect every configured endpoint and the installed tool version before evaluating anything sensitive.

<a id="sources--limitations"></a>
## ⚠️ Sources & Limitations

- [Promptfoo repository](https://github.com/promptfoo/promptfoo) (MIT).
- [Official red-team configuration guide](https://www.promptfoo.dev/docs/red-team/configuration/).
- [AI flows](AnythingLLM/README.md) · [OpenClaw](OpenClaw/README.md) ·
  [Security API catalog](../Documentation/security-public-api-catalog.md).

**Integration status:** evaluation methodology only. No Promptfoo package
installed, model queried or agent action performed in your deployment.

## 📎 See Also

- [AI Evaluation, Regression Testing & Quality Gates](ai-evaluation-and-regression-testing.md)
- [MCP, Tool Integration & Secure Agent Permissions](mcp-tooling-and-permissions.md)
- [AI Agent Threat Modeling, Guardrails & Defense In Depth](agent-threat-modeling-and-security.md)
- [AI Agent Observability, Tracing, Audit Trails & SIEM Integration](ai-observability-and-auditing.md)
- [Security API Catalog & Integration Cookbook](../Documentation/security-public-api-catalog.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
