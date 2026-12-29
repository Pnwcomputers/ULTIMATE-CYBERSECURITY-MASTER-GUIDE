<a id="workflow-catalog"></a>

# 🤖 Workflow Catalog

<!-- section-navigation -->
[Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Every automated check and maintenance worker, grouped by purpose**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-Workflows-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-28_

## 🎯 Purpose

Every automated check and maintenance worker in this repository, grouped by purpose. All of
them run on GitHub-hosted runners with plain GitHub Actions. One optional check uses an AI model;
it stays off until you configure it, and nothing else depends on it.

## ⚙️ Function

Groups the workflows into pull-request gates, engine-verified labs and scheduled maintenance workers, and lists the conventions they share and how to run the same checks locally.

## 🏆 Goal

Let a contributor see what a failing check covers and reproduce it before pushing again.

## 📋 When To Use

- A pull-request check failed and you need to know what it tests
- Adding or changing a workflow
- Running the repository's checks on your own machine

## 📑 Table Of Contents

- [Conventions Every Workflow Follows](#-conventions-every-workflow-follows)
- [Gates On Pull Requests](#-gates-on-pull-requests)
- [Engine-Verified Labs](#-engine-verified-labs)
- [Scheduled Maintenance Workers](#-scheduled-maintenance-workers)
- [Facts, Sources & Relevance](#-facts-sources--relevance)
- [Running The Same Checks Locally](#-running-the-same-checks-locally)
- [See Also](#-see-also)

<a id="conventions-every-workflow-follows"></a>
## 📐 Conventions Every Workflow Follows

- **Pinned actions.** Every `uses:` reference is a full 40-character commit SHA with a version
  comment. `tests/hardening/test_workflow_pins.py` enforces this, and Dependabot proposes updates
  weekly.
- **Least privilege.** Top-level `permissions:` is read-only. Only the jobs that open pull requests
  or issues get `write`, and only for that job.
- **No persisted credentials** on read-only checkouts (`persist-credentials: false`).
- **Concurrency groups.** A new push to a pull request cancels that PR's superseded runs;
  scheduled and publishing jobs never cancel each other.
- **Hash-pinned tools.** Linters come from `tools/requirements-code-quality.txt`
  (`--require-hashes --only-binary=:all:`); downloaded binaries are checked with SHA-256.
- **Protected `main`.** Workers that change files open a pull request; nothing pushes to `main`.

<a id="gates-on-pull-requests"></a>
## 🚦 Gates On Pull Requests

| Workflow | What it checks |
|---|---|
| [Code Quality](./code-quality.yml) | actionlint and zizmor on workflows, ShellCheck errors on maintained shell scripts, Ruff correctness rules on Python; wider Ruff and ShellCheck warnings are reported but do not fail |
| [Guide tool and lab checks](./guide-tests.yml) | Hardening and tool unit tests on Linux and Windows |
| [Repository Static Syntax](./repository-static-syntax.yml) | Parses maintained Python, shell, PowerShell and structured formats without executing them |
| [Link Check](./link-check.yml) | Navigation blocks, the shared page layout, and offline internal links and anchors on every change; a weekly external sweep that is informational |
| [Markdown Lint](./markdownlint.yml) · [Duplicate sections](./duplicate-sections.yml) · [Numbered lists](./markdown-numbered-lists.yml) | Markdown formatting and structure, plus long text copied between pages |
| [Documentation Discoverability](./documentation-discoverability.yml) | The documentation index and [guide metadata](../../metadata/README.md) are current, the wiki builds, and new pages are linked from somewhere |
| [Known Mistakes](./known-mistakes.yml) | Wrong commands this guide has had before, risky steps whose warning is missing, shell blocks where every command is commented out, and scripts copied from another project without credit in `NOTICE.md`. Fails, and marks the line |
| [Claim Review](./claim-review.yml) | Added dates, statistics, CVEs and "latest" wording with no source link in the section, and large edits that left the review date unchanged. Advisory: it marks lines and never fails |
| [Visual Coverage & Safety](./visual-coverage.yml) | Diagram inventory and SVG safety (no scripts, accessible titles) |
| [Repository Quality Inventory](./repository-quality-inventory.yml) | Review candidates such as plaintext HTTP links and placeholders |
| [Programming Section](./programming-section.yml) | Programs, templates and the script index |

<a id="engine-verified-labs"></a>
## 🧪 Engine-Verified Labs

These run real tools against synthetic fixtures so the guides' claims are reproducible.

| Workflow | Lab |
|---|---|
| [detection-lab.yml](./detection-lab.yml) | Suricata, Wazuh logtest, Sigma and YARA-X canaries |
| [identity-detections.yml](./identity-detections.yml) | Sigma identity detections checked, converted and run in SQLite |
| [k8s-admission-lab.yml](./k8s-admission-lab.yml) | kind cluster with Pod Security Admission, ValidatingAdmissionPolicy, RBAC and NetworkPolicy |
| [supply-chain-lab.yml](./supply-chain-lab.yml) | Syft, Grype, Cosign, zizmor and actionlint |
| [secure-api-lab.yml](./secure-api-lab.yml) | Vulnerable vs fixed API on loopback |
| [recovery-lab.yml](./recovery-lab.yml) · [recovery-dependency-plan.yml](./recovery-dependency-plan.yml) | restic with an append-only rest-server; dependency-ordered recovery planning |
| [rust-labs.yml](./rust-labs.yml) | Rust lab workspace: fmt, Clippy and tests |
| [cad-mechanisms.yml](./cad-mechanisms.yml) | OpenSCAD renders, exports and clash checks |
| [wids-lab-tests.yml](./wids-lab-tests.yml) · [wireshark-filters.yml](./wireshark-filters.yml) | Wireless IDS fixtures and the Wireshark filter catalog |
| [network-cli.yml](./network-cli.yml) | Network CLI library: toolkit tests on fixtures and mocks, protocol-library display filters compiled by TShark, static lab validation and one run of the Linux namespace lab on the runner |
| [cyberdeck-public.yml](./cyberdeck-public.yml) · [cm5-parrot-checks.yml](./cm5-parrot-checks.yml) | Cyberdeck public reference and uConsole setup scripts |

<a id="scheduled-maintenance-workers"></a>
## 🔧 Scheduled Maintenance Workers

| Workflow | Schedule (UTC) | Output |
|---|---|---|
| [Weekly Housekeeping](./housekeeping.yml) | Mondays 09:17 | One PR regenerating `CHANGELOG.md`, `DOCUMENTATION_INDEX.md`, `Programming/script-index.md` and the README statistics, and applying the known mistakes that have one safe answer |
| [Monthly Content Freshness](./content-freshness.yml) | 15th, 08:43 | One issue with missing/stale review markers and dated/undated version candidates; section-level layout signals and full JSON artifact; closed when no pages are queued |
| [Monthly Maintenance Triage](./maintenance-triage.yml) | 1st, 08:30 | One issue listing repository-quality review candidates |
| [Link Check (external)](./link-check.yml) | Mondays 07:00 | Informational external-link report |
| [Markdown Lint (full repository)](./markdownlint.yml) | Wednesdays 08:07 | Fails if any page on `main`, generated ones included, breaks a lint rule |
| [Monthly Source & Relevance Audit](./source-status.yml) | 5th, 09:23 | One issue listing cited CVEs, RFCs, GitHub projects, product versions and links that are gone, replaced or out of support |
| [Weekly AI Fact Check](./ai-fact-check.yml) | Thursdays 09:37 | **Off until configured.** One issue of claims their own source may not support |
| [Weekly Automation Health](./automation-health.yml) | Tuesdays 09:51 | One issue when a scheduled workflow failed, stopped running or was switched off |
| [Publish Project Wiki](./publish-wiki.yml) | On push to `main` | Rebuilds the GitHub Wiki from the Markdown sources |
| Dependabot ([config](../dependabot.yml)) | Weekly | PRs for pinned action SHAs and the Rust lab lockfile |

### Add A Known Mistake

Every entry lives in [`tools/known-mistakes.toml`](../../tools/known-mistakes.toml): a pattern, why it is wrong, a source, one line it must catch and one it must leave alone. The top of that file explains each key. Give an entry a `fix` only when one answer is always right, because the weekly pull request applies it by itself; without a `fix` it is only reported.

- **A page that quotes a mistake on purpose:** put `<!-- known-mistake-ok: entry-id because ... -->` on the line before it, or before the code block.
- **Copied scripts:** the check compares scripts with hashes of code from the projects in [`tools/known-sources.json`](../../tools/known-sources.json) and looks for license headers that `NOTICE.md` does not cover. It cannot recognize code from a project that is not recorded there. Record one with `python -B tools/known_mistakes.py --add-source NAME URL LICENSE FOLDER`; it stores no code.

### Worker-Created Pull Requests

The housekeeping worker uses the repository's GitHub token. GitHub documents that PRs opened or updated using `GITHUB_TOKEN` can create approval-required workflow runs. A maintainer must approve those runs if prompted and wait for the required checks; never bypass the ruleset or switch to privileged PR execution to avoid approval. [GitHub token event behavior](https://docs.github.com/en/actions/concepts/security/github_token).

The editorial inventory preview runs only for changes to its worker, tests or workflow, with read-only permissions. Scheduled/default-branch runs retain a full JSON artifact and update one tracking issue; they do not rewrite reviewed content.

## 🔎 Facts, Sources & Relevance

Formatting can be proven by a script. Truth cannot, so these checks find what deserves a look and leave the decision to a person.

| Question | Check | How far to trust it |
|---|---|---|
| Does this new claim have a source? | Claim Review | Pattern matching. Expect some false alarms |
| Is the thing we cite still current? | Source & Relevance Audit | Asks CVE.org, the RFC Editor, GitHub and endoflife.date directly. A mention can still be intentional |
| Does the source say what we say? | AI Fact Check | A model's opinion. The tool drops any verdict whose quote is not really in the source |
| Has anyone re-checked this page lately? | Content Freshness | Dates only |

When a finding is correct but intentional, such as an archived project in a history page, add it to [`metadata/source-status-reviewed.json`](../../metadata/source-status-reviewed.json) with the reason. Keys look like `repo-archived:owner/name`, `eol:ubuntu 20.04` or `rfc:rfc 5246`.

### Turn On The AI Fact Check

GitHub Models, the free option that worked with the built-in token, [closed on July 30, 2026](https://github.blog/changelog/2026-07-01-github-models-is-being-fully-retired-on-july-30-2026/). The check now needs an endpoint that accepts OpenAI-style chat requests. There are two ways to run it.

**On GitHub, with a cloud model.** In **Settings → Secrets and variables → Actions**, add:

| Type | Name | Value |
|---|---|---|
| Variable | `AI_FACTCHECK_BASE_URL` | The provider's API address, usually ending in `/v1` |
| Variable | `AI_FACTCHECK_MODEL` | The exact model ID |
| Secret | `AI_FACTCHECK_API_KEY` | A key used only for this, with a spending limit |

Then start **Weekly AI Fact Check** from the Actions tab. It checks 20 claims a week by default and moves through the guide in order.

**At home, with a local model.** No key and no cost. From a clone of this repository, with Ollama running:

```bash
export AI_BASE_URL=http://127.0.0.1:11434/v1
export AI_MODEL=LOCAL_MODEL_TAG
python3 tools/ai_fact_check.py --max-claims 20 --output /tmp/fact-check.md
python3 tools/ai_fact_check.py --list    # preview the claims without calling a model
```

> [!WARNING]
> **Do not attach a self-hosted runner to this public repository to reach a local model.** Someone could open a pull request that runs code on that machine ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html)). Run the tool on your own schedule instead, so your machine pulls work and GitHub never reaches in.

<a id="running-the-same-checks-locally"></a>
## 💻 Running The Same Checks Locally

```bash
make help
make verify        # audit-strict, docs and tests
make lint          # needs the hash-pinned linters below
make freshness     # print the content freshness queue
make claims        # claims added on this branch without a source nearby
make sources       # status of cited CVEs, RFCs, projects and versions (uses the network)
python3 -m pip install --require-hashes --only-binary=:all: -r tools/requirements-code-quality.txt
```

<a id="related-files"></a>
## 📎 See Also

- [Repository Maintenance Operations](../../Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md)
- [Repository Verification Protocol](../../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)
- [Branch Protection Setup](../../Repo-Reports/maintenance/BRANCH-PROTECTION-SETUP.md)
- [Contributing Guide](../CONTRIBUTING.md)

---

<!-- section-footer -->
[Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
