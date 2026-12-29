# 🔧 CI/CD Threat Model & GitHub Actions Hardening

_Last reviewed: 2026-11-28 (zizmor and actionlint behaviour observed in [supply-chain lab](labs/supply-chain/README.md) CI run 46226817429 on two sample workflows; GitHub behaviour is from GitHub documentation)_

**⚡ Jump to:** [Review Checklist](#️-review-checklist)

**Advanced developer handbook:** [Automated release engineering](../Programming/Handbook/release-engineering.md) · [Compiler optimization & build caching](../Programming/Handbook/compiler-optimization-and-caching.md).

**Development reference:** [Testing & Release Workflow](../Programming/development-workflow.md).

**Prerequisites:** [Software supply-chain assessment](software-supply-chain-assessment.md) · [Conditional access & workload identities](../Cloud/Identity/conditional-access-and-workload-identities.md) · [Glossary](../GLOSSARY.md).

## 🎯 Purpose

Describe how a build pipeline is attacked and how to harden GitHub Actions workflows: token permissions, action pinning, risky triggers, script injection, OpenID Connect (OIDC) to clouds, secrets and linting.

## ⚙️ Function

Maps the CI/CD trust boundaries, then gives the workflow-side controls with the GitHub documentation behind each one, and shows what [zizmor](https://github.com/zizmorcore/zizmor) and [actionlint](https://github.com/rhysd/actionlint) reported on a deliberately unsafe sample. Cloud-side OIDC trust policy stays in the [Cloud identity guide](../Cloud/Identity/conditional-access-and-workload-identities.md#-workload-identity-federation-for-github-actions).

## 🏆 Goal

Let a reader review or write a workflow that runs untrusted pull request code without secrets or write tokens, pins every third-party dependency, and requests cloud credentials only where needed.

## 📋 When To Use

- Reviewing a pull request that adds or changes `.github/workflows/`
- Assessing a repository's CI before trusting its releases
- Adding a deploy or signing job that needs cloud credentials

## 📑 Table Of Contents

- [Threat Model](#-threat-model)
- [Token Permissions](#-token-permissions)
- [Pin Actions By Commit SHA](#-pin-actions-by-commit-sha)
- [Risky Triggers](#-risky-triggers)
- [Script Injection](#️-script-injection)
- [OIDC To Cloud Providers](#️-oidc-to-cloud-providers)
- [Secrets Handling](#-secrets-handling)
- [Linting Workflows](#-linting-workflows)
- [Review Checklist](#️-review-checklist)
- [See Also](#-see-also)

<a id="threat-model"></a>
## 🎯 Threat Model

| Stage | Asset at risk | Typical attack | Primary control |
| --- | --- | --- | --- |
| Source | Branches, tags, workflow files | Malicious pull request, compromised maintainer account, pushed tag moved | Branch protection, required review, signed or protected tags |
| Workflow definition | What runs and with which token | Edited workflow, injected expression | `CODEOWNERS` on `.github/`, linting, least-privilege `permissions:` |
| Third-party actions | Code that runs with your token | Tag re-pointed to malicious commit | Pin to a full commit SHA, review updates |
| Runner | Build environment | Persistence on a reused self-hosted runner, cache poisoning | Ephemeral hosted runners, no secrets in untrusted jobs |
| Credentials | `GITHUB_TOKEN`, secrets, cloud roles | Exfiltration from logs, artifacts or injected steps | Short-lived OIDC credentials, scoped trust, masking |
| Outputs | Artifacts, images, releases | Tampering after build | Signing and provenance ([Signing & provenance](signing-and-provenance.md)) |

The [SLSA v1.2 threats](https://slsa.dev/spec/v1.2/threats) page gives a fuller model across source, build and dependencies.

<a id="token-permissions"></a>
## 🔑 Token Permissions

GitHub's [secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) says to make sure "the `GITHUB_TOKEN` is granted the minimum required permissions", and that permissions "can then be increased, as required, for individual jobs". Set a read-only default at the top and raise it per job:

```yaml
permissions:
  contents: read          # workflow-wide default

jobs:
  release:
    permissions:
      contents: write     # only this job can create the release
    runs-on: ubuntu-24.04
    steps:
      - run: echo "release steps here"
```

This repository's own lab workflows use top-level `permissions: contents: read` and no secrets.

> [!NOTE]
> In the lab, zizmor's default (`regular`) persona reported a **job-level** `permissions: write-all` as `excessive-permissions` (High). During research, a **workflow-level** `write-all` on a single-job workflow was reported only under `--persona pedantic`. Review permissions by hand as well as with the linter.

<a id="pin-actions-by-commit-sha"></a>
## 🔌 Pin Actions By Commit SHA

GitHub's guidance is to "pin references to actions to a commit SHA", because "a tag can be moved or deleted if a bad actor gains access to the repository storing the action". Pin the full-length SHA from the action's own repository (not a fork) and keep the version as a comment so update tooling and reviewers can read it. Pins used across this repository's workflows:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    persist-credentials: false
- uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
- uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
```

A SHA pin fixes the action's code, but not what that code downloads at run time (container images, release binaries, scripts). Pin those by digest or checksum too, as the labs here do for kind, kubectl, Syft, Grype, Cosign and actionlint.

<a id="risky-triggers"></a>
## 🎯 Risky Triggers

| Trigger | Runs in the context of | Token & secrets for fork PRs (GitHub docs) |
| --- | --- | --- |
| `pull_request` | The pull request's merge commit | "The `GITHUB_TOKEN` has read-only permissions in pull requests from forked repositories", and other secrets "are not passed to the runner" |
| `pull_request_target` | "the default branch of the base repository" | Privileged: the secure use reference says these workflows can have write access and secrets; meant for labelling or commenting, not building PR code |

[Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) warns that "running untrusted code on the `pull_request_target` trigger may lead to security vulnerabilities" and to "avoid using this event if you need to build or run code from the pull request". The secure use reference adds that `pull_request_target` and `workflow_run` workflows are privileged and "share the same cache of the main branch", so an untrusted job that writes the cache can affect later trusted runs.

If you need both, split them: build untrusted code under `pull_request` with no secrets, upload the result as an artifact, and have a separate privileged workflow treat that artifact as untrusted data.

<a id="script-injection"></a>
## ⚔️ Script Injection

`${{ }}` expressions are expanded into the script text **before** the shell runs. A pull request title such as `"; curl …` becomes shell code. The fix from the secure use reference is to pass untrusted values through an intermediate environment variable, so the shell sees a variable instead of generated code.

The lab's unsafe and hardened samples (never placed in `.github/workflows`):

```yaml
# Unsafe (fixtures/workflows/bad-workflow.yml)
- run: echo "Title ${{ github.event.pull_request.title }}"

# Hardened (fixtures/workflows/good-workflow.yml)
- run: echo "Title ${TITLE}"
  env:
    TITLE: ${{ github.event.pull_request.title }}
```

Treat every attacker-controllable context field as untrusted: pull request and issue titles and bodies, comment bodies, branch names, commit messages and author names.

<a id="oidc-to-cloud-providers"></a>
## ☁️ OIDC To Cloud Providers

OIDC replaces long-lived cloud keys stored as secrets with short-lived tokens. On the workflow side you need one permission, ideally on only the job that deploys:

```yaml
jobs:
  deploy:
    permissions:
      contents: read
      id-token: write
```

Per GitHub's [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc), "this setting only enables fetching and setting the OIDC token; it does not grant write access to other resources". The token's issuer is `https://token.actions.githubusercontent.com`.

The security of OIDC depends on the **cloud-side trust policy**: which `sub` and `aud` claims the AWS role, Entra federated credential or Google Cloud provider accepts. Those formats and examples live in one place: [Workload Identity Federation for GitHub Actions](../Cloud/Identity/conditional-access-and-workload-identities.md#-workload-identity-federation-for-github-actions). On the workflow side:

- Grant `id-token: write` only to jobs that need it, never to jobs that run pull request code.
- Use GitHub environments with protection rules for production deploys, and make the cloud trust require that environment's subject.
- The [CloudTrail web-identity detection](../Cloud/Identity/detections/README.md) in this repository looks for unexpected subjects.

<a id="secrets-handling"></a>
## 🔑 Secrets Handling

From the [secure use reference](https://docs.github.com/en/actions/reference/security/secure-use):

- Sensitive data "should never be stored as plaintext in workflow files".
- Mask values that are not GitHub secrets with `::add-mask::VALUE`.
- Do not wrap a secret in JSON, XML or YAML: "structured data can cause secret redaction within logs to fail".

Also:

- Use `persist-credentials: false` on `actions/checkout` unless a later step must push. Otherwise the token stays in `.git/config`, where an artifact upload can capture it (zizmor's `artipacked` audit).
- Prefer OIDC over stored cloud keys. Rotate any secret that a compromised workflow could have read.

<a id="linting-workflows"></a>
## 🔄 Linting Workflows

| Tool | Pinned in lab | Install |
| --- | --- | --- |
| zizmor | 1.33.1 (PyPI, Python >= 3.11) | `pip install zizmor==1.33.1`; the lab uses `pip --require-hashes` |
| actionlint | 1.7.12 | Release tarball, SHA-256 `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8` |

```bash
# Lab case lint-zizmor-bad-workflow: rc 14
zizmor --offline --no-config --format json fixtures/workflows/bad-workflow.yml
# Lab case lint-actionlint-bad-workflow: rc 1
actionlint -no-color -shellcheck= -pyflakes= fixtures/workflows/bad-workflow.yml
```

What each reported on the unsafe sample (`pull_request_target`, PR-head checkout, job-level `write-all`, `actions/checkout@v4` by tag, title in `run:`):

| Finding | zizmor 1.33.1 (`--offline`) | actionlint 1.7.12 |
| --- | --- | --- |
| Untrusted expression in `run:` | `template-injection` | `"github.event.pull_request.title" is potentially untrusted ... [expression]` |
| `pull_request_target` | `dangerous-triggers` | Not reported |
| `write-all` | `excessive-permissions` | Not reported |
| Tag-pinned action | `unpinned-uses` | Not reported |
| Credentials left in checkout | `artipacked` | Not reported |

Both tools reported nothing for the hardened sample (rc 0). actionlint is a correctness linter that also catches injection. zizmor covers more of the security checks, so run both.

### zizmor Exit Codes And Modes

From `docs/usage.md` at tag v1.33.1:

| Code | Meaning |
| --- | --- |
| 0 | No findings to report (or SARIF mode enabled) |
| 1 | Error during audit |
| 2 | Argument parsing failure |
| 3 | No inputs collected |
| 11 / 12 / 13 / 14 | Highest finding is informational / low / medium / high |

- `--format sarif` produces SARIF 2.1.0 for code scanning (version string in `crates/zizmor/src/output/sarif.rs`). `--format github` emits workflow-command annotations: `::error` for high, `::warning` for medium and low, `::notice` for informational findings (`output/github.rs`). `--no-exit-codes` and `--format sarif` both stop zizmor using exit codes 11 and above; codes 1 to 3 for errors still apply.
- `--persona regular|pedantic|auditor` changes how much is reported. `--min-severity` and `--min-confidence` filter results.
- `--offline` (or `ZIZMOR_OFFLINE`) skips the online audits: `impostor-commit`, `known-vulnerable-actions`, `ref-confusion` and `stale-action-refs`. These need a GitHub token and were not run here.
- Per the v1.33.1 docs, `dangerous-checkout` (added in v1.33.0) flags only `allow-unsafe-pr-checkout: true`. That protection exists because `actions/checkout` v7 and later block fork checkouts on `pull_request_target` and `workflow_run` by default. The audit did not fire on the sample because the sample does not set that input. The sample pins `actions/checkout@v4`, which is older than v7, so the PR-head checkout there is not covered by that default.

A local offline run against this repository's `.github/workflows/` on 2026-11-28 reported one medium finding, `artipacked` at `auto_changelog.yml:29` (checkout without `persist-credentials: false`), with the other findings suppressed by the default persona. That workflow was later replaced by `housekeeping.yml`, which sets `persist-credentials: false`, and zizmor now runs as a CI gate in `code-quality.yml` (medium severity and above).

<a id="review-checklist"></a>
## ☑️ Review Checklist

- [ ] Top-level `permissions:` is read-only; write scopes and `id-token: write` appear only on the jobs that need them.
- [ ] Every `uses:` is a full commit SHA with a version comment; downloads inside steps are pinned by checksum or digest.
- [ ] No `pull_request_target` or `workflow_run` job checks out or runs pull request code.
- [ ] No attacker-controllable `${{ }}` expression appears inside `run:`; values go through `env:`.
- [ ] `actions/checkout` uses `persist-credentials: false` unless a push step follows.
- [ ] Cloud trust policies pin `sub` and `aud` (see the [Cloud identity checklist](../Cloud/Identity/conditional-access-and-workload-identities.md)).
- [ ] zizmor and actionlint run on changes to `.github/workflows/`.

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [OWASP Cheat Sheet Series](../WebAppSecurity/owasp-cheat-sheet-series.md#supply-chain-cicd-containers--infrastructure): CI/CD and GitHub Actions cheat sheets
- [Supply-chain tooling lab](labs/supply-chain/README.md): the sample workflows and observed lint output
- [Signing & provenance](signing-and-provenance.md): what to do with the artifacts a hardened pipeline produces
- [SBOM & dependency analysis](sbom-and-dependency-analysis.md): scanner exit codes for pipeline gates
- [Conditional access & workload identities](../Cloud/Identity/conditional-access-and-workload-identities.md): cloud-side OIDC trust for GitHub Actions
- [OWASP Top 10](../WebAppSecurity/owasp-top-10.md): A03 Software Supply Chain Failures
- [README.md](README.md) - Container & Kubernetes Security section index
- [software-supply-chain-assessment.md](software-supply-chain-assessment.md) - Assessment engagement workflow
- [../Cloud/Identity/README.md](../Cloud/Identity/README.md) - Identity & cloud security section

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
