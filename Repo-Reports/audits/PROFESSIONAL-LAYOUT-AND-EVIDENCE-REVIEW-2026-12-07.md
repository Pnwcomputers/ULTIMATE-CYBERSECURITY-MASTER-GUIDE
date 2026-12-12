# Professional Layout, Automation & Evidence Review — December 7, 2026

**Scope:** full tracked-path inventory, selected landing-page and maintenance-worker review, and sampled primary-source fact checks. This is a dated audit record, not an assertion that every statement, diagram, script or procedure has been verified.

Baseline: `79dfa75be4dd5a92f6a47d68c2d788a63a57c3b2` (main at inspection).

[Master Index](../../README.md) · [Maintainer Process](../maintenance/README.md) · [Verification Protocol](../maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) · [Workflow Catalog](../../.github/workflows/README.md)

## Measured Inventory

| Metric | Baseline count |
|---|---:|
| Tracked blob entries | 1,701 |
| Markdown files (including generated indexes and reports) | 570 |
| SVG files (all locations) | 429 |
| GitHub Actions workflow YAML files | 28 |
| Immediate top-level section READMEs | 35 |

The recursive Git tree was complete (not truncated). Counts are baseline-specific. The generated documentation index excludes itself; its total is not a substitute for a tree count. Large files include deliberate archival records and catalogs, not necessarily poorly designed content.

## Layout & Navigation Findings

| Finding | Treatment |
|---|---|
| Main README ~94 KB, with overlapping navigation and decorative badges | Retain anchors and detailed reference links; provide a restrained, task-first front door |
| Large section indexes and link-heavy introductions | Add consistent short entry routes to Documentation, Hardware Hacking, OSINT, Incident Response, Scripts and Assets |
| Scripts index starts with status notes before its title | Place the H1 first; retain legacy/runtime warnings |
| Assets index ~117 KB | Keep its role as an asset catalog; add routes to topic navigation, placement notes and visual audit |
| Additional dense indexes | Queue contextual review of Wardriving, OPSEC, SDR, PDF, Checklists, PlayBooks and Data Engineering; do not bulk move pages or remove links |

GitHub provides a heading-derived table of contents and supports relative links; use readable indexes to route to detailed guides. [GitHub README guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes). Render checks on mobile and desktop remain distinct from Markdown lint.

## Automation Findings

The repository already uses pinned GitHub Actions, Dependabot, deterministic Python tools, offline internal-link gates, syntax checks, isolated lab fixtures, scheduled link checks, weekly housekeeping, monthly audit triage and content freshness. Do not create competing workers or enable Copilot simply to duplicate these controls.

| Finding | Proposed correction |
|---|---|
| Freshness queue counted only stale review dates and aged dated claims | Include missing review markers, undated version candidates and future dates; count distinct queued pages |
| Review phrases inside examples or body text could look like page verification | Restrict marker detection to explicit early-page prose; ignore fenced examples |
| Bounded Markdown queue hid remaining candidate paths | Produce a complete JSON artifact with per-page SHA-256, claim locations, exclusions and section rollups |
| All Reports paths excluded, including current maintenance guidance | Include live maintenance and report indexes; explicitly exclude historical records |
| Worker-created PRs may need CI run approval | Document token behavior and retain protected-main gates |
| PR-based editorial inventory needs no write token | Run the preview with contents-read only; scheduled/default-branch issue worker retains job-scoped issues write |

The existing [freshness worker](../../.github/workflows/content-freshness.yml) is extended rather than replaced by a competing scheduled workflow. It never executes guide samples, contacts external sources, or edits content. Its preview runs on changes to the tool, tests or workflow. Scheduled runs retain a bounded issue and a full artifact. Read [GitHub token behavior](https://docs.github.com/en/actions/concepts/security/github_token) and [secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Source-Checked Findings & Corrections

| Claim / location | Result |
|---|---|
| [Rust hub](../../Programming/Rust/README.md): compiler rejects out-of-bounds bugs | Corrected: ownership/borrowing checks protect memory safety; checked indexing can panic at runtime. Safe Rust prevents data races, not every race condition. [Rust Reference](https://doc.rust-lang.org/stable/reference/panic.html) · [Rustonomicon](https://doc.rust-lang.org/nomicon/races.html) |
| [Rust fundamentals](../../Programming/Rust/rust-fundamentals-for-security.md): Microsoft 70% memory-safety statistic | Corrected scope to the July 2019 MSRC analysis, not a current universal annual rate. [Original MSRC analysis](https://www.microsoft.com/en-us/msrc/blog/2019/07/a-proactive-approach-to-more-secure-code) |
| Chromium high-severity memory-unsafety figure in Rust material | Confirmed as a Chromium-specific project observation; not generalized. [Chromium memory safety](https://www.chromium.org/Home/chromium-security/memory-safety/) |
| [Cryptography hub](../../Cryptography/README.md): NIST IR 8547 final, 2035 planning horizon | Confirmed final publication October 27, 2026; transition horizon is not a universal deadline for every organization. [Final IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| PQC status: FIPS 203/204/205 finalized August 2024; FALCON/FIPS 206 and HQC in development | Confirmed against NIST's project and publication list at review time; continue to check for changes. [NIST standardization status](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) |
| Housekeeping PR automation | GitHub documents approval-required workflow runs when a PR is created/updated using the built-in token; document that maintainer step rather than bypassing protection. [GITHUB_TOKEN](https://docs.github.com/en/actions/concepts/security/github_token) |

Source review date: 2026-12-07. These are scoped checks, not a new review date for unrelated claims in the same page.

## Remaining Review Program

| Priority | Review scope | Required evidence |
|---|---|---|
| P0 | Privileged/destructive install commands, security boundaries, cryptography, physical/electrical limits, compliance | Current vendor/standards sources, exact scope, approved lab where necessary |
| P1 | Tool versions, firmware compatibility, AI/model claims, incident response, network protocols, cloud and detection rules | Official release/docs or specifications; synthetic test results where appropriate |
| P2 | Concepts, reference catalogs, cross-links, diagrams and historical sources | Source corroboration, semantic visual review, navigation tests and provenance |
| P3 | PDFs, legacy examples, reports and archives | Preserve historical context and license; mark unsupported environments and avoid claiming modern execution |

Review one coherent set of claims per PR; record exact path/heading, source/date, confirmation or correction, and what was not verified. Use the existing issue queue and [verification protocol](../maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md). Automated signals do not establish the truth of an assertion and do not justify automatically refreshing dates. No AI-generated factual corrections should be merged without evidence and review.

## Validation Limits

The full tree and selected source files were inspected. The changes are proposed in a PR and require CI and rendered navigation review; the scheduled worker's issue-write behavior must be observed separately on the default branch. No hardware, live client system, PDF corpus, all external links, full diagram corpus or all 570 Markdown pages were independently fact-checked in this pass.

[Audit Records](./README.md) · [Master Index](../../README.md) · [Legal Notice](../../LEGAL.md)
