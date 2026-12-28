# 🦀 Rust For Cybersecurity

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Memory-Safe Systems Programming For Defenders, Tool Builders & Analysts**

*Part of [Programming](../README.md) · [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Focus](https://img.shields.io/badge/Focus-Rust_%26_Memory_Safety-orange?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Guides_%2B_Labs-blue?style=for-the-badge)
![Labs](https://img.shields.io/badge/Labs-Offline_Cargo_Workspace-green?style=for-the-badge)

</div>

---

> [!NOTE]
> **Scope:** Rust removes whole classes of memory-safety bugs from *safe* code. It does not remove logic flaws, denial-of-service panics, supply-chain risk or bugs inside `unsafe` blocks. Treat "written in Rust" as one control among many, never as a security verdict.

## 🎯 Purpose

Give security practitioners a source-linked path from "what is Rust?" to building, auditing and reversing Rust software, connected to the rest of this guide.

Rust is a compiled systems language that uses [ownership and borrowing](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html) to enforce memory-safety rules without a garbage collector. Safe Rust prevents data races, but not all race conditions; invalid checked indexing can cause a runtime panic rather than a compile-time error. See the [Rustonomicon on races](https://doc.rust-lang.org/nomicon/races.html) and [Rust Reference on panics](https://doc.rust-lang.org/stable/reference/panic.html). This section explains those guarantees, dependency risks, secure development, tool use and the tested [lab workspace](./labs/README.md). Unsafe code and unsound foreign interfaces must uphold their own safety contracts.

![Rust security map: language guarantees, toolchain and crate ecosystem feeding defensive tools, network platforms, assessment tools and adversary malware](../../assets/diagrams/rust-security-ecosystem-map.svg)

*Original conceptual overview. Tool placement is illustrative; check each project's own documentation for its current scope and maintenance status.*

## ⚙️ Function

Organizes five focused guides and one hands-on lab workspace:

- language fundamentals and the evidence behind memory safety
- Cargo, crates and supply-chain controls
- secure development practices
- Rust in security tooling and malware
- project ideas mapped to other sections of this repository

## 🏆 Goal

Readers should be able to:

- explain what Rust's guarantees do and do not cover
- build, lint, test and audit a small Rust workspace
- choose and vet crates
- apply secure-coding rules to parsers and CLIs
- recognize Rust binaries during malware triage
- start a Rust project that supports an existing workflow in this guide

## 📋 When To Use

- Deciding whether to write a new security tool in Rust instead of Python, Go or C.
- Reviewing or hardening Rust code, or the dependency tree of a Rust project.
- Triaging a Rust-compiled sample during [reverse engineering](../../ReverseEngineering/README.md).
- Evaluating Rust-based tools such as YARA-X, Hayabusa, Chainsaw or RustScan before deployment.
- Answering memory-safety roadmap questions from leadership or auditors.

## 📑 Table Of Contents

- [Explore The Guides](#-explore-the-guides)
- [Why Rust Matters To Security](#-why-rust-matters-to-security)
- [Quick Start](#-quick-start)
- [Choose Your Path](#-choose-your-path)
- [Where This Fits In The Master Guide](#-where-this-fits-in-the-master-guide)
- [Learning Resources](#-learning-resources)
- [Validation & Contribution Notes](#-validation--contribution-notes)
- [See Also](#-see-also)

<a id="explore-the-guides"></a>
## 📂 Explore The Guides

| Guide | What You Will Learn |
|---|---|
| [Rust Fundamentals For Security](./rust-fundamentals-for-security.md) | Ownership, borrowing, lifetimes, `Result`, `Send`/`Sync`, `unsafe`; the memory-safety evidence base and what Rust does not prevent |
| [Cargo, Crates & Supply-Chain Security](./cargo-crates-and-supply-chain.md) | `Cargo.toml` vs `Cargo.lock`, features, editions, MSRV; vetted crates by task; malicious-crate incidents; cargo-audit, cargo-deny, cargo-vet & SBOMs |
| [Secure Rust Development](./secure-rust-development.md) | Lint policy, integer overflow, panics as DoS, hostile-input parsing, secrets, paths & processes, unsafe policy, fuzzing, Miri & CI |
| [Rust In Security Tooling, Platforms & Malware](./rust-in-security-tooling.md) | Defensive, DFIR, network and assessment tools written in Rust; Rust in Linux, Windows & Android; Rust ransomware and reverse engineering |
| [Rust Security Project Ideas](./project-ideas.md) | Starter to capstone projects, each mapped to a guide in this repository, with suggested crates and safety boundaries |
| [Hands-On Rust Security Labs](./labs/README.md) | Four tested offline tools: SSH log triage, file entropy & header inspection, loopback listener audit, SHA-256 evidence manifests |

<a id="why-rust-matters-to-security"></a>
## 💡 Why Rust Matters To Security

| Evidence | Source |
|---|---|
| Microsoft's July 2019 analysis reported approximately 70% of its assigned CVEs involved memory safety | [MSRC, July 2019](https://www.microsoft.com/en-us/msrc/blog/2019/07/a-proactive-approach-to-more-secure-code) |
| Around 70% of Chromium's high-severity security bugs are memory-unsafety problems | [Chromium memory safety](https://www.chromium.org/Home/chromium-security/memory-safety/) |
| Android's memory-safety share of vulnerabilities fell from 76% (2019) to 24% (2024) as new code moved to memory-safe languages | [Google Security Blog, Sept 2024](https://security.googleblog.com/2024/09/eliminating-memory-safety-vulnerabilities-Android.html) |
| Android reported about 0.2 memory-safety vulnerabilities per million lines of Rust, against about 1,000 per million for its C/C++ history | [Google, Nov 2025](https://blog.google/security/rust-in-android-move-fast-fix-things/) |
| US and allied agencies urge memory-safe languages and published roadmaps | [NSA CSI (2022)](https://media.defense.gov/2022/Nov/10/2003112742/-1/-1/0/CSI_SOFTWARE_MEMORY_SAFETY.PDF) · [Case for Memory Safe Roadmaps (2023)](https://www.cisa.gov/case-memory-safe-roadmaps) · [CISA/NSA (2025)](https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development) |
| Rust is part of the Linux kernel, and the kernel community concluded its "Rust experiment" in December 2025 | [Linux 6.1](https://kernelnewbies.org/Linux_6.1) · [LWN](https://lwn.net/Articles/1049831/) |

Details and caveats, including the first CVE in kernel Rust code, are in [Rust Fundamentals For Security](./rust-fundamentals-for-security.md#memory-safety-what-rust-prevents--what-it-does-not).

<a id="quick-start"></a>
## ⚡ Quick Start

Install the toolchain with [rustup](https://rustup.rs/). On Windows, run `rustup-init.exe` from the same site; it also needs the Microsoft C++ build tools. Then build and test the labs:

```bash
# Linux/macOS installer, as published on https://rustup.rs
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup component add clippy rustfmt

cd Rust/labs
cargo test --workspace --locked
cargo run -p log-triage -- fixtures/synthetic-ssh-auth.txt
```

<a id="choose-your-path"></a>
## 🧭 Choose Your Path

| Goal | Suggested Sequence |
|---|---|
| New to Rust | [Fundamentals](./rust-fundamentals-for-security.md) → [Labs](./labs/README.md) → [Rust Book](https://doc.rust-lang.org/book/) |
| Python or Go tool author | [Fundamentals](./rust-fundamentals-for-security.md) → [Crates](./cargo-crates-and-supply-chain.md#security-relevant-crates-by-task) → [Project Ideas](./project-ideas.md) |
| AppSec or code reviewer | [Secure Development](./secure-rust-development.md) → [Supply Chain](./cargo-crates-and-supply-chain.md) → [ANSSI Secure Rust Guidelines](https://anssi-fr.github.io/rust-guide/) |
| SOC, DFIR or detection engineer | [Rust Tooling](./rust-in-security-tooling.md#defensive-dfir--detection-tools) → [Log Triage Lab](./labs/README.md#lab-1-ssh-log-triage) → [Project Ideas](./project-ideas.md) |
| Malware analyst | [Rust Malware & RE](./rust-in-security-tooling.md#rust-malware--reverse-engineering) → [Entropy Lab](./labs/README.md#lab-2-entropy--header-inspector) → [REMnux Guide](../../ReverseEngineering/remnux-malware-analysis-guide.md) |
| Security leadership | [Why Rust Matters](#why-rust-matters-to-security) → [What Rust Does Not Prevent](./rust-fundamentals-for-security.md#memory-safety-what-rust-prevents--what-it-does-not) → [Supply-Chain Controls](./cargo-crates-and-supply-chain.md#supply-chain-controls) |

<a id="where-this-fits-in-the-master-guide"></a>
## 🧩 Where This Fits In The Master Guide

This section **complements** existing material rather than repeating it:

- [Python reference](../../Documentation/python.md) and [Scripts](../../Scripts/README.md): quick automation.
- [Software Supply-Chain Assessment](../../ContainerSecurity/software-supply-chain-assessment.md) and [SBOM & Dependency Analysis](../../ContainerSecurity/sbom-and-dependency-analysis.md): language-neutral supply-chain controls.
- [Advanced Techniques Part 2](../../advanced_techniques_part2.md): defensive memory-safety concepts.
- [YARA-X Rule Lab](../../ReverseEngineering/yara-x-rule-lab.md): a Rust-based scanner in practice.
- [Algorithms](../../Algorithms/README.md): the entropy, hashing and sliding-window ideas the labs implement.

<a id="learning-resources"></a>
## 📚 Learning Resources

| Resource | Use It For |
|---|---|
| [The Rust Programming Language](https://doc.rust-lang.org/book/) | The official book; start here |
| [Rustlings](https://rustlings.rust-lang.org/) | Small exercises that fix compiler errors |
| [Rust by Example](https://doc.rust-lang.org/rust-by-example/) | Annotated runnable examples |
| [Comprehensive Rust](https://google.github.io/comprehensive-rust/) | Google's multi-day course, including Android and bare-metal chapters |
| [The Cargo Book](https://doc.rust-lang.org/cargo/) | Manifests, profiles, workspaces, resolver |
| [The Rust Reference](https://doc.rust-lang.org/reference/) | Precise language rules |
| [The Rustonomicon](https://doc.rust-lang.org/nomicon/) | Writing and reviewing `unsafe` code |
| [ANSSI Secure Rust Guidelines](https://anssi-fr.github.io/rust-guide/) | French national cybersecurity agency coding rules |
| [Rust Security Policy](https://www.rust-lang.org/policies/security) | Reporting vulnerabilities in Rust itself |
| [RustSec Advisory Database](https://rustsec.org/) | Known vulnerabilities in published crates |

<a id="validation--contribution-notes"></a>
## ✅ Validation & Contribution Notes

Lab code was compiled, linted with Clippy (`-D warnings`) and tested (25 tests passing) with Rust 1.100.1 on Windows 11. `cargo-audit` and `cargo-deny` were run against the lab lockfile. Results are recorded in the [lab verification record](./labs/README.md#verification-record). The proposed [Rust labs workflow](../../.github/workflows/rust-labs.yml) repeats the build on Linux.

**Editorial preparation:** December 4, 2026. External sources were opened and checked while drafting. Tool versions and project status change quickly, so re-verify links, versions and maintenance status before relying on them. No production deployment is implied. Defined terms: [Rust & Memory-Safe Development glossary](../../GLOSSARY.md#rust--memory-safe-development).

## 📎 See Also

- **Development resources:** [Programming Techniques & Code Lifecycle](../development-techniques.md) · [Debugging, Testing & Secure Delivery](../testing-and-delivery.md) · [CLI & Reproducible Development Environments](../development-environment.md) · [Program Lifecycle & Self-Cleanup](../program-lifecycle-and-cleanup.md).

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
