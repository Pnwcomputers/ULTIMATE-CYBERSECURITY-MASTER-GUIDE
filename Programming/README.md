# 💻 Programming For Security, IT Operations & Automation

<!-- section-navigation -->
[Networking Hub](../Networking/README.md) · [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Programming for IT operations, automation and security**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Section](https://img.shields.io/badge/Section-Programming-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-06_

> [!CAUTION]
> **Authorized use only.** Code in this section includes dual-use material (port checks, log parsing, data collection). The techniques below are for authorized security testing, education, and defensive research. Testing outside your authorization may violate applicable law, contracts, or policy; legal requirements depend on jurisdiction and circumstances. Obtain written authorization and stay within scope. See [LEGAL.md](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

Choose the right language, combine tools safely, and build small programs you can trust on a customer's machine.

This section teaches programming the way a working IT and security technician uses it: short, reviewable tools that collect facts, transform them, and hand a report to a person. It complements the existing [CLI Programming & Automation](../Data-Engineering/CLI-Programming/README.md) labs, which focus on data contracts, and the [Scripts Collection](../Scripts/README.md), which holds older and third-party examples.

![Map of command-line languages grouped by role: shells for glue, PowerShell for Windows administration, Python for automation and data, Go and Rust for single-binary tools, C for native interfaces, and query or rule languages for SIEM and detection, each annotated with defensive, offensive and operations uses.](../assets/diagrams/programming-language-landscape.svg)

*Conceptual map. Most real work combines two or three of these, joined by files or JSON on standard input and output.*

## ⚙️ Function

Provides language guides, seven complete tested programs, starter templates for Bash, Python, PowerShell and Go, a generated index of every script in the repository, and the rules each program follows.

## 🏆 Goal

Write small tools that are safe to run on a client system: read-only or dry-run by default, clear exit codes, bounded input and a test for each bug fixed.

## 📋 When To Use

- Choosing a language or making several work together
- Starting a new script from a safe skeleton
- Finding a program that already exists in this repository
- Learning how to test, review and release code

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [What Is In This Section](#-what-is-in-this-section)
- [The Programs At A Glance](#-the-programs-at-a-glance)
- [Learning Path](#️-learning-path)
- [Rules Every Program Here Follows](#-rules-every-program-here-follows)
- [See Also](#-see-also)

<a id="start-here"></a>
## 🚀 Start Here

**[Network Device CLI Reference & Cheat Sheets](../Documentation/Network-CLI/README.md)** — OpenWrt, MikroTik RouterOS and Cisco IOS/XE commands, configuration semantics and automation.

**[Python Network Automation](../Documentation/Network-CLI/python-network-automation.md)** — Netmiko, NAPALM, Ansible, Nornir and vendor APIs.

**[Software Engineering & Developer Productivity Handbook](Handbook/README.md)** — advanced patterns, Git recovery, build optimization, applied project playbooks, AI workflows and reusable templates.

| Goal | Recommended Route |
|---|---|
| Learn the structure every language shares (layout, variables, functions, errors, naming) | [Common Traits Across Languages](./common-traits.md) |
| Decide which language to learn or use next | [Languages Compared](./languages-compared.md) |
| Make Bash, PowerShell, Python and Go work together | [Combining Languages](./combining-languages.md) |
| See how each language is used for defense, testing, operations and record keeping | [Security & Operations Uses](./security-and-operations-uses.md) |
| Read complete programs with every function explained | [Complete Programs, Explained](./complete-programs.md) |
| Copy a working snippet for a common task in four languages | [Code Recipes](./code-recipes.md) |
| Start a new script from a safe skeleton | [Script Templates](./templates/README.md) |
| Find code that already exists in this repository | [Script & Program Index](./script-index.md) (all 300+ files by purpose and language) |
| Maintainable patterns, cleanup and performance | [Practical Programming Techniques](./development-techniques.md) |
| Set up a reproducible CLI workstation | [CLI & Development Environments](./development-environment.md) |
| Understand program lifecycle and safe cleanup | [Program Lifecycle & Self-Cleanup](./program-lifecycle-and-cleanup.md) · [Offline Lifecycle Lab](./labs/README.md) |
| Verify changes and secure software delivery | [Debugging, Testing & Secure Delivery](./testing-and-delivery.md) |
| Organize, test, review and release code | [Testing & Release Workflow](./development-workflow.md) |
| Use hosted and local coding agents safely | [AI Coding & Self-Hosted Agents](./ai-assisted-development.md) |

**Advanced handbook:** [Compiler optimization & build caching](Handbook/compiler-optimization-and-caching.md) · [Local AI coding benchmarks](Handbook/local-ai-coding-benchmarks.md) · [Multi-agent development](Handbook/multi-agent-development.md) · [Specification & test-driven AI](Handbook/spec-and-test-driven-ai.md) · [Automated release engineering](Handbook/release-engineering.md) · [Reusable AI skills & instructions](Handbook/reusable-ai-development-skills.md).

<a id="what-is-in-this-section"></a>
## 📂 What Is In This Section

| Folder or File | Contents |
|---|---|
| [`programs/`](./programs/) | Seven complete, tested programs: SSH log triage, file-integrity baseline, CISA KEV inventory matcher, folder organizer with undo, Linux host snapshot, Windows audit snapshot, TCP port-policy checker |
| [`labs/`](./labs/README.md) | Offline lifecycle lab: repeatable report publication, owned scratch cleanup and fault injection |
| [`templates/`](./templates/README.md) | Starter skeletons for Bash, Python, PowerShell and Go with argument parsing, logging, dry runs and exit codes already wired |
| [`tools/build_script_index.py`](./tools/build_script_index.py) | Regenerates the repository-wide script index; CI fails if it is stale |
| [`programs/test_programs.py`](./programs/test_programs.py) | Offline regression tests for every program and template |

<a id="the-programs-at-a-glance"></a>
## 💻 The Programs At A Glance

| Program | Language | Job | Category |
|---|---|---|---|
| [auth_log_triage.py](./programs/auth_log_triage.py) | Python | Summarize SSH failures and successes per source, flag brute-force patterns and success-after-failure | Defense |
| [file_integrity_baseline.py](./programs/file_integrity_baseline.py) | Python | Hash a directory tree, then report added, removed, modified and permission-changed files | Defense / housekeeping |
| [kev_inventory_match.py](./programs/kev_inventory_match.py) | Python | Download CISA's Known Exploited Vulnerabilities feed and match it to a software inventory | Data collection & assessment |
| [tidy_folder.py](./programs/tidy_folder.py) | Python | Sort a messy folder by type or date with a dry run and an undo journal | "Boring stuff" automation |
| [host_snapshot.sh](./programs/host_snapshot.sh) | Bash + jq | One JSON document of Linux health and exposure: disks, memory, listeners, failed units, updates | Operations |
| [Get-HostAuditSnapshot.ps1](./programs/Get-HostAuditSnapshot.ps1) | PowerShell | Windows posture: local admins, accounts, Defender, firewall, listeners, hotfixes, BitLocker, reboot | Operations / defense |
| [port_policy_check](./programs/port_policy_check/main.go) | Go | Confirm managed hosts expose only the ports your firewall policy allows | Defense / validation |

Run the whole test suite from the repository root:

```bash
python3 -m unittest discover -s Programming/programs -p 'test_*.py' -v
```

> [!NOTE]
> Python, Bash and Go code is executed by the tests. The PowerShell files are parsed in CI (`pwsh` on GitHub's Ubuntu runners) but not executed, because they read Windows-only state. Test them on a lab VM before customer use.

<a id="learning-path"></a>
## 🗺️ Learning Path

1. **Learn the shared skeleton first.** Every language in this section uses the same layout (header, imports, constants, functions, entry point, exit status); see [Common Traits](./common-traits.md).
2. **Pick one glue language and one "real" language.** For most technicians that is Bash *or* PowerShell (whichever matches the machines you touch most) plus Python. See [Languages Compared](./languages-compared.md#which-two-languages-first).
3. **Read one complete program end to end** before writing your own: [auth_log_triage.py](./complete-programs.md#ssh-authentication-log-triage) is the best first read.
4. **Copy a template**, change one thing, run it with `--help`, then with a dry run.
5. **Learn the contract between tools:** JSON on stdout, messages on stderr, a meaningful exit code. See [Combining Languages](./combining-languages.md).
6. **Add a test with a fixture** for each bug you fix. The tests in [`test_programs.py`](./programs/test_programs.py) show the pattern.
7. **Graduate to compiled tools** when you need a single binary or strict memory safety: [port_policy_check](./complete-programs.md#tcp-port-policy-check-go), then the [Rust labs](Rust/labs/README.md).

<a id="rules-every-program-here-follows"></a>
## 📐 Rules Every Program Here Follows

| Rule | Why It Matters On A Client System |
|---|---|
| Read-only or dry-run by default | Nobody gets surprised by a change they did not approve |
| Machine output on stdout, diagnostics on stderr | Another program can consume the output without parsing log noise |
| Documented exit codes | Schedulers, CI and wrapper scripts can tell "found something" from "crashed" |
| Bounded input (size, lines, targets) | A wrong path or runaway pipe fails fast instead of filling memory |
| No secrets in arguments or output | Command lines show up in process lists and shell history |
| Atomic writes (temp file, then rename) | Readers never see a half-written report |
| Version field in every structured output | Consumers can detect a format change instead of misreading it |

<a id="see-also"></a>
## 📎 See Also

- [CLI Programming & Automation labs](../Data-Engineering/CLI-Programming/README.md): interchange contracts and a three-language pipeline
- [Bash cheat sheet](../Scripts/Bash/bash_scripting_cheat-sheet.md) and [CLI field reference](../Documentation/devhints-cli-field-reference.md)
- [Rust for cybersecurity](Rust/README.md) and the [Rust security labs](Rust/labs/README.md)
- [Algorithms for security](../Algorithms/README.md): hashing, search and detection logic behind many of these tools
- [Software supply-chain assessment](../ContainerSecurity/software-supply-chain-assessment.md): pinning and scanning the dependencies your scripts pull in
- [Glossary](../GLOSSARY.md)
- **Nearby pages:** [Scripts Collection](../Scripts/README.md)

---

<!-- section-footer -->
[Networking Hub](../Networking/README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
