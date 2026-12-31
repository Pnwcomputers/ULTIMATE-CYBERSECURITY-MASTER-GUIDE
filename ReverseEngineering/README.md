# 🔬 Reverse Engineering

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Software reverse engineering with Ghidra: from first listing to headless pipelines**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Section](https://img.shields.io/badge/Section-ReverseEngineering-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-24_

> [!CAUTION]
> **Authorized use only.** Reverse engineering, disassembly, decompilation, binary
> patching, and comparison techniques in this section are for systems you own,
> have explicit written authorization to analyze, or that are provided as legal
> lab or CTF material. Unauthorized analysis or modification of software can
> violate license terms and criminal law. See [LEGAL.md](../LEGAL.md).

## 🎯 Purpose

Index and entry point for software reverse engineering (SRE) in this repository.
The working tool is [Ghidra](https://github.com/NationalSecurityAgency/ghidra/),
NSA's open-source SRE suite. The long-form text lives in
[ghidra-guide-index.md](./ghidra-guide-index.md).

## ⚙️ Function

Routes a reader to the right chapter of the Ghidra guide, the official install
docs, and the neighboring repo sections (firmware, IR, lab) without forcing a
linear read of all 23 chapters.

## 🏆 Goal

Get an authorized analyst from "I extracted a zip" to a repeatable workflow:
classify the file, import it honestly, repair the listing, type the data,
automate what repeats, and compare versions.

<a id="when-to-use"></a>
## 📋 When To Use

- First Ghidra install, or a JDK mismatch after a Ghidra upgrade
- Malware or unknown-binary triage after the sample is contained
- Sourcing real samples safely for practice or detection work ([vx-underground](./vx-underground.md))
- Firmware dumped in [HardwareHacking](../HardwareHacking/) that now needs a listing
- An IDA habit you want to map onto Ghidra keys and project layout
- Standing up headless analysis or a shared Ghidra Server later

**Prerequisites:** command line, basic C, how a program lands in memory.
Practice only in an isolated lab: [Homelab](../Homelab/).

> [!NOTE]
> NSA's [current public release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build)
> is **Ghidra 12.2**, which requires a 64-bit **JDK 25**. Check the versioned
> [Getting Started guide](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/GhidraDocs/GettingStarted.md)
> and the file bundled with your downloaded archive before installing.

## 📑 Table Of Contents

- [Start Here](#-start-here)
- [Guide Map](#️-guide-map)
- [See Also](#-see-also)

<a id="start-here"></a>
## 🚀 Start Here

![Reverse engineering safe sample intake and analysis workflow](../assets/diagrams/reverse-engineering-workflow.svg)

*Use controlled lab environments and retain original sample hashes.*

| If you need… | Open |
| --- | --- |
| Build a malware-analysis and DFIR lab with REMnux | [REMnux Malware Analysis Guide](./remnux-malware-analysis-guide.md) |
| Run samples safely and watch their behavior (FLARE-VM, Procmon, x64dbg, CAPE) | [Dynamic Malware Analysis](./dynamic-malware-analysis.md) |
| The full standalone guide | [ghidra-guide-index.md](./ghidra-guide-index.md) |
| Official release zip only | [Ghidra Releases](https://github.com/NationalSecurityAgency/ghidra/releases) (`ghidra_<version>_PUBLIC_<date>.zip`) |
| Current JDK / launch / server notes | [GettingStarted.md](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md) |
| Official classroom labs | [GhidraClass](https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs/GhidraClass) |
| Real malware samples, source, and papers to practice on | [vx-underground guide](./vx-underground.md) |

Download only the `PUBLIC` zip. The two GitHub "Source Code" archives are not
the runnable release.

<a id="guide-map"></a>
## 🗺️ Guide Map

All chapter text is in [ghidra-guide-index.md](./ghidra-guide-index.md). Use
the anchors below, or scroll the file's own table of contents.

| Part | Chapters | Jump |
| --- | --- | --- |
| I. Getting Started | 1–3 Disassembly theory, lab tools, install Ghidra | [Part I](./ghidra-guide-index.md#part-i-getting-started) |
| II. Basic usage | 4–10 Import, windows, listing repair, types, xrefs, graphs | [Part II](./ghidra-guide-index.md#part-ii-basic-ghidra-usage) |
| III. Extending Ghidra | 11–16 Server, config, extensions, PyGhidra, GhidraDev, headless | [Part III](./ghidra-guide-index.md#part-iii-customizing-and-extending-ghidra) |
| IV. Deeper dive | 17–20 Loaders, SLEIGH processors, decompiler, compiler output | [Part IV](./ghidra-guide-index.md#part-iv-a-deeper-dive) |
| V. Applications | 21–23 Obfuscation, patching, BSim and other diffs | [Part V](./ghidra-guide-index.md#part-v-real-world-applications) |
| Appendix | IDA keymap and first-session checklist | [Appendix](./ghidra-guide-index.md#appendix-ghidra-for-ida-users) |

### Reading Order

```text
New to SRE?
  -> Part I (what a listing is, then install)
  -> Part II through Chapter 9 (stop when you can name a function from a string xref)
  -> Appendix lab checklist
  -> Parts III–V when a real sample demands them

Comfortable in IDA?
  -> Appendix first (keys and project model)
  -> Chapter 8 (types) and Chapter 19 (decompiler)
  -> Chapter 11 or 16 if you need a team or a pipeline

Need a pipeline, not a GUI?
  -> Chapter 3 (install layout) then Chapter 16 (analyzeHeadless)
  -> Chapter 14 (PyGhidra) if the script is the product
```

<a id="see-also"></a>
## 📎 See Also

- [REMnux — Malware Analysis & DFIR Workstation](./remnux-malware-analysis-guide.md) (VMs, static triage, PCAPs, documents and evidence handling)

- [vx-underground: Malware Research Library](./vx-underground.md)
- [LEGAL.md](../LEGAL.md)
- [START_HERE.md](../START_HERE.md)
- **Historical malware and software context:** [Stealing the Network tools and technologies](../CaseStudies/Stealing-the-Network/tools-and-technologies.md) distinguishes historical references from modern authorized analysis tools.
- **Development resources:** [Program lifecycle & self-cleanup](../Programming/program-lifecycle-and-cleanup.md).
- **Historical x86/CTF source:** [Cypherpunk Symposium curation](../Documentation/cypherpunk-pentesting-toolkit-review.md) routes its older debugger and assembly notes into current Ghidra/binary-analysis references and documents decompilation limitations.
- **Reverse engineering and CTF study:** [RPISEC MBE](https://github.com/RPISEC/MBE), [Awesome Reversing](https://github.com/HACKE-RC/awesome-reversing), and [structured PNWC training](../PlayBooks/security-training-lab-pathways.md).
- **Detection engineering lab:** [YARA-X rule authoring and synthetic positive/negative fixtures](yara-x-rule-lab.md) complements Ghidra and [REMnux](remnux-malware-analysis-guide.md). External signature libraries require rule-by-rule license and compatibility review.
- **Byte-level foundations:** [Hexadecimal & Binary Data Analysis](../Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII, Unicode & Character Encoding](../Algorithms/ascii-and-character-encoding.md) · [Hex & ASCII Field Reference & Offline Labs](../Algorithms/hex-ascii-field-reference.md).
- **Rust-compiled samples:** [Rust malware & reverse engineering](../Programming/Rust/rust-in-security-tooling.md#rust-malware--reverse-engineering) covers the compiler and crate artifacts Rust binaries leave behind, a tested YARA-X heuristic, and Microsoft's RIFT tooling; the [entropy & header inspector lab](../Programming/Rust/labs/README.md#lab-2-entropy--header-inspector) is a safe first-pass triage exercise.

### Neighboring Sections

| Section | Why it sits next to this one |
| --- | --- |
| [Homelab](../Homelab/) | Where you run Ghidra and untrusted binaries |
| [HardwareHacking](../HardwareHacking/) | Firmware comes off the bench; this section reads it |
| [IncidentResponse](../IncidentResponse/) | Sample intake, containment, and what the listing must answer |
| [Tradecraft](../Tradecraft/) | Capability questions the listing is often asked to confirm |
| [GLOSSARY.md](../GLOSSARY.md) | Shared terms |

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
