# 🔎 Digital Forensics (DFIR)

<!-- section-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Post-incident artifact extraction and timeline reconstruction — memory, disk, and live response**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md) · [Incident Response](../README.md) section*

![Blue Team](https://img.shields.io/badge/Operations-Blue_Team-blue?style=for-the-badge)
![DFIR](https://img.shields.io/badge/Framework-DFIR-darkred?style=for-the-badge)
![Forensics](https://img.shields.io/badge/Focus-Artifact_Analysis-purple?style=for-the-badge)

</div>

---

> [!IMPORTANT]
> For evidence media and unstable originals, start with [Drive Assessment & Forensic Write Blocking](./Disks/drive-assessment-write-blocking.md) before running repair or stress tests.

## 🎯 Purpose

Index for the Digital Forensics sub-section — guides for acquiring and analyzing evidence after an incident: memory forensics, disk forensics, and volatile live-response collection.

**Legacy forensic teaching material:** [Cypherpunk toolkit curation](../../Documentation/cypherpunk-pentesting-toolkit-review.md) maps historical memory/IOC resources to modern Volatility 3 and evidence-handling practices.

## ⚙️ Function

Links to a guide per forensic domain — memory analysis with Volatility 3, disk acquisition/analysis with Autopsy and KAPE, and live volatile-data collection — organized around the order of volatility and sound evidence handling.

## 🏆 Goal

Enable a responder to capture the right evidence in the right order, analyze it to establish a timeline and indicators of compromise (IoCs), and do so without destroying the evidentiary value of what they collect.

## 📋 When To Use

- Investigating a compromised host after detection (see [Endpoint Visibility](../Endpoint-Visibility/README.md) / [SIEM](../SIEM/README.md) alerts)
- Deciding **what to collect first** from a running system before power-down
- Extracting malware, injected code, or IoCs from a memory image
- Building an incident timeline from disk artifacts (registry, event logs, prefetch)

## 📑 Table Of Contents

- [Overview](#-overview)
- [Forensic Domains](#️-forensic-domains)
- [Analysis Guides](#-analysis-guides)
- [Order Of Volatility](#-order-of-volatility)
- [Evidence Handling & Legal Warning](#️-evidence-handling--legal-warning)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [Quick Links](#-quick-links)
- [See Also](#-see-also)

## 🧭 Overview

![Digital forensics evidence collection verification and custody](../../assets/diagrams/dfir-evidence-custody.svg)

*Apply case-specific legal authority and custody requirements.*

**Digital forensics** is the disciplined recovery and analysis of evidence from computer systems. In an IR context it answers *what happened, how, when, and what was affected* — and, when a case may involve legal action, it does so in a way that preserves the evidence's admissibility.

This sub-section covers the three domains you will use most: **memory**, **disk**, and **live volatile data**. Capture is governed by the *order of volatility* — the most transient evidence (RAM, network state) must be collected before it is lost.

> [!CAUTION]
> The act of investigating changes the system. Collect volatile evidence
> **before** shutting down, prefer read-only/write-blocked access to disks, and
> document every step. If a case may go to court, follow strict chain of custody.

## 🗂️ Forensic Domains

| Domain | Guide | Evidence | Primary Tools |
|--------|-------|----------|---------------|
| 🧠 **Memory** | **[Memory/volatility_cheatsheet.md](./Memory/volatility_cheatsheet.md)** | RAM dump (volatile) | Volatility 3 |
| 🚨 **Live Response** | **[LiveData/live_data_collection.md](./LiveData/live_data_collection.md)** | Running-system state | WinPmem, DumpIt, avml |
| 🧰 **Portable DFIR** | **[Tsurugi Bento Field Guide](./tsurugi-bento-portable-dfir-guide.md)** | Live triage and verified acquisitions on running Windows endpoints | Bento, SyMenu, Sysinternals, FTK/WinPmem (if available) |
| 💽 **Disk** | **[Disks/autopsy_kape.md](./Disks/autopsy_kape.md)** | Disk image (non-volatile) | Autopsy, KAPE, FTK Imager |
| 🛠️ **Offline Recovery** | **[PNWC WinPE Recovery & Triage](./pnwc-winpe-recovery-triage.md)** | Unbootable Windows installation; preserve live evidence before reboot | PNWC WinPE Builder; separately verified tools |

## 📚 Analysis Guides

### 🧰 [Tsurugi Bento — Portable DFIR Field Guide](./tsurugi-bento-portable-dfir-guide.md)
Build a SyMenu-based field USB, preserve evidence on a separate encrypted device, and follow worked Windows live-response procedures for process/network snapshots, persistence, EVTX, RAM, imaging, artifact triage, hashing, and reports. **Bento is a Windows-first live triage toolbox, not a read-only OS or full analysis platform.**

### 🧪 [REMnux — Malware Analysis Workstation](../../ReverseEngineering/remnux-malware-analysis-guide.md)
Dedicated Ubuntu-based REMnux VM and Proxmox deployment for offline malware triage, suspicious documents, PE/ELF analysis, captured network traffic, memory artifacts and evidence handling. Use this **after authorized acquisition**; isolate samples and never detonate malware on the analyst host.

### 🧠 [Memory Forensics — Volatility 3](./Memory/volatility_cheatsheet.md)
The full analysis workflow for Windows and Linux memory dumps. Covers the Volatility 3 plugin taxonomy (`windows.pslist`, `windows.cmdline`, `windows.netscan`, `windows.malware.malfind` (formerly `windows.malfind`), `windows.dlllist`), process and network-connection analysis, injected-code detection, registry-hive extraction, and artifact recovery — the fastest route to malware and IoCs that never touch disk.

### 🚨 [Live Response Collection](./LiveData/live_data_collection.md)
Capturing **volatile** evidence from a running system before power-down. Covers the volatile-data priority order, memory acquisition (WinPmem, DumpIt, `avml` on Linux), network state (`netstat`/`ss`, active connections), process listing with hash verification, prefetch/amcache, registry-hive export, browser artifacts, and chain-of-custody documentation.

### 💽 [Disk Forensics — Autopsy & KAPE](./Disks/autopsy_kape.md)
Acquiring and analyzing disk images. Covers imaging (FTK Imager, `dd`), the Autopsy case workflow (full forensic platform), **KAPE** targets/modules for rapid triage collection, timeline analysis, file carving, hash verification, and report generation.

---

### Specialized Starred Projects To Evaluate

- [Linux Write Blocker](https://github.com/msuhanov/Linux-write-blocker) — kernel patch and utilities illustrating why a read-only filesystem mount is not always sufficient to prevent writes. This is **older, kernel-specific research** and is not a validated replacement for a hardware write blocker.
- [Digler](https://github.com/ostafen/digler) — Go-based disk analysis and file carving with CLI/GUI interfaces. Its upstream README calls it **early development**; test using duplicate images and never save recovered files to the evidence device.
- [FastFinder](https://github.com/codeyourweb/fastfinder) — tool for triaging suspicious files during response; record the version, search criteria and hashes for repeatability.
- [Awesome Forensics](https://github.com/cugu/awesome-forensics) — curated discovery list for forensic tools and resources; evaluate linked projects individually before relying on them for evidence.

Use these as companions to [Autopsy/KAPE](./Disks/autopsy_kape.md) and [live-data collection](./LiveData/live_data_collection.md), not substitutes for authorization, write protection, forensic imaging or chain of custody.

## 🧭 Order Of Volatility

```text
Collect most-volatile first (adapted from RFC 3227):

1. CPU registers, cache
2. RAM (memory dump)  ........... Live Response + Memory guides
3. Network state, running processes, open connections
4. Temp files, swap/pagefile
5. Disk (image it)  ............. Disk Forensics guide
6. Remote logs / monitoring data
7. Physical config, archival media
```

> [!TIP]
> Detection usually comes from the [SIEM](../SIEM/README.md) or
> [endpoint telemetry](../Endpoint-Visibility/README.md); forensics is what you
> do **after** an alert to confirm, scope, and reconstruct the incident.

## ⚠️ Evidence Handling & Legal Warning

```text
═══════════════════════════════════════════════════════════════
                 ⚠️  PRESERVE EVIDENTIARY VALUE  ⚠️
═══════════════════════════════════════════════════════════════

1. CHAIN OF CUSTODY
   ► If the case may involve law enforcement or litigation, follow strict
     Chain of Custody: document who, what, when, where for every item.
   ► Use write-blockers for disk imaging; verify with hashes (MD5+SHA-256).
   ► Mishandling can render evidence inadmissible.

2. MINIMIZE FOOTPRINT
   ► Investigating alters the system. Prefer trusted, statically-linked tools
     run from external media; avoid tools that overwrite volatile memory.

3. AUTHORIZATION & PRIVACY
   ► Only analyze systems you own or are explicitly authorized (in writing) to
     examine. Forensic access to others' systems can be unlawful.
   ► Images/memory contain PII/credentials — store encrypted, share sanitized.

4. MALWARE SAFETY
   ► Analyze recovered malware only in isolated, host-only environments.
   ► Do not upload targeted/proprietary samples to public sandboxes — it can
     tip off the attacker.
═══════════════════════════════════════════════════════════════
```

## 🤝 Contributing

Contributions from DFIR analysts are welcome.

**What we accept:**
- ✅ Volatility plugin recipes and analysis walkthroughs
- ✅ KAPE targets/modules and Autopsy workflow tips
- ✅ Live-response scripts (with volatility-order rationale)
- ✅ Artifact-location references (registry persistence, browser paths)

**Guidelines:**
1. Sanitize any sample artifacts of real PII/credentials.
2. Note tool **versions** (e.g., Volatility 3.x).
3. Describe the investigative value in your PR.

## 📚 Resources

- **Volatility 3:** <https://github.com/volatilityfoundation/volatility3>
- **KAPE (Kroll):** <https://www.kroll.com/kape>
- **Autopsy / The Sleuth Kit:** <https://www.autopsy.com/>
- **RFC 3227 — Evidence Collection & Archiving:** <https://www.rfc-editor.org/rfc/rfc3227>
- **The DFIR Report (real-world timelines):** <https://thedfirreport.com/>
- **SANS DFIR posters & cheat sheets:** <https://www.sans.org/posters/>

## 🔗 Quick Links

- [⬅️ Incident Response section](../README.md)
- [👁️ Endpoint Visibility](../Endpoint-Visibility/README.md)
- [📊 SIEM deployment guides](../SIEM/README.md)
- [📖 Glossary](../../GLOSSARY.md) (DFIR, IoC, chain of custody…)
- [🏠 Main Repository](../../README.md)

## 📎 See Also

- **Historical evidence case:** [Stalking the Wily Hacker](../../CaseStudies/stalking-the-wily-hacker.md) examines independent records, investigator notes, timelines and attribution limits.
- **Reproducible synthetic evidence:** [FAT12 recovery and memory-buffer lab](../../CaseStudies/Stealing-the-Network/expanded-evidence-labs.md#digital-forensics-disk-file-recovery-and-memory) includes generated images, marker offsets, hashes and recovery regression tests.
- **Native verification:** [Sleuth Kit, Autopsy and genuine memory exercises](../../CaseStudies/Stealing-the-Network/native-evidence-validation.md) distinguishes automatic TSK validation from manual GUI and hash-gated genuine image testing.
- **Further historical evidence studies:** [Operation Sundevil](../../CaseStudies/operation-sundevil-1990.md) · [Mitnick](../../CaseStudies/kevin-mitnick-investigation.md) · [Moonlight Maze](../../CaseStudies/moonlight-maze.md).
- **Development resources:** [Program lifecycle & self-cleanup](../../Programming/program-lifecycle-and-cleanup.md).
- **Memory reference:** [Volatility 3 cheat sheet](./Memory/volatility_cheatsheet.md) · [cheat-sheet audit index](../../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md). Keep original memory evidence immutable; confirm supported plugin names, dependencies and symbols locally.
- **Algorithmic evidence integrity:** [Cryptographic Hashes, Merkle Trees & Source Trust](../../Algorithms/cryptography-parallels.md#8-integrity-merkle-trees-signed-updates--forensics) explains why SHA-256, signatures, timeline sorting and source provenance are complementary, and why a matching digest alone cannot establish chain of custody.
- **Targeted forensic collection:** [Velociraptor + ForensicArtifacts triage](velociraptor-artifact-triage.md) covers consent, collection selection, UTC evidence hashes and custody; it complements existing [KAPE/Autopsy](Disks/autopsy_kape.md) and [Volatility](Memory/volatility_cheatsheet.md) workflows.
- **Byte-level foundations:** [Hexadecimal & Binary Data Analysis](../../Algorithms/hexadecimal-and-binary-analysis.md) · [ASCII, Unicode & Character Encoding](../../Algorithms/ascii-and-character-encoding.md) · [Hex & ASCII Field Reference & Offline Labs](../../Algorithms/hex-ascii-field-reference.md).

---

<div align="center">

**🛡️ Collect carefully, document everything — evidence handled wrong is evidence lost.**

*Maintained by [Pacific Northwest Computers (PNWC)](https://github.com/Pnwcomputers)*

</div>

---

<!-- section-footer -->
[Networking Hub](../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
