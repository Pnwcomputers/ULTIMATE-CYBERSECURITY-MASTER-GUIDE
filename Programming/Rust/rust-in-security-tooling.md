# 🧰 Rust In Security Tooling, Platforms & Malware

*Part of the [Rust For Cybersecurity](./README.md) section.*

> [!CAUTION]
> **Authorized use only.** The assessment tools and malware-analysis techniques on this page are for systems you own, systems you have explicit written authorization to test, or legal lab and CTF material. Handle malware samples only in an isolated, access-controlled analysis environment. See [LEGAL.md](../../LEGAL.md).

> [!NOTE]
> Projects change quickly. Before deploying any tool, check its current release, maintenance activity, license and security advisories. Listing a project here is not an endorsement.

**Prerequisites:** [Rust Fundamentals For Security](./rust-fundamentals-for-security.md). For malware work: [Reverse Engineering](../../ReverseEngineering/README.md) and the [REMnux guide](../../ReverseEngineering/remnux-malware-analysis-guide.md).

## 🎯 Purpose

Rust already sits inside the tools defenders run, the platforms they protect and the malware they analyze. This page maps those places, links each project to its primary source, and shows how to recognize and triage Rust binaries.

<a id="defensive-dfir--detection-tools"></a>
## 🚨 Defensive, DFIR & Detection Tools

| Tool | What It Does | Related Guide |
|---|---|---|
| [YARA-X](https://github.com/VirusTotal/yara-x) | VirusTotal's Rust rewrite of the YARA pattern-matching engine; [1.0 declared stable in June 2025](https://virustotal.github.io/yara-x/blog/yara-x-is-stable/) ([docs](https://virustotal.github.io/yara-x/)) | [YARA-X Rule Lab](../../ReverseEngineering/yara-x-rule-lab.md) |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Windows event log timeline generator and threat-hunting tool using Sigma rules | [Velociraptor Artifact Triage](../../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | Fast search and hunting across Windows event logs and other forensic artifacts, with Sigma support | [Digital Forensics](../../IncidentResponse/Digital-Forensics/README.md) |
| [evtx](https://github.com/omerbenamram/evtx) | Windows `.evtx` parser library and command-line dumper used by other tools | [Lab 1: SSH Log Triage](./labs/README.md#lab-1-ssh-log-triage) shows the same parse-and-correlate pattern |
| [ripgrep](https://github.com/BurntSushi/ripgrep) | Very fast recursive text search; useful for IOC sweeps across collected logs and triage images | [Incident Response](../../IncidentResponse/README.md) |
| [Sniffnet](https://github.com/GyulyVGC/sniffnet) | Desktop application for monitoring network traffic | [Network Taps & Packet Visibility](../../Documentation/network-taps-and-packet-visibility.md) |
| [Suricata](https://docs.suricata.io/en/latest/devguide/extending/app-layer/overview.html) | The IDS/IPS engine is mostly C, but many application-layer protocol parsers are written in Rust | [Network Intrusion Response](../../IncidentResponse/network_intrusion.md) |

> [!TIP]
> Velociraptor, often used alongside these tools, is written in Go, not Rust. Language matters less than a tool's provenance, update cadence and how you validate its output.

<a id="network-platform--infrastructure-components"></a>
## 🌐 Network, Platform & Infrastructure Components

| Component | Where Rust Is Used | Source |
|---|---|---|
| Linux kernel | Rust support merged in Linux 6.1; in December 2025 the kernel community concluded that the Rust "experiment" was over and Rust is here to stay | [Kernel Newbies 6.1](https://kernelnewbies.org/Linux_6.1) · [LWN](https://lwn.net/Articles/1049831/) |
| Windows | A Rust kernel component (`win32kbase_rs.sys`) shipped in Windows 11 Insider builds in 2023; Microsoft documents Rust for Windows development | [Windows Insider blog](https://blogs.windows.com/windows-insider/2023/07/12/announcing-windows-11-insider-preview-build-25905/) · [Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/security-foundations/rust-for-windows) |
| Android | New platform code in Rust; memory-safety bugs fell below 20% of vulnerabilities in 2025 | [Google, Nov 2025](https://blog.google/security/rust-in-android-move-fast-fix-things/) |
| sudo-rs | Memory-safe `sudo`/`su` replacement; the default `sudo` in Ubuntu 25.10 | [Ubuntu Discourse](https://discourse.ubuntu.com/t/sudo-rs-is-now-default-for-questing-quokka/66497) · [repo](https://github.com/trifectatechfoundation/sudo-rs) |
| rustls | TLS library used by many Rust clients and servers | [repo](https://github.com/rustls/rustls) |
| Hickory DNS | DNS client, resolver and server libraries | [repo](https://github.com/hickory-dns/hickory-dns) |
| Pingora | Cloudflare's framework for building fast, programmable network proxies | [repo](https://github.com/cloudflare/pingora) |
| Firecracker | AWS's microVM monitor for serverless and container isolation | [repo](https://github.com/firecracker-microvm/firecracker) |
| Vaultwarden | Self-hosted server compatible with Bitwarden clients | [repo](https://github.com/dani-garcia/vaultwarden) |

For defenders, this means memory-safety claims now apply to parts of the operating systems and network edge you defend, and that kernel, driver and proxy bugs in Rust code are still possible (see [CVE-2025-68260](./rust-fundamentals-for-security.md#memory-safety-what-rust-prevents--what-it-does-not)).

<a id="assessment-tools"></a>
## 🛠️ Assessment Tools

Use these only within a written scope (see the [engagement plan template](../../Cyberdeck/templates/ENGAGEMENT_PLAN.example.md) and the CAUTION notice above).

| Tool | What It Does | Related Guide |
|---|---|---|
| [RustScan](https://github.com/bee-san/RustScan) | Fast port discovery that hands open ports to Nmap for service detection | [Network Audit Playbook](../../PlayBooks/NetworkAuditPlayBook.md) |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Recursive web content discovery (forced browsing) | [Web Application Security](../../WebAppSecurity/README.md) |
| [RustHound-CE](https://github.com/g0h4n/RustHound-CE) | Active Directory data collector for BloodHound Community Edition | [Active Directory Tradecraft](../../Tradecraft/active-directory.md) |

> [!WARNING]
> Fast scanners generate a lot of traffic. Rate-limit them, schedule them with the system owner, and expect intrusion detection to notice. The [loopback port-check lab](./labs/README.md#lab-3-loopback-listener-audit) deliberately refuses any target other than the local machine.

<a id="rust-malware--reverse-engineering"></a>
## 🦠 Rust Malware & Reverse Engineering

Adversaries use Rust for the same reasons developers do: easy cross-compilation to Windows, Linux and macOS, good performance, and few runtime dependencies. Rust binaries are also harder to read for analysts used to C: they are large and statically linked, and the compiler inlines heavily.

| Case | Why It Matters | Source |
|---|---|---|
| BlackCat (ALPHV) ransomware | Ransomware-as-a-service family written in Rust; Microsoft observed it targeting Windows and Linux devices and VMware instances | [Microsoft, June 2022](https://www.microsoft.com/en-us/security/blog/2022/06/13/the-many-lives-of-blackcat-ransomware/) |
| RIFT (Microsoft) | Open-source tooling that helps analysts separate attacker code from Rust standard-library and crate code in malware, using the compiler and crate versions found in the binary | [Microsoft, June 2025](https://www.microsoft.com/en-us/security/blog/2025/06/27/unveiling-rift-enhancing-rust-malware-analysis-through-pattern-matching/) · [repo](https://github.com/microsoft/RIFT) |

### What A Rust Binary Gives Away

Building the lab tools and extracting their strings (see [Release Hardening](./secure-rust-development.md#release-hardening)) showed what a typical Rust binary leaves behind, even in a release build:

| Artifact | Example From The Lab Build | Analyst Use |
|---|---|---|
| Standard-library source paths | `/rustc/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library/core/...` | The 40-character commit hash identifies the exact compiler release (here Rust 1.100.1) |
| Crate registry paths with versions | `...\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\sha2-0.11.3\src\...` | Identifies third-party crates and versions; feeds signature generation, as RIFT does |
| Builder's home directory | `C:\Users\<user>\.cargo\...` | Can leak an account name unless the author used `--remap-path-prefix` |
| Panic messages | `capacity overflow`, `assertion failed: ...` | Anchor points for finding standard-library code in a disassembler |
| Mangled symbols (unstripped builds) | `_ZN...E` (legacy) or `_R...` (v0 mangling) | Demangle to recover module and function names ([rustc symbol mangling](https://doc.rust-lang.org/rustc/symbol-mangling/index.html)) |

### Triage Workflow

1. **Contain and hash** the sample, following [evidence and chain-of-custody](../../Templates/evidence-and-chain-of-custody.md) practice. Record SHA-256 (the [integrity-manifest lab](./labs/README.md#lab-4-integrity-manifest) does this for a folder).
2. **Identify the format and entropy.** The [entropy & header inspector](./labs/README.md#lab-2-entropy--header-inspector) reports PE/ELF headers and flags high-entropy regions that suggest packing or encryption.
3. **Confirm it is Rust** with strings or the YARA-X rule below, then extract the `/rustc/<hash>/` value and crate names with versions.
4. **Map the compiler hash to a release** by searching the hash in the [rust-lang/rust repository](https://github.com/rust-lang/rust) or comparing it with `rustc -vV` output from candidate toolchains.
5. **Separate library code from attacker code.** Use RIFT, or build the same compiler and crate versions yourself to generate signatures, then focus on the remaining unmatched functions in [Ghidra](../../ReverseEngineering/ghidra-guide-index.md).
6. **Write detections** on behavior and unique attacker strings, not on "is Rust": huge numbers of legitimate programs are Rust.

### Heuristic YARA-X Rule

This rule flags PE or ELF files that embed Rust standard-library paths. It answers "was this built with Rust?", which is useful for routing samples to the right workflow. It is **not** a malware detection.

```yara
rule Heuristic_Rust_Compiled_Executable
{
    meta:
        description = "PE or ELF file that embeds Rust standard-library source paths; a compiler artifact, not a malware verdict"
        reference = "Rust/rust-in-security-tooling.md"
    strings:
        $rustc_std = /\/rustc\/[0-9a-f]{40}\/library\/(core|alloc|std)/ ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $rustc_std
}
```

Test record (December 4, 2026, yara-x 1.25.0 Python package, Windows 11):

| File | Result |
|---|---|
| Lab `integrity-manifest.exe` (release, also with `--remap-path-prefix`) | Match (44 pattern hits each) |
| Lab `log-triage.exe`, `entropy-inspector.exe` (debug) | Match (163 and 79 hits) |
| `cargo-audit.exe` (a Rust tool built with `cargo install`) | Match (533 hits) |
| Windows `notepad.exe`, `cmd.exe`, `kernel32.dll`, `python.exe` | No match |
| Lab text fixture `synthetic-ssh-auth.txt` | No match |

ELF matching was not tested here. An author can rebuild the standard library with remapped paths to evade this rule, so treat a non-match as "unknown", not "not Rust".

<a id="mapping-rust-tools-to-this-guide"></a>
## 🛠️ Mapping Rust Tools To This Guide

| If You Work On | Rust Tools Or Topics | Start Here |
|---|---|---|
| Detection engineering | YARA-X, Chainsaw, Hayabusa | [YARA-X Rule Lab](../../ReverseEngineering/yara-x-rule-lab.md) |
| Incident response & forensics | Chainsaw, Hayabusa, evtx, ripgrep | [Digital Forensics](../../IncidentResponse/Digital-Forensics/README.md) |
| Malware analysis | RIFT, Rust string artifacts, entropy | [REMnux Guide](../../ReverseEngineering/remnux-malware-analysis-guide.md) |
| Network defense | Suricata Rust parsers, Sniffnet, rustls | [Network Taps & Packet Visibility](../../Documentation/network-taps-and-packet-visibility.md) |
| Authorized testing | RustScan, feroxbuster, RustHound-CE | [Active Directory Tradecraft](../../Tradecraft/active-directory.md) |
| Supply chain & AppSec | cargo-audit, cargo-deny, cargo-vet | [Cargo, Crates & Supply-Chain Security](./cargo-crates-and-supply-chain.md) |

<a id="see-also"></a>
## 📎 See Also

- [Rust Security Project Ideas](./project-ideas.md): build your own versions of these tools.
- [Hands-On Rust Security Labs](./labs/README.md)
- [Reverse Engineering](../../ReverseEngineering/README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
