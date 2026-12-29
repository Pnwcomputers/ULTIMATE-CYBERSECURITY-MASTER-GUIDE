# 🚀 Rust Security Project Ideas

*Part of the [Rust For Cybersecurity](./README.md) section.*

> [!CAUTION]
> **Authorized use only.** Build and run these projects only against systems, networks, data and devices you own or have explicit written permission to test. Several ideas process personal data (logs, email, captures, location); handle that data according to your engagement terms and applicable law. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** finish the [Hands-On Rust Security Labs](./labs/README.md), then read [Secure Rust Development](./secure-rust-development.md).

## 🎯 Purpose

Each project below supports a workflow that already exists in this guide, names crates to start from (all confirmed to exist on crates.io; still [evaluate them](./cargo-crates-and-supply-chain.md#evaluating-a-crate-before-you-depend-on-it)), and states a safety boundary. Start small, keep the lab lint policy, and add tests before features.

<a id="starter-projects"></a>
## 🚀 Starter Projects

| Project | Builds On | Suggested Crates | Safety Boundary |
|---|---|---|---|
| **Evidence hasher:** extend Lab 4 with BLAKE3, JSON output and a signed-off "collected by / when" header | [Evidence & Chain Of Custody](../../Templates/evidence-and-chain-of-custody.md) | `sha2`, `blake3`, `walkdir`, `serde_json` | Read-only on evidence; write outputs to a separate folder |
| **IOC extractor:** pull IPs, domains, URLs and hashes out of text, email and reports; de-duplicate and defang | [Phishing Analysis SOP](../../PlayBooks/sop_phishing_analysis.md) | `regex`, `aho-corasick`, `ipnet`, `serde_json` | Offline text only; never fetch extracted URLs automatically |
| **Login-burst watcher:** turn Lab 1 into a follower that tails a log file and prints alerts | [Fail2ban](../../IncidentResponse/IDS%26IPS/fail2ban.md) | `notify`, `clap` | Alert only; leave blocking decisions to a reviewed control such as fail2ban |
| **Password-hash helper:** generate and verify Argon2id hashes for a lab app, with secrets read from a prompt | [Cryptography](../../Cryptography/README.md) | `argon2`, `rpassword`, `zeroize` | Never log or echo secrets; lab data only |
| **Certificate expiry checker:** port the repo's shell certificate audit to Rust for hosts you manage | [ssl_cert_audit.sh](../../OSINT/Playbook/scripts/ssl_cert_audit.sh) | `rustls`, `x509-parser`, `tokio` | An explicit allow-list of your own hosts; no scanning of ranges |

<a id="intermediate-projects"></a>
## 📖 Intermediate Projects

| Project | Builds On | Suggested Crates | Safety Boundary |
|---|---|---|---|
| **Email triage:** parse `.eml` files, summarize headers (SPF/DKIM results, `Received` path), hash attachments, run YARA-X on them | [Phishing Analysis SOP](../../PlayBooks/sop_phishing_analysis.md) | `mail-parser`, `sha2`, `yara-x` | Never open or execute attachments; work on copies |
| **EVTX mini-hunter:** stream Windows event logs, match a few hand-written detections, emit JSON lines | [Velociraptor Artifact Triage](../../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) | `evtx`, `serde_json`, `regex` | Collected copies only; preserve originals and hashes |
| **PCAP summarizer:** offline top talkers, DNS queries and TLS server names from a capture file | [Network Taps & Packet Visibility](../../Documentation/network-taps-and-packet-visibility.md) | `pcap-parser`, `etherparse`, `serde_json` | Captures you are authorized to hold; minimize and protect personal data |
| **Quarantine scanner:** watch a quarantine folder and scan new files with YARA-X rules | [YARA-X Rule Lab](../../ReverseEngineering/yara-x-rule-lab.md) | `yara-x`, `notify`, `walkdir` | Isolated analysis host; scanning only, no execution |
| **Dependency gate:** compare two `Cargo.lock` files and flag new crates and new build scripts for review (add owner changes from the crates.io API) | [Software Supply-Chain Assessment](../../ContainerSecurity/software-supply-chain-assessment.md) | `cargo_metadata`, `serde_json` | Your own repositories |
| **Wardriving log normalizer:** convert exported CSV survey logs into de-duplicated JSON with location rounding | [Wardriving](../../Wardriving/README.md) | `csv`, `serde`, `serde_json` | Follow local law; reduce location precision before sharing |

<a id="capstone-projects"></a>
## 🗺️ Capstone Projects

| Project | Builds On | Suggested Crates | Safety Boundary |
|---|---|---|---|
| **Rust malware triage pipeline:** for each sample, record hashes, format, entropy profile, `/rustc/` compiler hash, crate list and YARA-X hits in one report | [REMnux Guide](../../ReverseEngineering/remnux-malware-analysis-guide.md), [Rust Malware & RE](./rust-in-security-tooling.md#rust-malware--reverse-engineering) | `goblin` or `object`, `sha2`, `yara-x`, `serde_json` | Isolated lab only; samples never leave containment |
| **Endpoint inventory agent:** report installed services, listening sockets and hashes of autostart entries to a server you run, over TLS | [Homelab](../../Homelab/README.md), [Evidence & Privacy](../../Cyberdeck/docs/EVIDENCE_AND_PRIVACY.md) | `sysinfo`, `sha2`, `rustls`, `serde_json` | Managed endpoints only, with user notice; no keystrokes, screenshots or content collection |
| **uConsole field toolkit:** combine the four labs into one terminal UI for the uConsole | [uConsole](../../uConsole/README.md), [Cyberdeck](../../Cyberdeck/README.md) | `ratatui`, `clap`, plus the lab crates | Same scope rules as the individual labs |
| **Embedded tamper sensor:** an ESP32-family board that logs enclosure-open or motion events with timestamps | [Hardware Hacking](../../HardwareHacking/README.md) | `esp-hal`, `embassy-executor` | Your own hardware; no covert recording of people |

<a id="cross-compiling-for-the-uconsole"></a>
## ⌨️ Cross-Compiling For The uConsole

The repo's [uConsole guide](../../uConsole/README.md) covers CM4 and CM5 compute modules, both 64-bit ARM. You can build natively on the device with rustup, or cross-compile from a Debian-family x86-64 machine:

```bash
rustup target add aarch64-unknown-linux-gnu
sudo apt install gcc-aarch64-linux-gnu
cd Rust/labs
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --locked --target aarch64-unknown-linux-gnu
ls target/aarch64-unknown-linux-gnu/release/
```

The cross-compiler package name is the Debian/Ubuntu one; other distributions differ. Copy the binaries with their SHA-256 values (Lab 4 can produce them) and verify on the device before running. The labs use only `std` and the pure-Rust `sha2` crate, so they need no extra target libraries.

<a id="embedded-rust-notes"></a>
## 💻 Embedded Rust Notes

- Espressif's [esp-hal 1.0](https://developer.espressif.com/blog/2025/10/esp-hal-1/) (October 2025) was the first stable release of its Rust hardware abstraction layer.
- [Embassy](https://embassy.dev/) provides an async executor and drivers for microcontrollers; check its current release notes, because it had not reached 1.0 when this page was written.
- Microcontroller projects use `#![no_std]`: no heap or operating system by default, so the [lab](./labs/README.md) code would need to be adapted before use.

<a id="project-template"></a>
## 📝 Project Template

Copy this checklist into the project's `README.md` before writing code:

```markdown
## Scope & authorization
- Systems and data this tool may touch:
- Written authorization or ownership reference:

## Threat model
- Untrusted inputs (files, network, user arguments):
- What a hostile input could try to do:

## Engineering rules
- [ ] `unsafe_code = "forbid"` and Clippy `unwrap_used` / `expect_used` as warnings
- [ ] `overflow-checks = true` in the release profile
- [ ] Input size limits and no unbounded allocation
- [ ] Output escaped for terminals, JSON and CSV
- [ ] Tests for malformed input; fuzz target for every parser

## Supply chain
- [ ] Each dependency evaluated and recorded
- [ ] `Cargo.lock` committed; CI uses `--locked`
- [ ] `cargo audit` / `cargo deny check` in CI

## Release
- [ ] SHA-256 of release artifacts published
- [ ] Usage and safety boundary documented
```

<a id="see-also"></a>
## 📎 See Also

- [Hands-On Rust Security Labs](./labs/README.md)
- [Rust In Security Tooling, Platforms & Malware](./rust-in-security-tooling.md)
- [Security Training Lab Pathways](../../PlayBooks/security-training-lab-pathways.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
