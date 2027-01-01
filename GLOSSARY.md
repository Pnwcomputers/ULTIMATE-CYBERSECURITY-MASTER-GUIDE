# 📖 Glossary

**Reference index and audit status:** [Reviewed cheat sheets and references](./Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md).

_Last reviewed: 2026-12-07 (intelligence-alliance terms added; supply-chain, Kubernetes, backup and recovery, and web/API terms added 2026-11-29 from primary sources)_

A quick reference for acronyms and terms used across this repository. Terms are grouped by domain; within each group they are alphabetical. Link to a term with an anchor, e.g. `[C2](GLOSSARY.md#c2--command-and-control)`.

## General & Governance

- **APT — Advanced Persistent Threat:** A sustained, typically well-resourced threat actor or campaign; attribution and sophistication vary.
- **CIA Triad:** Confidentiality, Integrity, Availability — the three core goals of information security.
- **CVE — Common Vulnerabilities and Exposures:** A public identifier for a specific known vulnerability (e.g., `CVE-2024-3094`).
- **CVSS — Common Vulnerability Scoring System:** A 0–10 severity score for a vulnerability.
- **Five Eyes (FVEY):** The signals-intelligence partnership of Australia, Canada, New Zealand, the United Kingdom and the United States under the UKUSA Agreement; "Nine Eyes" and "Fourteen Eyes" are informal labels for wider groupings with European partners. See [OPSEC/five-nine-fourteen-eyes.md](OPSEC/five-nine-fourteen-eyes.md).
- **IoC — Indicator of Compromise:** An artifact (hash, IP, domain, filename) that suggests a breach.
- **OPSEC — Operations Security:** A process for identifying and protecting sensitive information about an operation from adversarial observation and analysis.
- **PoC — Proof of Concept:** Minimal code/steps demonstrating that a vulnerability is exploitable.
- **RoE — Rules of Engagement:** The agreed scope, timing, and constraints of an authorized security engagement.
- **TTP — Tactics, Techniques, and Procedures:** The behavioral patterns of an adversary, as catalogued by MITRE ATT&CK.
- **UKUSA — United Kingdom–United States Agreement:** The 1946 signals-intelligence agreement (originally BRUSA) later extended to Canada, Australia and New Zealand; the legal basis of the Five Eyes. See [OPSEC/five-nine-fourteen-eyes.md](OPSEC/five-nine-fourteen-eyes.md).

## Offensive / Red Team

- **AV / EDR — Antivirus / Endpoint Detection and Response:** Endpoint security controls; EDR adds behavioral detection and telemetry beyond signature-based AV.
- **Beaconing:** The periodic call-home traffic an implant sends to its C2 server.
- **C2 — Command and Control:** The infrastructure and channel an operator uses to control compromised hosts. See [Tradecraft/c2-frameworks.md](Tradecraft/c2-frameworks.md).
- **LOLBin — Living-Off-the-Land Binary:** A legitimate, signed system binary (e.g., `certutil`, `rundll32`) abused to evade detection.
- **Lateral Movement:** Techniques for moving from one compromised host to others within a network.
- **Payload:** The code that executes on a target to achieve the attacker's objective (e.g., a reverse shell).
- **Persistence:** Mechanisms that let an attacker retain access across reboots/logins. See [Checklists/Persistence.md](Checklists/Persistence.md).
- **Pivoting:** Routing traffic through a compromised host to reach otherwise-unreachable network segments.
- **Privilege Escalation (PrivEsc):** Gaining higher permissions than initially obtained (local or domain).
- **Reverse Shell:** A shell where the target connects back to the attacker's listener (vs. a bind shell).

## Defensive / Blue Team

- **DFIR — Digital Forensics and Incident Response:** The combined discipline of investigating and responding to incidents.
- **EDR:** See Offensive section — the defender's primary endpoint telemetry/response tool.
- **IDS / IPS — Intrusion Detection / Prevention System:** Network sensors that detect (IDS) or block (IPS) malicious traffic.
- **IR — Incident Response:** The structured process of detecting, containing, eradicating, and recovering from a security incident. See [IncidentResponse/README.md](IncidentResponse/README.md).
- **SIEM — Security Information and Event Management:** A platform that centralizes logs and generates alerts (e.g., ELK, Wazuh, Splunk).
- **SOAR — Security Orchestration, Automation, and Response:** Automation layered on top of a SIEM/workflow.
- **Sigma:** A generic, vendor-neutral signature format for SIEM detection rules.
- **YARA:** A pattern-matching language for identifying/classifying malware samples.

## Identity & Access

- **CAE — Continuous Access Evaluation:** Microsoft Entra mechanism, based on the OpenID Continuous Access Evaluation Profile (CAEP), that lets a token issuer tell a CAE-capable relying party to stop honoring a user's tokens after critical events such as account disablement, password change or administrator token revocation. Microsoft documents a goal of near real time with up to 15 minutes of propagation latency. <https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation>
- **FIDO2:** The FIDO Alliance authentication standards made up of W3C WebAuthn (browser and relying-party API) and CTAP (communication with the authenticator). <https://learn.microsoft.com/entra/identity/authentication/concept-authentication-passkeys-fido2> · See [Cryptography/security-keys-passkeys.md](Cryptography/security-keys-passkeys.md).
- **Passkey:** A FIDO credential used in place of a password. Synced passkeys are synced between a user's devices through a cloud service; device-bound passkeys never leave a single device, such as a FIDO security key. FIDO states that phishing resistance holds either way. <https://fidoalliance.org/passkeys/>
- **Workload Identity Federation:** Trust configuration that lets an external workload (for example a CI job with an OIDC token) exchange its token for cloud credentials without a stored secret or key; a Microsoft Entra federated identity credential must match the token's issuer, subject and audience case-sensitively (flexible credentials, in preview, allow patterns), and Google Cloud requires an attribute condition for shared issuers such as GitHub. See [Cloud/Identity/conditional-access-and-workload-identities.md](Cloud/Identity/conditional-access-and-workload-identities.md).

## OSINT & Threat Intel

- **OSINT — Open-Source Intelligence:** Intelligence gathered from publicly available sources. See [OSINT/OSINT_GUIDE.md](OSINT/OSINT_GUIDE.md).
- **Pivot (OSINT):** Using one identifier (email, username, domain) to discover linked identifiers.
- **SIGINT — Signals Intelligence:** Intelligence derived from intercepted communications (COMINT) and other electronic signals (ELINT). See [OPSEC/five-nine-fourteen-eyes.md](OPSEC/five-nine-fourteen-eyes.md) and [SDR](SDR/README.md).
- **SOCMINT — Social Media Intelligence:** OSINT derived specifically from social platforms.
- **SSEUR — SIGINT Seniors Europe:** A forum of SIGINT agency heads, formed in 1982, comprising the Five Eyes and nine European partners as of 2013 documents; commonly called "Fourteen Eyes". See [OPSEC/five-nine-fourteen-eyes.md](OPSEC/five-nine-fourteen-eyes.md).
- **TI — Threat Intelligence:** Operationalized knowledge about adversaries and their infrastructure. See [Tradecraft/osint-threat-intel.md](Tradecraft/osint-threat-intel.md).

## Cryptography & Encoding

- **Homoglyph:** A character from another script that looks identical to a Latin letter (e.g., Cyrillic `а` U+0430 vs Latin `a`). See [Cryptography/Classical/alphabets.md](Cryptography/Classical/alphabets.md#homoglyphs).
- **IC — Index of Coincidence:** The probability that two randomly chosen letters of a text match; used to find a Vigenère key length. See [Cryptography/Classical/cryptanalysis.md](Cryptography/Classical/cryptanalysis.md).
- **IDN Homograph Attack:** Registering an internationalized domain built from homoglyphs so it looks identical to a legitimate one. See [Cryptography/Classical/security.md](Cryptography/Classical/security.md#homograph-idn-attacks).
- **Leetspeak (1337):** Replacing letters with look-alike digits or symbols (`H4ck3r`). See [Cryptography/Classical/leetspeak.md](Cryptography/Classical/leetspeak.md).
- **NFKC — Normalization Form KC:** Unicode compatibility normalization; folds styled and fullwidth letters to plain forms but not cross-script homoglyphs.
- **OTP — One-Time Pad:** A cipher using a truly random, message-length, never-reused key; the only cipher with proven perfect secrecy. (Not to be confused with one-time *passwords*.)

## Hardware, RF & Firmware

- **JTAG / SWD:** Debug interfaces for reading/writing microcontroller memory and firmware.
- **I²C / SPI / UART:** Common serial bus protocols probed during hardware analysis. See [HardwareHacking/](HardwareHacking/).
- **SBC — Single-Board Computer:** A compact computer on one board (e.g., Raspberry Pi) used for DIY tooling.
- **SDR — Software-Defined Radio:** A radio whose signal processing is done in software (e.g., HackRF, RTL-SDR). See [SDR/](SDR/).
- **Firmware:** The low-level software embedded in a device's non-volatile memory.

## CAD & 3D Printing

- **CSG — Constructive Solid Geometry:** Building solids by adding, subtracting and intersecting simpler shapes; the modeling method used by OpenSCAD. See [CAD/OpenSCAD/](CAD/OpenSCAD/README.md).
- **FDM — Fused Deposition Modeling:** Filament-extrusion 3D printing; parts are strongest along printed lines and weakest between layers.
- **STL / 3MF:** Mesh file formats sent to a slicer; 3MF also stores units and can hold multiple parts.
- **SMA / RP-SMA:** Threaded (1/4"-36 UNS) RF coaxial connectors; RP-SMA reverses the center-contact gender.
- **u.FL / IPEX:** Miniature snap-on RF connector used on small modules; usually adapted to SMA with a pigtail cable.
- **QWIIC:** 4-pin JST-SH 1.0 mm expansion connector, normally carrying I²C and 3.3 V.

## AI Agents & Automation

- **Agent Loop:** An AI agent repeating cycles of work until a stop condition is met; see [Agent Loops, Graphs & Self-Improving Systems](./AI/agent-loops-and-graphs.md).
- **Agent Graph:** Community term for several bounded agents or loops connected by explicit dependencies, usually with an independent verifier and a human gate.
- **LLM — Large Language Model:** A model trained to predict text, used for generation, summarization and tool-using agents.
- **MCP — Model Context Protocol:** An open protocol for connecting AI applications to tools and data sources; see [MCP, Tool Integration & Secure Permissions](./AI/mcp-tooling-and-permissions.md).
- **Prompt Injection:** Untrusted content crafted to make a model follow an attacker's instructions; see [AI Agent Threat Modeling & Security](./AI/agent-threat-modeling-and-security.md).
- **Terminology-Driven Prompting:** Finding and verifying task-specific vocabulary before expressing actionable instructions; see [Domain Vocabulary & Terminology-Driven Prompting](./AI/domain-vocabulary-and-terminology-driven-prompting.md).
- **Query Expansion:** Reformulating a search with relevant terms or aliases; verify relevance and avoid drift. See [Domain Vocabulary & Terminology-Driven Prompting](./AI/domain-vocabulary-and-terminology-driven-prompting.md).
- **RAG — Retrieval-Augmented Generation:** Supplying a model with retrieved documents at query time; see [RAG & Knowledge Engineering](./AI/rag-and-knowledge-engineering.md).

## Deprecated / Renamed Tooling

Repo-wide status notes for tools that appear across multiple guides. Where a guide
still shows the old command, treat it per the note below.

- **CrackMapExec (CME) → NetExec (`nxc`):** NetExec is an actively maintained successor/fork with broadly similar workflows, **not guaranteed to be a command-for-command drop-in**. Validate flags and protocol syntax with `nxc --help` and [upstream docs](https://www.netexec.wiki/) before migrating scripts.
- **twint — broken:** stopped working after X/Twitter's 2023 API lockdown. Use
  `snscrape` (non-Twitter modules) or official APIs instead.
- **gr-gsm — ported to GNU Radio 3.10:** upstream [ptrkrysik/gr-gsm](https://github.com/ptrkrysik/gr-gsm)
  released v1.0.0 (November 2026) for GNU Radio 3.10; GNU Radio 3.9 and 3.11 are not
  supported, and the old SWIG code for 3.7/3.8 is on an unmaintained legacy branch.
  Distribution packages may lag the port (Kali showed no installable `gr-gsm` candidate
  in November 2026), so build it from source per the upstream README. For LTE/5G research use `srsRAN` (formerly srsLTE).

## Modern Networking & Detection Terms

- **BPF — Berkeley Packet Filter:** Capture-filter syntax used by `tcpdump` and capture filters in Wireshark; differs from Wireshark's display-filter grammar.
- **PCAP / PCAPNG:** Packet-capture file formats; filtering a view does not remove sensitive data from the underlying file.
- **PMF — Protected Management Frames:** IEEE 802.11w management-frame protection where negotiated and keys are established; not every wireless disconnect indicates spoofing.
- **QUIC:** UDP-based encrypted transport widely used for HTTP/3; TCP port 443 filters may not show it.
- **SIEM — Security Information and Event Management:** Central log aggregation, querying and detection/correlation, e.g. [Wazuh](./IncidentResponse/SIEM/wazuh.md).
- **WIDS — Wireless Intrusion Detection System:** Uses wireless sensor and controller telemetry; deauth alerts need independent context.

See the [Wireshark filters](./Documentation/wireshark.md) and [deauthentication guide](./Documentation/wifi-deauthentication-detection.md) for field examples.

## Software Supply Chain & Kubernetes

- **Admission Controller:** Code in the Kubernetes API server that intercepts a request to create, modify or delete an object after the request is authenticated and authorized, and before the object is persisted. Validating controllers can only accept or reject; mutating controllers can also change the object. Admission control does not apply to reads (`get`, `watch`, `list`). <https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/> · See [ContainerSecurity/kubernetes-admission-rbac-and-network-policy.md](ContainerSecurity/kubernetes-admission-rbac-and-network-policy.md).
- **SBOM — Software Bill of Materials:** CISA describes an SBOM as "a nested inventory, a list of ingredients that make up software components". Common formats are SPDX and CycloneDX. An SBOM is an inventory, not proof of integrity. <https://www.cisa.gov/sbom> · See [ContainerSecurity/sbom-and-dependency-analysis.md](ContainerSecurity/sbom-and-dependency-analysis.md).
- **SLSA — Supply-chain Levels for Software Artifacts:** Pronounced "salsa"; a set of incrementally adoptable guidelines for supply chain security, established by industry consensus. Version 1.2 is the current specification; its build provenance uses the predicate type `https://slsa.dev/provenance/v1`. Having provenance does not by itself mean a build meets a given SLSA level. <https://slsa.dev/spec/v1.2/about> · See [ContainerSecurity/signing-and-provenance.md](ContainerSecurity/signing-and-provenance.md).
- **VEX — Vulnerability Exploitability eXchange:** A statement that ties a product, a vulnerability and an impact status. OpenVEX defines the statuses `not_affected`, `affected`, `fixed` and `under_investigation`, and a `not_affected` statement must carry a justification or an impact statement. Grype accepts VEX documents through `--vex`. <https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md> · See [ContainerSecurity/sbom-and-dependency-analysis.md](ContainerSecurity/sbom-and-dependency-analysis.md).

## Backup & Recovery

- **Append-only backup:** A backup target that accepts new data but refuses deletion and modification of existing backups, so a compromised backup client cannot erase history. rest-server's README: "The `--append-only` mode allows creation of new backups but prevents deletion and modification of existing backups." Removing old snapshots then needs a separate, well-secured administrative client. <https://github.com/restic/rest-server> · See the [Backup & Restore Recovery Lab](IncidentResponse/Recovery/labs/backup-restore/README.md).
- **Immutable backup:** A backup copy that cannot be altered or deleted for a set period. NIST SP 800-209: "Immutability involves the ability to lock data after it has been created, thereby preventing it from alteration or deletion." CISA's #StopRansomware Guide adds that immutable storage should be used "with caution as it does not meet compliance criteria for certain regulations and misconfiguration can impose significant cost." <https://doi.org/10.6028/NIST.SP.800-209>
- **RPO — Recovery Point Objective:** "The point in time to which data must be recovered after an outage" (NIST glossary, from SP 800-34 Rev. 1); in practice, how much recent data loss is acceptable. <https://csrc.nist.gov/glossary/term/recovery_point_objective>
- **RTO — Recovery Time Objective:** "The overall length of time an information system's components can be in the recovery phase before negatively impacting the organization's mission or mission/business processes" (NIST glossary, from SP 800-34 Rev. 1). <https://csrc.nist.gov/glossary/term/recovery_time_objective>
- **WORM — Write Once Read Many:** Storage that lets data be written once and then only read until its retention ends (acronym as expanded in NIST SP 800-209). Amazon S3 Object Lock is one implementation: it requires S3 Versioning, and in compliance mode no user, including the root user, can overwrite or delete a protected object version during its retention period. <https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html>

## Web & API Security

- **BFLA — Broken Function Level Authorization:** OWASP API5:2023. Complex access-control policies and an unclear separation between administrative and regular functions lead to authorization flaws that let an attacker reach other users' resources or administrative functions. <https://api-security.owasp.org/editions/2023/en/0x11-t10/> · See [WebAppSecurity/api-authorization.md](WebAppSecurity/api-authorization.md).
- **BOLA — Broken Object Level Authorization:** OWASP API1:2023. APIs expose endpoints that handle object identifiers, so an object-level authorization check is needed in every function that accesses a data source using an ID from the user. <https://api-security.owasp.org/editions/2023/en/0x11-t10/> · See [WebAppSecurity/api-authorization.md](WebAppSecurity/api-authorization.md).
- **DPoP — Demonstrating Proof of Possession:** RFC 9449 (September 2023) mechanism for sender-constraining OAuth 2.0 access and refresh tokens at the application level, so a replayed token can be detected. The client sends a `DPoP` header holding a proof JWT with `typ` `dpop+jwt`, signed by a key whose public part is in the JWT header. <https://www.rfc-editor.org/rfc/rfc9449> · See [WebAppSecurity/oauth-oidc-implementation.md](WebAppSecurity/oauth-oidc-implementation.md).
- **PKCE — Proof Key for Code Exchange:** RFC 7636 (pronounced "pixy") mitigation for authorization code interception. The client sends `code_challenge` = BASE64URL(SHA256(`code_verifier`)) with method `S256` and proves possession of the verifier when redeeming the code. RFC 9700 (BCP 240) says "Public clients MUST use PKCE". <https://www.rfc-editor.org/rfc/rfc7636> · See [WebAppSecurity/oauth-oidc-implementation.md](WebAppSecurity/oauth-oidc-implementation.md).
- **Problem Details:** RFC 9457 (July 2023, obsoletes RFC 7807) format for machine-readable error details in HTTP API responses, served as `application/problem+json` with the members `type`, `status`, `title`, `detail` and `instance`. <https://www.rfc-editor.org/rfc/rfc9457> · See [WebAppSecurity/secure-error-handling.md](WebAppSecurity/secure-error-handling.md).

## Rust & Memory-Safe Development

- **Borrow Checker:** The part of the Rust compiler that enforces ownership and borrowing rules: one owner per value, either many shared references or one mutable reference, and no reference outliving its value. Violations are compile errors. <https://doc.rust-lang.org/book/ch04-00-understanding-ownership.html> · See [Rust/rust-fundamentals-for-security.md](Programming/Rust/rust-fundamentals-for-security.md).
- **Build Script (`build.rs`):** Rust code that Cargo compiles and runs on the build machine before building a package; together with procedural macros, it is how a malicious dependency can execute code at compile time. <https://doc.rust-lang.org/cargo/reference/build-scripts.html> · See [Rust/cargo-crates-and-supply-chain.md](Programming/Rust/cargo-crates-and-supply-chain.md).
- **Cargo:** Rust's build tool and package manager. It resolves dependencies from `Cargo.toml`, pins exact versions and checksums in `Cargo.lock`, and builds, tests and publishes packages. <https://doc.rust-lang.org/cargo/>
- **Crate:** The unit of Rust compilation (a library or a binary); also the unit published to the crates.io registry. <https://doc.rust-lang.org/book/ch07-01-packages-and-crates.html>
- **FFI — Foreign Function Interface:** Calling code written in another language (usually C) from Rust, or the reverse. FFI calls are `unsafe` because the compiler cannot check the foreign code. <https://doc.rust-lang.org/nomicon/ffi.html>
- **Memory Safety:** Freedom from bugs such as use-after-free, buffer overflows, out-of-bounds reads and data races. CISA and NSA describe memory-safe languages as removing these bug classes by design. <https://www.cisa.gov/resources-tools/resources/memory-safe-languages-reducing-vulnerabilities-modern-software-development> · See [Rust/README.md](Programming/Rust/README.md).
- **MSRV — Minimum Supported Rust Version:** The oldest compiler a package supports, declared with `rust-version` in `Cargo.toml`; Cargo's version-3 resolver prefers dependency versions compatible with it. <https://doc.rust-lang.org/cargo/reference/rust-version.html>
- **Procedural Macro:** A Rust function that runs inside the compiler to generate code (for example `#[derive(Serialize)]`); like a build script, it executes on the build machine. <https://doc.rust-lang.org/reference/procedural-macros.html>
- **RustSec:** The Rust Secure Code Working Group's advisory database for crates.io packages, used by cargo-audit and cargo-deny; crates removed from crates.io for malware also get a RustSec advisory. <https://rustsec.org/>
- **UB — Undefined Behavior:** Behavior the language places no requirements on, such as reading freed memory. Safe Rust is designed to rule it out; `unsafe` code that breaks Rust's rules can cause it, and the compiler may then produce arbitrary results. <https://doc.rust-lang.org/reference/behavior-considered-undefined.html>
- **Unsafe Rust:** Code inside `unsafe` blocks or functions, which may dereference raw pointers, call `unsafe` functions (including FFI), access mutable statics, implement `unsafe` traits and access union fields. The programmer, not the compiler, must uphold the safety rules there. <https://doc.rust-lang.org/book/ch20-01-unsafe-rust.html> · See [Rust/secure-rust-development.md](Programming/Rust/secure-rust-development.md).

## Frameworks & Standards

- **MITRE ATT&CK:** A knowledge base of adversary TTPs, referenced throughout the checklists. <https://attack.mitre.org>
- **NIST CSF — Cybersecurity Framework:** A risk-management framework; CSF 2.0 (February 2024) has six functions: Govern, Identify, Protect, Detect, Respond, Recover. <https://www.nist.gov/cyberframework>
- **OWASP:** The Open Worldwide Application Security Project; publisher of the Top 10 web risks. <https://owasp.org>
- **CISA:** The U.S. Cybersecurity and Infrastructure Security Agency. <https://www.cisa.gov>

---
[⬅️ Back to Master Index](README.md) | [🎯 Role Navigation](START_HERE.md) | [Legal Notice](LEGAL.md)
