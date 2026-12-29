# 🗃️ Security Project Source Register & Integration Coverage

_Last reviewed: 2026-11-28 (supply-chain and Kubernetes rows added; license cells for new rows read from each repository's license file via the GitHub API)_

## 🎯 Purpose

Record the source, license and use of each outside project the guides draw on.

This is a provenance and maintenance register for the **newly curated GitHub
projects** woven into the Ultimate Cybersecurity Master Guide. The referenced
source is not necessarily licensed for bulk reproduction; use links, original
instructions and appropriate attribution instead of copying upstream files
without checking their license. “Integrated” here means **documented and
cross-linked**, NOT installed, synchronized or production tested.

| Upstream source | PNWC integration | License/reuse note |
| --- | --- | --- |
| [HackStarterPack-M5StickCPlus2](https://github.com/flxppr/HackStarterPack-M5StickCPlus2) | [Hardware-specific IR, Sub-GHz, BLE/HID and portal lab](../HardwareHacking/m5stickc-plus2-hackstarterpack.md) | No root license found; sourced files credit other authors. Linked only, not mirrored. |
| [Cypherpunk Symposium security-pentesting-toolkit](https://github.com/cypherpunk-symposium/security-pentesting-toolkit) | [Archival CTF/crypto/DFIR/network/web curation](cypherpunk-pentesting-toolkit-review.md) | Archived historical repository (last pushed March 29, 2026); no repo license metadata, no code mirrored |
| [Astrosp/Awesome-OSINT-List](https://github.com/Astrosp/Awesome-OSINT-List) | [Curated OSINT reference and evidence-first workflows](../OSINT/awesome-osint-list-curated.md) | GPL-3.0 at repository root; no bulk mirroring of upstream content or provider datasets |
| [OWASP/CheatSheetSeries](https://github.com/OWASP/CheatSheetSeries) | [Integrated catalog, Top 10:2025 map and finding → fix lookup](../WebAppSecurity/owasp-cheat-sheet-series.md) | CC BY-SA 4.0 (LICENSE.md, checked 2026-12-06); linked with original PNWC summaries, not mirrored |
| [OWASP/WSTG](https://github.com/OWASP/wstg) | [Web testing and mapping](../WebAppSecurity/owasp-assessment-and-nuclei.md) | CC BY-SA 4.0 |
| [OWASP/ASVS](https://github.com/OWASP/ASVS) | [Versioned security requirements](../WebAppSecurity/owasp-assessment-and-nuclei.md) | CC BY-SA 4.0; pin 5.0.0 IDs when using that version |
| [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates) | [Template selection and verification](../WebAppSecurity/owasp-assessment-and-nuclei.md) | MIT at repository level; review individual files |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | [Purple Team test workflow](../PlayBooks/purple-team-detection-validation.md) | MIT |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) and [Elastic rules](https://github.com/elastic/detection-rules) | [Detection content validation](../IncidentResponse/SIEM/detection-content-validation.md) | Review repository and rule-level terms |
| [Velociraptor](https://github.com/Velocidex/velociraptor) | [Endpoint evidence triage](../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) | Check exact code/artifact license |
| [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) | [Artifact collection mapping](../IncidentResponse/Digital-Forensics/velociraptor-artifact-triage.md) | Apache-2.0 |
| [CISA ScubaGear](https://github.com/cisagov/ScubaGear) | [M365 security baselines](../Cloud/m365-scuba-assessment.md) | CC0-1.0 |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | [Findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md) | BSD-3-Clause |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | [Supply-chain](../ContainerSecurity/software-supply-chain-assessment.md) | Apache-2.0 |
| [Syft](https://github.com/anchore/syft) and [OSV-Scanner](https://github.com/google/osv-scanner) | [SBOM and dependency vulnerability checks](../ContainerSecurity/software-supply-chain-assessment.md); canonical: [SBOM & dependency analysis](../ContainerSecurity/sbom-and-dependency-analysis.md) | Apache-2.0 |
| [Grype](https://github.com/anchore/grype) | [SBOM & dependency analysis](../ContainerSecurity/sbom-and-dependency-analysis.md); run in the [supply-chain tooling lab](../ContainerSecurity/labs/supply-chain/README.md) | Apache-2.0 |
| [Trivy](https://github.com/aquasecurity/trivy) and [Cosign](https://github.com/sigstore/cosign) | [Scan/signature verification workflow](../ContainerSecurity/software-supply-chain-assessment.md); canonical for Cosign: [Signing & provenance](../ContainerSecurity/signing-and-provenance.md) | Apache-2.0 |
| [SLSA specification](https://github.com/slsa-framework/slsa) and [slsa-verifier](https://github.com/slsa-framework/slsa-verifier) | [Signing & provenance](../ContainerSecurity/signing-and-provenance.md) | Specification: Community Specification License 1.0; slsa-verifier: Apache-2.0 |
| [zizmor](https://github.com/zizmorcore/zizmor) and [actionlint](https://github.com/rhysd/actionlint) | [CI/CD threat model & GitHub Actions](../ContainerSecurity/ci-cd-threat-model-and-github-actions.md); run in the [supply-chain tooling lab](../ContainerSecurity/labs/supply-chain/README.md) | MIT |
| [kind](https://github.com/kubernetes-sigs/kind) | [Kubernetes admission, RBAC & NetworkPolicy](../ContainerSecurity/kubernetes-admission-rbac-and-network-policy.md); disposable cluster for the [admission lab](../ContainerSecurity/labs/k8s-admission/README.md) | Apache-2.0 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | [Secrets audit](../ContainerSecurity/software-supply-chain-assessment.md) | MIT |
| [Bellingcat Toolkit](https://github.com/bellingcat/toolkit) | [OSINT evidence verification](../OSINT/bellingcat-source-verification.md) | Review file license and provider terms |
| [Mobile Verification Toolkit](https://github.com/mvt-project/mvt) | [Mobile forensic triage](../Mobile/mvt-forensic-triage.md) | Review source license per file |
| [YARA-X](https://github.com/VirusTotal/yara-x) | [Malware detection lab](../ReverseEngineering/yara-x-rule-lab.md) | BSD-3-Clause |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | [AI agent evals](../AI/llm-security-evaluation-promptfoo.md) | MIT |
| [Machine Learning Systems / MLSysBook](https://github.com/harvard-edge/cs249r_book) | [Security reading map and AI handbook crosswalk](../AI/mlsysbook-machine-learning-systems.md) | Mixed, per directory (license files read 2026-12-27): textbook CC BY-NC-ND 4.0; labs, kits, slides and instructor material CC BY-NC-SA 4.0; TinyTorch MIT; MLSys·im Apache-2.0; StaffML AGPL-3.0. Linked with original PNWC summaries, nothing mirrored |
| [rtl_433](https://github.com/merbanan/rtl_433) | [Passive IoT telemetry](../SDR/rtl433-passive-telemetry-lab.md) | GPL-2.0 |
| [Falco rules](https://github.com/falcosecurity/rules) and [osquery defense kit](https://github.com/chainguard-dev/osquery-defense-kit) | [Additional detection content](../IncidentResponse/SIEM/detection-content-validation.md) | Apache-2.0 |
| [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) | [Curated cybersecurity collections](awesome-hacking-collections-integration.md) | CC0-1.0 for root index; downstream links have independent licensing |
| [The-Art-of-Hacking/h4cker](https://github.com/The-Art-of-Hacking/h4cker) | [Source map](awesome-hacking-collections-integration.md), [Proxmox sensor lab](../Homelab/proxmox-security-monitoring-visibility.md), [training pathways](../PlayBooks/security-training-lab-pathways.md) | MIT at root; lab configurations must be validated for current equipment |
| [vitalysim/Awesome-Hacking-Resources](https://github.com/vitalysim/Awesome-Hacking-Resources) | [Historical training, OSINT, AI and tools mapping](awesome-hacking-collections-integration.md) | GPL-3.0 at root; no scripts/binaries copied |

<a id="what-is-and-is-not-delivered"></a>
## ❓ What Is & Is Not Delivered

- **Delivered:** original, focused PNWC instructions; use-case decisions;
  safety limits; local navigation; outbound citations and source/license notes.
- **Not delivered:** upstream code mirroring, installation, cloud or Microsoft
  tenant connection, customer scans, automatic rule deployment, scanner
  configurations, CI integrations or a production assessment service.

<a id="ongoing-update-protocol"></a>
## 🌐 Ongoing Update Protocol

1. Review the upstream **release/tag and documentation** before changing
   procedural commands. Do not automatically assume the default branch
   represents a released stable version.
2. Confirm project ownership, archived status, license and safe usage.
3. Pin source URLs to a commit or release for imported rules, test cases,
   YAML templates, parsers and configuration—not just the moving main branch.
4. Re-run local Markdown link and duplicated-section checks, then review
   runtime examples on isolated fixtures before marking “tested.”
5. Record which vendor instructions are *references* and which PNWC workflows
   have **actually been deployed, reviewed and accepted** in a lab.
6. For a source that becomes stale or breaks, retain historical context
   and replace its recommendation with a maintained alternative after review.

<a id="main-navigation"></a>
## 🗂️ Main Navigation

[Source-backed client workflow](../PlayBooks/assessment-service-integration-map.md) ·
[Repository style guide](../STYLE_GUIDE.md) ·

## 📎 See Also

- [M5StickC Plus2 — HackStarterPack Lab Integration](../HardwareHacking/m5stickc-plus2-hackstarterpack.md)
- [Cypherpunk Symposium security-pentesting-toolkit: Curated Integration](cypherpunk-pentesting-toolkit-review.md)
- [Awesome OSINT List — Curated Tools & Verification Workflows](../OSINT/awesome-osint-list-curated.md)
- [OWASP Cheat Sheet Series - Integrated Reference](../WebAppSecurity/owasp-cheat-sheet-series.md)
- [OWASP Standards, Test Cases & Nuclei Template Review](../WebAppSecurity/owasp-assessment-and-nuclei.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
