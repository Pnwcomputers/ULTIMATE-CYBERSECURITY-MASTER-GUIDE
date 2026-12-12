# Repository Visual Coverage Review — November 2, 2026

_Last reviewed: 2026-11-02 (repository tree inventory, selected content review, diagram placement and automated repository checks)_

[Master README](../../README.md) · [Image/Diagram Index](../../assets/README.md) · [START HERE](../../START_HERE.md)

## Scope and approach

This is a **repository-wide visual-content audit**, **not** a line-by-line accuracy certification of every guide, an exploit verification exercise, or a complete external URL review.

- Inspected the Git tree across all top-level sections and inventoried **302 Markdown files** on the pre-expansion reference branch.
- Cross-checked prior asset usage and selected representative section indexes and operational guides for places where a picture or flow diagram would help explain a trust boundary, evidence lifecycle, system architecture, or assessment process.
- Preserved existing diagrams: hardware interface/electrical measurements, existing PNWC figures, and the previously introduced FIDO2, storage and press-freedom illustrations.
- Added **19 new original static SVG diagrams**, each embedded near the relevant section, with Markdown alt text and a caption describing its conceptual scope.
- Kept an [indexed asset inventory](../../assets/README.md) so readers can reach all new visuals without browsing GitHub's Code file list.
- Prefer complete, accurate prose and tested procedures to excessive decorative images. An illustration must not imply a certification, tool compatibility or network deployment that has not been verified.

## Diagrams integrated in this pass

| Section | Diagram | Scope and caveat |
|---|---|---|
| [Cloud](../../Cloud/README.md) | [Shared responsibility](../../assets/diagrams/cloud-shared-responsibility.svg) | Provider/customer responsibilities are service-dependent |
| [Container Security](../../ContainerSecurity/README.md) | [Trust boundaries](../../assets/diagrams/container-security-boundaries.svg) | Containers may share a host kernel |
| [Compliance](../../Compliance/README.md) | [Controls and evidence](../../assets/diagrams/grc-controls-evidence.svg) | Mapping alone does not certify compliance |
| [Data Engineering](../../Data-Engineering/Phase2/README.md) | [Pipeline reliability](../../assets/diagrams/data-pipeline-reliability.svg) | Schemas, idempotency, observability and recovery |
| [Digital Forensics](../../IncidentResponse/Digital-Forensics/README.md) | [Evidence lifecycle](../../assets/diagrams/dfir-evidence-custody.svg) | Legal scope, volatility, custody and verification |
| [Honeypots](../../IncidentResponse/HoneyPot/readme.md) | [Segmentation and Wazuh](../../assets/diagrams/honeypot-segmented-logging.svg) | Decoy is untrusted; restrict production/egress |
| [Wireless IDS](../../IncidentResponse/IDS%26IPS/readme.md) | [Alert correlation](../../assets/diagrams/wireless-ids-correlation.svg) | Sensor visibility and validation required |
| [SIEM](../../IncidentResponse/SIEM/README.md) | [Telemetry to decision](../../assets/diagrams/siem-telemetry-correlation.svg) | Correlation is not proof of compromise |
| [Incident Response](../../IncidentResponse/README.md) | [Response lifecycle](../../assets/diagrams/incident-response-cycle.svg) | Preserve evidence and authorize containment |
| [Mobile](../../Mobile/README.md) | [Device/account layers](../../assets/diagrams/mobile-security-boundaries.svg) | OS/model/cloud-copy differences |
| [OSINT](../../OSINT/README.md) | [Verification workflow](../../assets/diagrams/osint-verification-workflow.svg) | Corroboration, harm minimization and provenance |
| [Reverse Engineering](../../ReverseEngineering/README.md) | [Safe analysis](../../assets/diagrams/reverse-engineering-workflow.svg) | Lab isolation and immutable original |
| [SDR/NanoVNA](../../SDR/nanovna/README.md) | [Calibration plane](../../assets/diagrams/nanovna-calibration-plane.svg) | Device/cable-specific reference plane |
| [Space Security](../../SpaceSecurity/README.md) | [System segments](../../assets/diagrams/space-security-segments.svg) | Conceptual; not a mission flight configuration |
| [Wardriving](../../Wardriving/README.md) | [Collection lifecycle](../../assets/diagrams/wardriving-collection-lifecycle.svg) | Authorized passive collection and privacy |
| [Web App Security](../../WebAppSecurity/README.md) | [Assessment lifecycle](../../assets/diagrams/webapp-assessment-cycle.svg) | Written scope and independently verified findings |
| [Checklists](../../Checklists/README.md) | [Assessment quality](../../assets/diagrams/checklist-assessment-quality.svg) | Scope, evidence and completeness |
| [Scripts](../../Scripts/README.md) | [Safe execution](../../assets/diagrams/safe-script-execution.svg) | Approve, test, log and rollback |
| [uConsole](../../uConsole/README.md) | [Six-phase CM5 setup](../../assets/diagrams/uconsole-six-phase-setup.svg) | Preserving working images and opt-in installs |

## Previously integrated figures — preserved

- The master guide, hardware hacking Chapters 1–5 and several foundational guides already have topic-specific illustrations; they were not duplicated.
- Existing FIDO2, encrypted storage, press freedom, AD attack paths, home-lab networking, AI orchestration, repair diagnostics, wireless auditing, penetration-test lifecycle and JWrapper illustrations remain available in [the asset index](../../assets/README.md).

## Future visual improvements that require stronger source material

- **Real hardware photos:** for SoloKeys revisions, PhantomDrive board revisions, NanoVNA port/cable setups and field-test gear, use clearly licensed or owner-supplied photos with verified model identification, rather than synthetic pictures presented as authentic.
- **Screenshots:** current OS settings, SIEM dashboards and Wireshark workflows should be captured from a known version of actual software with secrets, personal data, GPS coordinates and client information redacted.
- **Network maps:** user-specific UniFi/Proxmox/honeypot network layouts should be produced only after confirming actual VLANs, device addresses, routes and sensor placement. Example diagrams must not masquerade as a verified environment.
- **Historical diagrams:** follow-up review on 2026-11-21 identified [advnacedflows.jpg](../../assets/advnacedflows.jpg) as a CPU, RAM and storage illustration with the storage labels cropped. The [current visual index](../../assets/README.md#historical-asset-with-cropped-labels) records the disposition.
- **Diagram maintenance:** when command sequences, protocols, versions or topology change, revise the source SVG and its explanatory caption together.

## Quality gates

- [x] All newly added SVGs use static local vector markup, no scripts, no externally loaded images/fonts, and descriptive `title`/`desc` tags.
- [x] Illustrations are placed next to the relevant concept and accompanied by explanatory Markdown alt text/captions.
- [x] Relative links used for image assets and cross-section navigation.
- [ ] Manual test on all browsers/screen readers: not performed.
- [ ] Every external documentation URL validated in real time: not performed.
- [ ] All 302 Markdown files manually reviewed line-by-line: not performed.
- [ ] Hands-on hardware, firmware, network and dashboard validation: not performed.

Check the current GitHub Actions status (Markdown lint and link checks) on the related pull request before merge. Do not mark a check passed until its run finishes.

---

[Image and Diagram Index](../../assets/README.md) | [Master README](../../README.md) | [Legal Notice](../../LEGAL.md)
