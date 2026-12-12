# November 29, 2026 Expansion Review

- **Remote baseline:** `e45c58a3caa478b0cea048c02d41ae0627bce7d7` on `origin/main`
- **Change range inspected:** `76e8eb61d1051f71311496be8d1b3d989ed1c03d..e45c58a3caa478b0cea048c02d41ae0627bce7d7`
- **Scope:** full-tree static gates plus focused source review of the recent Detection Engineering, Cloud Identity, Container/Kubernetes, Recovery, report-template, Web/API and visual additions. This is not a certification of every factual sentence in all historical content.

## Outcome

The maintained source formats and repository regression suites pass after the corrections listed below. Release claims in the focused sections were checked against the publishers' release metadata or official standards pages on 2026-11-29. Lab pins remain pins: a newer upstream release does not replace an evidence-producing version until that lab and its golden output are rerun.

This review does **not** establish that unexecuted cloud, Kubernetes, SIEM, hardware, firmware or production procedures work in a reader's environment. Each guide's evidence boundary remains controlling.

## Corrections Made

| Finding | Correction |
|---|---|
| Five fences labeled as executable code contained placeholders or prose that the named parser rejected | Repaired the OAuth Python example and AWS CLI example; relabeled non-executable Proxmox, malware-analysis and forensics lists as text |
| Markdown examples had no repository-wide parser gate | Added `tools/check_markdown_code_blocks.py`, regression tests, `make verify` integration and a CI step; 3,023 fences were inventoried, including 1,311 shell and 173 Python fences, with zero parser failures |
| pySigma `2.2.0` was released after the lab had recorded `2.1.2` output | Kept `2.1.2` as the tested pin and explicitly distinguished it from the current release |
| Version-review dates in the focused Kubernetes, runtime-detection, OAuth and OWASP guides were stale by one day | Rechecked and dated the release/status claims without changing evidence-producing pins |
| Token containment was described only in prose | Added an accessible, repository-native SVG that separates credential, identity-provider and resource boundaries and requires verification at the resource |
| New whitespace defects were present in SQL and Terraform examples | Removed them without changing the commands |

## Primary Sources Rechecked

- [sigma-cli releases](https://github.com/SigmaHQ/sigma-cli/releases), [pySigma releases](https://github.com/SigmaHQ/pySigma/releases), [Suricata releases](https://github.com/OISF/suricata/releases), [Wazuh releases](https://github.com/wazuh/wazuh/releases) and [YARA-X releases](https://github.com/VirusTotal/yara-x/releases)
- [Kyverno releases](https://github.com/kyverno/kyverno/releases), [Gatekeeper releases](https://github.com/open-policy-agent/gatekeeper/releases), [Falco releases](https://github.com/falcosecurity/falco/releases), [Falco rules releases](https://github.com/falcosecurity/rules/releases) and [Tetragon releases](https://github.com/cilium/tetragon/releases)
- [External Secrets releases](https://github.com/external-secrets/external-secrets/releases), [Secrets Store CSI Driver releases](https://github.com/kubernetes-sigs/secrets-store-csi-driver/releases) and [Kubernetes Validating Admission Policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- [restic releases](https://github.com/restic/restic/releases), [rest-server releases](https://github.com/restic/rest-server/releases) and [SLSA v1.2](https://slsa.dev/spec/v1.2/)
- [OAuth 2.1 Internet-Draft status](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/), [RFC 10017](https://datatracker.ietf.org/doc/rfc10017/) and the [OWASP Web Security Testing Guide project status](https://owasp.org/www-project-web-security-testing-guide/)

## Verification Record

| Check | Result |
|---|---|
| `git pull --ff-only origin main` | Already up to date at the baseline |
| `make verify` | Exit 0: 13 algorithm tests, 180 hardening tests and 299 tool/lab tests passed; two hardening tests and one secure-API test were explicitly skipped by their environment/dependency guards |
| `python3 -B tools/check_markdown_code_blocks.py .` | 3,023 fences; zero parser or unclosed-fence failures |
| `python3 -B tools/audit_source_formats.py --strict-maintained` | Zero maintained errors across JSON, XML, YAML, JavaScript, Ruby and Go inputs |
| `python3 -B tools/audit_visual_coverage.py --strict` | Exit 0; no broken local embeds, unsafe SVGs, missing SVG accessibility metadata or missing asset-index entries |
| `python3 -B tools/validate_report_templates.py` | 11 checks, zero problems |
| `git diff --check` | Exit 0 |

The format census still reports six known syntax exceptions under the historical `Scripts/GO/` archive and eleven build- or tool-dependent files that it deliberately does not parse. Those are classified by the existing archive manifest and are not represented as maintained-code passes.

## Limits & Next Expansion Order

1. **Cloud identity live-lab evidence:** validate log schemas and revocation delay in disposable Entra, AWS and Google tenants; never infer tenant behavior from synthetic Sigma fixtures.
2. **Workload identity and secret delivery:** add isolated EKS/GKE/AKS examples with exact trust policies, negative controls and teardown evidence.
3. **Recovery orchestration:** extend the backup lab into identity/DNS dependency restoration and known-clean rebuild acceptance tests without simulating claims about real RPO/RTO.
4. **Detection delivery path:** add a live sensor-to-ingest-to-alert exercise so engine fixture success is not confused with production visibility.
5. **Framework-specific Web/API adapters:** keep the stdlib lab as the control model, then add pinned FastAPI/Django examples with identical negative tests.

External-link availability is time-dependent and the repository's online link workflow remains the authoritative remote check. HTTP success alone does not validate a source's technical content.

---

[Verification protocol](../maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md) · [Documentation index](../../Documentation/README.md) · [Master index](../../README.md)
