# 🧪 Detection Lab Dependency Maintenance

_Reviewed: 2026-12-16. Artifact retention implemented in CI; durable offline restore has not been tested._

**⚡ Jump to:** [Reviewed Upgrade & Restore Procedure](#️-reviewed-upgrade--restore-procedure)

**Further development:** [Native evidence and offline restoration](./native-evidence-validation.md#archive-and-restore) adds a manual full installed-runtime image archive and separate clean-runner restore workflow. The new workflow has not yet been executed; earlier inventory limitations below refer to PR #905.

## 🎯 Purpose

Record how the detection lab's container images are pinned, reviewed and upgraded.

<a id="why-the-previous-check-failed"></a>
## ❓ Why The Previous Check Failed

Run 49857126645 for PR #904 failed before engine tests because the OISF stable PPA no longer offered the pinned Suricata 8.0.8 package. The corrected PR selected upstream 8.0.9 and resolved its exact Debian revision from the signed package index. All 11 checks on that corrected head passed. The historical 8.0.8 and newer observations remain tied to their own run, not retroactively relabeled.

OISF documents that the [stable PPA](https://docs.suricata.io/en/suricata-8.0.9/install/ubuntu.html) tracks the latest stable release. Consequently a version pin is an integrity constraint, not an availability guarantee.

<a id="registry-authentication-failure-pr-905"></a>
## 🩹 Registry Authentication Failure (PR #905)

Run 49902428264 failed at both public Docker Hub image pulls, initially with `unauthorized: incorrect username or password`; the retry returned `toomanyrequests: too many failed login attempts for username or IP address`. Neither attempt reached native detection execution. The workflow now creates a job-local Docker client configuration with an explicit empty public Hub authentication entry, avoiding inherited credential helpers, and pulls only the existing pinned digests. Offline containers use `--pull never` after the explicit pull. No credentials are added to the repository and no engine tests are skipped. This addresses a possible stale-credential cause; a registry-side IP restriction can still prevent anonymous downloads. Successful remediation requires a fresh CI result. If access remains blocked, use a reviewed authenticated or digest-preserving mirror workflow rather than repeated failed logins or floating tags. See [Docker CLI configuration](https://docs.docker.com/reference/cli/docker/) and [Docker login](https://docs.docker.com/reference/cli/docker/login/).

<a id="current-controls"></a>
## 🛡️ Current Controls

| Dependency | Policy |
|---|---|
| Runner | Ubuntu 24.04; record observed environment |
| GitHub actions | Full commit SHA pins |
| Wazuh | Exact image digest; network none for lab |
| Suricata | Exact upstream 8.0.9; one matching signed APT package revision, explicit install and version check |
| Python engines | Existing explicit top-level version requirements and SQLite backend pin |
| TShark | Ubuntu package; record observed version |
| Zeek | Official 9.0.2 image pinned by index digest; separate offline replay CI job |
| Snort | Separately installed supported Snort 3 version; explicit native regression command |

The updated [workflow](../../.github/workflows/detection-lab.yml) retains the installed dpkg inventory, pip freeze, APT policy, Wazuh image digest, the exact direct Suricata and TShark .deb archives and their SHA-256 list. Artifact retention is 30 days. This is not a complete dependency lock or permanent mirror; transitive packages, Python wheels and container layers are not all archived.

<a id="reviewed-upgrade-and-restore-procedure"></a>
## ♻️ Reviewed Upgrade & Restore Procedure

1. Record the failure stage and distinguish missing package, signature failure, runtime mismatch and rule failure.
2. Check official release notes and package availability; never substitute a floating version silently.
3. In a separate branch, update the explicit version, verify package provenance and run the complete prior and new fixture suites.
4. Preserve version inventories, fixture hashes, native evidence and rule hashes for each run.
5. For durable offline reproducibility, retain the reviewed OCI image digest and actual image archive, all resolved wheels with hashes, the complete signed APT snapshot or exact dependency closure, and architecture/OS details in a controlled artifact repository.
6. Restore the entire dependency set in an isolated fresh runner and rerun all positive and negative checks before calling the snapshot reproducible.

Do not disable verification, weaken the negative controls, or use unauthenticated package sources to bypass a failed dependency install. Artifact retention reduces immediate disappearance risk; step 5 and an independent offline restore are still open work. A maintained and tested dependency mirror is a separate operational commitment, not something this pull request claims to deploy.

See [expanded evidence labs](./expanded-evidence-labs.md) and [canonical detection engineering](../../IncidentResponse/DetectionEngineering/README.md).

<a id="see-also"></a>
## 📎 See Also

- [Historical Tool Verification & Lineage](./historical-tool-verification.md)
- [Stealing the Network — Cybersecurity Study Companion](./README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
