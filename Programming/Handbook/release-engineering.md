# 🤖 Automated Release Engineering & Software Distribution

_Last source review: 2026-12-08. This is a design and dry-run guide, not an enabled publishing workflow._

[Handbook](README.md) · [Testing and delivery](../testing-and-delivery.md) · [Compiler and cache lab](compiler-optimization-and-caching.md) · [Project templates](project-templates.md)

## 🎯 Purpose

Build a release once, verify it, and promote the same artifact with a clear record.

<a id="build-once-verify-promote-the-same-artifact"></a>
## 🧾 Build Once, Verify, Promote The Same Artifact

~~~mermaid
flowchart LR
 A[Reviewed source and version] --> B[Trusted CI build matrix]
 B --> C[Test and scan artifacts]
 C --> D[Checksums SBOM provenance]
 D --> E[Staging and smoke tests]
 E --> F{Approved release?}
 F -->|No| G[Retain evidence and stop]
 F -->|Yes| H[Publish verified artifacts]
 H --> I[Monitor and document recovery]
~~~

Keep pull-request validation separate from publishing. Run untrusted PRs without production secrets, privileged runners or writable release caches. Build from a reviewed commit/tag, verify source identity and artifact digest at promotion, use narrow job permissions, pin third-party actions to reviewed full commit SHAs, and use protected environments/required reviewers where available. Avoid rebuilding between staging and publication.

| Distribution | Build / package | Verify |
|---|---|---|
| Python | wheel and sdist; PyPI/TestPyPI | Install wheel in clean venv, metadata and entry points |
| Go/Rust CLI | Target-specific binary/archive; GitHub Releases | Target smoke tests, hashes and provenance |
| Node | npm package | npm pack inspection, clean install, tests |
| Windows | MSI/MSIX or supported installer packaging | Signature, upgrade/uninstall, permissions |
| Linux | distro package or archive | Dependencies, install/uninstall, service behavior |
| Container | OCI image in registry | Digest, SBOM, scan, architecture and runtime test |
| ESP32 | Firmware images + version/target metadata | Board compatibility, boot, rollback and update policy |

Cross-compilation does not prove compatibility; test supported OS/architecture and target devices. Use a versioning policy (e.g. SemVer for a declared public API), changelog, migration notes, support matrix and immutable release identifiers. Do not silently replace published binaries.

<a id="local-packaging-rehearsal-python"></a>
## 💻 Local Packaging Rehearsal (Python)

In a trusted Python project with configured pyproject.toml, a clean build environment, and reviewed pinned build/twine dependencies installed:

~~~bash
python -m build
python -m twine check dist/*
~~~

Use a fresh dist directory containing only current artifacts. Twine check validates distribution metadata/rendering; it does not install or test the package. Install the exact wheel into a clean venv, run smoke tests, and record artifact digest. The above does not publish anything.

<a id="artifact-manifest"></a>
## 🧾 Artifact Manifest

~~~json
{
  "version": "1.2.3",
  "source_commit": "REPLACE_WITH_FULL_COMMIT_SHA",
  "artifacts": [
    {"name": "example-linux-amd64.tar.gz", "sha256": "REPLACE_WITH_DIGEST",
     "platform": "linux-amd64"}
  ],
  "test_evidence": "REPLACE_WITH_RUN_ID",
  "sbom": "REPLACE_WITH_SBOM_PATH",
  "provenance": "REPLACE_WITH_ATTESTATION_REFERENCE"
}
~~~

Replace placeholders with observed values. Compute SHA-256 over final distributed bytes, verify exact filenames, and protect the expected hash with a trusted signature or authenticated provenance. Checksums alone establish integrity relative to an expected digest, not publisher identity. SBOM inventory, vulnerability scans and provenance are complementary, not evidence that software is harmless.

<a id="github-actions-release-blueprint"></a>
## 🏗️ GitHub Actions Release Blueprint

| Job | Trigger and authority | Evidence |
|---|---|---|
| PR validation | pull_request; contents read | Lint, unit/integration tests |
| Build | reviewed release candidate; contents read | Versioned artifacts and target matrix |
| Verify | trusted artifacts only | Smoke, SBOM, scans, checksums |
| Attest | scoped identity and attestations permissions as needed | Provenance bound to digest |
| Publish | approved environment, minimum publish rights | Exact artifacts and publication receipt |
| Post-release | read-only fetch and monitoring | Download/install smoke test |

Use official registry-supported OIDC Trusted Publishing for PyPI or npm where available; configure the correct repository/workflow/environment identity and registry settings. Tokenless publishing still depends on CI trust. npm provenance support has eligibility restrictions. Verify current platform support before deployment. For GitHub Releases, create a draft first, attach verified artifacts, review version and release notes, then publish through a separately authorized action. Do not grant PR agents publication credentials.

Automated release notes and version bumps can use reviewed tools such as release-please, Changesets or GoReleaser when suitable; pin versions and dry-run. Choose one version authority and review generated changes. Keep workflow examples in documentation until reviewed for a real project's environment.

<a id="recovery-and-distribution-safety"></a>
## ⚠️ Recovery & Distribution Safety

Keep previous signed known-good releases and documented migrations. Roll back only when compatible with data/schema and hardware state; sometimes a forward fix is necessary. Stage rollout, monitor error rates and verify downloads. For firmware, signed-image verification, partition layout, anti-rollback and key provisioning must match the device configuration; do not disable verification or bypass anti-rollback to recover a device. Record incidents, revocations or advisories when appropriate.

[GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use) · [Workflow artifacts](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflow-artifacts) · [Python publishing guide](https://packaging.python.org/en/latest/guides/publishing-package-distribution-releases-using-github-actions-ci-cd-workflows/) · [npm Trusted Publishing](https://docs.npmjs.com/trusted-publishers/) · [PyPI attestations](https://docs.pypi.org/attestations/producing-attestations/)

[CI/CD threat model](../../ContainerSecurity/ci-cd-threat-model-and-github-actions.md) · [SBOM](../../ContainerSecurity/sbom-and-dependency-analysis.md) · [Signing and provenance](../../ContainerSecurity/signing-and-provenance.md) · [Project playbooks](project-playbooks.md)

## 📎 See Also

- [Debugging, Testing, Secure Delivery & Maintenance](../testing-and-delivery.md)
- [Compiler Optimization & Build Caching](compiler-optimization-and-caching.md)
- [Copyable Developer Productivity Templates](project-templates.md)
- [CI/CD Threat Model & GitHub Actions Hardening](../../ContainerSecurity/ci-cd-threat-model-and-github-actions.md)
- [SBOM & Dependency Analysis](../../ContainerSecurity/sbom-and-dependency-analysis.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
