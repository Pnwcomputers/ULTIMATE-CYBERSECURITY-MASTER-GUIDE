# 📌 Tool Pinning Policy

**Related reading:** [Dependency provenance and verification](../ContainerSecurity/software-supply-chain-assessment.md)

**Section index:** [Security Scripts & Tools](README.md)

## 🎯 Purpose

Explain how third-party tool versions are pinned, checked and updated.

`Scripts/pnwc_install_tools.sh` and `OSINT/Playbook/install_dependencies.sh`
install third-party tools only at versions recorded in `Scripts/tool_pins.conf`.
The file is **data, not code**: it is parsed line by line against a strict
pattern and is never `source`d. Both installers refuse a pins file or helper
library that is a symlink or is group/world-writable.

<a id="restored-manifest-october-31-2026"></a>
## ♻️ Restored Manifest: October 31, 2026

The original `Scripts/tool_pins.conf` was unintentionally absent from GitHub (see [issue #142](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/142)). The repository's broad `*.conf` ignore rule is now narrowly overridden for **only** this data-only, reviewed manifest; other private configuration files remain ignored.

The replacement pins were **rebuilt**, not claimed to be a recovery of the original, from these independently checked sources:

- `git:*`: full 40-character commit SHA values returned by the official GitHub repository commits API. PEASS-ng migrated to the `peass-ng` GitHub organization and the pin uses that canonical repository's commit.
- `go:*`: exact versioned release tags from the upstream projects' GitHub Releases; Amass was originally pinned to the v4 module path at **v4.2.0** because a v5 tag cannot be used with the `/v4/` import path (Go major-version module paths); on 2026-11-28 the installer moved to `github.com/owasp-amass/amass/v5/cmd/amass` at **v5.1.3** (latest v5 tag on proxy.golang.org and GitHub Releases, matching Kali's `amass` 5.1.3), after a checksum-verified `go install` of that pin built successfully with Go 1.27. The v5 CLI differs from v4, so use the v5 documentation. The untagged assetfinder source uses a standard Go pseudo-version constructed from its verified commit timestamp and short hash. **Availability on Go's module proxy and runtime compatibility must still be tested.**
- `pip:*`: release versions checked on the matching PyPI project pages, including the required Python bootstrap tools and the packages listed by installer regression tests. A top-level version is not a full dependency lock.
- `dl:*`: artifact SHA-256 bytes from the GitHub Release API's **asset.digest** field, for **feroxbuster (amd64/arm64)**, **jadx**, **apktool** and the **Ghidra 12.2** release (`ghidra_12.2_PUBLIC_20261016.zip`). The hashes match the *specific filenames* requested by the installer, not similarly named assets.

**Not yet hash-verified:** dex2jar, the raw asn and Metasploit installer scripts, rockyou wordlist and Wazuh package signing key. Upstream release metadata for some of these assets lacks a SHA-256 digest. Their version/commit strings alone **do not authorize a download**: `fetch_pinned` rejects an absent hash, records a skipped tool and never executes the content. We will add those SHA-256 pins only after independently checking the exact downloaded bytes or authentic upstream checksums. No placeholder or all-zero hashes have been used.

This fix restores a safely tracked manifest and testable supply-chain controls; it does **not** claim all optional tools now install, that every source has been security-audited, or that hashes have been validated by downloading them on a target machine.

<a id="installer-refresh-november-30-2026"></a>
## 📦 Installer Refresh: November 30, 2026

- Updated **feroxbuster to v2.14.0** (amd64/arm64) and **jadx to v1.5.7**, pairing each version with the SHA-256 in the exact asset's official GitHub release metadata: [feroxbuster release](https://github.com/epi052/feroxbuster/releases/tag/v2.14.0), [jadx release](https://github.com/skylot/jadx/releases/tag/v1.5.7). Ghidra 12.2 and Apktool 3.0.3 already match their latest releases.
- Restored **PhoneInfoga v2.11.0** Linux amd64/arm64 hashes from its [official checksum manifest](https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_checksums.txt); those downloads no longer skip for a missing digest.
- Added missing CLI/library pins using each named project's official PyPI JSON metadata and upstream project links. The pins permit the OSINT playbook's Python 3.10 target where a Python requirement is declared. **dnspython stays on 2.8.0** (2.9.x needs Python 3.11+) and **bitstring on 4.4.0** to retain that target. A missing declared Python floor or a compatible top-level pin does not prove that all dependencies work on every distribution.
- AutoRecon uses the [Kali package](https://www.kali.org/tools/autorecon/) or a manual setup from [its upstream repository](https://github.com/AutoRecon/AutoRecon), rather than the unusable similarly named PyPI project. ArchiveBox remains an explicit unpinned skip; its current Python requirement is above the playbook's Python 3.10 target, so use its current upstream container/setup instructions.
- Missing pins now reach the skip/failure summary under `set -e`. Invalid or duplicate gem/cargo pins cannot fall back to the lab-only unpinned mode.
- Source consumers only build, install or link a checkout after the shared helper marks it ready. Dirty or mismatched pinned checkouts remain untouched and are reported. Python source launchers explicitly use the tool virtualenv without changing tracked file permissions.

<a id="key-format"></a>
## 🔑 Key Format

| Key | Value | Used for |
|---|---|---|
| `pip:<package>` | exact version | Python tools (OSINT installer: one venv per tool; `pnwc_install_tools.sh`: shared `/opt/pnwc-tools/venv`, with pipx or a dedicated venv for some tools) |
| `gem:<name>` | exact version | Ruby gems |
| `go:<module/path>` | exact version | `go install` (checksum database enforced) |
| `cargo:<crate>` | exact version | `cargo install --locked` |
| `git:<name>` | full 40-hex commit | `git` checkouts (fetched at that commit) |
| `dl:<name>:version` | version string | release archives / installer scripts |
| `dl:<name>:commit` | full 40-hex commit | raw files served from a repository (URL is built from the commit, never a moving branch) |
| `dl:<name>:sha256:<amd64\|arm64\|any>` | 64-hex SHA-256 | the file that is downloaded |

<a id="behaviour"></a>
## 💻 Behaviour

![Flow diagram showing strict pin lookup, fail-closed handling, and checksum verification](../assets/diagrams/script-pin-validation-flow.svg)

*Conceptual flow: a valid unique entry selects an exact source; malformed requested entries stop installation. Downloaded bytes must match their pinned SHA-256 before use.*

* **No pin, no install.** A tool without a pin is skipped and listed in the
  summary under "no pin". It is never installed from `latest` or a branch head.
* **Downloads, repository keys and installer scripts are never unpinned.** They
  require a SHA-256 pin; `--allow-unpinned` does not apply to them. The hash is
  checked before extraction or execution, over HTTPS only.
* **`--allow-unpinned` / `PNWC_ALLOW_UNPINNED=1`** is a lab-only override for
  pip, gem, go, cargo and git tools. Every use is reported in the summary.
* **An empty, malformed, or duplicate requested pin is a hard failure**, not a fallback to unpinned. The installer distinguishes this from an absent key, so the lab-only override cannot bypass a bad manifest entry.
* The installers exit non-zero if any tool failed or (OSINT installer) any
  expected tool is missing.

<a id="adding-or-updating-a-pin"></a>
## 🔌 Adding Or Updating A Pin

1. Choose the version from the project's official release page or package index
   and read its release notes.
2. For a download, fetch the artifact yourself and compute the hash:
   `sha256sum <file>`. Compare it with the checksum or signature the project
   publishes where one exists. Do not copy a hash from a mirror or a comment.
3. For a git tool, record the full commit hash you reviewed (`git rev-parse HEAD`).
4. Add the line to `Scripts/tool_pins.conf`, then run
   `python3 -B -m unittest discover -s tests/hardening`. (`--print-pins` is not
   a dry run: it performs the install and then prints suggested pins for any
   unpinned items, so use it only on a disposable lab machine.)

<a id="known-limits"></a>
## ⚠️ Known Limits

* **Current tracked pins were reconstructed October 31, 2026**, as documented above. Earlier notes referring to a fully resolved October 12 manifest describe historical work that did **not** make it into Git; do not interpret them as verification of today's complete installer inventory.
* `git:theHarvester` and `git:metagoofil` were removed on 2026-11-28 because no installer clones them any more (both are distro-package/MANUAL entries); `tool_pins.conf` records their former commits in a comment.
* Deliberately unpinned (skipped and reported): `gem:evil-winrm`, unavailable artifact hashes listed above, `exploitdb` (GitLab source, use distro package), ArchiveBox's incompatible current Python line and the documentation clone of this repository (a pin would go stale on each merge). Other apps not yet individually verified also skip.
* Go versions come from git tags; availability on the Go proxy is checked when
  `go install` runs, and the checksum database verifies the content.
* Ghidra is pinned at 12.2 (the exact currently hardcoded installer artifact; it requires a 64-bit JDK 25); bump it
  deliberately when a newer release comes out — the installer's folder-name
  check (`ghidra_${GHIDRA_VER}_PUBLIC`) needs updating along with the pin.
* Pinning a top-level Python package does not hash-lock its dependencies.
  For stronger guarantees generate a hash-locked requirements file per tool
  (`pip-compile --generate-hashes`) and install with `--require-hashes`.
* `pnwc_install_tools.sh` still runs as root for system package and `/opt`
  installs; the OSINT installer refuses to run as root.

## 📎 See Also

- [Software Supply-Chain Assessment & SBOM Workflow](../ContainerSecurity/software-supply-chain-assessment.md)
- [Security Scripts & Tools](README.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
