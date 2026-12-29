# 🔑 Hashcat: Offline Password Auditing & Recovery

_Reference review: 2026-11-21. Examples use generated synthetic test data; no GPU benchmark or real account audit was performed._

**⚡ Jump to:** [Defenses & Troubleshooting](#-defenses--troubleshooting)

> [!CAUTION]
> **Authorized use only.** Work with deliberately generated test hashes or data explicitly approved for offline audit. Recovered passwords, potfiles and captured hashes are sensitive; keep them out of Git, tickets and shared screenshots. See [Legal Notice](../LEGAL.md).

<a id="purpose--scope"></a>
## 🎯 Purpose

[Hashcat](https://hashcat.net/hashcat/) tests candidate passwords against specified offline hashes using supported CPU/GPU compute backends. It does not reverse a cryptographic hash or guarantee recovery. The correct algorithm, serialization, salt and work factor matter more than a generic speed claim.

This is the **canonical general Hashcat guide**. For WPA/WPA2-PBKDF2 PMKID/EAPOL material in mode 22000, use [HCXTools & Hashcat](./hcxtoolshashcat.md); WPA3-SAE-only and enterprise EAP are not general mode-22000 inputs.

![Authorized offline password-audit workflow: confirm approved hash provenance and scope, verify format and parameters, test only approved candidates, validate exact matches, then report safely and restrict or remove sensitive artifacts](../assets/diagrams/hashcat-authorized-audit-workflow.svg)

*Conceptual workflow: keep testing offline, use only approved material, and avoid exposing recovered plaintext or potfiles.*

<a id="setup--device-verification"></a>
## ✅ Setup & Device Verification

Obtain Hashcat from the [upstream releases](https://hashcat.net/hashcat/) or a maintained package. Verify the executable, drivers and compute backend before using any real material.

```bash
hashcat --version
hashcat --help
hashcat -I        # List detected compute devices; no cracking job
```

If a backend is missing, inspect GPU/CPU driver packages, supported compute runtimes and device permissions. A device listed in the OS is not necessarily a usable Hashcat backend.

<a id="hash-types--modes"></a>
## 🔐 Hash Types & Modes

| Example | Hashcat Mode or Concept | Security Interpretation |
|---|---|---|
| Unsalted raw MD5 | `-m 0` | Fast, unsuitable for password storage |
| Unsalted raw SHA-256 | `-m 1400` | Fast, unsuitable for password storage |
| bcrypt | `-m 3200` | Salted adaptive KDF, cost factor matters |
| WPA-PBKDF2-PMKID/EAPOL | `-m 22000` | **WPA2/PSK-compatible captures only**, see HCX guide |
| Argon2id / scrypt / PBKDF2 | Format & parameters vary | Check **actual Hashcat format support** before attempting an audit |

**Do not identify a hash format by character count alone.** Salts, encodings, application-specific prefixes and iteration counts alter how it is parsed. Consult [example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes) for the installed release.

<a id="reproducible-synthetic-test"></a>
## 🧪 Reproducible Synthetic Test

The following creates an invented SHA-256 digest and a three-entry wordlist entirely on your workstation:

```bash
mkdir -p ./hashcat-lab && cd ./hashcat-lab
python3 - <<'PY'
import hashlib
password = 'DemoOnly-Training-42'
with open('sample.sha256', 'w', encoding='ascii') as f:
    f.write(hashlib.sha256(password.encode()).hexdigest() + '\n')
with open('test-words.txt', 'w', encoding='utf-8') as f:
    f.write('not-the-password\nDemoOnly-Training-42\nother-example\n')
PY
hashcat -m 1400 -a 0 sample.sha256 test-words.txt --session=pnwc-lab
```

Here `-a 0` is straight dictionary mode. Recovery demonstrates a match to a deliberately weak test candidate **not** the safety of SHA-256 password storage. A previous potfile result can make subsequent attempts appear instantaneous.

<a id="candidate-strategies"></a>
## 📌 Candidate Strategies

| Strategy | Description | Limit |
|---|---|---|
| Straight wordlist | Try each file entry | Only covers entries provided |
| Rules | Transform each candidate | Workload grows rapidly; transformations depend on syntax |
| Mask | Enumerate known character positions | Combinatorial growth |
| Hybrid / combinator | Combine words and patterns | Sensitive to input assumptions |
| Association / newer attacks | Feature availability varies | Check current `--help` and source |

For a mask with an alphabet of size `A` and length `L`, the naive search space is `A^L`. For example, eight decimal digits require 100,000,000 candidates; **that is not a recovery-time estimate**.

<a id="handling-results--potfiles"></a>
## 📊 Handling Results & Potfiles

| Record | Guidance |
|---|---|
| Input provenance | Document source & authorization; never use scraped credentials |
| Mode & parameters | Save exact mode, cost factors, salt handling and command |
| Candidate source | Check license and whether files include real credentials |
| Hardware | Save backend/device versions and thermal limits |
| Output | Report counts/statistics; avoid exporting recovered plaintext |
| Retention | Encrypt restricted evidence, restrict potfiles, remove synthetic fixtures afterward |

**Exhausted** means the selected candidate space was tested; it does not prove a password cannot be recovered. **Cracked** proves a specific match under the tested settings, not that login MFA was bypassed.

<a id="defenses--troubleshooting"></a>
## 🩹 Defenses & Troubleshooting

Use strong unique passwords or passkeys, throttling/MFA for online attacks and **Argon2id** (or other modern, properly configured password KDF) with unique random salts for password storage. See [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

| Symptom | Check |
|---|---|
| No devices found | Driver/runtime/device permissions, `hashcat -I` |
| Token length error | Correct hash format, prefix, encoding & mode |
| Performance unexpectedly low | Cost, memory, thermal limits and backend |
| Found on first iteration | Existing potfile or intentionally known candidate |
| Exhausted | Candidate coverage, not a proof of security |

<a id="related-guides--sources"></a>
## 📎 See Also & Sources

| Reference | Focus |
|---|---|
| [Wordlists & Candidate Generation](./wordlists-password-auditing.md) | Safe sources, tools & hygiene |
| [Rainbow Tables](./rainbow-tables-guide.md) | Precomputation vs adaptive salted hashes |
| [HCXTools & Hashcat](./hcxtoolshashcat.md) | Wi-Fi conversion & mode 22000 |
| [John the Ripper](https://github.com/openwall/john) | Alternative offline recovery tool |
| [Hashcat Source](https://github.com/hashcat/hashcat) | Modes, releases, limitations |
| [Hashcat Wiki](https://hashcat.net/wiki/) | Examples, rules, masks & options |

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
