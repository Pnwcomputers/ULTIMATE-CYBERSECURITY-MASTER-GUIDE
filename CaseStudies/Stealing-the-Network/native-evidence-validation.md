# 🧾 Native Evidence Validation & Offline Restoration

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-16. Native checks added; new run evidence pending. PR #905 was merged and all 11 workflows on corrected head ac3908866d31070574f0c32f17cf87fc8037ef1b passed, including its two detection jobs. That prior evidence does not certify the additional checks here._

## 🎯 Purpose

Describe the checks that run lab evidence through native tools, and how to restore archived material offline.

<a id="native-snort-3-and-expanded-detection-regressions"></a>
## 🚨 Native Snort 3 & Expanded Detection Regressions

The [native regression runner](./labs/expanded-evidence/regression_cases.py) uses the existing benign health marker and adds independently selectable controls. The [detection workflow](../../.github/workflows/detection-lab.yml) now includes a separate Snort 3 job and additional core regression cases. No packets are transmitted.

| Input | Expected observation |
|---|---|
| Exact marker, expected UDP destination | One Snort or Suricata lab SID |
| Near miss, short marker or different destination port | Zero lab SID |
| Two identical marker datagrams | Two lab SID alerts; no suppression configured |
| Sigma positive and duplicate record | Two matching fixture IDs |
| Sigma wrong image, missing field or near miss | Zero matches |
| Malformed Sigma condition | Validator rejects |
| YARA positive / duplicate / short / empty | One / two / zero / zero pattern occurrences |
| YARA benign notes containing the exact marker | One occurrence; demonstrates a real semantic false positive if interpreted as malware |
| Malformed YARA rule | Compiler rejects |
| Wazuh positive / duplicate / other SID / truncated JSON | One / two / zero / zero lab-rule matches; generic alerts are not evaluated as the lab rule |

The Snort image is the [Cisco Talos amd64 training image](https://hub.docker.com/layers/ciscotalos/snort3/latest/images/sha256-f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f), selected by exact manifest digest, not the floating latest tag. The runner checks that the installed binary reports a Snort 3 version and records it. This is an isolated training dependency, not a recommendation to deploy an older training image as a production IDS. It uses the installed Snort configuration and documented [alert_fast output](https://docs.snort.org/start/alert_logging). Both Snort and Suricata use the same local SID for comparable fixture expectations, not a shared live alert stream.

From the repository root, after explicitly pulling the digest-pinned image:

```bash
docker pull ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f
python -B CaseStudies/Stealing-the-Network/labs/expanded-evidence/regression_cases.py --snort --evidence snort-regression.json
```

The core runner uses the same isolated Wazuh manager and pinned Python engines as the previous lab. Truncated payloads are well-formed packets with shorter application data; do not call them malformed PCAP headers. Malformed rule and JSON checks are explicitly separate. Counts measure these tiny synthetic cases, not production false-positive rates.

<a id="independent-filesystem-recovery"></a>
## ♻️ Independent Filesystem Recovery

The [Sleuth Kit runner](./labs/expanded-evidence/verify_tsk.py) generates the existing FAT12 image in a temporary directory, reads it through native fls and icat, verifies both active and deleted file bytes against the known fixture content and checks the image remained unchanged. It requires the installed Sleuth Kit, not the fixture's own recovery routine.

```bash
python -B CaseStudies/Stealing-the-Network/labs/expanded-evidence/verify_tsk.py tsk-evidence.json
```

For independent inspection by a second analyst, generate a new fixture directory as described in the [expanded lab](./expanded-evidence-labs.md). Copy disk.img, hash both copies, create an Autopsy case outside the evidence directory and add the copy using **Disk Image or VM File**. Browse the filesystem and deleted entry, export the active and deleted files into a separate recovery directory, compare their SHA-256 hashes to the manifest and compare the image hash afterward. Record the exact Autopsy and bundled TSK versions, export path, recovered size and actual result. If the GUI cannot parse the image or export deleted content, record that outcome rather than substituting the Python extractor.

Autopsy uses The Sleuth Kit; it is a separate GUI workflow and analyst check, not necessarily an independent parser implementation. The native TSK CI job is automatic; the graphical Autopsy check is still manual and unexecuted. References: [fls](https://wiki.sleuthkit.org/fls/), [icat](https://sleuthkit.org/sleuthkit/man/icat.html), [Autopsy data sources](https://sleuthkit.org/autopsy/docs/user-docs/4.21.0/ds_page.html).

<a id="genuine-operating-system-memory"></a>
## 🗄️ Genuine Operating-System Memory

The [Volatility Foundation upstream test workflow](https://github.com/volatilityfoundation/volatility3/blob/develop/.github/workflows/test.yaml) identifies a genuine Windows 10 build 19041 dump and its matching symbols, as well as Linux and Windows XP samples. The [CFReDS portal](https://cfreds.nist.gov/all/) is an additional catalog. These are source references, not files newly acquired or redistributed by this repository.

The [explicit memory workflow](../../.github/workflows/stn-memory-lab.yml) uses the upstream release v0.0.1 assets:

- win-10_19041-2025_03.dmp.gz
- symbols_win-10_19041-2025_03.zip

Before running, independently review the release, license, provenance and available publisher digests. Supply the approved SHA-256 values for **both compressed assets** as dispatch inputs. If publisher digests are absent, establish a separately reviewed hash record before authorizing the download; do not silently accept arbitrary new hashes. For example, inspect release metadata with the GitHub CLI: `gh api repos/volatilityfoundation/volatility3-test-data/releases/tags/v0.0.1 --jq '.assets[] | {name,digest,size}'`. The workflow refuses a mismatch, extracts the authorized inputs and runs [Volatility 3](https://pypi.org/project/volatility3/2.28.2/) 2.28.2 in offline mode with matching symbols. Only hash and row-count evidence is uploaded, not the memory, symbols or raw process records. The workflow is manual to avoid large automatic downloads and accidental redistribution.

For a genuine Windows dump you have permission to examine, use the local [verification runner](./labs/expanded-evidence/verify_memory.py):

```bash
python -B CaseStudies/Stealing-the-Network/labs/expanded-evidence/verify_memory.py approved.dmp --sha256 REVIEWED_IMAGE_SHA256 --symbols matching-symbols --output memory-evidence
```

Replace REVIEWED_IMAGE_SHA256 with the independently recorded 64-character digest of the **uncompressed** image. The expected System process is a narrow positive control for the Windows sample; it does not establish complete process enumeration. The runner records output hashes, and verifies the source image before and after analysis. Use a dedicated offline VM, restrictive permissions and separate output storage; memory can contain passwords and private material. Never execute anything extracted from a sample. See [Volatility offline and symbol options](https://volatility3.readthedocs.io/en/v2.28.0/vol-cli.html) and [Windows tutorial](https://volatility3.readthedocs.io/en/v2.26.2/getting-started-windows-tutorial.html). The 4 KiB synthetic buffer remains a separate byte-level exercise. Neither a genuine image download nor Volatility native execution has been observed for this new workflow.

<a id="archive-and-restore"></a>
## ♻️ Archive & Restore

The [explicit archive workflow](../../.github/workflows/stn-dependency-archive.yml) and [runtime Dockerfile](./labs/expanded-evidence/archive-runtime.Dockerfile) preserve full installed amd64 container layers for a reviewed Ubuntu runtime, Wazuh, Zeek and Snort. The runtime includes Suricata, TShark, TSK, Volatility, Python detector dependencies and an archived transitive wheelhouse. Upstream packages are resolved during creation; the resulting image IDs, inventories, source commit and archive hashes are retained. The restore job uses a different GitHub-hosted runner, checks it has none of the archived images, loads the archive, verifies image IDs and runs containers with no network or additional pulls. It checks native FAT12 recovery, wheelhouse reinstall and package inventory, and vendor version commands.

This archives installed runtime dependencies rather than a full signed APT repository or the GitHub runner operating system. It does not include genuine memory images, symbol packs, Autopsy GUI, Docker host dependencies or a permanent private artifact mirror. It is a substantive offline restore procedure but not full re-execution of every native engine suite after restore. The manual workflow has not yet been run. Download approved artifacts before the 30-day retention window ends and store them under your own integrity and access policy. See [Docker save](https://docs.docker.com/reference/cli/docker/image/save/), [Docker load](https://docs.docker.com/reference/cli/docker/image/load/) and [pip repeatable installs](https://pip.pypa.io/en/stable/topics/repeatable-installs/).

## 📎 See Also

- [Dependency maintenance](./dependency-maintenance.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
