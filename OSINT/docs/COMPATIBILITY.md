# 🖥️ Platform Compatibility

**Related reading:** [Installation steps](INSTALLATION.md)

**Section index:** [OSINT (Open Source Intelligence) Resources](../README.md)

## 🎯 Purpose

Show which systems, Python and Go versions, and tools the OSINT Investigator supports.

<a id="compatibility-targets"></a>
## 🔍 Compatibility Targets

| Platform | Support target | Notes |
|----------|----------------|-------|
| Tsurugi Linux | Intended | Recommended starting point; verify the selected release and installed tool versions |
| Kali Linux | Intended | Good apt package coverage; package names and versions vary by Kali snapshot |
| Ubuntu 22.04+ | Intended | Requires manual tool installation and release-specific dependency checks |
| Debian 12+ | Intended | Requires manual tool installation and release-specific dependency checks |
| Parrot OS | Intended | Expected to have useful package coverage; not continuously tested here |
| Arch / Manjaro | Intended | The installer contains a pacman path; rolling-release compatibility is not certified |
| macOS | Limited target | Some tools or installer paths are unavailable; verify each selected tool upstream |
| Windows (WSL2) | Limited target | Treat the WSL distribution as a separate Linux environment and verify Docker/tool requirements |

These entries are compatibility **targets**, not evidence that the complete toolkit was run successfully on every listed operating-system release. The repository does not currently publish a cross-platform CI matrix or dated end-to-end test record for these combinations. Record the OS release, architecture, Python and Go versions, exact tool pins, and observed results before describing a platform as tested.

<a id="tool-availability-by-platform"></a>
## 🛠️ Tool Availability By Platform

| Tool | Kali/Tsurugi | Ubuntu/Debian | Arch | macOS |
|------|:---:|:---:|:---:|:---:|
| nmap | ✅ apt | ✅ apt | ✅ pacman | ✅ brew |
| masscan | ✅ apt | ✅ apt | ✅ pacman | ⚠️ build from source |
| holehe | ✅ pip | ✅ pip | ✅ pip | ✅ pip |
| maigret | ✅ pip | ✅ pip | ✅ pip | ✅ pip |
| h8mail | ✅ pip | ✅ pip | ✅ pip | ✅ pip |
| sherlock (`sherlock-project`) | ✅ apt/pip | ✅ pip | ✅ pip | ✅ pip |
| subfinder | ✅ go | ✅ go | ✅ go | ✅ go |
| httpx | ✅ go | ✅ go | ✅ go | ✅ go |
| nuclei | ✅ go | ✅ go | ✅ go | ✅ go |
| theHarvester | ✅ apt/git | ✅ git | ✅ git | ⚠️ git |
| phoneinfoga | ✅ binary | ✅ binary | ✅ binary | ⚠️ binary |
| whois | ✅ apt | ✅ apt | ✅ pacman | ✅ brew |
| wkhtmltopdf | ⚠️ not in Kali Rolling | ⚠️ apt on Debian 12 and Ubuntu 22.04/24.04 (universe); not in Debian 13 | ⚠️ AUR only | ⚠️ brew |

<a id="python-version"></a>
## 💻 Python Version

The complete pinned installer currently requires **Python 3.10+**. Although some individual scripts and packages support older Python releases, the exact manifest includes packages whose publisher metadata requires Python 3.9+ and `maigret==0.6.6`, which requires Python 3.10+. Re-check [`Scripts/tool_pins.conf`](../../Scripts/tool_pins.conf) and the corresponding package metadata whenever pins change.

```bash
python3 --version
```

<a id="go-version"></a>
## 🆕 Go Version

Go requirements vary by tool and release; **Go 1.20+ is not a reliable minimum** for the current ProjectDiscovery tools. Before building or updating subfinder, httpx, nuclei, or dnsx, check that release's official install guide and declared Go version:
[Subfinder](https://docs.projectdiscovery.io/tools/subfinder/install) · [httpx](https://docs.projectdiscovery.io/tools/httpx/install) · [Nuclei](https://docs.projectdiscovery.io/tools/nuclei/install) · [dnsx](https://docs.projectdiscovery.io/tools/dnsx/install).

```bash
go version
```

<a id="known-issues"></a>
## 🔍 Known Issues

- **masscan** needs raw-socket privileges — if an authorized test requires it, run that one command with `sudo masscan …`. `osint_investigator.sh` does not call masscan; do not run it or its installer as root
- **wkhtmltopdf** was removed from Debian testing on 2025-02-05 and is not packaged for Debian 13 or Kali Rolling (Debian 12 still has 0.12.6); the upstream project is archived, so prefer another pandoc PDF engine where possible ([Debian tracker](https://tracker.debian.org/pkg/wkhtmltopdf))
- **holehe** may show false negatives on some platforms due to anti-bot measures — results are best-effort
- **theHarvester** from apt on Kali may lag behind the GitHub version; install from source for the latest data sources
- **PhoneInfoga** OSINT scanners (NumVerify, etc.) require API keys; the binary itself installs fine on all platforms

## 📎 See Also

- [Installation Guide](INSTALLATION.md)
- [OSINT Investigator — Frequently Asked Questions](FAQ.md)
- [OSINT Investigator — Troubleshooting & Failure Diagnosis](TROUBLESHOOTING.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
