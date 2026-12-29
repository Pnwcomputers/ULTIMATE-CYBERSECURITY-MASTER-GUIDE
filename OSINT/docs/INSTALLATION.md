# 📦 Installation Guide

**⚡ Jump to:** [Quick Install (Debian/Ubuntu/Kali)](#-quick-install-debianubuntukali)

**Related reading:** [Platform compatibility](COMPATIBILITY.md) · [Installation troubleshooting](TROUBLESHOOTING.md)

**Section index:** [OSINT (Open Source Intelligence) Resources](../README.md)

## 🎯 Purpose

Install and check the OSINT Investigator and its tools.

<a id="system-requirements"></a>
## 🗺️ System Requirements

### Minimum Requirements
- **Operating System**: Tsurugi Linux, Kali Linux, Ubuntu 22.04+, Debian 12+, Parrot OS, or Arch/Manjaro
- **RAM**: 4 GB minimum, 8 GB recommended
- **Storage**: 5 GB free space for tools and case data
- **Network**: Internet connection for API calls and tool installation

### Recommended Requirements
- **RAM**: 8–16 GB for running multiple scans in parallel
- **Storage**: SSD for faster nmap/nuclei output writing
- **Network**: Broadband connection (10+ Mbps) for parallel API queries

<a id="quick-install-debianubuntukali"></a>
## 📦 Quick Install (Debian/Ubuntu/Kali)

```bash
git clone https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE.git
cd ULTIMATE-CYBERSECURITY-MASTER-GUIDE
bash OSINT/Playbook/install_dependencies.sh
```

Run the installer as your normal user; it refuses to run as root and may request only the specific administrative actions it needs. Review the script before use. It auto-detects supported package managers.

<a id="manual-installation"></a>
## 📦 Manual Installation

### Step 1 — Core System Packages

**Debian / Ubuntu / Kali / Tsurugi**
```bash
sudo apt update && sudo apt install -y \
    python3 python3-pip python3-venv \
    golang-go git curl wget \
    nmap masscan whois dnsutils \
    jq hashdeep ssdeep pandoc sqlite3 \
    libffi-dev libssl-dev build-essential
# Optional: wkhtmltopdf is packaged in Debian 12 but was removed from Debian
# testing in Feb 2025 (absent from Debian 13 and Kali Rolling).
sudo apt install -y wkhtmltopdf || echo "wkhtmltopdf not packaged for this release"
```

**Fedora / RHEL / CentOS**
```bash
sudo dnf install -y \
    python3 python3-pip golang \
    git curl wget nmap \
    whois bind-utils jq \
    wkhtmltopdf pandoc sqlite \
    libffi-devel openssl-devel gcc make
```

**Arch / Manjaro**
```bash
sudo pacman -Syu \
    python python-pip go \
    git curl wget nmap masscan \
    whois bind jq ssdeep \
    pandoc sqlite
# hashdeep and wkhtmltopdf (optional) are AUR-only on Arch; install them with
# your AUR helper if needed.
```

### Step 2 — Python OSINT Tools

Use an isolated virtual environment for Python command-line tools. This keeps
OS-managed Python packages intact and avoids bypassing the distribution's
externally-managed-environment protections. Create and activate one environment
in the current shell, then use it for the Python installs in the following steps;
reactivate it in each new shell.

```bash
python3 -m venv ~/.venvs/osint-tools
source ~/.venvs/osint-tools/bin/activate
python -m pip install --upgrade pip
python -m pip install \
    holehe h8mail maigret sherlock-project \
    waybackpy phonenumbers requests \
    beautifulsoup4 python-whois dnspython \
    shodan censys
```

### Step 3 — Go Tools (ProjectDiscovery Suite)

```bash
export GOPATH="${HOME}/go"
export PATH="${PATH}:${GOPATH}/bin"

go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/tomnomnom/assetfinder@latest
```

Add to `~/.bashrc`:
```bash
echo 'export GOPATH="${HOME}/go"' >> ~/.bashrc
echo 'export PATH="${PATH}:${GOPATH}/bin"' >> ~/.bashrc
source ~/.bashrc
```

### Step 4 — PhoneInfoga

Use the [official PhoneInfoga installation guide](https://github.com/sundowndev/phoneinfoga/blob/master/docs/getting-started/install.md)
and its [GitHub releases](https://github.com/sundowndev/phoneinfoga/releases). Select a
specific release and matching OS/architecture asset, verify it using the checksum
published for that release, and inspect the extracted binary/version before placing
it on your `PATH`. Avoid piping a moving `master`-branch script directly into a
shell. If you use the project's installer, download and inspect the script first,
then verify the release artifact against its published checksum.

### Step 5 — theHarvester (From Source)

Current upstream source no longer ships `requirements/base.txt` or a top-level
`theHarvester.py`; its [README](https://github.com/laramies/theHarvester) requires
Python 3.14 and [uv](https://docs.astral.sh/uv/getting-started/installation/)
(`uv` can select the pinned Python from `.python-version`). On Kali, the packaged
`theharvester` apt package is an alternative.

```bash
git clone https://github.com/laramies/theHarvester.git ~/.config/osint-investigator/tools/theHarvester
cd ~/.config/osint-investigator/tools/theHarvester
uv sync
uv run theHarvester -h
```

### Step 6 — Optional Tools

**SpiderFoot**
```bash
git clone https://github.com/smicallef/spiderfoot.git ~/.config/osint-investigator/tools/spiderfoot
python -m pip install -r ~/.config/osint-investigator/tools/spiderfoot/requirements.txt
```

**Blackbird** (username OSINT)
```bash
git clone https://github.com/antoniaci/blackbird.git ~/.config/osint-investigator/tools/blackbird
python -m pip install -r ~/.config/osint-investigator/tools/blackbird/requirements.txt
```

**ASN Lookup**

The upstream project is [nitefood/asn](https://github.com/nitefood/asn). Follow its
documented installation process and inspect the source before use. Do not pipe a
moving branch directly into a privileged system path; verify a pinned release and
its published checksums or signatures when available.

<a id="configure-api-keys"></a>
## 🔑 Configure API Keys

Use the script's interactive configuration command. It creates or updates the
private user config at `~/.config/osint-investigator/api_keys.conf` and applies
restrictive permissions.

```bash
./OSINT/Playbook/osint_investigator.sh --config
```

Do not store real API keys in the repository or edit a tracked configuration file.

<a id="verify-installation"></a>
## ✅ Verify Installation

```bash
./OSINT/Playbook/osint_investigator.sh --status
```

This checks all tools and API key status in one pass.

<a id="update-nuclei-templates"></a>
## 📝 Update Nuclei Templates

```bash
nuclei -ut
```

Run this periodically to keep vulnerability templates current.

## 📎 See Also

- [Platform Compatibility](COMPATIBILITY.md)
- [OSINT Investigator — Troubleshooting & Failure Diagnosis](TROUBLESHOOTING.md)
- [OSINT Investigator — Frequently Asked Questions](FAQ.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
