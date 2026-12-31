# 🧠 Volatility 3 Memory Forensics Guide

**Reference index and audit status:** [Reviewed cheat sheets and references](../../../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md).

**⚡ Jump to:** [Part 16: Troubleshooting](#-part-16-troubleshooting) · [Quick Reference](#-quick-reference)

> [!IMPORTANT]
> **Reviewed October 31, 2026 (reference corrections, not a live dump validation).** Prefer the [upstream Volatility 3 documentation](https://volatility3.readthedocs.io/en/latest/) and [official source](https://github.com/volatilityfoundation/volatility3). Exact plugin names/flags and symbol requirements can vary by release and OS build; use `vol --help` and `vol <plugin> --help` for **your version**. Collect memory only with authorization and preserve hash, acquisition time, tool version, custody, and original bytes. Unknown Docker images are **not** official merely because they contain Volatility.

## 🎯 Purpose

Volatility 3 memory forensics cheat sheet - covering the full analysis workflow for Windows and Linux memory dumps captured during incident response.

## 📋 When To Use

- Analyzing a memory dump captured from a compromised system
- Hunting for in-memory malware (fileless malware, process injection)
- Extracting network connections and process trees for timeline reconstruction
- Recovering attacker tools or credential material from RAM

**Volatility** is the industry-standard open-source framework for memory forensics. It enables analysts to extract digital artifacts from volatile memory (RAM) dumps, revealing evidence that may not exist on disk-running processes, network connections, injected code, encryption keys, and more.

This guide covers Volatility 3 installation, memory acquisition, and comprehensive analysis techniques for Windows memory forensics.

## 📑 Table Of Contents

- [Validation Before Triage](#-validation-before-triage)
- [Why Memory Forensics?](#-why-memory-forensics)
- [Prerequisites](#-prerequisites)
- [Part 1: Installation](#-part-1-installation)
- [Part 2: Memory Acquisition](#-part-2-memory-acquisition)
- [Part 3: Basic Usage](#️-part-3-basic-usage)
- [Part 4: Process Analysis](#️-part-4-process-analysis)
- [Part 5: Network Analysis](#-part-5-network-analysis)
- [Part 6: Malware & Injection Detection](#-part-6-malware--injection-detection)
- [Part 7: DLL Analysis](#-part-7-dll-analysis)
- [Part 8: Credential Extraction](#-part-8-credential-extraction)
- [Part 9: File System Artifacts](#-part-9-file-system-artifacts)
- [Part 10: Registry Analysis](#-part-10-registry-analysis)
- [Part 11: Timeline Analysis](#-part-11-timeline-analysis)
- [Part 12: Memory Dumps & Extraction](#-part-12-memory-dumps--extraction)
- [Part 13: YARA Integration](#-part-13-yara-integration)
- [Part 14: Investigation Workflows](#-part-14-investigation-workflows)
- [Part 15: Advanced Techniques](#-part-15-advanced-techniques)
- [Part 16: Troubleshooting](#-part-16-troubleshooting)
- [Part 17: Additional Resources](#-part-17-additional-resources)
- [Quick Reference](#-quick-reference)
- [Function](#️-function)
- [Goal](#-goal)
- [See Also](#-see-also)

<a id="validation-before-triage"></a>
## ✅ Validation Before Triage

![Memory forensics workflow covering copy verification, symbol and image compatibility, and corroboration](../../../assets/diagrams/volatility-evidence-triage.svg)

Compare the working copy's hash with the recorded acquisition hash. On Windows
images, use `windows.info` to check whether Volatility can parse the sample
before interpreting plugin output. Record unmet requirements as inconclusive.
An empty result can also reflect capture timing or a plugin's coverage.
Corroborate important findings with other views and independent evidence.
[Volatility Windows tutorial](https://volatility3.readthedocs.io/en/stable/getting-started-windows-tutorial.html).

## 🎯 Why Memory Forensics?

Memory analysis can reveal artifacts not always recoverable from disk; capture timing, memory acquisition quality, paging, encryption and symbol compatibility limit what can be recovered:

| Artifact | Disk Forensics | Memory Forensics |
|----------|----------------|------------------|
| Running processes | ❌ | List and scan views may surface different process records |
| Network connections | Limited (logs) | Recovered structures may include stale or closed endpoints |
| Encryption keys | Sometimes | Potentially recoverable, not guaranteed or necessarily plaintext |
| Injected code/shellcode | ❌ | ✅ Detectable |
| Malware in memory-only | ❌ | ✅ Capturable |
| Command history | Limited | ✅ Console buffers |
| Clipboard contents | ❌ | ✅ Recoverable |
| Decrypted data | Sometimes | May be present in RAM depending on process/OS and timing |
| Deleted/hidden processes | ❌ | Pool scanning can surface residual or unlinked candidates |

## 🧰 Prerequisites

### System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | Windows/Linux/macOS | Linux (Ubuntu 22.04) |
| Python | Check installed Volatility release requirements | Use a currently supported Python and isolated environment |
| RAM | 8 GB | 16 GB+ |
| Storage | 2x size of memory dump | SSD recommended |

### Required Software

- A Python version supported by the installed Volatility 3 release; current versions may reject old Python runtimes
- pip (Python package manager)
- Git (for installation from source)

## 📥 Part 1: Installation

### Method 1: pip Installation (Recommended)

```bash
# Install Volatility 3
# Isolated installation; avoid modifying system-managed Python
python3 -m venv .venv-volatility
. .venv-volatility/bin/activate
python -m pip install volatility3

# Verify installation (pip installs the binary as 'vol', not 'vol3')
vol --help
```

### Method 2: Installation From Source

```bash
# Clone the repository
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3

# Install dependencies
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e .

# Verify the installed entry point
vol --help
```

### Method 3: Containerized Analysis (Verify Image Provenance)

> [!WARNING]
> Older examples referred to `sk4la/volatility3` as an **official image**. That claim was not established and has been removed. Build a reviewed image from upstream source or choose a provenance-verified package; do not mount confidential memory dumps into unknown or outdated third-party containers. Prefer an isolated, offline forensic VM when practicable.

### Installing Symbol Tables

Stage symbols separately from evidence. Windows plugin symbols are matched
using PDB metadata, including GUID and age. Volatility can fetch the matching
PDB when online. For an isolated workstation, prepare compatible symbols in
advance. Keep the published Windows symbol archive at the root of the symbol
directory or put individual ISF files in the appropriate OS subdirectory.
Linux symbols must match the kernel banner, including build details.
[Volatility symbol-table documentation](https://volatility3.readthedocs.io/en/stable/symbol-tables.html).

For a Windows working copy, point the CLI at the prepared directory. The
`--offline` flag disables online symbol lookup. Use workstation network
isolation when required by the evidence policy.

```bash
vol --offline -s ./verified-symbols -f ./working-copy.raw windows.info
```

### Verify Installation

```bash
# List available plugins
vol --help | grep windows

# Or from source
python3 vol.py --help | grep windows
```

## 💾 Part 2: Memory Acquisition

Before analysis, you need a memory dump. Several tools can capture RAM from live systems.

> [!IMPORTANT]
> **Preserve integrity as you acquire.** Live acquisition itself perturbs RAM, so
> prioritize volatile evidence within the incident's collection and containment
> plan and document any tradeoffs. Hash the resulting image
> (`sha256sum image.raw > image.raw.sha256`) and record the digest, timestamps,
> operator, and transfers in the custody log. The digest supports later
> integrity checks. [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.html#section-2.1). See the section's evidence-handling
> guidance in [Digital-Forensics/README.md](../README.md#-order-of-volatility).

### Windows Memory Acquisition

#### DumpIt (Recommended For Simplicity)

Free (form registration and EULA) from [Magnet Forensics](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows), which acquired it from Comae in 2022; portable and simple:

```cmd
:: Run as Administrator
DumpIt.exe
```

Output: Magnet describes the output as a full memory crash dump (WinDbg-compatible), not a raw image. Check the build's help for output options.

#### WinPMEM (Velocidex; Formerly Rekall)

```cmd
:: Capture to raw format
winpmem_mini_x64.exe output.raw
```

> The current `winpmem_mini` imager writes **RAW only**. The older AFF4-based WinPmem imager has not been updated to the current driver (per the [WinPmem README](https://github.com/Velocidex/WinPmem)); do not expect `-o output.aff4` to work with `winpmem_mini`.

#### FTK Imager

1. Download from Exterro (formerly AccessData; free)
2. File → Capture Memory
3. Select destination path
4. Include pagefile (optional)

#### Magnet RAM Capture

Free GUI tool from Magnet Forensics:

1. Run as Administrator
2. Select output location
3. Click "Capture Memory"

### Linux Memory Acquisition

#### LiME (Linux Memory Extractor)

```bash
# Install dependencies
sudo apt install -y build-essential linux-headers-$(uname -r)

# Clone and build LiME
git clone https://github.com/504ensicsLabs/LiME.git
cd LiME/src
make

# Capture memory (as root) to external evidence media (example mount point), not the
# target's own disk; LiME also supports "path=tcp:<port>" for network acquisition
sudo insmod lime-$(uname -r).ko "path=/media/ir-usb/memory.lime format=lime"
```

#### AVML (Microsoft)

```bash
# Download AVML
wget https://github.com/microsoft/avml/releases/latest/download/avml
chmod +x avml

# Capture memory (AVML writes LiME-format output). Current releases (checked v0.20.0
# and v0.21.0) use the `acquire` subcommand; older releases such as v0.14.0 took the
# output path directly (`avml memory.lime`).
# Pin a release and verify its hash as shown in ../LiveData/live_data_collection.md.
sudo ./avml acquire memory.lime
```

### Virtual Machine Memory

| Hypervisor | Method |
|------------|--------|
| VMware | Suspend VM → `.vmem` file in VM directory |
| VirtualBox | `VBoxManage debugvm <VM> dumpvmcore --filename=dump.elf` (VM must be running) |
| Hyper-V | Saved state/checkpoint: a `.vmrs` file (newer VM configuration versions, Windows Server 2016/Windows 10 era) or a `.bin`/`.vsv` pair (older); a VM has one or the other ([Microsoft `LocateSavedStateFiles`](https://learn.microsoft.com/en-us/virtualization/api/vm-dump-provider/reference/locatesavedstatefiles)). Convert to a raw or crash-dump image before analysis, and check that your conversion tool supports the file type you have |
| KVM/QEMU | `virsh dump <domain> memory.dump --memory-only` |

### Memory Dump Formats

| Format | Extension | Tools | Notes |
|--------|-----------|-------|-------|
| Raw | `.raw`, `.mem`, `.bin` | Most tools | Uncompressed, largest |
| LiME | `.lime` | LiME | Linux format with metadata |
| AFF4 | `.aff4` | Older AFF4-based WinPmem/pmem imagers | Compressed, with metadata |
| Crash Dump | `.dmp` | Windows | Kernel/complete dumps |
| VMware | `.vmem` | VMware | Suspended VM state |
| ELF Core | `.elf`, `.core` | VirtualBox, QEMU | Standard format |
| Hibernation | `hiberfil.sys` | Windows | Compressed RAM snapshot |

## 🛠️ Part 3: Basic Usage

### Command Syntax

```bash
# Example using the source checkout and a verified working copy
# With output file
python3 vol.py -f memory.dmp windows.pslist > processes.txt

# JSON output for scripting
python3 vol.py -f memory.dmp -r json windows.pslist > processes.json

# Specify symbol path
python3 vol.py -s /path/to/symbols -f memory.dmp windows.pslist
```

### Common Global Options

| Option | Description |
|--------|-------------|
| `-f <file>` | Path to memory dump file |
| `-r <format>` | Renderer: quick (default), pretty, json, jsonl, csv, mermaid, none |
| `-o <dir>` | Output directory for dumped files |
| `-s <path>` | Additional symbol path |
| `-v` | Verbose output |
| `--parallelism [processes\|threads\|off]` | Parallelism mode (`-p` is plugin directories, not threads) |
| `--help` | Show help for plugin |

### Getting Plugin Help

```bash
# General help
python3 vol.py --help

# Plugin-specific help
python3 vol.py windows.pslist --help
```

## 🕵️ Part 4: Process Analysis

Process analysis is typically the starting point for any memory investigation.

### windows.pslist

Lists processes from the EPROCESS doubly-linked list (what the OS sees):

```bash
python3 vol.py -f memory.dmp windows.pslist
```

**Output columns:**
| Column | Description |
|--------|-------------|
| PID | Process ID |
| PPID | Parent Process ID |
| ImageFileName | Process name |
| Offset | Memory offset of EPROCESS |
| Threads | Number of threads |
| Handles | Number of handles |
| SessionId | User session (0 = system) |
| Wow64 | 32-bit process on 64-bit OS |
| CreateTime | Process start time |
| ExitTime | Process end time (if exited) |

**What to look for:**
- Processes with `ExitTime` set (terminated but still in memory)
- Unusual parent/child relationships
- Processes with very few threads or handles
- Misspelled system process names (`scvhost.exe` vs `svchost.exe`)

### windows.pstree

Displays processes in a tree structure showing parent/child relationships:

```bash
python3 vol.py -f memory.dmp windows.pstree
```

**Suspicious patterns:**
- `WINWORD.EXE` → `cmd.exe` or `powershell.exe` (macro execution)
- `explorer.exe` → suspicious child processes
- System processes with wrong parents
- `services.exe` should be a child of `wininit.exe`
- `svchost.exe` should be a child of `services.exe`

**Normal Windows process tree:**
```text
System (4)
└── smss.exe (session master)
csrss.exe (Session 0)      ← parent: exited smss.exe child instance (no live parent)
wininit.exe                ← parent: exited smss.exe child instance
├── services.exe
│   └── svchost.exe (multiple)
└── lsass.exe
csrss.exe (Session 1+)     ← parent: exited smss.exe child instance
winlogon.exe               ← parent: exited smss.exe child instance
explorer.exe               ← parent: exited userinit.exe (usually no live parent)
```

`csrss.exe`, `wininit.exe` and `winlogon.exe` are started by per-session `smss.exe` instances that exit, so `pstree` normally shows them at the top level with a PPID that no longer exists.

### windows.psscan

Scans for EPROCESS structures using pool tag scanning. Finds hidden/unlinked processes:

```bash
python3 vol.py -f memory.dmp windows.psscan
```

**Why this matters:**
- Rootkits unlink processes from the active process list
- `psscan` finds these by scanning raw memory for process structures
- Compare output with `pslist`-differences indicate hidden processes

**Find hidden processes:**
```bash
# Compare pslist vs psscan
python3 vol.py -f memory.dmp windows.pslist > pslist.txt
python3 vol.py -f memory.dmp windows.psscan > psscan.txt
# The two lists differ in order and offsets, so compare process IDs (first column), not whole lines
awk '$1 ~ /^[0-9]+$/ {print $1}' pslist.txt | sort -u > pslist.pids
awk '$1 ~ /^[0-9]+$/ {print $1}' psscan.txt | sort -u > psscan.pids
comm -13 pslist.pids psscan.pids   # PIDs only psscan found: hidden, or simply already exited (check ExitTime)
```

### windows.cmdline

Shows command-line arguments for each process:

```bash
python3 vol.py -f memory.dmp windows.cmdline
```

**Suspicious indicators:**
- Encoded PowerShell (`-enc`, `-e`, `-encodedcommand`)
- Commands with Base64 strings
- Processes running from `\Temp\`, `\AppData\`, `\Downloads\`
- Unusual arguments for system processes

### windows.envars

Displays environment variables for processes:

```bash
# All processes
python3 vol.py -f memory.dmp windows.envars

# Specific process
python3 vol.py -f memory.dmp windows.envars --pid 1234
```

**Look for:**
- Unusual `PATH` modifications
- Suspicious environment variables set by malware
- User context (`USERNAME`, `USERPROFILE`)

## 🌐 Part 5: Network Analysis

Network artifacts reveal active connections, listening ports, and potential C2 communication.

### windows.netscan

Scans for network connection structures (TCP/UDP endpoints):

```bash
python3 vol.py -f memory.dmp windows.netscan
```

**Output columns:**
| Column | Description |
|--------|-------------|
| Offset | Memory offset |
| Proto | Protocol (TCPv4, TCPv6, UDPv4, UDPv6) |
| LocalAddr | Local IP and port |
| ForeignAddr | Remote IP and port |
| State | Connection state |
| PID | Associated process ID |
| Owner | Process name |
| Created | Connection creation time |

**Connection states:**
| State | Meaning |
|-------|---------|
| LISTENING | Waiting for incoming connections |
| ESTABLISHED | Active connection |
| CLOSE_WAIT | Remote side closed |
| TIME_WAIT | Connection closing |
| SYN_SENT | Initiating connection |

**Suspicious patterns:**
- Connections from non-browser processes to port 80/443
- Connections to known-bad IPs
- Unusual listening ports
- System processes with external connections

### windows.netstat

Similar to the `netstat` command output:

```bash
python3 vol.py -f memory.dmp windows.netstat
```

### Correlating Network With Processes

```bash
# Find process with suspicious connection
python3 vol.py -f memory.dmp windows.netscan | grep "203.0.113.10"

# Replace the example PID with the one identified in this memory image.
selected_pid=1234
python3 vol.py -f memory.dmp windows.pslist --pid "$selected_pid"
python3 vol.py -f memory.dmp windows.cmdline --pid "$selected_pid"
```

## 💉 Part 6: Malware & Injection Detection

These plugins help identify malicious code injection and suspicious memory regions.

### windows.malware.malfind

> [!NOTE]
> Current Volatility 3 releases (verified in 2.28.2 source) place `malfind`, `ldrmodules` and `hollowprocesses` under `windows.malware.*` and `hashdump`, `lsadump` and `cachedump` under `windows.registry.*`. The older `windows.malfind`, `windows.ldrmodules`, `windows.hollowprocesses`, `windows.hashdump`, `windows.lsadump` and `windows.cachedump` names are deprecated aliases marked for removal; older releases accept only the old names. Among published releases, `windows.registry.*` first appears in 2.26.0 and `windows.malware.*` in 2.26.2 (2.11.0 has neither). The aliases' recorded removal dates (2026-06-07 for the malware plugins, 2026-09-25 for the registry plugins) have passed, but 2.28.2 still ships them; check the [release notes](https://github.com/volatilityfoundation/volatility3/releases) and `vol --help` for your version.

Scans process memory for signs of code injection:

```bash
python3 vol.py -f memory.dmp windows.malware.malfind
```

**Detection criteria:**
- Memory regions with `PAGE_EXECUTE_READWRITE` protection
- Executable code in regions not backed by files
- Notable leading bytes (e.g., an `MZ` PE header or common shellcode prologues)

**Output includes:**
- Process name and PID
- Memory region address and protection
- Hexdump of suspicious region
- Disassembly of code

**Dump injected regions:**
```bash
python3 vol.py -f memory.dmp -o /output/dir windows.malware.malfind --dump
```

**Common false positives:**
- .NET JIT compiled code
- Some security products
- Legitimate packers

### windows.vadinfo

Lists Virtual Address Descriptor (VAD) information for memory regions:

```bash
python3 vol.py -f memory.dmp windows.vadinfo --pid 1234
```

**Memory protection flags:**
| Flag | Description | Suspicious? |
|------|-------------|-------------|
| PAGE_EXECUTE_READWRITE | RWX | Yes - common for injection |
| PAGE_EXECUTE_WRITECOPY | Execute + Copy-on-write | Potentially |
| PAGE_EXECUTE_READ | Normal executable | Usually OK |
| PAGE_READWRITE | Data section | Normal |

### windows.malware.ldrmodules

Compares loaded modules across three different lists:

```bash
python3 vol.py -f memory.dmp windows.malware.ldrmodules --pid 1234
```

**The three lists:**
- InLoadOrderList
- InInitOrderList
- InMemOrderList

**Interpretation:**
- Legitimate DLLs appear in all three lists
- `False` entries may indicate:
  - Unlinked/hidden modules
  - Manually loaded DLLs
  - Injection artifacts

### windows.malware.hollowprocesses

Detects process hollowing (a technique where legitimate process memory is replaced):

```bash
python3 vol.py -f memory.dmp windows.malware.hollowprocesses
```

### windows.callbacks

Lists kernel callbacks that malware might use for persistence:

```bash
python3 vol.py -f memory.dmp windows.callbacks
```

## 📚 Part 7: DLL Analysis

### windows.dlllist

Lists DLLs loaded by a process:

```bash
# All processes
python3 vol.py -f memory.dmp windows.dlllist

# Specific process
python3 vol.py -f memory.dmp windows.dlllist --pid 1234
```

**Suspicious indicators:**
- DLLs loaded from unusual paths (`\Temp\`, `\Users\`)
- Misspelled DLL names
- DLLs with no file path (memory-only)

### windows.modules

Lists kernel modules (drivers):

```bash
python3 vol.py -f memory.dmp windows.modules
```

**Look for:**
- Unsigned drivers
- Drivers loaded from unusual locations
- Known malicious driver names

### windows.modscan

Pool scanner for kernel modules (finds hidden drivers):

```bash
python3 vol.py -f memory.dmp windows.modscan
```

### Dumping DLLs

```bash
# Dump all DLLs for a process
python3 vol.py -f memory.dmp -o /output/dir windows.dlllist --pid 1234 --dump
```

## 🔑 Part 8: Credential Extraction

### windows.registry.hashdump

Extracts password hashes from the SAM database:

```bash
python3 vol.py -f memory.dmp windows.registry.hashdump
```

**Output format:**
```text
Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
```

**Hash positions:**
- LM hash (first 32 chars, often empty)
- NTLM hash (second 32 chars)

### windows.registry.lsadump

Extracts LSA secrets:

```bash
python3 vol.py -f memory.dmp windows.registry.lsadump
```

**Contains:** LSA secrets such as service account passwords, auto-logon `DefaultPassword`, the machine account secret (`$MACHINE.ACC`), DPAPI system keys and `NL$KM` (the key that protects cached logons). Cached domain credentials themselves come from `windows.registry.cachedump`.

### windows.registry.cachedump

Extracts cached domain credentials:

```bash
python3 vol.py -f memory.dmp windows.registry.cachedump
```

### Mimikatz Integration

For more comprehensive credential extraction, dump LSASS and analyze with Mimikatz:

```bash
# Find LSASS PID
python3 vol.py -f memory.dmp windows.pslist | grep lsass

# Dump LSASS memory
python3 vol.py -f memory.dmp -o /output/dir windows.memmap --pid <LSASS_PID> --dump
```

> `windows.memmap --dump` writes the process's mapped pages as a raw `pid.<PID>.dmp` file, **not** a Windows minidump; Mimikatz `sekurlsa::minidump` expects a minidump, so use a parser that reads Volatility layers or the raw image instead of feeding this file to Mimikatz directly.

## 📁 Part 9: File System Artifacts

### windows.filescan

Scans for FILE_OBJECT structures:

```bash
python3 vol.py -f memory.dmp windows.filescan
```

**Filter for specific files:**
```bash
python3 vol.py -f memory.dmp windows.filescan | grep -i "malware"
python3 vol.py -f memory.dmp windows.filescan | grep -i "\.exe"
```

### windows.dumpfiles

Dumps files from memory:

```bash
# Dump by physical offset
python3 vol.py -f memory.dmp -o /output/dir windows.dumpfiles --physaddr 0x12345678

# Dump by virtual address
python3 vol.py -f memory.dmp -o /output/dir windows.dumpfiles --virtaddr 0x12345678
```

### windows.handles

Lists handles opened by processes:

```bash
# All handles for a process
python3 vol.py -f memory.dmp windows.handles --pid 1234

# Filter by handle type
python3 vol.py -f memory.dmp windows.handles --pid 1234 | grep "File"
```

**Handle types of interest:**
- File handles (accessed files)
- Key handles (registry access)
- Process/Thread handles (injection indicators)
- Mutant handles (malware mutexes)

## 📝 Part 10: Registry Analysis

### windows.registry.hivelist

Lists registry hives loaded in memory:

```bash
python3 vol.py -f memory.dmp windows.registry.hivelist
```

### windows.registry.printkey

Prints registry keys and values:

```bash
# Print specific key
python3 vol.py -f memory.dmp windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"

# With specific hive offset
python3 vol.py -f memory.dmp windows.registry.printkey --offset 0x12345678 --key "Software"
```

**Important keys for investigation:**
| Key | Purpose |
|-----|---------|
| `...\CurrentVersion\Run` | Startup programs |
| `...\CurrentVersion\RunOnce` | One-time startup |
| `...\Services` | Service configurations |
| `...\Explorer\RecentDocs` | Recent documents |
| `...\TypedPaths` | Explorer address bar history |

### windows.registry.userassist

Extracts UserAssist data (program execution history):

```bash
python3 vol.py -f memory.dmp windows.registry.userassist
```

## ⏰ Part 11: Timeline Analysis

### Timeliner

Creates a timeline of system events:

```bash
python3 vol.py -f memory.dmp timeliner.Timeliner
```

**Output includes** (only from plugins that support timeliner; in 2.28.2 these include `pslist`/`psscan`, `thrdscan`, `dlllist`, `netscan`/`netstat`, `mftscan`, `sessions`, `symlinkscan`, `shimcachemem`, `unloadedmodules` and the registry `userassist`/`amcache`/`scheduled_tasks` plugins; use `timeliner.Timeliner --plugin-filter` to narrow):
- Process and thread creation/exit times
- Network connection creation times
- MFT file timestamps (from `mftscan`)
- Registry-derived times (UserAssist, Amcache, scheduled tasks), not every registry key modification

### Creating Investigation Timeline

```bash
# Generate timeline in CSV format
python3 vol.py -f memory.dmp -r csv timeliner.Timeliner > timeline.csv
# In the CSV the first column is TreeDepth and Created Date is column 4;
# sort with a CSV-aware tool, not `sort -k1`

# Or write a bodyfile (volatility.body) into the -o directory and sort it with mactime
python3 vol.py -f memory.dmp -o ./timeline timeliner.Timeliner --create-bodyfile
mactime -b ./timeline/volatility.body -d > timeline_sorted.csv
```

## 🔬 Part 12: Memory Dumps & Extraction

### windows.memmap

Dumps the full memory space of a process:

```bash
python3 vol.py -f memory.dmp -o /output/dir windows.memmap --pid 1234 --dump
```

### windows.pslist --dump

Dumps the executable image of a process:

```bash
python3 vol.py -f memory.dmp -o /output/dir windows.pslist --pid 1234 --dump
```

### Extracting Specific Memory Regions

```bash
# Get VAD information first
python3 vol.py -f memory.dmp windows.vadinfo --pid 1234

# Dump a specific VAD region by its start address
python3 vol.py -f memory.dmp -o /output/dir windows.vadinfo --pid 1234 --address 0x7ff600000000 --dump

# Quick inline YARA string search (vadyarascan does not dump regions)
python3 vol.py -f memory.dmp windows.vadyarascan --pid 1234 --yara-string "malware"
```

## 🔍 Part 13: YARA Integration

### windows.vadyarascan

Scans process memory with YARA rules:

```bash
# Scan with YARA rule file
python3 vol.py -f memory.dmp windows.vadyarascan --yara-file /path/to/rules.yar

# Scan specific process
python3 vol.py -f memory.dmp windows.vadyarascan --pid 1234 --yara-file /path/to/rules.yar
```

### yarascan.YaraScan

Scans all memory (kernel + user space):

```bash
python3 vol.py -f memory.dmp yarascan.YaraScan --yara-file /path/to/rules.yar
```

### Sample YARA Rules

Create `malware_indicators.yar`:

```yara
rule Suspicious_PowerShell {
    meta:
        description = "Detects encoded PowerShell commands"
    strings:
        $enc1 = "-enc" ascii nocase
        $enc2 = "-encodedcommand" ascii nocase
        $enc3 = "FromBase64String" ascii nocase
        $iex = "IEX" ascii nocase
    condition:
        any of them
}

rule Mimikatz_Strings {
    meta:
        description = "Detects Mimikatz in memory"
    strings:
        $s1 = "mimikatz" ascii nocase
        $s2 = "gentilkiwi" ascii
        $s3 = "sekurlsa::" ascii
        $s4 = "kerberos::" ascii
    condition:
        2 of them
}

rule Cobalt_Strike_Beacon {
    meta:
        description = "Detects Cobalt Strike beacon"
    strings:
        $s1 = "%s (admin)" ascii
        $s2 = "beacon.dll" ascii
        $s3 = "ReflectiveLoader" ascii
        $pipe = "\\\\.\\pipe\\msagent_" ascii
    condition:
        2 of them
}
```

## 📊 Part 14: Investigation Workflows

### Workflow 1: Suspicious Process Investigation

```bash
#!/bin/bash
DUMP="memory.dmp"
OUTPUT="investigation_$(date +%Y%m%d)"
mkdir -p $OUTPUT

echo "[*] Step 1: Process listing"
python3 vol.py -f $DUMP windows.pstree > $OUTPUT/pstree.txt

echo "[*] Step 2: Finding hidden processes"
python3 vol.py -f $DUMP windows.pslist > $OUTPUT/pslist.txt
python3 vol.py -f $DUMP windows.psscan > $OUTPUT/psscan.txt

echo "[*] Step 3: Command lines"
python3 vol.py -f $DUMP windows.cmdline > $OUTPUT/cmdline.txt

echo "[*] Step 4: Network connections"
python3 vol.py -f $DUMP windows.netscan > $OUTPUT/netscan.txt

echo "[*] Step 5: Injection detection"
python3 vol.py -f $DUMP windows.malware.malfind > $OUTPUT/malfind.txt

echo "[*] Analysis complete. Review files in $OUTPUT/"
```

### Workflow 2: Malware Hunt

```bash
# 1. Identify suspicious processes
python3 vol.py -f memory.dmp windows.pstree | grep -E "(cmd|powershell|wscript|cscript|mshta|rundll32)"

# 2. Check for code injection
python3 vol.py -f memory.dmp windows.malware.malfind

# 3. Scan with YARA
python3 vol.py -f memory.dmp windows.vadyarascan --yara-file malware_rules.yar

# 4. Check network for C2
python3 vol.py -f memory.dmp windows.netscan | grep ESTABLISHED

# 5. Dump suspicious process
python3 vol.py -f memory.dmp -o ./dump windows.memmap --pid <SUSPICIOUS_PID> --dump
```

### Workflow 3: Credential Theft Investigation

```bash
# 1. Check for LSASS access
python3 vol.py -f memory.dmp windows.handles | grep -i lsass

# 2. Look for credential tools
python3 vol.py -f memory.dmp windows.cmdline | grep -iE "(mimikatz|procdump|sekurlsa)"

# 3. Extract cached credentials
python3 vol.py -f memory.dmp windows.registry.hashdump
python3 vol.py -f memory.dmp windows.registry.cachedump
python3 vol.py -f memory.dmp windows.registry.lsadump

# 4. Dump LSASS for offline analysis
LSASS_PID=$(python3 vol.py -f memory.dmp windows.pslist | grep -i lsass | awk '{print $1}')  # PID is the first column
python3 vol.py -f memory.dmp -o ./dump windows.memmap --pid $LSASS_PID --dump
```

### Workflow 4: Lateral Movement Detection

```bash
# 1. Check for remote connections (RDP, SMB, WinRM)
python3 vol.py -f memory.dmp windows.netscan | grep -E ":(3389|445|5985|5986)"

# 2. Look for PsExec or similar tools
python3 vol.py -f memory.dmp windows.pslist | grep -iE "(psexec|paexec|remcom|winexe)"

# 3. Check scheduled tasks
python3 vol.py -f memory.dmp windows.filescan | grep -i "tasks"

# 4. Review services
python3 vol.py -f memory.dmp windows.svcscan | grep -v "Microsoft"
```

## 🔧 Part 15: Advanced Techniques

### Comparing Multiple Dumps

When you have baseline and compromised dumps:

```bash
# Extract process lists
python3 vol.py -f baseline.dmp windows.pslist > baseline_ps.txt
python3 vol.py -f compromised.dmp windows.pslist > compromised_ps.txt

# Compare
diff baseline_ps.txt compromised_ps.txt
```

### Volatility Scripting

Create Python scripts using Volatility as a library:

```python
#!/usr/bin/env python3
import volatility3
from volatility3 import framework
from volatility3.framework import contexts, automagic
from volatility3.plugins.windows import pslist

# Initialize context
ctx = contexts.Context()

# Configure and run
# (Simplified example - full implementation requires more setup)
```

### Bulk Processing

Process multiple dumps:

```bash
#!/bin/bash
for dump in /cases/*.dmp; do
    echo "Processing: $dump"
    name=$(basename $dump .dmp)
    mkdir -p results/$name
    
    python3 vol.py -f $dump windows.pslist > results/$name/pslist.txt
    python3 vol.py -f $dump windows.netscan > results/$name/netscan.txt
    python3 vol.py -f $dump windows.malware.malfind > results/$name/malfind.txt
done
```

## ❗ Part 16: Troubleshooting

### "Unsatisfied requirement ... symbol_table_name" (Vol 3) / "Unable to Validate Profile" (Vol 2)

**Problem:** Volatility cannot match symbols (Vol 3) or a profile (Vol 2) to the image.

**Solutions:**
```bash
# Check if dump is valid
file memory.dmp

# Try windows.info to identify the OS
python3 vol.py -f memory.dmp windows.info

# Specify symbol path
python3 vol.py -s /path/to/symbols -f memory.dmp windows.pslist

# Download symbols
python3 vol.py -f memory.dmp windows.pslist
# (Symbols download automatically on first run)
```

### "No Suitable Address Space"

**Problem:** Volatility cannot read the memory format.

**Solutions:**
```bash
# Identify dump format
file memory.dmp

# For hibernation files: Volatility 3 (checked 2.28.2) has no hiberfil.sys layer;
# convert hiberfil.sys to raw with a validated conversion tool first, then analyze the raw copy

# For crash dumps
python3 vol.py -f MEMORY.DMP windows.pslist

# Convert formats if needed (writes the highest non-mapped layer as <layer>.raw into -o)
vol -f input.vmem -o ./converted layerwriter.LayerWriter
vol -f input.vmem layerwriter.LayerWriter --list   # show layer names for --layers
```

### Slow Performance

**Optimizations:**
```bash
# Use parallel processing
python3 vol.py --parallelism processes -f memory.dmp windows.psscan

# Use SSD for output
python3 vol.py -f memory.dmp -o /fast/ssd/output windows.malware.malfind --dump

# Filter before dumping
python3 vol.py -f memory.dmp windows.pslist --pid 1234
```

### Plugin Not Found

```bash
# List available plugins
python3 vol.py --help

# Inspect help for a built-in plugin without running it.
python3 vol.py windows.pslist --help
```

## 📚 Part 17: Additional Resources

### Documentation

- [Volatility 3 Documentation](https://volatility3.readthedocs.io/)
- [Volatility GitHub](https://github.com/volatilityfoundation/volatility3)
- [Volatility Foundation](https://volatilityfoundation.org/)

### YARA Rules

- [Awesome YARA](https://github.com/InQuest/awesome-yara)
- [YARA Rules Repository](https://github.com/Yara-Rules/rules)
- [Florian Roth's Signature Base](https://github.com/Neo23x0/signature-base)

### Memory Samples For Practice

- [Volatility Memory Samples](https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples)
- [NIST CFReDS](https://cfreds.nist.gov/)
- [Digital Corpora](https://digitalcorpora.org/)

### Training

- [SANS FOR508](https://www.sans.org/cyber-security-courses/advanced-incident-response-threat-hunting-training/)
- [13Cubed YouTube](https://www.youtube.com/c/13Cubed)
- [MemLabs CTF](https://github.com/stuxnet999/MemLabs)

<a id="️-quick-reference"></a>
## ⚡ Quick Reference

### Plugin Categories

| Category | Plugins |
|----------|---------|
| Process | `pslist`, `pstree`, `psscan`, `cmdline`, `envars` |
| Network | `netscan`, `netstat` |
| Malware | `malware.malfind`, `malware.ldrmodules`, `malware.hollowprocesses` |
| DLLs | `dlllist`, `modules`, `modscan` |
| Credentials | `registry.hashdump`, `registry.lsadump`, `registry.cachedump` |
| Files | `filescan`, `dumpfiles`, `handles` |
| Registry | `hivelist`, `printkey`, `userassist` |
| Memory | `memmap`, `vadinfo`, `vadyarascan` |

### Common Command Patterns

```bash
# Basic analysis
python3 vol.py -f memory.dmp windows.pslist
python3 vol.py -f memory.dmp windows.pstree
python3 vol.py -f memory.dmp windows.netscan

# Targeted analysis
python3 vol.py -f memory.dmp windows.cmdline --pid 1234
python3 vol.py -f memory.dmp windows.dlllist --pid 1234
python3 vol.py -f memory.dmp windows.handles --pid 1234

# Dumping
python3 vol.py -f memory.dmp -o /output windows.malware.malfind --dump
python3 vol.py -f memory.dmp -o /output windows.memmap --pid 1234 --dump

# Scanning
python3 vol.py -f memory.dmp windows.vadyarascan --yara-file rules.yar
```

### Suspicious Process Checklist

- [ ] `svchost.exe` not spawned by `services.exe`?
- [ ] `lsass.exe` has multiple instances?
- [ ] Misspelled system processes?
- [ ] Processes running from `\Temp\` or `\Users\`?
- [ ] Unsigned processes with network connections?
- [ ] `cmd.exe`/`powershell.exe` spawned by Office apps?
- [ ] Processes with `ExitTime` set but still active?
- [ ] Memory regions with `PAGE_EXECUTE_READWRITE`?

---

*Part of the Incident Response & Log Aggregation Branch*

## ⚙️ Function

Covers: Volatility 3 plugin taxonomy (windows.pslist, windows.cmdline, windows.netscan, windows.malware.malfind, windows.dlllist), process analysis, network connection extraction, injected code detection, registry hive extraction, and artifact recovery from memory.

## 🏆 Goal

Enable IR analysts to extract actionable intelligence from memory dumps: running processes, network connections at time of capture, injected shellcode, credential material, and attacker tooling loaded in memory.

<a id="related-files"></a>
## 📎 See Also

- [../../README.md](../../README.md) - IncidentResponse section index
- [../LiveData/live_data_collection.md](../LiveData/live_data_collection.md) - How the memory dump was captured
- [../Disks/autopsy_kape.md](../Disks/autopsy_kape.md) - Disk forensics for persistence artifacts after memory analysis
- [../../SIEM/splunk.md](../../SIEM/splunk.md) - SIEM correlation of memory-derived IOCs

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
