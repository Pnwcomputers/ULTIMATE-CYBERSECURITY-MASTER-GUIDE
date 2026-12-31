# 💽 Disk Forensics Guide (Autopsy & KAPE)

## 🎯 Purpose

Disk forensics guide covering evidence acquisition practices, Autopsy (image and logical-source analysis), and KAPE (Kroll Artifact Parser and Extractor - targeted artifact collection and processing). KAPE collection is not a bit-for-bit disk image.

Start with [Drive Assessment & Forensic Write Blocking](./drive-assessment-write-blocking.md) to choose an acquisition path and validate the blocker before examining a working copy.

## ⚙️ Function

Covers: write-protected or otherwise authorized disk-image acquisition, Autopsy case setup and analysis, KAPE targets/modules for artifact collection and processing, timeline analysis, file carving, hash verification, and reporting. Exact coverage depends on the evidence source, selected collection targets, and configured ingest modules.

## 🏆 Goal

Enable IR practitioners to acquire disk evidence correctly and efficiently analyze it with Autopsy or KAPE to identify attacker activity, persistence mechanisms, and data access during an incident.

## 📋 When To Use

- Disk forensics during incident response (compromised workstation or server)
- Rapid triage with KAPE before full Autopsy analysis
- Evidence preservation and chain of custody documentation
- Post-incident artifact collection for legal hold

**Disk forensics** involves the acquisition, analysis, and reporting of data stored on persistent storage media. This guide covers two essential tools: **Autopsy** (a full-featured forensic platform) and **KAPE** (Kroll Artifact Parser and Extractor - a rapid triage collection tool).

Together, these tools support targeted artifact triage and deeper image or logical-source analysis. They serve different roles: KAPE selects and processes artifacts; Autopsy analyzes supported evidence sources. Neither tool choice guarantees complete collection or recovery.

## 📑 Table Of Contents

- [Autopsy vs KAPE: When To Use Each](#-autopsy-vs-kape-when-to-use-each)
- [Part A: KAPE (Kroll Artifact Parser & Extractor)](#-part-a-kape-kroll-artifact-parser--extractor)
- [Part B: Autopsy](#️-part-b-autopsy)
- [See Also](#-see-also)

## 🎯 Autopsy vs KAPE: When To Use Each

| Scenario | Tool | Reason |
|----------|------|--------|
| Disk-image or logical-source examination | Autopsy | Broad examination; coverage depends on source type and configured ingest modules |
| Rapid triage collection | KAPE | Fast artifact extraction |
| Timeline analysis | Autopsy | Built-in timeline features |
| Live artifact triage | KAPE | Selective collection; method and destinations affect target writes and evidence coverage |
| Malware investigation | Both | KAPE collects, Autopsy analyzes |
| Deleted-file analysis | Autopsy | Results depend on source image, unallocated data, file system, and selected ingest options |
| Registry analysis | Both | Autopsy has viewer, KAPE extracts |
| Browser forensics | Both | Both parse browser artifacts |

### Typical Workflow

![Two evidence paths: image acquisition followed by Autopsy image analysis, and selective KAPE artifact collection followed by parsing or Autopsy logical-file analysis](../../../assets/diagrams/dfir-autopsy-kape-workflows.svg)

*Conceptual workflows. KAPE collects selected artifacts; it does not create a complete disk image. Live collection can change the source depending on how tools, temporary files, and destinations are configured.*

Autopsy supports multiple source types, while its selected ingest modules determine which content is analyzed. Logical-file sources do not include unallocated space. See the [Autopsy data-source documentation](https://www.sleuthkit.org/autopsy/docs/user-docs/4.8.0/ds_page.html) and [ingest-module documentation](https://www.sleuthkit.org/autopsy/docs/user-docs/4.8.0/ingest_page.html).

<a id="part-a-kape-kroll-artifact-parser-and-extractor"></a>
## 🧾 Part A: KAPE (Kroll Artifact Parser & Extractor)

### 📋 KAPE Overview

KAPE is a triage tool designed to:
- **Collect** forensic artifacts from live systems or mounted images
- **Process** collected data using various parsers
- **Output** results in analysis-ready formats

#### Key Concepts

| Term | Description |
|------|-------------|
| **Target** | Defines what files/artifacts to collect |
| **Module** | Defines how to process collected artifacts |
| **TKAPE** | Target collection only |
| **MKAPE** | Module processing only |
| **Compound Target** | Multiple targets combined |

---

### 📥 KAPE Installation

#### Step 1: Confirm Permission, Then Download KAPE

> [!IMPORTANT]
> **Check Kroll's current license before using KAPE.** As checked November 25, 2026, Kroll says free use is available to government agencies, for education/research, and for internal company use; it is **not available for commercial use on a third-party network or as part of a paid engagement**. If the planned use is outside those stated categories, do not proceed unless Kroll's current terms or a separate written license authorize it. This repository is not a substitute for reviewing the [current KAPE End User License Agreement](https://www.kroll.com/en/kape-license-agreement).

- [Kroll KAPE usage and download page](https://www.kroll.com/en/services/cyber/reactive-services/kroll-artifact-parser-and-extractor-kape)

<a id="step-2-extract-and-organize"></a>
#### Step 2: Extract & Organize

```powershell
# Extract to a dedicated folder
Expand-Archive -Path "kape.zip" -DestinationPath "C:\Tools\KAPE"

# Directory structure
# C:\Tools\KAPE\
# ├── kape.exe
# ├── Targets\
# ├── Modules\
# └── Documentation\
```

<a id="step-3-update-targets-and-modules"></a>
#### Step 3: Update Targets & Modules

KAPE uses community-maintained targets and modules. The built-in way to refresh them is `kape.exe --sync` (or **Sync with GitHub** in gkape), which updates Target and Module configurations from the KapeFiles repository ([KAPE docs: Getting started](https://github.com/EricZimmerman/KapeDocs/blob/master/Pages/2.-Getting-started.md)). Manual alternative:

```powershell
# Clone KapeFiles repository for latest targets/modules
git clone https://github.com/EricZimmerman/KapeFiles.git

# Copy to KAPE directory
Copy-Item -Path "KapeFiles\Targets\*" -Destination "C:\Tools\KAPE\Targets" -Recurse -Force
Copy-Item -Path "KapeFiles\Modules\*" -Destination "C:\Tools\KAPE\Modules" -Recurse -Force
```

#### Step 4: Download Module Binaries

Many modules require external tools (Eric Zimmerman tools, etc.). `--sync` updates configurations only; KAPE does **not** automatically download module binaries. Place them in `.\Modules\bin` yourself:

```powershell
cd C:\Tools\KAPE
# Show modules whose executables are missing
.\kape.exe --mlist . --mdetail

# Optionally refresh bundled EZ tools that support self-update via the !!ToolSync module
.\kape.exe --msource C:\ --mdest C:\temp\null --module !!ToolSync --debug
```

Download Eric Zimmerman tools:
- [EZ Tools Download](https://ericzimmerman.github.io/#!index.md)

---

### 🎯 KAPE Targets

#### Understanding Target Files

Targets are YAML files defining what to collect:

```yaml
Description: Windows Event Logs
Author: Eric Zimmerman
Version: 1.0
Id: 12345678-1234-1234-1234-123456789abc
RecreateDirectories: true
Targets:
    -
        Name: Event Logs
        Category: EventLogs
        Path: C:\Windows\System32\winevt\Logs\
        FileMask: '*.evtx'
        Recursive: false
```

#### Essential Targets For IR

| Target | What It Collects |
|--------|------------------|
| `!SANS_Triage` | Comprehensive IR collection |
| `KapeTriage` | General triage artifacts |
| `EventLogs` | Windows Event Logs |
| `RegistryHives` | Registry hives |
| `FileSystem` | $MFT, $J, $LogFile |
| `Antivirus` | AV logs (Defender, etc.) |
| `WebBrowsers` | All browser artifacts |
| `CloudStorage_All` | OneDrive, Dropbox, etc. (contents and metadata; `CloudStorage_Metadata` for metadata only) |
| `RemoteAdmin` | RDP, TeamViewer, etc. |
| `PowerShellConsole` | PSReadLine console history (PowerShell event logs come from `EventLogs`) |
| `Prefetch` | Prefetch files |
| `Amcache` | Amcache.hve |
| `SRUM` | System Resource Usage |
| `RecycleBin` | Deleted files info |

#### View Available Targets

```powershell
# List targets (argument: . = the Targets directory, or the name of a subfolder under Targets)
.\kape.exe --tlist .

# Search for specific targets
.\kape.exe --tlist . | Select-String "Registry"
```

---

### 🔧 KAPE Collection Examples

> [!CAUTION]
> **Account for collection side effects.** Some live or remote KAPE workflows can write tool, temporary, or output files to the target, depending on the launch method and destination settings. Before collection, inspect the actual `--tdest`/`--mdest` plan and remote-collection procedure, record expected writes, and preserve an appropriate image first when unallocated space or a stable disk state matters. See the [KAPE remote collection notes](https://github.com/EricZimmerman/KapeDocs/blob/master/External/Remote_Collections_KAPE/Remote%20Collections%20with%20KAPE.md).

#### Basic Syntax

```text
.\kape.exe --tsource <source> --tdest <destination> --target <target_name>
```

#### Example 1: Comprehensive Triage Collection

```powershell
# Collect SANS triage artifacts from C: drive
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Collection --target !SANS_Triage

# With volume shadow copy support
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Collection --target !SANS_Triage --vss
```

#### Example 2: Event Logs Only

```powershell
.\kape.exe --tsource C: --tdest E:\Cases\Case001\EventLogs --target EventLogs
```

#### Example 3: Registry Hives

```powershell
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Registry --target RegistryHives
```

#### Example 4: Browser Artifacts

```powershell
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Browsers --target WebBrowsers
```

#### Example 5: Multiple Targets

```powershell
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Collection --target EventLogs,RegistryHives,Prefetch,Amcache
```

#### Example 6: Collect From Mounted Image

```powershell
# Mount forensic image as E:
# Then collect
.\kape.exe --tsource E: --tdest F:\Cases\Case001\Collection --target !SANS_Triage
```

#### Example 7: Include Volume Shadow Copies

```powershell
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Collection --target !SANS_Triage --vss --vhdx Case001_VSS
```

---

### ⚙️ KAPE Modules

#### Understanding Modules

Modules process collected artifacts:

```yaml
Description: Parse Windows Event Logs with EvtxECmd
Category: EventLogs
Author: Eric Zimmerman
Version: 1.0
Id: 87654321-4321-4321-4321-cba987654321
BinaryUrl: https://ericzimmerman.github.io/#!index.md
ExportFormat: csv
Processors:
    -
        Executable: EvtxECmd\EvtxECmd.exe
        CommandLine: -d %sourceDirectory% --csv %destinationDirectory%
        ExportFormat: csv
```

#### Essential Modules For IR

| Module | What It Processes |
|--------|-------------------|
| `!EZParser` | Run all EZ tools on artifacts |
| `EvtxECmd` | Parse Event Logs to CSV |
| `RECmd` | Parse Registry hives |
| `PECmd` | Parse Prefetch files |
| `LECmd` | Parse LNK files |
| `JLECmd` | Parse Jump Lists |
| `SBECmd` | Parse ShellBags |
| `MFTECmd` | Parse $MFT |
| `AmcacheParser` | Parse Amcache |
| `AppCompatCacheParser` | Parse Shimcache |
| `SrumECmd` | Parse SRUM database |
| `SQLECmd` | Parse SQLite databases |

#### View Available Modules

```powershell
# List modules (argument: . = the Modules directory, or the name of a subfolder under Modules)
.\kape.exe --mlist .

# Search for specific modules
.\kape.exe --mlist . | Select-String "Registry"
```

---

### 🔄 KAPE Processing Examples

#### Basic Module Syntax

```text
.\kape.exe --msource <source> --mdest <destination> --module <module_name>
```

#### Example 1: Process All With EZParser

```powershell
.\kape.exe --msource E:\Cases\Case001\Collection --mdest E:\Cases\Case001\Parsed --module !EZParser
```

#### Example 2: Parse Event Logs

```powershell
.\kape.exe --msource E:\Cases\Case001\Collection --mdest E:\Cases\Case001\Parsed --module EvtxECmd
```

#### Example 3: Parse Registry

```powershell
.\kape.exe --msource E:\Cases\Case001\Collection --mdest E:\Cases\Case001\Parsed --module RECmd_AllRegExecutablesFoundOrRun
```

#### Example 4: Full Collection + Processing

```powershell
# Collect AND process in one command
.\kape.exe --tsource C: --tdest E:\Cases\Case001\Collection --target !SANS_Triage --mdest E:\Cases\Case001\Parsed --module !EZParser
```

---

### 📊 KAPE Output Structure

After running KAPE, output is organized:

```text
E:\Cases\Case001\
├── Collection\                    # Raw collected artifacts
│   ├── C\                         # Source drive letter
│   │   ├── Windows\
│   │   │   ├── System32\
│   │   │   │   ├── config\        # Registry hives
│   │   │   │   └── winevt\Logs\   # Event logs
│   │   │   └── Prefetch\
│   │   └── Users\
│   │       └── <username>\
│   ├── VSS1\                      # Files from Volume Shadow Copies (--vss),
│   └── VSS2\                      # one base folder per copy, beside C\
│
└── Parsed\                        # Processed output
    ├── EventLogs\                 # CSV event logs
    ├── Registry\                  # Registry output
    ├── FileSystem\                # $MFT, etc.
    └── ProgramExecution\          # Prefetch, Amcache
```

> Collected files sit under a base folder per source (`C`, `VSS1`, `VSS2`, ...) directly under `--tdest`, per the KapeDocs `%sourceDirectoryBase%` description. Module output folders are named after each Module's `Category`, so the `Parsed\` subfolders depend on the Modules you run.

---

### 🖥️ KAPE GUI (gkape)

KAPE includes a GUI for easier use:

```powershell
# Launch GUI
.\gkape.exe
```

#### GUI Features

1. **Target Selection:** Browse and select targets visually
2. **Module Selection:** Browse and select modules
3. **Options:** VSS, VHDX creation, flush settings
4. **Command Preview:** See the command before running

<a id="part-b-autopsy"></a>
## 🗂️ Part B: Autopsy

### 📋 Autopsy Overview

**Autopsy** is an open-source digital forensics platform that provides:
- Disk image analysis
- File system forensics
- Keyword searching
- Timeline analysis
- Hash filtering
- Reporting

---

### 📥 Autopsy Installation

#### Step 1: Download Autopsy

Download from [sleuthkit.org/autopsy](https://www.autopsy.com/download/)

#### Step 2: Install

Run the installer with default settings. Autopsy includes:
- The Sleuth Kit (forensic tools)
- Java Runtime (bundled)
- Various analysis modules

#### Step 3: Configure Memory (Optional)

For large cases, increase Java heap:

1. Open **Tools → Options → Application**
2. Set **Maximum JVM Memory** (GB)
3. Restart Autopsy; memory changes take effect only after a restart

> This setting writes `-J-Xmx<N>g` into the `default_options` line of the per-user copy of `autopsy.conf` (under the user directory's `etc\` folder), keeping the other stock options such as `--branding autopsy`. If you edit the file by hand, change only the `-J-Xmx` value; replacing the whole `default_options` line drops the stock launcher options.

---

### 🆕 Creating A New Case

#### Step 1: Start Autopsy

Launch Autopsy and select **Create New Case**

#### Step 2: Case Information

| Field | Example |
|-------|---------|
| Case Name | IR-2024-001 |
| Base Directory | E:\Cases\ |
| Case Type | Single-user |

#### Step 3: Optional Information

| Field | Example |
|-------|---------|
| Case Number | IR-2024-001 |
| Examiner | John Smith |
| Organization | PNWC |

---

### 📀 Adding Data Sources

#### Supported Data Sources

| Type | Description |
|------|-------------|
| Disk Image | E01, raw (dd), VHD, VMDK |
| Local Disk | Physical drive |
| Logical Files | Folder of files (like KAPE output) |
| Unallocated Space | Raw unallocated space image |
| XRY Text Export | Mobile device export |

#### Add Disk Image

1. **Select Data Source Type:** Disk Image or VM File
2. **Browse** to image file (E01, raw, etc.)
3. **Configure Time Zone** (important for timeline accuracy)
4. **Select Ingest Modules** (see below)

#### Add KAPE Collection (Logical Files)

1. **Select Data Source Type:** Logical Files
2. **Browse** to KAPE collection folder
3. This allows Autopsy to analyze KAPE-collected artifacts

---

### 🔌 Ingest Modules

Ingest modules automatically analyze data as it's added.

#### Essential Modules For IR

| Module | Purpose | Enable? |
|--------|---------|---------|
| **Recent Activity** | Browser, registry, recent docs | ✅ |
| **Hash Lookup** | Compare against known hash sets | ✅ |
| **File Type Identification** | Identify by signature, not extension | ✅ |
| **Extension Mismatch** | Find disguised files | ✅ |
| **Embedded File Extractor** | Extract from archives/docs | ✅ |
| **Keyword Search** | Index for searching | ✅ |
| **Email Parser** | Parse email files | ✅ |
| **Encryption Detection** | Find encrypted files | ✅ |
| **Interesting Files** | Flag suspicious files | ✅ |
| **PhotoRec Carver** | Recover deleted files | Optional |
| **Virtual Machine Extractor** | Extract VM disk images | Optional |
| **Data Source Integrity** | Verify image hash | ✅ |

#### Configure Hash Sets

1. **Tools → Options → Hash Sets**
2. Add NSRL (known good) hash set
3. Add known malware hash sets

**Hash Set Sources:**
- [NSRL](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download) (Known good)
- [VirusShare](https://virusshare.com/) (Known bad)
- [Malware Bazaar](https://bazaar.abuse.ch/export/) (Known bad)

#### Configure Keyword Lists

1. **Tools → Options → Keyword Lists**
2. Add custom lists for:
   - IP addresses
   - Domain names
   - Email addresses
   - Malware indicators
   - Sensitive data patterns

---

### 🗂️ Navigating Autopsy

#### Main Interface Areas

| Area | Purpose |
|------|---------|
| **Tree View (Left)** | Navigate data sources, results |
| **Result Viewer (Top Right)** | List of files/items |
| **Content Viewer (Bottom Right)** | View selected item |

#### Tree View Sections

Autopsy 4.19.0 and later (4.23.1, released May 7, 2026, was the latest release as of December 2026) group the tree as shown below, per the [Tree Viewer documentation](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/tree_viewer_page.html). Releases up to 4.18.0 used `Views` and `Results → Extracted Content` instead. Artifact node names come from The Sleuth Kit artifact types and only appear once ingest has produced them.

```text
├── Persons / Hosts / Data Sources
│   └── [Disk Image Name]
│
├── File Views
│   ├── File Types (by extension)
│   ├── Deleted Files
│   └── File Size
│
├── Data Artifacts
│   ├── Web History
│   ├── Web Bookmarks
│   ├── Web Cookies
│   ├── Web Downloads
│   ├── Recent Documents
│   ├── Installed Programs
│   ├── Operating System Information
│   └── E-Mail Messages
│
├── Analysis Results
│   ├── Keyword Hits
│   ├── Hashset Hits
│   ├── Interesting Files
│   └── Interesting Items
│
├── OS Accounts
│
├── Tags
│   ├── Follow Up
│   ├── Notable Item
│   └── [Custom Tags]
│
└── Reports
```

---

### 🔍 Analysis Techniques

#### File System Analysis

**View All Files:**
1. Expand **Data Sources → [Image]** to browse by path, or **File Views** to browse by file type or size
2. Select a folder or category to list its files

**Find Deleted Files:**
1. Navigate to **File Views → Deleted Files** (named **Views → Deleted Files** in 4.18.0 and earlier)

**File Metadata:**
1. Select a file
2. View **File Metadata** tab in Content Viewer
3. Check: Created, Modified, Accessed, Changed times

#### Keyword Searching

**Create Search:**
1. Click **Keyword Search** (magnifying glass icon)
2. Enter search term or regex
3. Select **Exact Match**, **Substring**, or **Regex**
4. Click **Search**

**Useful Keywords for IR:**
- `password`, `credential`, `secret`
- `base64`, `powershell -enc`
- `mimikatz`, `procdump`, `psexec`
- IP addresses: `\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`
- Email: `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`

#### Timeline Analysis

**Generate Timeline:**
1. **Tools → Timeline**
2. Select time range
3. Choose event types to include

**Timeline Features:**
- Filter by file type, path, event type
- Zoom to specific time periods
- Export events for external analysis

**What to Look For:**
- Cluster of activity around suspected compromise time
- File creations in unusual locations
- Execution artifacts (prefetch) timing
- Gaps in activity (potential log clearing)

#### Web Artifact Analysis

**Browser History:**
1. **Data Artifacts → Web History**
2. Review URLs, visit times, visit counts

**Downloads:**
1. **Data Artifacts → Web Downloads**
2. Look for suspicious downloads

**Cookies:**
1. **Data Artifacts → Web Cookies**
2. Identify sites visited, session information

#### Registry Analysis

**View Registry:**
1. **Data Artifacts → Operating System Information**
2. Or navigate to registry files in file system
3. Use **Application → Registry Viewer** in Content Viewer

**Key Registry Locations:**
| Location | Information |
|----------|-------------|
| `SAM` | User accounts |
| `SECURITY` | Security settings |
| `SOFTWARE` | Installed software, settings |
| `SYSTEM` | System configuration, services |
| `NTUSER.DAT` | User-specific settings |
| `UsrClass.dat` | User shell settings |

#### Hash Analysis

**View Hash Hits:**
1. **Analysis Results → Hashset Hits**
2. Review files matching known bad hashes

**Calculate Hash:**
1. Right-click file → **View File in Directory**
2. Check MD5/SHA1/SHA256 in File Metadata

**Look up a hash externally:**
Autopsy has no built-in "Search Online"/VirusTotal context-menu action. Copy the hash from the **File Metadata** tab and look it up in your approved threat-intelligence service; follow your organization's policy before submitting hashes or files to third parties.

---

<a id="️-tagging-and-bookmarking"></a>
### 🏷️ Tagging & Bookmarking

#### Create Tags

1. Right-click item → **Add Tag**
2. Select existing tag or create new
3. Common tags:
   - `Follow Up` - Needs more investigation
   - `Notable Item` - Important finding
   - `Malware` - Confirmed malicious
   - `Exfiltration` - Data theft indicator
   - `Persistence` - Persistence mechanism

#### Add Comments

1. Right-click item → **Add Comment**
2. Enter notes about the item
3. Comments appear in reports

---

### 📊 Reporting

#### Generate Report

1. **Tools → Generate Report**
2. Select report type:
   - **HTML Report** - Best for sharing
   - **Excel Report** - For data analysis
   - **KML Report** - For geolocation data
   - **Portable Case** - Share case with another analyst

#### Report Options

| Option | Description |
|--------|-------------|
| Tagged Results | Only tagged items |
| All Results | Everything found |
| Specific Data Types | Select what to include |

#### Export Artifacts

**Export Files:**
1. Right-click file → **Extract File(s)**
2. Choose destination

**Export Timeline:**
1. **Tools → Timeline**
2. Use the toolbar **Snapshot Report** button to save an HTML snapshot of the current view
3. For data you can process elsewhere, use **Generate Report → TSK Body File** and process the body file with `mactime` or another timeline tool

---

### 🔬 Advanced Autopsy Features

#### Data Source Processors

**Add Custom Ingest Module:**
1. **Tools → Options → Ingest**
2. Modules can be added via plugins

#### Python Plugins

Autopsy supports Python plugins for custom analysis:

```python
# Example: Custom file analyzer
# (Jython file ingest module; a full plugin also needs an IngestModuleFactory)
from org.sleuthkit.autopsy.ingest import FileIngestModule
from org.sleuthkit.autopsy.ingest import IngestModule

class CustomAnalyzer(FileIngestModule):
    def process(self, file):
        # Custom analysis logic
        return IngestModule.ProcessResult.OK
```

#### Central Repository

For multi-case correlation:

1. **Tools → Options → Central Repository**
2. Enable and configure database
3. Correlates artifacts across cases

#### Communication Visualization

1. **Tools → Communications**
2. Visualize email, call, message relationships
3. Useful for understanding connections

---

### 📚 Common Investigation Workflows

#### Workflow 1: Malware Investigation

```text
1. Create case, add disk image
2. Enable ingest modules (especially hash lookup, interesting files)
3. Check Analysis Results → Hashset Hits for known malware
4. Search keywords: malware names, C2 domains
5. Review Data Artifacts → Web Downloads
6. Check File Views → Deleted Files for removed malware
7. Timeline analysis around infection time
8. Export malicious files for further analysis
```

#### Workflow 2: Data Theft Investigation

```text
1. Create case, add disk image
2. Enable Recent Activity module
3. Review Web History and Downloads
4. Search keywords: competitor names, project names
5. Check for cloud storage usage (OneDrive, Dropbox)
6. Review USB device history (registry)
7. Check email artifacts
8. Timeline analysis for data access patterns
```

#### Workflow 3: KAPE + Autopsy Combined

```text
1. Collect artifacts with KAPE (!SANS_Triage)
2. Process with KAPE modules (!EZParser)
3. Create Autopsy case
4. Add KAPE collection as Logical Files data source
5. Run relevant ingest modules
6. Cross-reference KAPE CSV output with Autopsy findings
7. Generate comprehensive report
```

---

### ❗ Troubleshooting

#### Autopsy Won't Start

```powershell
# Check Java version
java -version

# Reset the per-user Autopsy configuration (Windows). This folder also holds
# settings and python_modules; back it up first.
Rename-Item "$env:APPDATA\autopsy" "autopsy.bak"
```

#### Slow Performance

1. Increase **Maximum JVM Memory** (Tools → Options → Application)
2. Disable unnecessary ingest modules
3. Use SSD for case storage
4. Process large images overnight

#### Image Won't Load

1. Verify image integrity (hash)
2. Try different image format
3. Check disk space
4. Mount image externally and add as logical files

#### Missing Artifacts

1. Verify ingest modules completed (check progress)
2. Re-run specific ingest modules
3. Check if artifact type is supported
4. Manual navigation to known locations

---

### 📚 Additional Resources

#### Documentation

- [Autopsy User Documentation](https://sleuthkit.org/autopsy/docs/user-docs/4.19.3/)
- [KAPE Documentation](https://ericzimmerman.github.io/KapeDocs/)
- [SANS DFIR Courses & Resources](https://www.sans.org/cyber-security-courses/?focus-area=digital-forensics-incident-response)

#### Training

- [Autopsy Training](https://www.autopsy.com/support/training/)
- [SANS FOR500/FOR508](https://www.sans.org/cyber-security-courses/)
- [13Cubed YouTube](https://www.youtube.com/c/13Cubed)

#### Tools

- [Eric Zimmerman Tools](https://ericzimmerman.github.io/)
- [Arsenal Image Mounter](https://arsenalrecon.com/products/arsenal-image-mounter)
- [FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager)

---

### 🗂️ Quick Reference

#### KAPE Commands

| Command | Purpose |
|---------|---------|
| `kape.exe --tlist .` | List targets |
| `kape.exe --mlist .` | List modules |
| `kape.exe --sync` | Update Target/Module configs from KapeFiles (not binaries) |
| `kape.exe --tsource C: --tdest E:\Out --target !SANS_Triage` | Collect triage |
| `kape.exe --msource E:\Out --mdest E:\Parsed --module !EZParser` | Process artifacts |

#### KAPE Essential Targets

| Target | Description |
|--------|-------------|
| `!SANS_Triage` | Comprehensive collection |
| `!BasicCollection` | Minimal triage |
| `EventLogs` | Windows Event Logs |
| `RegistryHives` | Registry files |
| `WebBrowsers` | All browsers |
| `FileSystem` | $MFT, $J, etc. |

#### Autopsy Keyboard Shortcuts

Shortcuts defined in the Autopsy source (`Core/.../core/layer.xml`, `AddBookmarkTagAction.java`, `ExternalViewerShortcutAction.java`) and the [tagging documentation](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/tagging_page.html):

| Shortcut | Action |
|----------|--------|
| `Ctrl+N` | New case |
| `Ctrl+O` | Open case |
| `Ctrl+B` | Tag selected item with the default "Bookmark" tag |
| `Ctrl+E` | Open selected file in external viewer |

Other actions (keyword search, tagging with other tags, report generation) are reached through the toolbar, menus or right-click; check your version's menus.

#### Key File Locations (Windows)

| Artifact | Path |
|----------|------|
| Event Logs | `C:\Windows\System32\winevt\Logs\` |
| Registry (System) | `C:\Windows\System32\config\` |
| Registry (User) | `C:\Users\<user>\NTUSER.DAT` |
| Prefetch | `C:\Windows\Prefetch\` |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` |
| Browser (Chrome) | `C:\Users\<user>\AppData\Local\Google\Chrome\User Data\` |
| Recent Files | `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\` |

---

*Part of the Incident Response & Log Aggregation Branch*

### Adjacent PNWC Recovery Workflow — Separate From Forensics

[PNWC Fix-DriveAccess](https://github.com/Pnwcomputers/Fix-DriveAccess) helps technicians assess and rescue customer data from Windows volumes with orphaned file-owner SIDs and inaccessible ACLs. Its read-only assessment and copy-to-another-volume approach are useful for a **consented repair/recovery job**, but this is **not forensic acquisition**: ownership/permission repair writes metadata to the source and can alter evidence. For investigations, acquire and verify a protected image before applying any ACL changes, follow chain-of-custody procedures and never mistake NTFS permissions for BitLocker decryption.

### Related Files
- [../../README.md](../../README.md) - IncidentResponse section index
- [../Memory/volatility_cheatsheet.md](../Memory/volatility_cheatsheet.md) - Memory forensics to pair with disk analysis
- [../LiveData/live_data_collection.md](../LiveData/live_data_collection.md) - Live response before disk imaging
- [../../SIEM/splunk.md](../../SIEM/splunk.md) - SIEM for correlating disk forensics findings

## 📎 See Also

- [Drive Assessment & Forensic Write Blocking](drive-assessment-write-blocking.md)
- [Volatility 3 Memory Forensics Guide](../Memory/volatility_cheatsheet.md)
- [Live Response Collection Guide](../LiveData/live_data_collection.md)
- [Splunk SIEM Deployment Guide](../../SIEM/splunk.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /guide-footer -->
