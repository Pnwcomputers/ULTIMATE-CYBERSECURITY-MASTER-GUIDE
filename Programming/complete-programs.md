# 💻 Complete Programs, Explained Function By Function

_Last reviewed: 2026-12-06_

[Programming Hub](./README.md) · [Code Recipes](./code-recipes.md) · [Script Templates](./templates/README.md) · [Security & Operations Uses](./security-and-operations-uses.md)

**Prerequisites:** reading basic Python or Bash; [Languages Compared](./languages-compared.md) for why each program uses its language.

## 🎯 Purpose

Explain seven complete programs function by function, from purpose to sample output.

Seven working programs, each solving a real technician problem. For each one: what it does, how to run it, sample output, a function-by-function breakdown, the design decisions that make it safe, and exercises to extend it. Every program is covered by [`test_programs.py`](./programs/test_programs.py).

![Anatomy shared by every program: parse and validate arguments, read bounded input, transform with pure functions that do no input or output, emit versioned structured data on standard output, send diagnostics to standard error, and return a documented exit code.](../assets/diagrams/programming-cli-tool-anatomy.svg)

*Keep the logic in the middle box free of input and output. That is what makes it testable with a fixture instead of a live system.*

| Program | Language | Lines Of Logic Worth Studying |
|---|---|---|
| [SSH Authentication Log Triage](#ssh-authentication-log-triage) | Python | Regex parsing of hostile text, time handling, order-dependent flags |
| [File Integrity Baseline](#file-integrity-baseline) | Python | Streaming hashes, safe directory walking, atomic writes |
| [CISA KEV Inventory Matcher](#cisa-kev-inventory-matcher) | Python | HTTP download with limits, schema validation, joining datasets |
| [Folder Organizer With Undo](#folder-organizer-with-undo) | Python | Dry run, collision handling, write-ahead journal |
| [Linux Host Snapshot](#linux-host-snapshot-bash) | Bash + jq | Strict mode, collectors, building JSON safely in shell |
| [Windows Audit Snapshot](#windows-audit-snapshot-powershell) | PowerShell | CIM queries, per-section error isolation, objects to JSON |
| [TCP Port Policy Check](#tcp-port-policy-check-go) | Go | Bounded concurrency, rate limiting, classifying network errors |

## 📑 Table Of Contents

- [SSH Authentication Log Triage](#-ssh-authentication-log-triage)
- [File Integrity Baseline](#-file-integrity-baseline)
- [CISA KEV Inventory Matcher](#️-cisa-kev-inventory-matcher)
- [Folder Organizer With Undo](#️-folder-organizer-with-undo)
- [Linux Host Snapshot (Bash)](#-linux-host-snapshot-bash)
- [Windows Audit Snapshot (PowerShell)](#-windows-audit-snapshot-powershell)
- [TCP Port Policy Check (Go)](#-tcp-port-policy-check-go)
- [See Also](#-see-also)

<a id="ssh-authentication-log-triage"></a>
## 🚨 SSH Authentication Log Triage

**File:** [`programs/auth_log_triage.py`](./programs/auth_log_triage.py) · **Use:** defensive review of `auth.log`, `secure` or `journalctl -u ssh` output you are allowed to read.

```bash
python3 auth_log_triage.py fixtures/auth.log
python3 auth_log_triage.py --format json --threshold 3 --fail-on-flag /var/log/auth.log
journalctl -u ssh --since today -o short-iso | python3 auth_log_triage.py -
```

```text
SOURCE                                    FAIL INVALID   OK  FLAGS
------------------------------------------------------------------
203.0.113.50                                 5       2    0  failure_threshold
198.51.100.23                                1       0    1  success_after_failures
192.168.10.5                                 0       0    1  -

2 flagged source(s); threshold=5
note: classic syslog lines carry no year or zone; times were assumed UTC for ordering only
```

### How It Works

| Function / Class | What It Does | Why It Is Written That Way |
|---|---|---|
| `SYSLOG_PREFIX`, `ISO_PREFIX` | Two regular expressions for the line prefix: classic `Dec  6 03:14:01 host sshd[123]:` and RFC 3339 `2026-12-06T03:14:12-08:00 host sshd[123]:` | Distributions differ, and newer ones default to ISO timestamps. Both also accept `sshd-session`, which newer OpenSSH versions use for per-session processes |
| `MESSAGES` | Ordered list of `(kind, regex)` for failed, failed-invalid-user, invalid-user and accepted messages | Order matters: "Failed password for **invalid user** admin" must match before the generic failure, or `invalid` would be reported as the username |
| `Event` (dataclass) | One recognized message: kind, IP, user, time, method, whether the zone was assumed | Frozen dataclasses are cheap, readable records that cannot be modified by accident |
| `parse_timestamp()` | Converts either prefix to an aware UTC `datetime` | Classic syslog has no year or zone, so the program assumes one *and says so in the report* instead of pretending to be precise |
| `normalize_ip()` | Validates the address with `ipaddress` | Log text is attacker-controlled. Only a real IPv4/IPv6 address becomes a dictionary key, so a crafted line like `from not-an-ip` is ignored |
| `parse_line()` | Rejects overlong lines, matches a prefix, tries each message pattern | One function per line keeps parsing testable in isolation |
| `iter_events()` | Generator over any number of streams, with a global line cap | Generators stream; memory stays flat whatever the log size. The cap stops a runaway pipe |
| `SourceSummary.accepted_after_failure` | True if any success happened after the earliest failure, comparing **timestamps** when both exist, else input order | Merged logs from several hosts are often out of order. The ISO fixture proves the point: the success precedes the failures in time even though it appears later in the file |
| `summarize()` | Aggregates per source: failures, invalid users, successes, users tried, first/last seen | "Invalid user X" and "Failed … for invalid user X" usually describe one attempt; the code counts the username once and the failure once |
| `build_report()` | Converts summaries to sorted, JSON-safe rows with flags and a schema version | Separating "compute" from "present" means table and JSON outputs can never disagree |
| `render_table()` / `main()` | Human view, argument parsing, exit codes (0, 1, 2, 3 with `--fail-on-flag`) | Exit code 3 lets cron or CI react to findings without parsing output |

### Extend It

1. Add a `--allow` file of trusted management networks and suppress their flags (keep the counts).
2. Add a time-window rule: flag ≥ N failures within M minutes instead of overall.
3. Add `pam_unix` and `sudo` failure messages to `MESSAGES`, with fixtures for each.

> [!NOTE]
> Counting is not attribution. A flagged address may be a NAT gateway shared by many users, a scanner owned by your own team, or an internet background-noise source. Decide on blocking with a person in the loop.

<a id="file-integrity-baseline"></a>
## 📊 File Integrity Baseline

**File:** [`programs/file_integrity_baseline.py`](./programs/file_integrity_baseline.py) · **Use:** detect changes in web roots, configuration folders, script libraries or evidence staging areas.

```bash
python3 file_integrity_baseline.py baseline /etc/nginx -o ~/baselines/nginx.json
python3 file_integrity_baseline.py verify /etc/nginx ~/baselines/nginx.json
```

```text
ADDED         new.txt
REMOVED       link
MODIFIED      sub/app.js
MODE_CHANGED  index.html (0o644 -> 0o600)
drift detected
```

### How It Works

| Function | What It Does | Why |
|---|---|---|
| `sha256_file()` | Reads 1 MiB chunks into SHA-256 | Memory stays flat for multi-gigabyte files; SHA-256 is the current default for integrity |
| `walk()` | `os.walk(followlinks=False)`, prunes excluded folders in place, yields symlinks to directories as entries, caps the file count | Following symlinks can escape the tree or loop forever. Sorting makes manifests stable and diffable |
| `describe()` | `lstat()` the entry; records mode, and for files size + hash, for symlinks the target text, for sockets/devices only their type | Never opens a FIFO or device (opening one can block or have side effects) |
| `build_manifest()` | Builds the manifest plus provenance (root, UTC time, excludes) and a list of unreadable files | Permission errors are **reported**, not silently skipped; a hidden file you cannot read is a finding |
| `compare()` | Set arithmetic on paths for added/removed, then content vs mode changes | Distinguishes "contents changed" from "only permissions changed", which have different meanings |
| `write_atomic()` | Writes to a temp file in the same folder, then `os.replace()` | A crash or full disk never leaves a half-written manifest that looks valid |
| `main()` | Refuses to write the manifest inside the monitored tree; exit 0 clean, 1 drift, 2 error | A manifest inside the tree would report itself as changed, and an intruder with write access there could rewrite it |

### Trust Model

A hash comparison proves the bytes match the baseline. It does not prove the baseline was good. Store manifests where the monitored system cannot write: another host, a read-only share, or a signed Git commit. Production tools such as AIDE, Tripwire, Wazuh FIM or osquery add scheduling, signed databases and real-time monitoring; this program shows the core idea.

### Extend It

1. Add `--sign` using an HMAC key read from a protected file, and verify it before comparing.
2. Record `mtime` and report "content changed but mtime did not" (a timestomping hint).
3. Emit one JSON Lines record per change for SIEM ingestion.

<a id="cisa-kev-inventory-matcher"></a>
## 🗂️ CISA KEV Inventory Matcher

**File:** [`programs/kev_inventory_match.py`](./programs/kev_inventory_match.py) · **Use:** data collection and assessment. Prioritize patching by checking which products you run appear in CISA's Known Exploited Vulnerabilities catalog.

```bash
# Offline with the bundled fictional sample
python3 kev_inventory_match.py fixtures/inventory.csv --feed-file fixtures/kev-sample.json \
    --alias 'Synthetic Storage Co.=Synthetic Storage'

# Live: downloads the official JSON feed and keeps a copy for the record
python3 kev_inventory_match.py inventory.csv --save-feed kev-$(date -u +%F).json --format csv > review-queue.csv
```

```text
catalog 2026.12.01-sample released 2026-12-01T00:00:00.000Z: 3 entries; 4 assets; 2 matches
2026-10-23  nas-01         CVE-2099-0002    Synthetic Storage Co. NAS OS 7.2  ransomware=Unknown
2026-12-11  fw-01          CVE-2099-0001    Example Networks EdgeGate VPN 9.1.2  ransomware=Known
```

The fixture uses fictional `CVE-2099-*` identifiers but the real feed's field names (`cveID`, `vendorProject`, `product`, `dateAdded`, `dueDate`, `requiredAction`, `knownRansomwareCampaignUse`).

### How It Works

| Function | What It Does | Why |
|---|---|---|
| `fetch_feed()` | HTTPS-only download with timeout, identifying User-Agent and a 50 MB cap | Polite, bounded collection; a hijacked redirect to a huge file cannot fill memory |
| `load_feed()` | Parses JSON, requires only the keys the program uses, validates CVE ID format | CISA adds optional fields over time; strict checks on what you *use* and tolerance for the rest keeps the tool working without hiding format breaks |
| `load_inventory()` | Real CSV parser, exact header check, required fields per row | Quoted commas in product names would break a naive `split(",")` |
| `norm()` + `parse_aliases()` | Case-folds and strips punctuation; maps your names to CISA's | Real inventories say "Microsoft Corp." where the feed says "Microsoft"; aliasing is explicit and reviewable rather than fuzzy guessing |
| `match()` | Index the feed by `(vendor, product)`, join each asset, sort by due date | A dictionary join is O(n + m); sorting by due date gives the review order |
| `main()` | Provenance line on stderr (catalog version, release date, counts); exit 3 when matches exist | The record shows *which* catalog version was used; the exit code drives automation |

### Limits Stated In The Output

KEV lists products, not exact affected versions, so every row says *confirm whether this version is affected*. Products missing from the match may still be vulnerable (spelling mismatch, or simply not in KEV). Use this to sort work, never to declare a system safe. Feed details: [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

### Extend It

1. Add the NVD API to pull CVSS scores and affected version ranges for each matched CVE (respect its rate limits).
2. Diff two saved feeds and alert only on entries added since the last run.
3. Read inventory straight from your RMM or asset system's export.

<a id="folder-organizer-with-undo"></a>
## ♻️ Folder Organizer With Undo

**File:** [`programs/tidy_folder.py`](./programs/tidy_folder.py) · **Use:** the classic "automate the boring stuff" chore, done safely enough to run on a client's PC.

```bash
python3 tidy_folder.py plan ~/Downloads --by type                 # dry run: prints the plan
python3 tidy_folder.py plan ~/Downloads --by type --apply --journal tidy.csv
python3 tidy_folder.py undo tidy.csv --apply                      # put everything back
```

```text
WOULD MOVE a.pdf -> /home/user/Downloads/Documents/a (2).pdf
WOULD MOVE c.jpg -> /home/user/Downloads/Images/c.jpg
WOULD MOVE e.unknown -> /home/user/Downloads/Other/e.unknown
```

### How It Works

| Function | What It Does | Why |
|---|---|---|
| `CATEGORIES`, `category_for()` | Extension → folder name lookup, case-insensitive | Data, not code: add a category by editing a dictionary |
| `folder_for()` | Type folder, or `YYYY` / `YYYY/YYYY-MM` from modification time | Modification time is what users see in file managers; creation time is not portable across OSes |
| `unique_destination()` | Adds a numbered suffix such as `a (2).pdf` until the name is free on disk **and** in the current plan | Two files with the same name in one run must not collide with each other either |
| `plan_moves()` | Builds the complete plan without touching the disk; skips folders, symlinks, hidden files | Planning separately from doing is what makes the dry run truthful |
| `apply_moves()` | Writes a journal row, flushes it, *then* moves the file; re-checks the destination just before moving | Write-ahead journaling: if the process dies mid-run, the journal already describes every completed move |
| `undo_moves()` | Replays the journal newest-first, refusing to overwrite | Undo is itself a dry run unless `--apply` is given |

### Extend It

1. Add `--older-than 30d` to only sort stale files.
2. Add a `--rename` pattern such as `{date}_{stem}{suffix}`.
3. Schedule it weekly (see [Code Recipes: schedule a job](./code-recipes.md#schedule-a-job)).

<a id="linux-host-snapshot-bash"></a>
## 💻 Linux Host Snapshot (Bash)

**File:** [`programs/host_snapshot.sh`](./programs/host_snapshot.sh) · **Use:** a consistent, read-only "what state is this box in?" record for tickets, before/after change evidence or fleet comparison.

```bash
./host_snapshot.sh | jq '.warnings'
./host_snapshot.sh -o /srv/snapshots -w 85
```

Output (trimmed; host values are illustrative):

```json
{
  "schema_version": 1,
  "collected_utc": "2026-12-07T07:50:35Z",
  "identity": { "hostname": "web-01", "os": "Ubuntu 24.04.5 LTS", "kernel": "6.8.0-49-generic", "arch": "x86_64" },
  "uptime": { "uptime_seconds": 490, "load": [0.06, 0.04, 0.00], "cpus": 2 },
  "warnings": ["disk /var at 94%"]
}
```

### How It Works

| Part | What It Does | Why |
|---|---|---|
| `set -Eeuo pipefail` and `IFS=$'\n\t'` | Exit on errors, unset variables and failed pipeline stages; split only on newline/tab | The defaults of Bash hide failures. Note the catch this program hit during testing: `/proc/uptime` is space-separated, so those reads set `IFS=' '` locally |
| `getopts` loop + validation | Parses `-o`, `-w`, `-h`; rejects a non-numeric or out-of-range threshold with exit 2 | Fail before collecting anything |
| `need` / `have` | Hard dependency (`jq`, `df`) vs optional tool (`ss`, `systemctl`, `apt-get`) | Optional sections report `"available": false` instead of failing the whole snapshot |
| `collect_*` functions | Each prints exactly one JSON value built with `jq -n --arg/--argjson` | `jq` escapes quotes, backslashes and newlines correctly; `printf '{"name":"%s"}'` does not |
| `collect_memory` | Reads `/proc/meminfo`, computes used % from `MemAvailable` | `MemAvailable` is the kernel's own estimate of usable memory; "free" alone is misleading |
| `collect_listeners` | `ss -Hlntu` without `-p` | Process names need root; leaving them out makes the output identical for any user and avoids a privilege requirement |
| `collect_updates` | `apt-get -s upgrade` (simulation) or `dnf --cacheonly check-update` | Read-only and offline; the source string records that cached lists may be stale |
| Save block | `mktemp` in the target folder, `trap` to delete it on failure, then `mv` | Atomic publish, no half files |
| Exit status | 1 if any warning was derived | Lets monitoring treat warnings as a non-zero check result |

### Extend It

1. Add `collect_users` listing accounts with UID 0 and accounts with login shells.
2. Diff two snapshots with `jq` to produce a change report for a maintenance window.
3. Ship the JSON to your SIEM with a syslog or HTTP forwarder.

<a id="windows-audit-snapshot-powershell"></a>
## 📜 Windows Audit Snapshot (PowerShell)

**File:** [`programs/Get-HostAuditSnapshot.ps1`](./programs/Get-HostAuditSnapshot.ps1) · **Use:** the Windows counterpart: the checks a technician makes on every visit, captured as evidence.

```powershell
.\Get-HostAuditSnapshot.ps1 -OutFile "C:\Audits\$env:COMPUTERNAME.json" -Verbose
.\Get-HostAuditSnapshot.ps1 | ConvertFrom-Json | Select-Object -ExpandProperty warnings
```

> [!NOTE]
> Written for Windows PowerShell 5.1 and PowerShell 7 on Windows. CI parses it with the PowerShell parser but cannot execute it (it reads Windows-only state). Run it on a lab VM first; some sections need an elevated session.

### How It Works

| Part | What It Does | Why |
|---|---|---|
| `[CmdletBinding()]` + `param()` with `ValidateRange` | Gives `-Verbose`, `-Debug`, and rejects bad `-StaleDays` before running | Free, consistent behavior with built-in cmdlets |
| `Set-StrictMode -Version 3.0`, `$ErrorActionPreference = 'Stop'` | Undefined variables become errors; cmdlet errors become catchable | Without `Stop`, many cmdlet errors are non-terminating and `try/catch` never sees them |
| `Invoke-Section` | Runs one collector scriptblock; failure becomes `{available: false, error: ...}` | A missing Defender module (third-party AV) or lack of elevation must not lose the other sections |
| Local administrators via CIM | `Win32_Group` with SID `S-1-5-32-544`, then `Get-CimAssociatedInstance -Association Win32_GroupUser` | The well-known SID works in every Windows language; CIM avoids `Get-LocalGroupMember` behavior differences between 5.1 and 7 |
| Local users | `Get-LocalUser` when available (last logon, password age), CIM fallback | Use the richer source when present, degrade gracefully when not |
| Defender, firewall, listeners, hotfixes, BitLocker | `Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-NetTCPConnection -State Listen`, `Get-HotFix`, `Get-BitLockerVolume` | Native cmdlets return objects; no text parsing |
| Pending reboot | Checks the Component Based Servicing and Windows Update registry keys and `PendingFileRenameOperations` | The three common indicators; any one means a restart is outstanding |
| Warnings + exit code | Derived from collected data; exit 1 when present | Same contract as the Bash snapshot |
| `ConvertTo-Json -Depth 6` | Serializes nested sections | The default depth of 2 would silently truncate nested data |

### Extend It

1. Add `Get-WinEvent` counts of failed logons (event ID 4625) over the last 24 hours.
2. Compare `local_admins` against an approved list and warn on extras.
3. Run it remotely with `Invoke-Command` across a list of computers you manage.

<a id="tcp-port-policy-check-go"></a>
## 🌐 TCP Port Policy Check (Go)

**Folder:** [`programs/port_policy_check/`](./programs/port_policy_check/main.go) · **Use:** firewall and exposure regression testing for hosts you manage: "SSH is reachable on the bastion, RDP is not reachable anywhere."

```bash
cd Programming/programs/port_policy_check
go build -o port_policy_check .
./port_policy_check -policy policy.csv
GOOS=windows GOARCH=amd64 go build -o port_policy_check.exe .     # same tool for a Windows jump host
```

Policy file:

```text
host,port,expect,note
10.0.20.5,22,open,bastion SSH
10.0.20.5,3389,closed,RDP must not be exposed
```

Example result on a lab network where RDP was left open (illustrative):

```text
MATCH  TARGET                       EXPECT  OBSERVED  NOTE
FAIL   10.0.20.5:3389               closed  open      RDP must not be exposed
ok     10.0.20.5:22                 open    open      bastion SSH
2 check(s), 1 mismatch(es)
```

### How It Works

| Function | What It Does | Why |
|---|---|---|
| `loadPolicy()` | Parses the CSV, rejects ranges (`/`, `*`, `,`, spaces in host), bad ports, unknown expectations and duplicates; caps at 2,000 targets | It is a policy test, not a scanner: every target is an explicit, reviewed line |
| `probe()` | One `DialContext` with a timeout; closes immediately; classifies open / closed / filtered / error | Connect-only: no banner reads, no payloads. Refused = something answered "no"; timeout = silently dropped |
| `isRefused()` / `isTimeout()` | Error classification | `net.Error.Timeout()` is portable; "refused" text avoids platform-specific errno constants |
| `run()` | Fixed worker pool fed through an unbuffered channel, paced by a ticker | Concurrency for speed, ticker for a hard ceiling on new connections per second across all workers |
| `main()` | Flags with limits (64 workers, 200/s), Ctrl-C via `signal.NotifyContext`, table or JSON output, exit 1 on mismatch | Interrupting stops new checks cleanly; unrun checks are reported, not dropped |

`main_test.go` starts a listener on `127.0.0.1`, closes a second port, and asserts open, closed and mismatch outcomes with no external network.

### Extend It

1. Add UDP checks for DNS (send a real query, expect a response).
2. Read expected state from your firewall's exported rule set instead of a hand-written CSV.
3. Run it from inside and outside the network and compare both results.

<a id="see-also"></a>
## 📎 See Also

- [Common Traits Across Languages](./common-traits.md) for the shared layout every program here follows
- [Code Recipes](./code-recipes.md) for the building blocks used above
- [Script Templates](./templates/README.md) to start your own
- [CLI Programming worked labs](../Data-Engineering/CLI-Programming/worked-labs.md) for a three-language inventory pipeline
- [Rust security labs](Rust/labs/README.md) for compiled versions of similar tools

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
