# 💻 Code Recipes: Common Tasks In Python, Bash, PowerShell & Go

_Last reviewed: 2026-12-06_

**⚡ Jump to:** [Parse Command-Line Arguments](#️-parse-command-line-arguments)

**Development resources:** [Programming Techniques & Code Lifecycle](./development-techniques.md) · [Debugging, Testing & Secure Delivery](./testing-and-delivery.md) · [Program Lifecycle & Self-Cleanup](./program-lifecycle-and-cleanup.md).

[Programming Hub](./README.md) · [Complete Programs](./complete-programs.md) · [Script Templates](./templates/README.md) · [Combining Languages](./combining-languages.md)

## 🎯 Purpose

Copy-ready snippets for the jobs that come up in almost every script. Each recipe shows the safe idiom first and names the common mistake. Python, Bash and Go snippets were run while writing this page; PowerShell snippets are written for PowerShell 7 and noted where Windows PowerShell 5.1 differs.

| Recipe | Recipe | Recipe |
|---|---|---|
| [Parse arguments](#parse-command-line-arguments) | [Run another program safely](#run-another-program-safely) | [Write a file atomically](#write-a-file-atomically) |
| [Read a CSV file](#read-a-csv-file-safely) | [HTTP GET with retries](#http-get-with-timeout--retries) | [Log to stderr](#log-to-stderr) |
| [Read and write JSON](#read--write-json) | [Timestamps in UTC](#timestamps-in-utc) | [Parallel work with a limit](#run-work-in-parallel-with-a-limit) |
| [Extract IP addresses](#extract--validate-ip-addresses) | [Temporary files](#temporary-files--cleanup) | [Keep records in SQLite](#keep-records-in-sqlite) |
| [Hash a file](#hash-a-file) | [Walk a directory tree](#walk-a-directory-tree) | [Schedule a job](#schedule-a-job) |

## 📑 Table Of Contents

- [Parse Command-Line Arguments](#️-parse-command-line-arguments)
- [Read A CSV File Safely](#-read-a-csv-file-safely)
- [Read & Write JSON](#-read--write-json)
- [Extract & Validate IP Addresses](#-extract--validate-ip-addresses)
- [Hash A File](#-hash-a-file)
- [Walk A Directory Tree](#️-walk-a-directory-tree)
- [Run Another Program Safely](#-run-another-program-safely)
- [HTTP GET With Timeout & Retries](#-http-get-with-timeout--retries)
- [Timestamps In UTC](#-timestamps-in-utc)
- [Temporary Files & Cleanup](#️-temporary-files--cleanup)
- [Write A File Atomically](#-write-a-file-atomically)
- [Log To Stderr](#-log-to-stderr)
- [Run Work In Parallel With A Limit](#️-run-work-in-parallel-with-a-limit)
- [Keep Records In SQLite](#️-keep-records-in-sqlite)
- [Schedule A Job](#-schedule-a-job)
- [See Also](#-see-also)

<a id="parse-command-line-arguments"></a>
## ⌨️ Parse Command-Line Arguments

**Mistake to avoid:** reading `sys.argv[1]` / `$1` directly with no help text or validation.

```python
import argparse

parser = argparse.ArgumentParser(description="Summarize an export.")
parser.add_argument("path", help="input file")
parser.add_argument("--format", choices=("json", "csv"), default="json")
parser.add_argument("--dry-run", action="store_true")
args = parser.parse_args()          # --help and error messages come for free
```

```bash
dry_run=false; format=json
while getopts ':nf:h' opt; do
  case $opt in
    n) dry_run=true ;;
    f) format=$OPTARG ;;
    h) echo "usage: ${0##*/} [-n] [-f json|csv] FILE"; exit 0 ;;
    *) echo "bad option" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[[ $# -eq 1 ]] || { echo "need exactly one FILE" >&2; exit 2; }
echo "dry_run=$dry_run format=$format file=$1"
```

```powershell
[CmdletBinding(SupportsShouldProcess)]          # adds -WhatIf, -Confirm, -Verbose
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidateSet('json', 'csv')][string]$Format = 'json'
)
```

```go
format := flag.String("format", "json", "json or csv")
dryRun := flag.Bool("dry-run", false, "show actions without changing anything")
flag.Parse()
if flag.NArg() != 1 || (*format != "json" && *format != "csv") {
	flag.Usage()
	os.Exit(2)
}
```

<a id="read-a-csv-file-safely"></a>
## 💻 Read A CSV File Safely

**Mistake to avoid:** splitting lines on commas. `"web, public"` is one legal CSV field.

```python
import csv

with open("assets.csv", newline="", encoding="utf-8-sig") as fh:   # utf-8-sig drops an Excel BOM
    for row in csv.DictReader(fh):
        print(row["host"], row["owner"])
```

```powershell
Import-Csv -LiteralPath .\assets.csv | ForEach-Object { "$($_.host) $($_.owner)" }
```

```bash
# Bash has no CSV parser. Hand quoted data to one instead of using cut/awk.
python3 -c 'import csv,sys; [print(r["host"], r["owner"], sep="\t") for r in csv.DictReader(open(sys.argv[1], newline="", encoding="utf-8-sig"))]' assets.csv
```

```go
r := csv.NewReader(f)       // handles quotes, embedded commas and newlines
header, _ := r.Read()
for {
	rec, err := r.Read()
	if err == io.EOF {
		break
	}
	if err != nil {
		return err
	}
	fmt.Println(rec[0], header[0])
}
```

<a id="read--write-json"></a>
## 📝 Read & Write JSON

**Mistakes to avoid:** building JSON with string concatenation; PowerShell's default `ConvertTo-Json` depth of 2.

```python
import json
from pathlib import Path

data = json.loads(Path("in.json").read_text(encoding="utf-8"))
Path("out.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
```

```bash
jq -r '.hosts[]' in.json                                       # read
jq -n --arg host "web-01" --argjson port 443 '{host: $host, port: $port}'   # build safely
```

```powershell
$data = Get-Content -LiteralPath .\in.json -Raw | ConvertFrom-Json
$data | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath .\out.json -Encoding utf8
```

```go
var data map[string]any
if err := json.Unmarshal(raw, &data); err != nil {
	return err
}
out, _ := json.MarshalIndent(data, "", "  ")
```

<a id="extract--validate-ip-addresses"></a>
## ✅ Extract & Validate IP Addresses

**Mistake to avoid:** trusting a regex alone. `999.1.1.1` matches the pattern but is not an address.

```python
import ipaddress
import re

CANDIDATE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def ipv4s(text: str) -> list[str]:
    found = []
    for token in CANDIDATE.findall(text):
        try:
            found.append(str(ipaddress.IPv4Address(token)))
        except ipaddress.AddressValueError:
            pass
    return found

print(ipv4s("from 203.0.113.9 and 999.1.1.1 port 22"))   # ['203.0.113.9']
```

```bash
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' <<<"from 203.0.113.9 and 999.1.1.1" |
  awk -F. '$1<=255 && $2<=255 && $3<=255 && $4<=255'
```

```powershell
[regex]::Matches($text, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object {
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($_.Value, [ref]$ip)) { $ip.IPAddressToString }
}
```

```go
for _, tok := range candidate.FindAllString(text, -1) {
	if ip := net.ParseIP(tok); ip != nil && ip.To4() != nil {
		fmt.Println(ip)
	}
}
```

<a id="hash-a-file"></a>
## 🔐 Hash A File

**Mistake to avoid:** reading the whole file into memory; using MD5 or SHA-1 for new integrity records.

```python
import hashlib

def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()
# Python 3.11+: hashlib.file_digest(open(path, "rb"), "sha256").hexdigest()
```

```bash
sha256sum -- "$file"            # macOS: shasum -a 256 -- "$file"
```

```powershell
(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
```

```go
h := sha256.New()
if _, err := io.Copy(h, f); err != nil {   // streams the file
	return "", err
}
return hex.EncodeToString(h.Sum(nil)), nil
```

<a id="walk-a-directory-tree"></a>
## 🗂️ Walk A Directory Tree

**Mistakes to avoid:** following symlinks out of the tree; breaking on file names with spaces or newlines.

```python
from pathlib import Path

for path in sorted(Path("reports").rglob("*.pdf")):
    if path.is_file() and not path.is_symlink():
        print(path, path.stat().st_size)
```

```bash
find reports -type f -name '*.pdf' -print0 |
  while IFS= read -r -d '' f; do printf '%s\t%s\n' "$f" "$(stat -c %s -- "$f")"; done
```

```powershell
Get-ChildItem -LiteralPath .\reports -Recurse -File -Filter *.pdf |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
    Select-Object FullName, Length
```

```go
filepath.WalkDir("reports", func(path string, d fs.DirEntry, err error) error {
	if err != nil {
		return err
	}
	if d.Type().IsRegular() && strings.HasSuffix(path, ".pdf") {   // WalkDir never follows symlinks
		fmt.Println(path)
	}
	return nil
})
```

<a id="run-another-program-safely"></a>
## 💻 Run Another Program Safely

**Mistake to avoid:** building a command string and handing it to a shell (`os.system`, `shell=True`, `Invoke-Expression`, `eval`). A file name containing `; rm -rf ~` becomes a command.

```python
import subprocess

proc = subprocess.run(["git", "-C", "repo", "rev-parse", "HEAD"],
                      capture_output=True, text=True, timeout=30, check=True)
print(proc.stdout.strip())
```

```bash
args=(-C repo rev-parse HEAD)        # an array keeps each argument intact
git "${args[@]}"
```

```powershell
$out = & git -C $repo rev-parse HEAD      # call operator; arguments stay separate
if ($LASTEXITCODE -ne 0) { throw "git failed with $LASTEXITCODE" }
```

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
out, err := exec.CommandContext(ctx, "git", "-C", repo, "rev-parse", "HEAD").Output()
```

Also pin the executable (full path or a trusted `PATH`) when running with elevated privileges.

<a id="http-get-with-timeout--retries"></a>
## 🌐 HTTP GET With Timeout & Retries

**Mistakes to avoid:** no timeout (the script hangs forever); retrying instantly in a tight loop; retrying errors that will never succeed (404, 401).

```python
import time
import urllib.error
import urllib.request

def get_with_retry(url: str, attempts: int = 4, timeout: float = 15.0) -> bytes:
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "pnwc-tool/1.0 (+https://example.org/contact)"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(10 * 1024 * 1024)        # cap the body size
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                raise
        except urllib.error.URLError:
            if attempt == attempts - 1:
                raise
        time.sleep(2 ** attempt)                        # 1, 2, 4 seconds
    raise RuntimeError("unreachable")
```

```bash
curl --fail --silent --show-error --location --max-time 15 \
     --retry 3 --retry-delay 2 --retry-connrefused \
     -A 'pnwc-tool/1.0 (+https://example.org/contact)' -o feed.json "$url"
```

Plain `--retry` only retries transient HTTP errors and timeouts; add `--retry-connrefused` (or `--retry-all-errors` on newer curl) if refused connections should be retried too.

```powershell
# PowerShell 7 (the retry parameters do not exist in 5.1)
Invoke-RestMethod -Uri $url -TimeoutSec 15 -MaximumRetryCount 3 -RetryIntervalSec 2 `
    -UserAgent 'pnwc-tool/1.0 (+https://example.org/contact)'
```

```go
client := &http.Client{Timeout: 15 * time.Second}
for i := 0; i < attempts; i++ {
	resp, err := client.Do(req)
	if err == nil && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		defer resp.Body.Close()
		return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	}
	time.Sleep(time.Duration(1<<i) * time.Second)
}
```

Respect `Retry-After` headers when an API sends them, and follow the provider's published rate limits.

<a id="timestamps-in-utc"></a>
## 💻 Timestamps In UTC

**Mistake to avoid:** local time strings without an offset in logs and reports.

```python
from datetime import datetime, timezone

print(datetime.now(timezone.utc).isoformat(timespec="seconds"))     # 2026-12-06T21:04:05+00:00
print(datetime.fromisoformat("2026-12-06T03:14:12-08:00").astimezone(timezone.utc))
```

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

```powershell
[DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
```

```go
fmt.Println(time.Now().UTC().Format(time.RFC3339))
```

<a id="temporary-files--cleanup"></a>
## ♻️ Temporary Files & Cleanup

**Mistake to avoid:** fixed names like `/tmp/out.txt` (another user can pre-create or read them).

```python
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="job-") as work:   # removed when the block ends
    Path(work, "scratch.txt").write_text("temporary")
```

```bash
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT          # runs on success, error and Ctrl-C
```

```powershell
$tmp = New-TemporaryFile
try { 'temporary' | Set-Content -LiteralPath $tmp }
finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
```

```go
dir, err := os.MkdirTemp("", "job-")
if err != nil {
	return err
}
defer os.RemoveAll(dir)
```

<a id="write-a-file-atomically"></a>
## 📝 Write A File Atomically

**Mistake to avoid:** writing a report in place; a crash leaves a truncated file that looks valid.

```python
import os
from pathlib import Path

def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")        # same folder = same filesystem
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)                           # atomic rename
```

```bash
tmp=$(mktemp "report.json.XXXXXX")
printf '%s\n' "$json" > "$tmp" && mv -- "$tmp" report.json
```

```powershell
$tmp = "$Path.tmp"
$content | Set-Content -LiteralPath $tmp -Encoding utf8
Move-Item -LiteralPath $tmp -Destination $Path -Force
```

```go
tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
if err != nil {
	return err
}
defer os.Remove(tmp.Name())            // no-op once renamed
tmp.Write(data)
tmp.Close()
return os.Rename(tmp.Name(), path)
```

<a id="log-to-stderr"></a>
## 📜 Log To Stderr

**Mistake to avoid:** `print("Starting...")` on stdout, which corrupts JSON for the next program in the pipe.

```python
import logging
import sys

logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                    format="%(asctime)s %(levelname)s %(message)s")
logging.info("starting")
```

```bash
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
log "starting"
```

```powershell
Write-Verbose 'starting'     # shown with -Verbose; Write-Warning / Write-Error use their own streams
```

```go
logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
logger.Info("starting", "hosts", 3)
```

<a id="run-work-in-parallel-with-a-limit"></a>
## ⚠️ Run Work In Parallel With A Limit

**Mistake to avoid:** unbounded parallelism against network targets or a shared disk.

```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def check(host: str) -> tuple[str, bool]:
    return host, True            # replace with real work

hosts = ["web-01", "db-01", "mail-01"]
with ThreadPoolExecutor(max_workers=8) as pool:
    for fut in as_completed([pool.submit(check, h) for h in hosts]):
        print(*fut.result())
```

```bash
# -P 4 = four at a time; each host is passed as an argument, never pasted into code
printf '%s\n' web-01 db-01 mail-01 | xargs -P 4 -n 1 ./check_host.sh
```

```powershell
# PowerShell 7 only
'web-01', 'db-01', 'mail-01' | ForEach-Object -Parallel {
    [pscustomobject]@{ Host = $_; Up = Test-Connection -TargetName $_ -Count 1 -Quiet }
} -ThrottleLimit 8
```

```go
sem := make(chan struct{}, 8)          // at most 8 at once
var wg sync.WaitGroup
for _, h := range hosts {
	wg.Add(1)
	sem <- struct{}{}
	go func(h string) {
		defer wg.Done()
		defer func() { <-sem }()
		check(h)
	}(h)
}
wg.Wait()
```

<a id="keep-records-in-sqlite"></a>
## 🗄️ Keep Records In SQLite

**Mistake to avoid:** formatting values into SQL text. Always bind parameters.

```python
import sqlite3
from datetime import datetime, timezone

with sqlite3.connect("records.db") as db:
    db.execute("CREATE TABLE IF NOT EXISTS jobs ("
               "id INTEGER PRIMARY KEY, client TEXT NOT NULL, done_utc TEXT NOT NULL, note TEXT)")
    db.execute("INSERT INTO jobs (client, done_utc, note) VALUES (?, ?, ?)",
               ("Example Dental", datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "Replaced UPS battery"))
    for client, count in db.execute("SELECT client, COUNT(*) FROM jobs GROUP BY client"):
        print(client, count)
```

PowerShell and Go have no built-in SQLite. Use a vetted module or driver (for example the PSSQLite module, or `modernc.org/sqlite` for pure-Go builds), pin its version, and keep parameter binding. For quick record keeping in PowerShell, `Export-Csv -Append` is often enough. More: [SQLite recipe in the CLI labs](../Data-Engineering/CLI-Programming/recipes-and-templates.md#recipe-sqlite-for-repeatable-record-review).

<a id="schedule-a-job"></a>
## 🤖 Schedule A Job

**Linux cron** (`crontab -e`), daily at 06:30:

```text
30 6 * * * /opt/pnwc/host_snapshot.sh -o /var/lib/pnwc/snapshots >/dev/null 2>>/var/log/pnwc-snapshot.err
```

**Linux systemd timer** (better logging, catches up after downtime with `Persistent=true`):

```ini
# /etc/systemd/system/host-snapshot.service
[Unit]
Description=PNWC host snapshot

[Service]
Type=oneshot
ExecStart=/opt/pnwc/host_snapshot.sh -o /var/lib/pnwc/snapshots
# The script exits 1 when it raises warnings; treat that as "ran" rather than "failed"
SuccessExitStatus=1
```

```ini
# /etc/systemd/system/host-snapshot.timer
[Unit]
Description=Daily host snapshot

[Timer]
OnCalendar=*-*-* 06:30:00
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now host-snapshot.timer
systemctl list-timers host-snapshot.timer
```

**Windows Task Scheduler** (elevated PowerShell):

```powershell
$action    = New-ScheduledTaskAction -Execute 'pwsh.exe' `
               -Argument '-NoProfile -NonInteractive -File C:\Tools\Get-HostAuditSnapshot.ps1 -OutFile C:\Audits\daily.json'
$trigger   = New-ScheduledTaskTrigger -Daily -At 6:30am
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'PNWC Daily Audit' -Action $action -Trigger $trigger -Principal $principal
```

Store scheduled scripts where only administrators can write. A writable script run as SYSTEM or root is a privilege-escalation path.

<a id="see-also"></a>
## 📎 See Also

- [Script Templates](./templates/README.md): these recipes assembled into complete skeletons
- [Bash scripting cheat sheet](../Scripts/Bash/bash_scripting_cheat-sheet.md)
- [Python standard library](https://docs.python.org/3/library/) · [PowerShell docs](https://learn.microsoft.com/powershell/) · [Go standard library](https://pkg.go.dev/std) · [GNU Bash manual](https://www.gnu.org/software/bash/manual/bash.html) · [curl manual](https://curl.se/docs/manpage.html)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
