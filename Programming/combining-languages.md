# 🔗 Combining Languages: Patterns, Compatibility & Pitfalls

_Last reviewed: 2026-12-06_

[Programming Hub](./README.md) · [Languages Compared](./languages-compared.md) · [Code Recipes](./code-recipes.md) · [Interchange contracts](../Data-Engineering/CLI-Programming/language-and-interoperability.md)

**Prerequisites:** [Languages Compared](./languages-compared.md); comfort running commands in a terminal.

## 🎯 Purpose

Show how to combine shells, scripting languages, compiled tools and databases without fragile hand-offs.

Most useful automation mixes languages: a shell starts things, Python or PowerShell does the thinking, a compiled tool does the heavy lifting, and a database or SIEM stores the result. Languages rarely talk to each other directly. They agree on a **boundary**, such as a file, a stream of JSON, an exit code or an HTTP API.

![Six ways programs in different languages exchange work, from loosest to tightest coupling: files on disk, pipes carrying JSON Lines, a child process with an argument list and exit code, a network API, an embedded scripting engine inside a host application, and a foreign function interface calling a native library in the same process.](../assets/diagrams/programming-interop-patterns.svg)

*Prefer the loosest coupling that does the job. Each step to the right trades safety and portability for speed or convenience.*

<a id="integration-patterns"></a>
## 💻 Integration Patterns

| Pattern | How It Works | Use It When | Example In This Repository |
|---|---|---|---|
| **Files** | One program writes CSV, JSON or SQLite; another reads it later | Steps run at different times or on different machines; you need an audit trail | [kev_inventory_match.py](./programs/kev_inventory_match.py) reads an inventory CSV and a saved feed |
| **Pipes (stdin/stdout)** | `producer \| consumer`, usually JSON Lines (one JSON object per line) | Fast, local, streaming transforms | `host_snapshot.sh \| python3 …` (below) |
| **Child process** | A program starts another with an argument list and reads its output and exit code | A tool already exists in another language | Python calling the Go [port_policy_check](./programs/port_policy_check/main.go) (below) |
| **Network API** | HTTP/REST, gRPC or a message queue between long-running services | Services on different hosts, many clients | [nzyme webhook bridge](../IncidentResponse/IDS%26IPS/nzyme-wazuh/nzyme_webhook_bridge.py) |
| **Embedded engine** | A host application runs scripts in its own interpreter | Extending a tool: Nmap (Lua), Wireshark (Lua), Ghidra (Java/Python), Burp (Java) | See [specialist languages](./languages-compared.md#specialist-and-embedded-languages-you-will-meet) |
| **Foreign function interface (FFI)** | Code calls a native library in the same process (`ctypes`, `cgo`, P/Invoke) | A capability only exists as a C library or OS API | `ctypes` example below |

### The Contract That Makes Pipes Work

Every tool in [`programs/`](./complete-programs.md) follows the same contract, which is what lets them be combined freely:

1. **Stdout carries data only**: JSON (or JSON Lines / CSV) with a `schema_version` field.
2. **Stderr carries messages**: progress, warnings, errors. A banner on stdout breaks the next program.
3. **Exit codes mean something**: `0` success, `1` failure or "findings", `2` usage error, and so on. Each program documents its codes.
4. **UTF-8 text, LF line endings, UTC timestamps in ISO 8601.**
5. **No secrets on the command line**: use a file with tight permissions or an environment variable read by the program.

<a id="working-examples"></a>
## 🧪 Working Examples

All of these were run against this repository's programs. Start in `Programming/programs/`.

### Bash → Python Through A Pipe

```bash
./host_snapshot.sh -w 100 2>/dev/null |
  python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["identity"]["hostname"], [d["mount"] for d in s["disks"] if d["used_percent"] >= 50])'
```

The shell collects; Python decides. Diagnostics on stderr were discarded, so they could not corrupt the JSON.

### Python → jq For A Quick Report

```bash
python3 auth_log_triage.py --format json fixtures/auth.log |
  jq -r '.sources[] | select(.flags | length > 0) | [.source_ip, (.flags | join(";"))] | @tsv'
```

```text
203.0.113.50	failure_threshold
198.51.100.23	success_after_failures
```

### Python → Go As A Child Process

```python
import json, subprocess

proc = subprocess.run(
    ["./port_policy_check", "-policy", "policy.csv", "-format", "json"],   # argument list: no shell
    capture_output=True, text=True, timeout=120,
)
# This tool exits 1 when it finds mismatches; only other codes mean it failed.
if proc.returncode not in (0, 1):
    raise SystemExit(f"checker failed: {proc.stderr.strip()}")
report = json.loads(proc.stdout)
print(report["mismatches"], [r["observed"] for r in report["results"]])
```

Build the Go tool first with `go build` in `port_policy_check/`. Note the explicit handling of exit code `1`: using `check=True` here would raise an exception on every policy mismatch.

### PowerShell → Python And Back To Objects

```powershell
$raw = & python3 .\auth_log_triage.py --format json .\fixtures\auth.log
if ($LASTEXITCODE -ne 0) { throw "auth_log_triage failed with exit code $LASTEXITCODE" }
$report = $raw | Out-String | ConvertFrom-Json        # joins the output lines in 5.1 and 7
$report.sources | Where-Object { $_.flags.Count -gt 0 } |
    Select-Object source_ip, failed, @{ n = 'flags'; e = { $_.flags -join ';' } } |
    Export-Csv .\flagged.csv -NoTypeInformation
```

PowerShell receives a native program's output as an array of strings. Turn it back into objects with `ConvertFrom-Json`, then use normal cmdlets.

### Python → PowerShell

```python
import json, subprocess

proc = subprocess.run(
    ["pwsh", "-NoProfile", "-NonInteractive", "-File", "Get-HostAuditSnapshot.ps1"],
    capture_output=True, text=True, timeout=300,
)
if proc.returncode not in (0, 1):            # 1 = snapshot collected with warnings
    raise SystemExit(proc.stderr)
snapshot = json.loads(proc.stdout)
```

Use `powershell.exe` instead of `pwsh` to target Windows PowerShell 5.1. Always pass `-NoProfile` so a user's profile script cannot change behavior or print to stdout.

### Python Calling A C Library (FFI)

```python
import ctypes, ctypes.util

libc = ctypes.CDLL(ctypes.util.find_library("c"))    # Linux/macOS C runtime
print(libc.getpid())
```

FFI runs native code inside your process: a wrong signature can crash it or corrupt memory. Prefer a child process unless performance or an OS API demands FFI. PowerShell's equivalent is `Add-Type` with P/Invoke; Go's is `cgo`.

### Bash Running An Embedded Python Block

```bash
count=$(python3 - "$logfile" <<'PY'
import sys
print(sum(1 for line in open(sys.argv[1], encoding="utf-8", errors="replace") if "Failed password" in line))
PY
)
```

Quoting the heredoc marker (`'PY'`) stops Bash from expanding `$` inside the Python code. Pass data as arguments (`"$logfile"`), never by pasting it into the code text.

<a id="compatible--incompatible-combinations"></a>
## 💻 Compatible & Incompatible Combinations

| Combination | Status | What Goes Wrong | Fix |
|---|---|---|---|
| Bash script edited on Windows | ⚠️ Breaks | CRLF endings: `$'\r': command not found` | Save with LF; add `*.sh text eol=lf` to `.gitattributes`; `dos2unix` |
| `sh script.sh` for a Bash script | ⚠️ Breaks | `sh` may be `dash`: arrays, `[[ ]]`, `pipefail` fail | Run with `bash`, or make the script executable with a Bash shebang |
| Windows PowerShell 5.1 `>` redirect → Python | ⚠️ Breaks | 5.1 writes UTF-16LE by default; Python expects UTF-8 | `Out-File -Encoding utf8` or use PowerShell 7 (UTF-8 without BOM by default) |
| PowerShell `ConvertTo-Json` → any parser | ⚠️ Silent data loss | Default depth 2 flattens nested objects to type names | Always pass `-Depth` (5 or more) |
| PowerShell table output → anything | ❌ Not data | `Format-Table` output is for eyes only | Emit objects, then `ConvertTo-Json` or `Export-Csv` |
| Python 2 script on Python 3 | ❌ Incompatible | `print` statements, bytes vs str, removed modules | Port it; see the [historical archive notes](../Scripts/GO/README.md) |
| JSON IDs → JavaScript | ⚠️ Silent corruption | Integers above 2^53 lose precision | Keep identifiers as strings |
| GNU tools → macOS/BSD | ⚠️ Different flags | `sed -i`, `date -d`, `grep -P` differ | Test on both, use Python for portable logic, or install GNU coreutils |
| Go binary built on x86-64 → ARM device | ❌ Will not run | Wrong architecture | `GOOS=linux GOARCH=arm64 go build` |
| Go with `cgo` → cross-compile | ⚠️ Hard | Needs a C cross-toolchain for the target | Set `CGO_ENABLED=0` when you do not need C libraries |
| Binary linked against glibc → Alpine (musl) | ⚠️ Fails to start | Missing loader/libraries | Build static, or build on the target libc |
| Local time strings across systems | ⚠️ Wrong answers | Ambiguous zones, daylight-saving gaps | UTC ISO 8601 with offset everywhere |
| CSV split on commas in awk/Bash | ⚠️ Wrong fields | Quoted commas and multi-line fields are legal CSV | Use a real CSV parser (Python `csv`, PowerShell `Import-Csv`) |
| Locale-formatted numbers | ⚠️ Wrong values | `1.234,5` vs `1,234.5` | Exchange numbers as plain JSON numbers, not formatted text |
| Secrets passed as arguments | ❌ Leaks | Visible in `ps`, shell history, logs | Read from a protected file, a secrets manager or an environment variable |

<a id="choosing-the-boundary"></a>
## ⚠️ Choosing The Boundary

| Question | If Yes | If No |
|---|---|---|
| Do the steps run at different times or on different hosts? | Files or an API | Pipes or a child process |
| Do you need an audit trail of what was handed over? | Files with a hash, kept with the report | Pipes are fine |
| Is the other side a long-running service? | HTTP API or a queue | Child process |
| Is the capability only available as a native library? | FFI, carefully | Child process |
| Will a non-programmer rerun this? | One wrapper script with clear `--help` | Separate tools are fine |

<a id="see-also"></a>
## 📎 See Also

- [Interchange contract checklist](../Data-Engineering/CLI-Programming/language-and-interoperability.md#design-an-interchange-contract)
- [Code Recipes: run a program safely](./code-recipes.md#run-another-program-safely)
- [Secure data pipelines](../Data-Engineering/data_pipelines.md) for larger multi-service designs
- [Python `subprocess`](https://docs.python.org/3/library/subprocess.html) · [PowerShell: running native commands](https://learn.microsoft.com/powershell/scripting/learn/shell/running-commands) · [Go `os/exec`](https://pkg.go.dev/os/exec)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
