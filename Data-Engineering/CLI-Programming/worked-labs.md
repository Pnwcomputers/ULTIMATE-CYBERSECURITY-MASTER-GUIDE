# 🧪 Worked Labs: Local Inventory, Backup Review & Saved HTML

[CLI Programming](./README.md) · [Languages and contracts](./language-and-interoperability.md) · [Recipes](./recipes-and-templates.md)

## 🎯 Purpose

Work through complete, offline command-line programs function by function.

These programs have no third-party dependencies and make no network requests. Their inputs are synthetic. They don't inspect a host, verify any backup actually restores, or trigger a client or production action. The examples target Python 3.10+, Node 18+ and Bash with the standard Unix utilities used by the wrapper. Use a currently supported runtime; these are syntax/feature floors, not support recommendations.

<a id="run-the-complete-workflow"></a>
## 🔄 Run The Complete Workflow

From the repository root in Bash:

~~~bash
cd Data-Engineering/CLI-Programming
bash run_inventory.sh fixtures/inventory.csv
~~~

The JSON summary includes a 64-character `source_sha256` tied to the exact fixture bytes. Its other fields are:

~~~json
{
  "schema_version": 1,
  "total": 3,
  "current": 1,
  "stale": 1,
  "unknown": 1,
  "needs_review": 2
}
~~~

The same source file produces the same counts and digest on reruns as long as its bytes are unchanged. Git checkout line-ending conversion changes the digest even if the parsed records are identical.

Test the malformed fixture:

~~~bash
if bash run_inventory.sh fixtures/inventory-invalid.csv; then
  printf 'Unexpected success\n' >&2
  exit 1
fi
~~~

Expected: `line 3: invalid or duplicate asset_id` on stderr, no summary on stdout, and status 1 from the wrapper. A status of 2 is reserved by the Bash wrapper and Python argument parser for usage errors.

<a id="follow-the-functions"></a>
## 💻 Follow The Functions

<a id="1-python-validate-and-normalize-the-input"></a>
### 1. Python: Validate & Normalize The Input

Read [the complete producer](./offline_records.py). Run just this stage to inspect its output:

~~~bash
python3 offline_records.py inventory fixtures/inventory.csv
~~~

| Function | What it does | Why it is written that way |
|---|---|---|
| `read_source` | Reads at most 1 MiB plus one byte, decodes UTF-8 with optional BOM, and hashes the raw bytes. | Caps resource use for this lab; hashes what was supplied, not a re-encoded approximation. |
| `inventory` | Requires exact headers, correct field counts, unique bounded identifiers and enumerated statuses. Sorts by asset ID. | Detects broken exports before passing on a bad row and makes output stable for review. The standard CSV parser handles quoted delimiters. |
| `main` | Parses the command, selects one input mode, wraps valid records with `schema_version`, `kind` and `source_sha256`, then emits JSON Lines. | Allows another language to consume line-by-line records; separates usable data from diagnostics. Input validation occurs before emission. |

Sample shape: `{"asset_id":"APP-03","backup_status":"unknown","kind":"inventory","owner":"Operations","schema_version":1,"source_sha256":"<digest>"}`. The `owner` field is a fictional team name here. Do not publish personally identifying values just because an export contains them.

### 2. Node.js: Read A Contract, Not Python Internals

Read [the complete consumer](./backup_summary.mjs). Use it with records you already saved to a private location:

~~~bash
node backup_summary.mjs < checked-inventory.jsonl
~~~

- `readBounded` limits raw input to 8 MiB and rejects invalid UTF-8 before JSON parsing. The bounded buffer simplifies this small lab; a production process can stream with byte and line limits.
- `summarize` checks schema version, record kind, field types and allowed statuses. It rejects duplicate assets, mixed source digests, and zero rows. It counts `stale` and `unknown` separately rather than reporting either as a confirmed backup failure.
- The entry point emits one JSON summary after all validation succeeds. Parsing, contract or limit failures produce stderr and status 1. The consumer verifies consistency of the reported digests but cannot authenticate the input without separately obtaining the original file and comparing its hash.

### 3. Bash: Gate Each Stage On Success

Read [the complete wrapper](./run_inventory.sh). Argument and dependency checks fail before staging. The wrapper resolves script-relative paths, uses a private temporary file and arranges cleanup with a trap. Beginning the Node step only after successful Python execution avoids accidental reports from partial output.

The pattern is useful for working notes and record keeping: collect → verify → summarize → hand off for review. Keep the original outside the cleanup path; the wrapper deletes only its own temporary file. A force-kill or machine crash can prevent trap cleanup. Use an appropriate temporary storage and retention policy for real records.

### 4. PowerShell: Swap The Consumer Without Changing The Python Producer

Read [the complete PowerShell consumer](./Get-BackupSummary.ps1). From this chapter in PowerShell, run the same synthetic CSV through Python and hand the output to PowerShell via a UTF-8 file:

~~~powershell
$stage = [IO.Path]::GetTempFileName()
try {
    $records = @(python ./offline_records.py inventory ./fixtures/inventory.csv)
    if ($LASTEXITCODE -ne 0) { throw 'Inventory producer failed' }
    [IO.File]::WriteAllLines($stage, [string[]]$records, [Text.UTF8Encoding]::new($false))
    & ./Get-BackupSummary.ps1 -InputPath $stage
    if ($LASTEXITCODE -ne 0) { throw 'Inventory summary failed' }
} finally {
    Remove-Item -LiteralPath $stage
}
~~~

Set `python` to your Python 3 command if needed. Expect the same counts and source digest as in the Node example: three assets and two needing review. The command stages synthetic inventory data temporarily; use approved private storage and a retention policy for real records.

| Step | What it does | Why it matters |
|---|---|---|
| `Read-InventoryText` | Opens a literal filesystem path, caps input at 8 MiB and decodes UTF-8, accepting a UTF-8 byte-order mark. | Handles paths with spaces or brackets and avoids relying on version-dependent PowerShell redirection defaults. |
| `Get-InventorySummary` | Uses `ConvertFrom-Json` per line, checks version and types, enforces distinct case-sensitive IDs and one source hash, then calculates counts. | A malformed row never becomes a partial success; `unknown` is kept separate from `stale`. This is a contract validator for the supplied producer, not a general-purpose or canonical JSON parser. |
| Script entry point | Emits only the final summary on stdout, puts sanitized diagnostics on stderr, and exits 0, 1 (input/read error) or 2 (missing argument). | A caller can tell a failed job from a successful report without collecting paths or row contents in its log. |

To verify it on either shell edition, run `python -m unittest discover -s . -p test_powershell_summary.py -v`, with PowerShell available. Set the `PNWC_POWERSHELL` environment variable to `powershell` or `pwsh` to select which executable the tests invoke. This workflow does not contact any host or assess whether a backup is restorable.

Primary references: [PowerShell character encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding) · [ConvertFrom-Json](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json).

<a id="lab-2-extract-data-from-saved-html"></a>
## 🧪 Lab 2: Extract Data From Saved HTML

~~~bash
python3 offline_records.py html fixtures/sample.html
~~~

Expected: one JSON Lines object with `kind: "html"` and `title: "Operations & Backup"`, plus the schema version and source hash. The program reads a local UTF-8 copy; it does not make requests, execute scripts, or interpret the HTML like a browser.

`TitleParser` uses start-tag, end-tag and data callbacks rather than a regex. The project deliberately requires an explicit closing title tag and nonempty title; malformed or JavaScript-generated page structure can yield no result. Extend it on an authorized saved export by changing the target to provider-documented metadata and adding malformed/missing-field fixtures. Prefer a documented, permissioned API or export to scraping a live site; where live collection is appropriate, check the site's terms, scope, allowed request rate and data minimization requirements. Robots instructions are not a grant of access. Maintain provenance and avoid republishing collected sensitive data.

<a id="next-exercises"></a>
## 🏋️ Next Exercises

- Add a synthetic quoted comma in the owner column and verify the count does not change.
- Make two separate saved exports and compare status changes using the asset IDs as strings. Don't count an asset omitted from either export as current.
- Add a small fictional incident log with timezone-aware timestamps; preserve both the parsed timestamp and the original source reference.
- Model an authorized exercise as an **offline** evidence table containing expected and observed detection outcomes. Compare them without adding target connectivity or action-taking code.

Primary references: [Python CSV module](https://docs.python.org/3/library/csv.html), [Python HTMLParser](https://docs.python.org/3/library/html.parser.html), [Node.js process streams](https://nodejs.org/api/process.html), [Microsoft: about Pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines).

<a id="verify-the-examples"></a>
## ✅ Verify The Examples

Run `python3 test_workflow.py` from this directory with Python, Bash and Node on PATH. The regression suite checks successful output and provenance, HTML parsing, malformed and oversized inputs, a schema mismatch, empty data, and the read-only template. Run the separate PowerShell suite above for native PowerShell coverage. Neither suite exercises a live site or production dataset.

## 📎 See Also

- [Choose A CLI Language & Make Tools Interoperate](language-and-interoperability.md)
- [CLI Recipes & Reusable Templates](recipes-and-templates.md)
- [Existing Scripts & Programs By Purpose & Language](script-map.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
