# Worked labs: local inventory, backup review and saved HTML

[CLI Programming](./README.md) · [Languages and contracts](./language-and-interoperability.md) · [Recipes](./recipes-and-templates.md)

These programs have no third-party dependencies and make no network requests. Their inputs are synthetic. They don't inspect a host, verify any backup actually restores, or trigger a client or production action. The examples target Python 3.10+, Node 18+ and Bash with the standard Unix utilities used by the wrapper. Use a currently supported runtime; these are syntax/feature floors, not support recommendations.

## Run the complete workflow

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

## Follow the functions

### 1. Python: validate and normalize the input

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

### 2. Node.js: read a contract, not Python internals

Read [the complete consumer](./backup_summary.mjs). Use it with records you already saved to a private location:

~~~bash
node backup_summary.mjs < checked-inventory.jsonl
~~~

- `readBounded` limits raw input to 8 MiB and rejects invalid UTF-8 before JSON parsing. The bounded buffer simplifies this small lab; a production process can stream with byte and line limits.
- `summarize` checks schema version, record kind, field types and allowed statuses. It rejects duplicate assets, mixed source digests, and zero rows. It counts `stale` and `unknown` separately rather than reporting either as a confirmed backup failure.
- The entry point emits one JSON summary after all validation succeeds. Parsing, contract or limit failures produce stderr and status 1. The consumer verifies consistency of the reported digests but cannot authenticate the input without separately obtaining the original file and comparing its hash.

### 3. Bash: gate each stage on success

Read [the complete wrapper](./run_inventory.sh). Argument and dependency checks fail before staging. The wrapper resolves script-relative paths, uses a private temporary file and arranges cleanup with a trap. Beginning the Node step only after successful Python execution avoids accidental reports from partial output.

The pattern is useful for working notes and record keeping: collect → verify → summarize → hand off for review. Keep the original outside the cleanup path; the wrapper deletes only its own temporary file. A force-kill or machine crash can prevent trap cleanup. Use an appropriate temporary storage and retention policy for real records.

**PowerShell 7 alternative:** with an existing private directory and a fresh filename, run each stage separately. Replace `python` with your installation's Python 3 command if different:

~~~powershell
$stage = Join-Path (Get-Location) 'checked-inventory.jsonl'
if (Test-Path -LiteralPath $stage) { throw 'Choose a fresh staging path' }
python ./offline_records.py inventory ./fixtures/inventory.csv |
    Set-Content -LiteralPath $stage -Encoding utf8NoBOM
if ($LASTEXITCODE -ne 0) { throw 'Inventory producer failed; do not use the staging file' }
Get-Content -LiteralPath $stage -Encoding utf8 | node ./backup_summary.mjs
if ($LASTEXITCODE -ne 0) { throw 'Inventory consumer failed' }
~~~

This is an illustrative PowerShell 7 alternative, not a PowerShell cleanup wrapper. The Node consumer can accept CRLF in its input. Do not use the repository as a staging location for real customer records.

## Lab 2: extract data from saved HTML

~~~bash
python3 offline_records.py html fixtures/sample.html
~~~

Expected: one JSON Lines object with `kind: "html"` and `title: "Operations & Backup"`, plus the schema version and source hash. The program reads a local UTF-8 copy; it does not make requests, execute scripts, or interpret the HTML like a browser.

`TitleParser` uses start-tag, end-tag and data callbacks rather than a regex. The project deliberately requires an explicit closing title tag and nonempty title; malformed or JavaScript-generated page structure can yield no result. Extend it on an authorized saved export by changing the target to provider-documented metadata and adding malformed/missing-field fixtures. Prefer a documented, permissioned API or export to scraping a live site; where live collection is appropriate, check the site's terms, scope, allowed request rate and data minimization requirements. Robots instructions are not a grant of access. Maintain provenance and avoid republishing collected sensitive data.

## Next exercises

- Add a synthetic quoted comma in the owner column and verify the count does not change.
- Make two separate saved exports and compare status changes using the asset IDs as strings. Don't count an asset omitted from either export as current.
- Add a small fictional incident log with timezone-aware timestamps; preserve both the parsed timestamp and the original source reference.
- Model an authorized exercise as an **offline** evidence table containing expected and observed detection outcomes. Compare them without adding target connectivity or action-taking code.

Primary references: [Python CSV module](https://docs.python.org/3/library/csv.html), [Python HTMLParser](https://docs.python.org/3/library/html.parser.html), [Node.js process streams](https://nodejs.org/api/process.html), [Microsoft: about Pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines).

## Verify the examples

Run `python3 test_workflow.py` from this directory with Python, Bash and Node on PATH. The regression suite checks successful output and provenance, HTML parsing, malformed and oversized inputs, a schema mismatch, empty data, and the read-only template. It does not exercise a live site, a native PowerShell runtime, or a production dataset.
