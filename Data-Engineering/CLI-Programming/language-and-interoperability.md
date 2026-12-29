# 🛠️ Choose A CLI Language & Make Tools Interoperate

[CLI Programming](./README.md) · [Worked labs](./worked-labs.md) · [Recipes and templates](./recipes-and-templates.md)

## 🎯 Purpose

Choose a language for a command-line tool, and design output that other tools can read.

A CLI is a way to run a program, not a language family. The shell launches programs and interprets quoting and pipes. A runtime or compiled executable performs the work. Choose for the environment that will maintain the tool, not just the environment that will write it.

<a id="language-selection"></a>
## 🔀 Language Selection

| Language or tool | Reach for it when… | Common trap |
|---|---|---|
| POSIX shell / Bash | You need to sequence a few commands on Unix-like systems. Use Bash explicitly when using Bash-only features such as arrays or `pipefail`. | `/bin/sh` need not be Bash. Quoting, globs, whitespace handling, and process exit codes can change what you execute. |
| PowerShell 7 | You administer Windows or already work with object-shaped cmdlet output; PowerShell also runs on other platforms. | The cmdlet pipeline passes objects; native-program boundaries are different. Windows-only providers and modules are not made portable just by installing PowerShell on Linux. |
| Python 3 | You parse CSV, files, time values, or offline HTML, and need a well-documented standard library and fast iteration. | Runtime/version mismatch, dependencies, and assuming a parser or downloaded file is safe. |
| JavaScript / Node.js | Your team already uses JavaScript and needs an event or JSON consumer, or a CLI near an existing web application. | Browser APIs and Node APIs are not interchangeable. Pin the runtime and distinguish CommonJS from ES modules. |
| Go | You want a compiled CLI with simple deployment and good standard-library support for streaming and structured data. | Build for the target OS and architecture. C interoperability may introduce native-library dependencies. |
| Rust | You need a compiled parser or long-lived CLI and want safe-code memory-safety guarantees. | These guarantees don't remove logic errors, resource exhaustion, or risks in unsafe code. See the [Rust section](../../Programming/Rust/README.md). |
| SQL with SQLite | You need joins, grouping, or audit-friendly queries over records, not process orchestration. | SQL syntax and types vary across engines. Bind parameters and distinguish null results from missing rows. |
| `jq` / `awk` | Use jq for a small JSON transformation and awk for predictable text fields or fixed delimiters. | Don't split CSV blindly on commas: quoted commas and multiline fields are legal CSV. Shell quoting for jq filters varies. |
| C / C++ | You must integrate with native interfaces or maintain a legacy utility. | Explicitly review buffer bounds, ownership, compiler flags and target ABI. Prefer a safer language for a new parser unless an integration constraint requires otherwise. |

<a id="design-an-interchange-contract"></a>
## 🏗️ Design An Interchange Contract

Try the contract with a second runtime: the [PowerShell inventory lab](./worked-labs.md#4-powershell-swap-the-consumer-without-changing-the-python-producer) reads the same Python-produced records as the Node.js tool.

Two tools can usually work together without sharing source, types, or runtimes. They need to agree on the boundary.

1. **Inputs:** command arguments, a local file, or standard input. Publish supported encodings, size limits, and what an empty input means. Do not pass secrets as command arguments.
2. **Structured output:** machine-consumable records on stdout, diagnostics on stderr. Use UTF-8; make row boundaries explicit (CSV with a real parser, JSON arrays, or one JSON object per line).
3. **Meaning:** version the schema; describe required fields, allowed values, units, timezone and case sensitivity. Use ISO 8601 with an offset for time; use strings for identifiers that must retain leading zeros or exceed safe JavaScript integer precision.
4. **Failure:** document exit codes and whether output is atomic. A nonzero exit must not look like successful zero results. Validate before consuming; move or publish outputs only after success.
5. **Provenance:** attach a digest or immutable reference for the source, record the tool version, and distinguish observation from inference. A digest identifies bytes; it does not authenticate where they came from.
6. **Limits:** bound input and diagnostics; plan timeouts, permissions and cleanup. Prefer files or well-defined protocols to interpolating data into a command string.

<a id="compatible-and-incompatible-combinations"></a>
### Compatible & Incompatible Combinations

| Combination | Works when | Common failure / fix |
|---|---|---|
| Bash → Python → Node | The shell passes quoted arguments and both tools share JSON Lines schemas. | A banner on stdout breaks parsing. Keep logging on stderr. A simple pipe can start the consumer even if the producer fails; stage first where output integrity matters. |
| PowerShell → Python or Go | Pass data arguments separately. Serialize shape explicitly before handing it to a native executable. | A formatted table is not structured data. Write UTF-8 JSON and pass a file path for reliable cross-version behavior, especially across Windows PowerShell 5.1 and PowerShell 7. |
| Python → SQLite | Use the driver and bound placeholders. | JSON nulls, SQL NULL, and missing fields are distinct. Review types and transaction boundaries. |
| Go or Rust → existing C library | You match OS, architecture, ABI and calling conventions. | A process boundary with a file or stdin contract is easier to isolate than a foreign-function interface; use FFI only when needed. |
| `sh` → a Bash script | Execute it with Bash or honor a correct interpreter line. | Running `sh bash-script.sh` overrides the interpreter request; Bash-specific syntax may fail. |
| Windows command line → portable CLI | The executable and arguments are appropriate for the current shell. | Quoting and path syntax differ between cmd.exe, PowerShell, and Bash. Test each supported entry point; don't assume command strings are portable. |

### Operational Controls

Start with one wrapper, one real parser, and a clear success check. Add a second runtime only when it earns its maintenance cost. If you invoke another program, pass an argument list (Python's `subprocess.run([...], check=True, timeout=...)`), keep shell evaluation off, and use a trusted executable. That does not remove the need to validate allowed argument values, control where binaries come from, and run without unnecessary privileges.

For repeat jobs, log schema version, tool version, source fingerprint, output row count, and exit status. Store timestamps in UTC or with an explicit offset. Don't log raw customer exports, secrets or access tokens. Use a private staging area and delete transient material under the applicable retention policy.

Primary references: [Python argparse](https://docs.python.org/3/library/argparse.html), [Bash reference manual](https://www.gnu.org/software/bash/manual/bash.html), [Microsoft: PowerShell pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines), [Node.js process](https://nodejs.org/api/process.html), [Go encoding/json](https://pkg.go.dev/encoding/json), [SQLite CLI](https://www.sqlite.org/cli.html), [jq manual](https://jqlang.org/manual/).

## 📎 See Also

- [Worked Labs: Local Inventory, Backup Review & Saved HTML](worked-labs.md)
- [CLI Recipes & Reusable Templates](recipes-and-templates.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
