<a id="script-templates-safe-starting-points"></a>

# 🧩 Script Templates: Safe Starting Points

<!-- section-navigation -->
[Parent Section](../README.md) · [Master Index](../../README.md) · [Start Here](../../START_HERE.md) · [Documentation Index](../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Bash, Python, PowerShell and Go skeletons that start safe**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Section](https://img.shields.io/badge/Section-Programming-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-06_

## 🎯 Purpose

Copy a template instead of starting from an empty file. Each one already does the boring-but-important parts correctly, so your first version is a reviewable tool rather than a one-off.

## ⚙️ Function

Provides Bash, Python, PowerShell and Go skeletons with argument parsing, logging, dry runs and exit codes in place, and explains how to adapt and lint each one.

## 🏆 Goal

Get to a first version that behaves predictably and is easy to review.

## 📋 When To Use

- Starting a new script or small command-line tool
- Bringing an older script up to the same conventions
- Wanting a finished tool instead: see [Complete Programs](../complete-programs.md)

## 📑 Table Of Contents

- [Templates](#-templates)
- [What Every Template Gives You](#-what-every-template-gives-you)
- [How To Adapt A Template](#️-how-to-adapt-a-template)
- [Template Walkthrough: The Bash Skeleton](#-template-walkthrough-the-bash-skeleton)
- [Linting Commands](#-linting-commands)
- [See Also](#-see-also)

## 📄 Templates

| Template | Language | Start It With |
|---|---|---|
| [`bash_template.sh`](./bash_template.sh) | Bash | `cp bash_template.sh ~/bin/my-task.sh && chmod +x ~/bin/my-task.sh` |
| [`python_cli_template.py`](./python_cli_template.py) | Python 3.10+ | `cp python_cli_template.py my_task.py` |
| [`Invoke-Template.ps1`](./Invoke-Template.ps1) | PowerShell 5.1 / 7 | `Copy-Item Invoke-Template.ps1 .\Get-MyThing.ps1` (use an approved verb: `Get-Verb`) |
| [`go_cli_template/`](./go_cli_template/main.go) | Go | Copy the folder, edit the module path in `go.mod`, then `go run . FILE` |

<a id="what-every-template-gives-you"></a>
## 🎁 What Every Template Gives You

Each template follows the cross-language layout described in [Common Traits](../common-traits.md): header, imports and settings, constants, functions, entry point, exit status.

| Feature | Bash | Python | PowerShell | Go |
|---|---|---|---|---|
| Help text | `usage()` + `-h` | `argparse` | Comment-based help (`Get-Help .\X.ps1 -Full`) | `flag.Usage` |
| Input validation | Argument count, readable files | `type=Path`, size cap | `[ValidateScript]`, `[ValidateNotNullOrEmpty]` | Flag checks, exit 2 |
| Dry run | `-n` via `run()` wrapper | Add a `--dry-run` flag (pattern in [tidy_folder.py](../programs/tidy_folder.py)) | `-WhatIf` / `-Confirm` via `SupportsShouldProcess` | Add a flag |
| Diagnostics off stdout | `log()` to stderr | `logging` to stderr | `Write-Verbose` / `Write-Error` streams | `slog` to stderr |
| Structured output | TSV | JSON, JSON Lines or CSV | Objects (caller chooses `Export-Csv` / `ConvertTo-Json`) | JSON Lines |
| Cleanup on exit | `trap cleanup EXIT` | Context managers | `try/finally`, `end {}` | `defer` |
| Strictness | `set -Eeuo pipefail`, `IFS`, `umask 077` | Type hints, frozen dataclass | `Set-StrictMode -Version 3.0`, `$ErrorActionPreference = 'Stop'` | Compiler + `go vet` |
| Exit codes | 0 / 1 / 2 | 0 / 1 / 2 | 0 / 1 | 0 / 1 / 2 |
| Pipeline input | — | `-` for stdin | `ValueFromPipeline` (`Get-ChildItem \| .\X.ps1`) | — |

<a id="how-to-adapt-a-template"></a>
## ✏️ How To Adapt A Template

1. **Rename it and rewrite the header comment** with the one-line purpose, an example and the exit codes.
2. **Replace the core function only** (`process_one`, `analyze`, `Get-FileSummary`). Keep it free of printing and exiting so it can be tested.
3. **List real dependencies** (`require` in Bash) and fail early if one is missing.
4. **Add the side effect last**, behind the dry-run mechanism, and log exactly what changed.
5. **Write one test with a small fixture**, following [`test_programs.py`](../programs/test_programs.py).
6. **Lint it:** `shellcheck`, `python3 -m pyflakes` or `ruff`, `Invoke-ScriptAnalyzer`, `go vet`.

<a id="template-walkthrough-the-bash-skeleton"></a>
## 🔎 Template Walkthrough: The Bash Skeleton

```text
set -Eeuo pipefail   -> stop on errors, unset variables, failed pipe stages; -E keeps the ERR trap in functions
IFS=$'\n\t'          -> unquoted expansions no longer split on spaces
umask 077            -> files the script creates are private
log/debug/die        -> one place to format messages, always on stderr
cleanup + trap EXIT  -> temp folder removed on every exit path
require              -> dependency check before any work
run                  -> executes, or prints with %q quoting in dry-run mode
parse_args           -> getopts with explicit errors and exit 2
process_one          -> the only function you normally rewrite
main                 -> orchestration: parse, check, work, publish atomically
```

<a id="linting-commands"></a>
## ✅ Linting Commands

```bash
shellcheck -S warning Programming/templates/*.sh Programming/programs/*.sh
python3 -m py_compile Programming/templates/python_cli_template.py
(cd Programming/templates/go_cli_template && gofmt -l . && go vet ./...)
```

```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser     # once
Invoke-ScriptAnalyzer -Path .\Programming -Recurse -Severity Warning,Error
```

## 📎 See Also

- **Developer handbook:** [Software Engineering & Developer Productivity Handbook](../Handbook/README.md) · [Applied reference](../Handbook/project-templates.md).
- **Development resources:** [CLI & development environment setup](../development-environment.md) · [Program lifecycle & self-cleanup](../program-lifecycle-and-cleanup.md).
- **Nearby pages:** [Code Recipes](../code-recipes.md) · [Complete Programs](../complete-programs.md)

---

<!-- section-footer -->
[Parent Section](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /section-footer -->
