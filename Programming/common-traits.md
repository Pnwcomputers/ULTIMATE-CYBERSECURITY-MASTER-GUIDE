# 🛠️ Common Traits: Structure, Building Blocks & Design Principles Shared Across Languages & Disciplines

_Last reviewed: 2026-12-07_

**Additional development resources:** [Practical Programming Techniques](./development-techniques.md) · [Program Lifecycle & Self-Cleanup](./program-lifecycle-and-cleanup.md).

[Programming Hub](./README.md) · [Languages Compared](./languages-compared.md) · [Code Recipes](./code-recipes.md) · [Script Templates](./templates/README.md)

**Prerequisites:** none. This page is the best first read if you already know one language and want to pick up another, or if you work with code-like files (CAD models, detection rules, firmware sketches) without calling yourself a programmer.

## 🎯 Purpose

Teach the structure that well-written programs share, so that a new language is mostly new syntax.

Languages look different, but well-written programs are organized the same way. Learn the shared shape once and every new language becomes a matter of syntax: *where does the header go, how do I import, how do I declare a constant, where is the entry point, how do I report failure?*

![Seven languages side by side, aligned row by row: a header or shebang, imports or includes, constants and configuration, type definitions, functions, an entry point, and an exit status. Bash, PowerShell, Python, Go, C, Rust and JavaScript each fill the same rows with their own syntax, and OpenSCAD and Arduino sketches follow the same top-to-bottom pattern.](../assets/diagrams/programming-common-anatomy.svg)

*The rows are the common traits; the cells are just syntax.*

## 📑 Table Of Contents

- [1. The Shared Layout Of A Program](#-1-the-shared-layout-of-a-program)
- [2. "Define Before Use": Which Languages Care](#-2-define-before-use-which-languages-care)
- [3. One Program, Four Languages](#-3-one-program-four-languages)
- [4. Building Blocks Every Language Has](#️-4-building-blocks-every-language-has)
- [5. Naming & Style Conventions](#-5-naming--style-conventions)
- [6. Shared Habits Of Trustworthy Programs](#-6-shared-habits-of-trustworthy-programs)
- [7. Design Principles That Cross Disciplines](#️-7-design-principles-that-cross-disciplines)
- [8. Learning A New Language In This Order](#-8-learning-a-new-language-in-this-order)
- [See Also](#-see-also)

<a id="1-the-shared-layout-of-a-program"></a>
## 💻 1. The Shared Layout Of A Program

Almost every maintainable script or program, in any language, reads top to bottom in this order:

| # | Section | Purpose | Why It Comes Here |
|---|---|---|---|
| 1 | **Header** | Interpreter line (shebang), purpose, usage, author/licence, exit codes | A reader (or the OS) learns what this is before anything runs |
| 2 | **Imports / includes / settings** | Libraries, modules, strict-mode settings | Dependencies are visible at a glance; missing ones fail immediately |
| 3 | **Constants & configuration** | Limits, defaults, paths, version numbers | One place to change behavior; no "magic numbers" buried in logic |
| 4 | **Types / data structures** | Records, classes, structs, enums | Functions below can refer to them |
| 5 | **Functions** | Small, named, single-purpose units of work | The logic, testable in isolation |
| 6 | **Entry point** | `main()` or the script's top-level body that parses arguments and calls functions | One obvious place where execution starts |
| 7 | **Exit status** | Return a meaningful code | The caller, scheduler or CI learns whether it worked |

### The Same Layout In Each Language

| Section | Bash | PowerShell | Python | Go | C | Rust | JavaScript (Node) |
|---|---|---|---|---|---|---|---|
| Header | `#!/usr/bin/env bash` + comment | Comment-based help `<# .SYNOPSIS #>` | `#!/usr/bin/env python3` + docstring | Package doc comment | Block comment | `//!` crate docs | `#!/usr/bin/env node` + comment |
| Imports / settings | `source lib.sh`, `set -euo pipefail` | `param()` block first, `#Requires`, `Import-Module` | `import x` | `import (...)` | `#include <stdio.h>` | `use std::...;` | `import x from "x"` |
| Constants | `readonly MAX=5` | `Set-Variable -Option ReadOnly` or a plain variable by convention | `MAX = 5` (UPPER_CASE by convention) | `const max = 5` | `#define MAX 5` / `const int` | `const MAX: u32 = 5;` | `const MAX = 5;` |
| Types | — | `class`, `[pscustomobject]` | `@dataclass`, `class` | `type T struct{}` | `struct` | `struct`, `enum` | `class`, object literals |
| Functions | `name() { ...; }` | `function Verb-Noun { }` | `def name():` | `func name()` | `int name(void)` | `fn name()` | `function name()` |
| Entry point | `main "$@"` at the bottom | The script body after the functions | `if __name__ == "__main__":` | `func main()` in `package main` | `int main(void)` | `fn main()` | Top-level code / `main()` call |
| Exit status | `exit 1` | `exit 1` | `sys.exit(1)` | `os.Exit(1)` | `return 1;` from `main` | `std::process::exit(1)` | `process.exitCode = 1` |

Sources: [Python `__main__`](https://docs.python.org/3/library/__main__.html) · [Go spec: program execution](https://go.dev/ref/spec#Program_execution) · [PowerShell about_Functions](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_functions) · [GNU Bash: shell functions](https://www.gnu.org/software/bash/manual/html_node/Shell-Functions.html) · [Rust reference: items](https://doc.rust-lang.org/reference/items.html) · [Node.js process.exitCode](https://nodejs.org/api/process.html#processexitcode_1).

<a id="2-define-before-use-which-languages-care"></a>
## 🔀 2. "Define Before Use": Which Languages Care

Defining things at the top is a *good habit everywhere*, but in some languages it is a *hard rule*:

| Language | Must a function be defined above the line that calls it? | Detail |
|---|---|---|
| **Bash / sh** | **Yes** | The shell reads and executes a script top to bottom, so a function must already be defined when the call line runs ([GNU Bash manual: Shell Functions](https://www.gnu.org/software/bash/manual/html_node/Shell-Functions.html)). That is why scripts put functions first and call `main "$@"` on the last line |
| **PowerShell** | **Yes** (in scripts and script modules) | Microsoft's documentation states that within script files and script-based modules, functions must be defined before they can be called ([about_Functions](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_functions)). The `param()` block must also be the first statement |
| **Python** | **Yes, at the moment the call runs** | `def` is a statement executed at run time. Calling a function on a line above its `def` raises `NameError`; a function *body* may refer to functions defined later, because the body runs only when called. The `if __name__ == "__main__":` block at the bottom avoids the problem |
| **C** | **Must be declared** before use | Since C99 a function must be declared (a prototype or the full definition) before it is called; the full definition can come later. Header files exist to share those declarations |
| **Go** | **No** | Order of top-level declarations does not change meaning (except initialization dependencies) ([Go spec: package initialization](https://go.dev/ref/spec#Package_initialization)); convention still puts types and constants first |
| **Rust** | **No** | Items in a module can appear in any order |
| **JavaScript** | **Function declarations: no** (hoisted). `const`/`let` and arrow functions: **yes** | `function f(){}` is hoisted; `const f = () => {}` is not usable before its line ([MDN: hoisting](https://developer.mozilla.org/en-US/docs/Glossary/Hoisting)) |
| **OpenSCAD** | Parameters for the Customizer must come **before the first module** | The Customizer treats top-level variables declared before the first module as user parameters ([MakerBot Customizer docs](https://customizer.makerbot.com/docs); [OpenSCAD manual: Customizer](https://app.openscad.org/documentation/manual/Customizer.html), OpenSCAD 2019.05+) |

**Rule of thumb for every language:** header → imports → constants → types → functions → entry point. It satisfies the strict languages and makes the relaxed ones easier to read.

<a id="3-one-program-four-languages"></a>
## 💻 3. One Program, Four Languages

The same tiny tool (report which lines of a file are not valid port numbers), written in the shared layout. Section numbers in the comments match the table in section 1. The Python, Bash and Go versions were run against the same input and produced identical results for that input (Go's `strconv.Atoi` also accepts a leading `+`/`-`, so the Go version treats `+80` as valid where Python and Bash reject it).

```python
#!/usr/bin/env python3
"""Report which lines of a port list are not valid TCP/UDP port numbers."""   # 1 header
import sys                                                                   # 2 imports

MIN_PORT, MAX_PORT = 1, 65535                                                # 3 constants


def is_valid_port(text: str) -> bool:                                        # 5 functions
    # isascii() matters: "²".isdigit() is True, but int("²") raises ValueError.
    return text.isascii() and text.isdigit() and MIN_PORT <= int(text) <= MAX_PORT


def main(path: str) -> int:                                                  # 6 entry point
    bad = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            value = line.strip()
            if not is_valid_port(value):
                print(f"invalid: {value}", file=sys.stderr)
                bad += 1
    return 1 if bad else 0                                                   # 7 exit status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
```

```bash
#!/usr/bin/env bash
# Report which lines of a port list are not valid TCP/UDP port numbers.   # 1 header
set -euo pipefail                                                         # 2 settings

readonly MIN_PORT=1 MAX_PORT=65535                                        # 3 constants

is_valid_port() {                                                         # 5 functions
  [[ $1 =~ ^[0-9]+$ ]] && (( 10#$1 >= MIN_PORT && 10#$1 <= MAX_PORT ))
}

main() {                                                                  # 6 entry point
  local value bad=0
  while IFS= read -r value; do
    if ! is_valid_port "$value"; then
      echo "invalid: $value" >&2
      bad=$((bad + 1))
    fi
  done < "$1"
  (( bad == 0 ))                                                          # 7 exit status
}

main "$@"
```

```powershell
<# .SYNOPSIS Report which lines of a port list are not valid port numbers. #>   # 1 header
param([Parameter(Mandatory)][string]$Path)                                      # 2 parameters first
Set-StrictMode -Version 3.0

$MinPort = 1; $MaxPort = 65535                                                  # 3 constants

function Test-ValidPort([string]$Text) {                                        # 5 functions
    $n = 0
    return [int]::TryParse($Text, [ref]$n) -and $n -ge $MinPort -and $n -le $MaxPort
}

$bad = 0                                                                        # 6 script body
foreach ($value in Get-Content -LiteralPath $Path) {
    if (-not (Test-ValidPort $value.Trim())) {
        Write-Error "invalid: $value" -ErrorAction Continue
        $bad++
    }
}
exit [int]($bad -gt 0)                                                          # 7 exit status
```

```go
// Command checkports reports which lines of a port list are not valid port numbers. // 1 header
package main

import ( // 2 imports
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const minPort, maxPort = 1, 65535 // 3 constants

func isValidPort(text string) bool { // 5 functions
	n, err := strconv.Atoi(text)
	return err == nil && n >= minPort && n <= maxPort
}

func main() { // 6 entry point
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	bad := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if value := strings.TrimSpace(sc.Text()); !isValidPort(value) {
			fmt.Fprintln(os.Stderr, "invalid:", value)
			bad++
		}
	}
	if bad > 0 {
		os.Exit(1) // 7 exit status
	}
}
```

Notice what changed (keywords, braces, how errors are reported) and what did not (the order, the separation of "check one value" from "loop over the file", diagnostics on stderr, the exit code).

<a id="4-building-blocks-every-language-has"></a>
## 🛠️ 4. Building Blocks Every Language Has

| Concept | What It Is | Bash | PowerShell | Python | Go |
|---|---|---|---|---|---|
| **Variable** | A named value | `name=value` (no spaces) | `$name = 'value'` | `name = "value"` | `name := "value"` |
| **Constant** | A value that must not change | `readonly` | `Set-Variable -Option ReadOnly` | Convention: `UPPER_CASE` (or `typing.Final`) | `const` |
| **Type** | What kind of data a value holds | Everything is a string (plus arrays) | .NET types: `[int]`, `[string]` | Dynamic, optional hints | Static, checked at compile time |
| **Collection** | Many values | Arrays `("a" "b")`, associative arrays | `@()`, `@{}` | `list`, `dict`, `set` | slice, map |
| **Condition** | Choose a path | `if [[ ... ]]; then` | `if (...) { }` | `if ...:` | `if ... { }` |
| **Loop** | Repeat | `for`, `while` | `foreach`, `ForEach-Object` | `for`, `while` | `for` (Go's only loop keyword) |
| **Function** | Named, reusable unit | `name() { }` | `function Verb-Noun { }` | `def` | `func` |
| **Scope** | Where a name is visible | Global unless `local` | Script / function / global scopes | Function-local unless `global` | Block-scoped |
| **Error handling** | Reacting to failure | Exit status, `set -e`, `trap` | `try/catch`, `-ErrorAction` | `try/except` | Returned `error` values |
| **Input** | Data in | `$1`, `read`, stdin | `param()`, pipeline | `argparse`, `sys.stdin` | `flag`, `os.Stdin` |
| **Output** | Data out | `printf` to stdout | Objects to the pipeline | `print`, `sys.stdout` | `fmt.Println` |
| **Comments** | Notes for humans | `#` | `#`, `<# #>` | `#`, docstrings | `//`, `/* */` |
| **Modules** | Reusable code from elsewhere | `source` | `Import-Module` | `import` | `import` |

### Two Ways Languages Report Errors

| Model | Languages | How It Feels | What To Remember |
|---|---|---|---|
| **Exceptions** | Python, PowerShell (terminating errors), JavaScript, Java, C#, C++ | Code reads straight through; failures jump to the nearest handler | Catch specific exceptions; never swallow them silently |
| **Error values / status codes** | Go (`error`), Rust (`Result`), C (return codes), Bash (exit status) | Every call site decides what to do | Check every one; an ignored error is a silent bug |

Both models end the same way at the program boundary: a **non-zero exit status** and a message on **stderr**.

<a id="5-naming--style-conventions"></a>
## 💻 5. Naming & Style Conventions

| Language | Variables & Functions | Constants | Types / Classes | Official Or Widely Used Guide |
|---|---|---|---|---|
| Python | `snake_case` | `UPPER_SNAKE_CASE` | `CapWords` | [PEP 8](https://peps.python.org/pep-0008/) |
| Go | `mixedCaps`; a **capital first letter exports** the name from the package | `mixedCaps` too | `MixedCaps` | [Effective Go: names](https://go.dev/doc/effective_go#names) |
| PowerShell | Functions `Verb-Noun` with an approved verb; variables `$PascalCase` common | — | `PascalCase` | [Approved verbs](https://learn.microsoft.com/powershell/scripting/developer/cmdlet/approved-verbs-for-windows-powershell-commands) |
| Bash | `lower_snake_case` for locals and functions; `UPPER_CASE` for exported/environment and constants | `readonly UPPER_CASE` | — | [Google Shell Style Guide](https://google.github.io/styleguide/shellguide.html) |
| JavaScript | `camelCase` | MDN uses `camelCase` for `const` too; `UPPER_SNAKE_CASE` for fixed values is a common community convention | `PascalCase` | [MDN code style guide](https://developer.mozilla.org/en-US/docs/MDN/Writing_guidelines/Code_style_guide/JavaScript) |
| Rust | `snake_case` | `SCREAMING_SNAKE_CASE` | `UpperCamelCase` | [Rust API guidelines: naming](https://rust-lang.github.io/api-guidelines/naming.html) |
| C | `snake_case` (common) | `UPPER_CASE` macros | `snake_case` / `_t` suffix (POSIX reserves `_t`) | Project-specific; follow the codebase |

Let a formatter decide spacing: `black`/`ruff format` (Python), `gofmt` (Go), `rustfmt` (Rust), `shfmt` (Shell), `Invoke-Formatter` from PSScriptAnalyzer (PowerShell), `prettier` (JavaScript). Linters catch real bugs: `ruff`, `go vet`, `clippy`, **ShellCheck**, PSScriptAnalyzer, ESLint. This repository runs ShellCheck, `go vet`, `gofmt` and the PowerShell parser in CI for the [Programming section](./README.md).

<a id="6-shared-habits-of-trustworthy-programs"></a>
## 💻 6. Shared Habits Of Trustworthy Programs

These appear in every language and in every program in this section ([Complete Programs](./complete-programs.md)):

| Habit | Implementation In Any Language |
|---|---|
| **Configuration precedence** | Built-in defaults < config file < environment variables < command-line flags. The most specific, most recent instruction wins |
| **Validate at the boundary** | Check arguments, file contents and API responses once, as they enter; trust them inside |
| **Separate logic from I/O** | Pure functions compute; a thin outer layer reads, writes and exits. Pure functions are testable with fixtures |
| **Dry run first** | `--dry-run`, `-n`, `-WhatIf`: show the plan, change nothing |
| **Idempotency** | Running twice gives the same result as running once (create-if-missing, not create-always) |
| **Fail fast, fail loud** | Stop at the first unrecoverable error with a clear message and non-zero exit |
| **Least privilege** | Run as a normal user; elevate only the step that needs it |
| **Log for the next person** | Timestamps in UTC, what was done, to which input, with which version |
| **Version your output** | A `schema_version` field lets consumers detect format changes |
| **Test the edges** | Empty input, malformed input, huge input, Unicode, missing permissions |

<a id="7-design-principles-that-cross-disciplines"></a>
## 🏗️ 7. Design Principles That Cross Disciplines

The same ideas organize good code, good networks, good circuits, good CAD models and good incident playbooks. Recognizing them lets you transfer skill from one field to another.

| Principle | In Programming | In Networking & Cabling | In Electronics & CAD | In Security Operations |
|---|---|---|---|---|
| **Modularity / separation of concerns** (a term popularized by Edsger Dijkstra in 1974) | Functions, modules, packages | VLANs and segmentation; structured cabling's horizontal vs backbone split ([Cabling](../Cabling/installation-environments.md)) | Functional blocks on a schematic; separate OpenSCAD modules per part ([CAD](../CAD/README.md)) | Separate playbooks per incident type |
| **Interfaces & contracts** | Function signatures, APIs, JSON schemas ([Combining Languages](./combining-languages.md)) | Standards such as T568B pinouts and Ethernet categories ([Copper Cabling](../Cabling/copper-network-cabling.md)) | Pinouts, datasheets, connector standards | Data formats agreed between SIEM, EDR and ticketing |
| **Parameters at the top / single source of truth** | Constants and configuration in one place; DRY, "Don't Repeat Yourself" (*The Pragmatic Programmer*, 1999) | One IP address plan and naming scheme | OpenSCAD Customizer variables before the first module; a component values table | One asset inventory everything else references |
| **Least privilege** (Saltzer & Schroeder, 1975) | Run without admin; scoped API tokens | Default-deny firewall rules | Current-limiting and fusing to the minimum needed | Role-based access, just-in-time admin |
| **Defense in depth** | Validation + parameterized queries + output encoding | Segmentation + ACLs + monitoring | Fuses + TVS diodes + enclosure grounding | Prevention + detection + response |
| **Fail-safe defaults** | Read-only and dry-run by default | Ports disabled until assigned | Normally-open relays where safe | Deny by default, alert on change |
| **Naming & labeling** | Consistent identifiers | Labels on both ends of every cable ([Installation Environments](../Cabling/installation-environments.md#labeling--documentation-template)) | Reference designators (R1, C4, U2) | Case IDs, evidence IDs |
| **Version control & change records** | Git commits | Configuration backups and change tickets | Revision letters on drawings | Chain of custody and timelines |
| **Test before release** | Unit tests and fixtures | Cable certification | Bench test and fit check ([CAD fit checks](../CAD/OpenSCAD/03-mockups-and-fit-checks.md)) | Tabletop exercises, detection replay |

### The Same Skeleton Outside "Programming"

| Artifact | Header | Configuration | Building Blocks | Entry Point |
|---|---|---|---|---|
| **[OpenSCAD model](../CAD/OpenSCAD/02-project-structure.md#anatomy-of-a-main-file)** | Comment block with units and licence | Customizer parameters at the top | `module` definitions | The top-level call that renders the assembly |
| **Arduino / ESP32 sketch** | Comment block | `#define` / `const` pins and settings | Helper functions | `setup()` runs once, then `loop()` repeats ([Arduino language reference](https://docs.arduino.cc/language-reference/)) |
| **Sigma detection rule** | `title`, `id`, `description`, `author` | `logsource` | `detection` selections | `condition` |
| **Ansible playbook** | `name`, comments | `vars` | `tasks` and roles | The play targeting `hosts` |
| **Dockerfile** | Comments, `ARG` | `ENV` | `RUN` layers | `ENTRYPOINT` / `CMD` |
| **Incident response playbook** | Purpose, scope, owner | Contacts, severity thresholds | Procedures | The trigger that starts it |

<a id="8-learning-a-new-language-in-this-order"></a>
## 🎓 8. Learning A New Language In This Order

1. Run "hello world" and learn how the **entry point** and **exit status** work.
2. Learn **variables, constants and types**, and how the language represents "nothing" (`""`, `$null`, `None`, `nil`).
3. Learn **conditions, loops and functions**.
4. Learn the **error model** (exceptions or error values) and how to write to **stderr**.
5. Learn how to read **arguments, files and stdin**, and how to emit **JSON**.
6. Learn **imports/modules** and the package manager, and how to pin versions.
7. Learn the official **formatter, linter and test runner**.
8. Rewrite a small program you already know (the port checker above is a good one) and compare.

<a id="see-also"></a>
## 📎 See Also

- [Languages Compared](./languages-compared.md) for when to choose each language
- [Script Templates](./templates/README.md): the shared layout as ready-to-copy skeletons
- [Complete Programs](./complete-programs.md): larger programs that follow every habit above
- [CAD & OpenSCAD](../CAD/README.md) and [Circuit Design](../HardwareHacking/CircuitDesign/README.md) for the same principles in physical design
- [Algorithms](../Algorithms/README.md) for the language-independent logic underneath
- [Glossary](../GLOSSARY.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
