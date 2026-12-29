# ⌨️ CLI & Reproducible Development Environments

**Advanced developer handbook:** [Compiler optimization & build caching](Handbook/compiler-optimization-and-caching.md) · [Reusable AI skills & instructions](Handbook/reusable-ai-development-skills.md).

**Developer handbook:** [Software Engineering & Developer Productivity Handbook](Handbook/README.md) · [Applied reference](Handbook/code-intelligence-and-builds.md).

[Programming Hub](./README.md) · [Development Techniques](./development-techniques.md) · [Testing & Delivery](./testing-and-delivery.md) · [AI Coding](./ai-assisted-development.md)

**Network equipment CLI:** [OpenWrt, MikroTik and Cisco reference library](../Documentation/Network-CLI/README.md).

## 🎯 Purpose

Set up productive development workstations without mixing dependencies, administrative credentials or customer data.

<a id="workstation-profiles"></a>
## 👥 Workstation Profiles

| Profile | Starting stack | Boundary |
|---|---|---|
| Windows IT | Windows Terminal, PowerShell, Git, Python, editor | Test Windows-only scripts on a Windows VM |
| Linux / macOS | Native shell, Git, Python, jq, ripgrep, editor | Keep OS packages separate from project dependencies |
| Windows plus Linux tools | WSL 2 and a supported distribution | WSL is not a dedicated malware sandbox |
| Remote lab | SSH into a restricted VM or container | Separate lab, production and customer networks |
| Firmware | Vendor SDK, pinned toolchain, serial monitor, test board | Verify hardware behavior on physical test devices |

Install tools from trusted package sources or verified vendor downloads. Review publisher, architecture and version, and verify checksums or signatures when available. Do not blindly pipe installers into a privileged shell.

On supported Windows hosts, Microsoft documents `wsl --install`; administrator rights and a restart may be required. Verify using `wsl --list --verbose`. See [Microsoft WSL](https://learn.microsoft.com/en-us/windows/wsl/install).

<a id="cli-toolbox"></a>
## ⌨️ CLI Toolbox

| Command | Purpose |
|---|---|
| `git status --short` | Review changed files |
| `git diff --check` | Detect whitespace errors in unstaged changes |
| `git diff --cached` | Review staged changes |
| `rg -n 'TODO' .` | Search with line numbers; normally respects ignore rules |
| `git grep -n 'TODO'` | Search tracked files |
| `jq -e '.schema_version == 1' report.json` | Check a JSON condition |
| `python -m venv .venv` | Create isolated Python environment |
| `shellcheck script.sh` | Static shell script analysis |
| `python -m pytest -q` | Run pytest when installed |
| `pre-commit run --all-files` | Run reviewed configured hooks |

Terminal multiplexers, fuzzy finders, file finders, diff viewers and task runners are optional improvements. Use the existing [CLI field reference](../Documentation/devhints-cli-field-reference.md) and [CLI programming labs](../Data-Engineering/CLI-Programming/README.md) for worked examples.

### Additional Tools & Environment Checks

| Tool | Example / purpose |
|---|---|
| [mise](https://mise.jdx.dev/) | Project tool versions, environment and tasks; inspect configuration before trusting it |
| fzf / fd / bat | Fuzzy search, file discovery and syntax-highlighted viewing |
| Make / just | Project task runners; review recipes before running |
| GitHub CLI | `gh pr status` — inspect PRs; `gh auth status` — verify login |
| tmux | `tmux new -s dev` — persistent terminal session |
| PowerShell | `Get-ChildItem -File` — object pipeline |
| Language server | Go to definition, rename, diagnostics |
| Debugger | Python `pdb` — inspect execution |

Check `git --version`, `gh --version`, `python3 --version` and Git author configuration. Keep Linux-heavy WSL projects in the Linux filesystem for typical Linux tool performance. Windows PowerShell 5.1 and PowerShell 7 differ; BSD and GNU utilities can differ on macOS and Linux. Review dotfiles and startup scripts; use `.editorconfig` where useful. Verify SSH host keys and use scoped credentials. [GitHub CLI manual](https://cli.github.com/manual/).

<a id="project-bootstrap"></a>
## 📦 Project Bootstrap

### Suggested Project Layout

```text
project/
  README.md
  AGENTS.md
  src/
  tests/
  fixtures/
  docs/
  scripts/
  .github/workflows/
  .editorconfig
  .gitignore
  .env.example
```

Use only placeholder values in `.env.example`. Add the language-native manifest and lockfile; keep generated output separate. Document supported OS and architecture. Use the same build and test tasks locally and in CI. On macOS, install Xcode Command Line Tools when required. Use a credential manager or passphrase-protected SSH key and separate customer credentials. Diagnose wrong runtimes with PATH and version checks; diagnose platform-specific builds using lockfiles and OS dependencies. Avoid shell tracing around secrets. Never make destructive commands silently more permissive with aliases.

Keep a README with setup and test commands, declared runtime requirements, reviewed dependency lockfiles where supported, example configuration without real secrets, tests and a dedicated output directory. A gitignore is not a security boundary. Separate project environments from system Python.

For an existing uv project with a reviewed lockfile and declared pytest dependency:

```bash
uv sync --locked
uv run --locked python -m pytest -q
```

`--locked` fails if the lock is missing or inconsistent with project metadata; `--frozen` uses the lock without checking consistency. Locking does not pin the operating system or all build inputs. See [uv documentation](https://docs.astral.sh/uv/concepts/projects/sync/).

### New Python Project

For a new Python project, after installing uv from official instructions:
```bash
uv init --app example-tool
cd example-tool
uv add --dev pytest
uv lock
uv sync --locked
# Add tests before running this command:
uv run --locked pytest
```
pytest returns nonzero when no tests are collected. Commit pyproject.toml and uv.lock, not the virtual environment. Follow the existing package manager in established projects; venv is also valid. Do not install packages into an OS-managed Python interpreter.

### Other Language Ecosystems

| Ecosystem | Inputs | Check |
|---|---|---|
| Python / uv | pyproject.toml, uv.lock | uv sync --locked |
| Node / npm | package.json, package-lock.json | npm ci |
| Rust | Cargo.toml, Cargo.lock for applications | cargo test --locked |
| Go | go.mod, go.sum | go test ./... |
| C/C++ | CMake/toolchain and dependency manifest | Separate build directory |
| PowerShell | Script and module version requirements | Tests on supported versions |

Lockfiles do not guarantee identical builds across OS/architecture/toolchains. Dependency installation can execute code. Verify provenance and record OS, compiler, flags and artifact digest.

<a id="parallel-work-using-git-worktrees"></a>
## 💻 Parallel Work Using Git Worktrees

From a clean repository with a new branch name and nonexistent sibling path:

```bash
git status --short
git worktree add -b fix/report ../report-fix HEAD
git worktree list
```

Worktrees separate checkouts but share Git objects and refs. They are not security boundaries. Remove a clean finished worktree with `git worktree remove ../report-fix` after preserving its work. See [git worktree](https://git-scm.com/docs/git-worktree).

<a id="development-containers--remote-environments"></a>
## 🚨 Development Containers & Remote Environments

A [Development Container](https://containers.dev/) definition can make dependencies and editor settings reproducible. Pin reviewed images by digest where practical and inspect lifecycle scripts and extensions. Avoid privileged containers, host Docker socket mounts and sensitive home-directory mounts. Use a VM when stronger isolation is required.

Use a restricted account for remote development, separate CI and deployment credentials, and review SSH agent forwarding, network access, bind mounts and telemetry.

<a id="daily-workflow"></a>
## 🔄 Daily Workflow

1. Inspect the current base and create a small branch or worktree.
2. Bootstrap reviewed dependencies and run baseline tests.
3. Implement one coherent change and its regression tests.
4. Run formatting, linting, tests and relevant security checks.
5. Review staged changes, then open a PR.
6. Retain logs and decisions; clean up scratch resources.

<a id="primary-references"></a>
## 📚 References

- [VS Code Dev Containers](https://code.visualstudio.com/docs/devcontainers/containers/)
- [Microsoft WSL environment setup](https://learn.microsoft.com/en-us/windows/wsl/setup/environment)
- [Git worktree](https://git-scm.com/docs/git-worktree)
- [Ripgrep](https://github.com/BurntSushi/ripgrep)
- [jq manual](https://jqlang.org/manual/)
- [ShellCheck](https://www.shellcheck.net/)
- [pre-commit](https://pre-commit.com/)
- [pytest](https://docs.pytest.org/en/stable/)
- [Development Containers](https://containers.dev/)
- [Microsoft WSL](https://learn.microsoft.com/en-us/windows/wsl/install)
- [uv locking and syncing](https://docs.astral.sh/uv/concepts/projects/sync/)

**Verification status (2026-12-07):** Primary documentation checked; commands depend on installed tools and project layout. No workstation provisioned.

<a id="related-guides"></a>
## 📎 See Also

- [Issue-to-release workflow](./development-workflow.md)
- [Windows security workstation](../Homelab/windows-security-workstation.md)
- [VS Code](../Documentation/vscode.md)

- [Rust](Rust/README.md)
- [OPSEC](../OPSEC/README.md)
- [Supply-chain assessment](../ContainerSecurity/software-supply-chain-assessment.md)
- [Circuit design](../HardwareHacking/CircuitDesign/README.md)
- [Documentation resources](../Documentation/README.md)
- [Scripts collection](../Scripts/README.md)
- [Homelab](../Homelab/README.md)
- [Container security](../ContainerSecurity/README.md)
- [AI coding and local inference](./ai-assisted-development.md)
- [Code recipes](./code-recipes.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
