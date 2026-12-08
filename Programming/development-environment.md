# 💻 CLI & Reproducible Development Environments

_Last reviewed: 2026-12-07 · Install from official sources and verify platform versions._

[Programming Hub](README.md) · [Techniques](development-techniques.md) · [AI coding](ai-assisted-development.md) · [CLI labs](../Data-Engineering/CLI-Programming/README.md) · [Master Index](../README.md)

| Environment | Best fit | Caveat |
|---|---|---|
| Windows + PowerShell 7 | Windows IT and deployment | Windows PowerShell 5.1 differs; test target |
| WSL 2 | Linux tools on Windows | Keep Linux-heavy projects in Linux filesystem; hardware/network differ |
| Native Linux | CLI, servers and containers | Use non-root and supported packages |
| macOS | Unix CLI and Apple development | BSD and GNU tools differ; check architecture |
| Dev container | Repeatable trusted project tooling | Not a VM isolation boundary |
| Disposable VM | Unknown projects, security labs, OS testing | Isolate network, credentials and shares |

On supported Windows systems, if WSL is not installed, run in elevated PowerShell and restart if prompted:
~~~powershell
wsl --install
wsl --list --verbose
~~~
Do not replace existing distributions without inspection. Install Git, a maintained editor, GitHub CLI and project language toolchains from official sources. Use a normal user for daily development and narrowly scoped credentials.

~~~bash
git --version
gh --version
python3 --version
git config --get user.name
git config --get user.email
gh auth status
~~~

## Terminal toolkit

| Tool | Use | Example |
|---|---|---|
| Git | History and review | git diff --stat |
| gh | Issues, PRs, CI | gh pr status |
| ripgrep | Recursive text search | rg -n 'TODO' Programming |
| jq | JSON filtering | jq '.status' report.json |
| PowerShell | Object pipeline | Get-ChildItem -File |
| tmux | Multiple persistent terminal sessions | tmux new -s dev |
| Editor and language server | Navigate, rename, diagnostics | Go to definition |
| Debugger / profiler | Behavior and bottlenecks | Python pdb |

ripgrep normally respects ignore rules and skips hidden files; it is not a complete secret scanner. jq requires JSON. Quote arguments and avoid executing commands copied from untrusted issues or model output.

## Isolated runtime and dependency setup

For a new Python project, after installing uv from official instructions:
~~~bash
uv init --app example-tool
cd example-tool
uv add --dev pytest
uv lock
uv sync --locked
# Add tests before running this command:
uv run --locked pytest
~~~
pytest returns nonzero when no tests are collected. Commit pyproject.toml and uv.lock, not the virtual environment. Follow the existing package manager in established projects; venv is also valid. Do not install packages into an OS-managed Python interpreter.

| Ecosystem | Inputs | Check |
|---|---|---|
| Python / uv | pyproject.toml, uv.lock | uv sync --locked |
| Node / npm | package.json, package-lock.json | npm ci |
| Rust | Cargo.toml, Cargo.lock for applications | cargo test --locked |
| Go | go.mod, go.sum | go test ./... |
| C/C++ | CMake/toolchain and dependency manifest | Separate build directory |
| PowerShell | Script and module version requirements | Tests on supported versions |

Lockfiles do not guarantee identical builds across OS/architecture/toolchains. Dependency installation can execute code. Verify provenance and record OS, compiler, flags and artifact digest.

## Daily repository workflow

~~~bash
git switch -c docs/example-workflow
git status --short
git diff --check
git add -p
git diff --cached
git commit -m "docs: clarify development workflow"
~~~

Use clean worktrees for unrelated tasks, project-specific formatting, lint and test commands, and documented configuration. Keep tokens out of shell history and Git. Review startup scripts and dotfiles. Use .editorconfig where useful.

A devcontainer.json can describe image, tools and setup. Pin reviewed image versions or digests, avoid mounting the host Docker socket or home directory into untrusted workloads. Remote SSH development requires verified host keys and restricted credentials. Prefer isolated VMs for unknown repositories.

CI: checkout → locked dependencies → lint/type checks → unit/integration tests → security checks → build → smoke test → approved release. Set minimal token permissions; pin third-party Actions to reviewed full commit SHAs; never execute untrusted PR code with privileged secrets.

## Primary documentation

[Microsoft WSL](https://learn.microsoft.com/en-us/windows/wsl/install) · [Git](https://git-scm.com/docs/git) · [GitHub CLI](https://cli.github.com/manual/) · [ripgrep](https://github.com/BurntSushi/ripgrep) · [jq](https://jqlang.org/manual/) · [uv lock and sync](https://docs.astral.sh/uv/concepts/projects/sync/) · [Dev Containers](https://containers.dev/) · [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

[CLI field reference](../Documentation/devhints-cli-field-reference.md) · [Homelab](../Homelab/README.md) · [Container security](../ContainerSecurity/README.md) · [Supply-chain assessment](../ContainerSecurity/software-supply-chain-assessment.md) · [Scripts](../Scripts/README.md) · [Rust](../Rust/README.md) · [OPSEC](../OPSEC/README.md)
