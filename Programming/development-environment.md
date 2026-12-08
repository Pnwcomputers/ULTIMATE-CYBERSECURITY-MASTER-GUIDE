# CLI & Reproducible Development Environments

_Source review: December 7, 2026. Commands are documentation-checked reference examples, not a tested installer._

[Programming Hub](README.md) · [Techniques](development-techniques.md) · [Workflow](development-workflow.md) · [AI Coding](ai-assisted-development.md)

## Workstation Profiles

| Platform | Starting Point |
|---|---|
| Windows | Windows Terminal, PowerShell 7, Git, VS Code; WSL 2 for Linux tasks and native PowerShell for Windows APIs. |
| Linux | Distribution-supported shell, Git, editor, runtime, debugger and package manager. |
| macOS | Terminal, Zsh, Git and Xcode Command Line Tools when required; approved package manager. |
| Shared lab | Isolated VM or reviewed dev container, pinned toolchain, separate credentials and synthetic data. |

Use trusted publisher packages; verify identities, checksums and signatures when available. Keep Linux-heavy WSL projects in the WSL filesystem when using Linux tools. Neither WSL nor an ordinary container should be assumed to isolate hostile code sufficiently: use a dedicated VM and restricted networking.

## CLI Toolbelt

| Tool | Purpose |
|---|---|
| [Git](https://git-scm.com/docs/git) | Version control, branches, worktrees, bisect. |
| [GitHub CLI](https://cli.github.com/manual/) | Issues, pull requests, CI status. |
| [ripgrep](https://github.com/BurntSushi/ripgrep) | Recursive code search; default skips ignored and hidden files. |
| [ShellCheck](https://github.com/koalaman/shellcheck) | Shell static analysis. |
| [mise](https://mise.jdx.dev/) | Project tool versions, environment and tasks. Review configuration before trusting it. |
| [uv](https://docs.astral.sh/uv/concepts/projects/sync/) | Python project environments and lockfiles. |
| [pre-commit](https://pre-commit.com/) | Reviewed pinned local checks; CI remains enforcement. |

Other useful categories: JSON processing (jq), fuzzy search (fzf), terminal multiplexing (tmux), file discovery (fd), syntax-highlighted viewing (bat), task running (Make or just). See the existing [CLI field reference](../Documentation/devhints-cli-field-reference.md). Use aliases and completions, but never make destructive commands silently more permissive.

## Setup & Verification

1. Update OS; use a non-admin account.
2. Install the terminal, editor, Git and necessary runtimes. Record versions.
3. Set Git identity and a credential manager or passphrase-protected SSH key; separate customer and automation credentials.
4. Read cloned project hooks, scripts, lockfiles and editor settings before running them.
5. Create the isolated environment, install from reviewed dependency metadata and run smoke tests.
6. Document the commands, expected output and supported platforms.

From a trusted repository with the tools installed:

```bash
git --version
git status --short
git diff --stat
rg -n 'TODO|FIXME' Programming
gh pr list
```

For an existing uv project with a committed lockfile:

```bash
uv sync --locked
```

This refuses a stale lockfile. Dependency installation may execute build code; review packages first. Pin exact versions when needed; update dependencies in a separate PR. Lockfiles do not guarantee security.

## Project Layout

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

Add the language-native manifest and lockfile, keep generated output outside source, and place only placeholders in the example environment file. Do not commit credentials or real customer data. Let CI call the same build/test tasks as developers.

## Dev Containers & Remote Development

Review images, features, mounts, build commands and lifecycle hooks. Pin reviewed base image digests where appropriate, use non-root accounts and never expose the production Docker socket to untrusted workspaces. Use an isolated VM to analyze hostile software. Access remote development via authenticated SSH or a private network; avoid public editor ports.

Troubleshoot wrong runtimes by checking PATH and versions; machine-specific builds by checking lockfiles and OS dependencies; CI failures by comparing filesystem, environment and runtime differences. Avoid shell tracing around secrets.

## Primary Sources

- [Microsoft WSL setup](https://learn.microsoft.com/en-us/windows/wsl/setup/environment)
- [VS Code Dev Containers](https://code.visualstudio.com/docs/devcontainers/containers/)
- [Microsoft Dev Containers](https://learn.microsoft.com/en-us/windows/dev-environment/docker/dev-containers)
- Tool documentation is linked in the toolbelt.

## See Also

- [Windows security workstation](../Homelab/windows-security-workstation.md)
- [Homelab](../Homelab/README.md)
- [VS Code](../Documentation/vscode.md)
- [CLI programming labs](../Data-Engineering/CLI-Programming/README.md)
- [Container security](../ContainerSecurity/README.md)
- [Software supply chain](../ContainerSecurity/software-supply-chain-assessment.md)

---
[⬅️ Back to Master Index](../README.md) | [🎯 Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
