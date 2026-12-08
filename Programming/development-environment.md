# CLI & Reproducible Development Environments

Set up productive development workstations without mixing dependencies, administrative credentials or customer data.

[Programming Hub](./README.md) · [Development Techniques](./development-techniques.md) · [Testing & Delivery](./testing-and-delivery.md) · [AI Coding](./ai-assisted-development.md)

## Workstation Profiles

| Profile | Starting stack | Boundary |
|---|---|---|
| Windows IT | Windows Terminal, PowerShell, Git, Python, editor | Test Windows-only scripts on a Windows VM |
| Linux / macOS | Native shell, Git, Python, jq, ripgrep, editor | Keep OS packages separate from project dependencies |
| Windows plus Linux tools | WSL 2 and a supported distribution | WSL is not a dedicated malware sandbox |
| Remote lab | SSH into a restricted VM or container | Separate lab, production and customer networks |
| Firmware | Vendor SDK, pinned toolchain, serial monitor, test board | Verify hardware behavior on physical test devices |

Install tools from trusted package sources or verified vendor downloads. Review publisher, architecture and version, and verify checksums or signatures when available. Do not blindly pipe installers into a privileged shell.

On supported Windows hosts, Microsoft documents `wsl --install`; administrator rights and a restart may be required. Verify using `wsl --list --verbose`. See [Microsoft WSL](https://learn.microsoft.com/en-us/windows/wsl/install).

## CLI Toolbox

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

## Project Bootstrap

Keep a README with setup and test commands, declared runtime requirements, reviewed dependency lockfiles where supported, example configuration without real secrets, tests and a dedicated output directory. A gitignore is not a security boundary. Separate project environments from system Python.

For an existing uv project with a reviewed lockfile and declared pytest dependency:

```bash
uv sync --locked
uv run --locked python -m pytest -q
```

`--locked` fails if the lock is missing or inconsistent with project metadata; `--frozen` uses the lock without checking consistency. Locking does not pin the operating system or all build inputs. See [uv documentation](https://docs.astral.sh/uv/concepts/projects/sync/).

## Parallel Work Using Git Worktrees

From a clean repository with a new branch name and nonexistent sibling path:

```bash
git status --short
git worktree add -b fix/report ../report-fix HEAD
git worktree list
```

Worktrees separate checkouts but share Git objects and refs. They are not security boundaries. Remove a clean finished worktree with `git worktree remove ../report-fix` after preserving its work. See [git worktree](https://git-scm.com/docs/git-worktree).

## Development Containers & Remote Environments

A [Development Container](https://containers.dev/) definition can make dependencies and editor settings reproducible. Pin reviewed images by digest where practical and inspect lifecycle scripts and extensions. Avoid privileged containers, host Docker socket mounts and sensitive home-directory mounts. Use a VM when stronger isolation is required.

Use a restricted account for remote development, separate CI and deployment credentials, and review SSH agent forwarding, network access, bind mounts and telemetry.

## Daily Workflow

1. Inspect the current base and create a small branch or worktree.
2. Bootstrap reviewed dependencies and run baseline tests.
3. Implement one coherent change and its regression tests.
4. Run formatting, linting, tests and relevant security checks.
5. Review staged changes, then open a PR.
6. Retain logs and decisions; clean up scratch resources.

## Related Guides

- [Scripts collection](../Scripts/README.md)
- [Homelab](../Homelab/README.md)
- [Container security](../ContainerSecurity/README.md)
- [AI coding and local inference](./ai-assisted-development.md)
- [Code recipes](./code-recipes.md)

## Primary References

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


---

[Programming Hub](./README.md) | [Master Index](../README.md) | [Role Navigation](../START_HERE.md) | [Legal Notice](../LEGAL.md)
