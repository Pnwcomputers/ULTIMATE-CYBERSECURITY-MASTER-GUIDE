# 🔄 Updates, Launchers & Headless Operation

**⚡ Jump to:** [Health Panel Checklist](#️-health-panel-checklist)

> [!NOTE]
> Generic patterns for keeping several cyberdeck hosts (for example a Windows operator console, a Linux laptop and a headless small-board server) on the same code from a **private** Git repository, and for starting everything from one launcher. Adapt names and paths to your own build.

[Cyberdeck Home](../README.md) · [Build & Operations](BUILD_AND_OPERATIONS.md) · [Orchestrated Runs](ORCHESTRATED_RUNS.md) · [Threat-Intel Integration](THREAT_INTEL_INTEGRATION.md) · [Acceptance Tests](ACCEPTANCE_TESTS.md)

## 🎯 Purpose

Describe how cyberdeck hosts are updated, launched and run without a display.

<a id="git-pull-updates"></a>
## 💻 Git-Pull Updates

### Per-Device Read-Only Deploy Keys

Give each host its own SSH **deploy key** on the private repository. Deploy keys are read-only unless write access is ticked when adding them, and a lost laptop can be revoked without touching the others. A deploy key belongs to one repository, so each repository needs its own key.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/deck_deploy -C "deck $(hostname)"
cat >> ~/.ssh/config <<'CFG'

Host github-deck
  HostName github.com
  User git
  IdentityFile ~/.ssh/deck_deploy
  IdentitiesOnly yes
CFG
# Add ~/.ssh/deck_deploy.pub under the repository's Settings → Deploy keys (leave write access off), then:
git remote set-url origin git@github-deck:OWNER/REPO.git
```

On Windows, Git for Windows reads the same `%USERPROFILE%\.ssh\config`. A passphrase is advisable on portable hosts; an unattended update **check** on a headless box needs a key it can use without a prompt.

### What An Update Script Should Do

| Behavior | Reason |
| --- | --- |
| Refuse if tracked files have local edits or the checkout is not on the release branch | Never merge over field changes |
| Fast-forward only | No surprise merge commits on a field host |
| Refresh the virtual environment only when requirement files changed | Fast, offline-tolerant updates |
| Run the offline test suite afterwards and print the previous commit for rollback | A bad update is visible immediately |
| Warn if the local portal is running | New code loads only after restart |
| Never touch case data or ignored local key files | Updates and evidence stay separate |
| `--check` mode that only fetches and lists pending commits | Safe to schedule |

### Make A Plain `git pull` Run It

Git runs a `post-merge` hook after a successful `git pull` (not when the merge stops on conflicts). Keep the hook **in the repository** (for example `.githooks/post-merge`) and enable it once per host with `git config core.hooksPath .githooks`. The hook calls the update script's post-update step. On Windows, Git for Windows runs hooks in its bundled bash, which can hand off to PowerShell.

> [!WARNING]
> Do not update during an active collection. Stop services, update, re-run tests and restart. Hooks execute repository code automatically: enable them only on repositories you control.

<a id="one-launcher-per-host"></a>
## ☁️ One Launcher Per Host

A small menu script (for example `deck` on Linux, `deck.ps1` on Windows) that wraps existing scripts keeps field use simple:

| Command | Action |
| --- | --- |
| `start` / `stop` / `restart` / `status` / `open` | Local portal lifecycle; `stop` reminds the operator that independent hardware must be stopped separately |
| `health` | Code version, local edits, Python/venv, scanner and capture tools, storage space/permissions, intel keys |
| `check` / `update` | Pending updates / apply via the update script |
| `intel <indicator>` / `keys` / `selftest` | Threat-intel lookups and key checks |

Install a desktop/app-menu shortcut that runs `open`, which starts the portal if needed and opens the browser. Shortcuts that run PowerShell scripts remain subject to your execution-policy and signing procedure; do not add a bypass.

<a id="headless-host-as-a-service"></a>
## ☁️ Headless Host As A Service

On a systemd-based headless host, run the portal as a **user** service bound to loopback, plus a timer that only **checks** for updates:

```ini
# ~/.config/systemd/user/deck.service
[Unit]
Description=Cyberdeck local portal (127.0.0.1 only)

[Service]
ExecStart=/bin/bash /path/to/repo/scripts/start.sh --no-browser --data-dir /path/to/unlocked/vault/cases
Restart=on-failure
UMask=0077

[Install]
WantedBy=default.target
```

```ini
# ~/.config/systemd/user/deck-update-check.timer  (pairs with deck-update-check.service running "update --check")
[Timer]
OnCalendar=Mon *-*-* 07:00:00
Persistent=true
RandomizedDelaySec=15m

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now deck.service deck-update-check.timer
loginctl enable-linger "$USER"   # once; lets user services start at boot without a login (may need admin rights)
```

Reach the portal from another machine through an SSH tunnel instead of exposing it on the network:

```bash
ssh -L 8765:127.0.0.1:8765 operator@headless-host   # then browse to http://127.0.0.1:8765/
```

If case storage lives on an encrypted volume, have the service verify the volume is mounted before starting rather than writing to the underlying directory.

<a id="health-panel-checklist"></a>
## ☑️ Health Panel Checklist

| Area | Check |
| --- | --- |
| Code | Branch and commit, local edits, hook enabled, updates waiting |
| Runtime | Python version, project virtual environment active, required packages |
| Tools | Scanner and capture tools present (absence degrades runs, it does not break them) |
| Storage | Free space thresholds, owner-only permissions, mount point of case storage |
| Intel | Key file present and private, providers configured, plaintext-only providers blocked |

## 📎 See Also

- [Build, Bring-Up & Field Operations](BUILD_AND_OPERATIONS.md)
- [One-Click Orchestrated Runs & Result-Driven Pivots](ORCHESTRATED_RUNS.md)
- [Threat-Intel API Integration Pattern](THREAT_INTEL_INTEGRATION.md)
- [Acceptance & Qualification Matrix](ACCEPTANCE_TESTS.md)
- [Hardware Roles & Implementation Status](HARDWARE_AND_STATUS.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
