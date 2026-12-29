# 🤝 Contributing to the ULTIMATE CYBERSECURITY MASTER GUIDE

Thank you for your interest in contributing. This is a living knowledge base maintained by
[Pacific Northwest Computers (PNWC)](https://pnwcomputers.com) and kept accurate through
community input.

---

## ⚖️ Legal and Responsible Use

Please review the repository's [Legal and Responsible Use Notice](../LEGAL.md). It is informational guidance, not a contribution contract.

By submitting a contribution, you confirm:
- The content supports **lawful education, defensive security, or authorized security testing**
- You have the right to contribute the material (no plagiarism, no stolen code)
- You are not submitting malware, backdoors, or tools designed solely for malicious use
- You understand that unauthorized activity may violate applicable laws, contracts or provider terms; consequences depend on the facts and jurisdiction

---

## 📜 Licensing of Contributions

By opening a pull request you agree that your contribution is offered under the license of the material it changes: [CC BY 4.0](../LICENSE) for written content and diagrams, [MIT](../LICENSE-CODE) for code. Do not submit material you did not write unless its license allows redistribution; if you include third-party work, name the author, source and license in the file and in your PR description. See [NOTICE.md](../NOTICE.md).

## 📋 What We Accept

### ✅ Welcome

| Type | Examples |
|---|---|
| Broken link fixes | A tool URL changed, a GitHub repo moved |
| Factual corrections | Wrong command syntax, outdated version info, wrong tool description |
| New tool entries | Actively maintained, legitimate security tools not already listed |
| New scripts | Security automation, recon, defensive tooling - with full documentation and legal warnings |
| Typos / formatting | Grammar, markdown rendering issues, heading fixes |
| New guides | Homelab procedures, IR playbooks, OSINT methodology |
| Compatibility updates | New distro support, updated firmware versions in hardware guide |

### 🚫 Will Not Accept

- Malware, trojans, ransomware, or tools with no legitimate security use
- Scripts with hardcoded targets or credentials
- Obfuscated code of any kind
- Content copied from books without proper attribution and fair use justification
- Exploits targeting specific named organizations
- Material that conflicts with the [Legal and Responsible Use Notice](../LEGAL.md) or these contribution rules

---

## 🔧 How to Submit a Fix or Contribution

### For Small Fixes (broken links, typos, wrong commands)

1. Click **Edit this file** (pencil icon) on the relevant page in GitHub
2. Make your change
3. At the bottom, select **"Create a new branch for this commit and start a pull request"**
4. Title your PR clearly: `fix: broken link to Amass repo` or `fix: typo in OSINT guide`
5. Submit - it'll be reviewed and merged quickly if it's accurate

### For Larger Contributions (new scripts, new guides, new sections)

1. **Fork** the repository
2. Create a branch named descriptively: `add/nuclei-v3-notes` or `fix/wireless-tool-links`
3. Make your changes following the style guide below
4. **Test** anything executable in an isolated environment before submitting
5. Submit a pull request with:
   - What you added/changed and why
   - Confirmation you tested it (if code/scripts)
   - Attribution if referencing external sources

---

## 📐 Style Guide

### Markdown Formatting

- Use **tables** for tool listings, not bare bullet lists
- Use `code blocks` for all commands, file paths, and code
- Headers: `##` for main sections, `###` for subsections - don't skip levels
- Keep lines reasonably wrapped - no 500-character single lines
- Badge syntax: `![Badge](https://img.shields.io/badge/...)` - use sparingly

### Navigation for New or Moved Documents

- Add a clickable entry to the nearest section index; plain filename text is not a navigation link.
- For a new section, link its index from the root README and add a relevant route in START_HERE.md.
- Lay out a new section README in the [section landing-page order](../STYLE_GUIDE.md#5-cross-referencing--navigation) and run `python tools/check_page_layout.py`.
- Start a new guide from the [guide template](../metadata/guide-template.md), run `python tools/check_page_layout.py --fix-contents`, and add its labels to [`metadata/pages.yml`](../metadata/README.md#label-a-guide).
- Add related-guide links where they help readers follow prerequisites or a companion workflow; include a route back to the section index.
- After a rename or move, update incoming links, heading fragments, and relative paths in the moved document itself.
- Confirm the full internal link check and changed-document Markdown lint pass. A passing link check alone does not detect documents missing from indexes.

### Script Standards (if contributing to `Scripts/`)

Every contributed script should begin with a language-appropriate header or documentation comment that states its purpose, usage, requirements, and any authorization or safety limits that apply. For example, a Bash script can use:

```bash
# Script: your_script.sh
# Purpose: What it does in one sentence
# Usage: ./your_script.sh [options]
# Requirements: Required dependencies
# Scope: Run only against systems you own or are authorized to assess
```

Scripts must also:
- Handle errors explicitly, using conventions appropriate to the language (for example, `set -euo pipefail` where appropriate for Bash)
- Provide a help or usage explanation when the script accepts user options
- Avoid hardcoded credentials and real targets; use clearly reserved examples or explicit user-supplied scope
- Show an authorization warning for scripts that perform security testing or network activity
- Include evidence of isolated lab checks, or be clearly labeled as untested/historical rather than a supported executable

### Tool Entries

When adding a tool to any guide, use this format:

```markdown
| [Tool Name](https://tool-homepage.com) | Brief one-line description | Distro/platform |
```

Always link to the **official homepage or official GitHub repo** - not forks, mirrors, or third-party sites.

### Attribution

- If referencing a book: include Author, Title, Publisher, Year
- If referencing a tool: link to the official repo and credit the author
- If referencing your own original work: note it as such

---

For repeatable local checks, use [Maintainer Operations](../Repo-Reports/maintenance/REPOSITORY-MAINTENANCE-OPERATIONS.md) and the [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md). Pull request checks and Markdown lint are not substitutes for source verification or safe runtime testing.

## 🗂️ Where Things Go

| Content Type | Location |
|---|---|
| Bash/Python/PowerShell/C scripts | `Scripts/<Language>/` |
| Linux installer/automation | `Scripts/` |
| OSINT tools, methodology | `OSINT/` |
| Homelab setup guides | `Homelab/` |
| Incident response procedures | `IncidentResponse/` |
| OPSEC practices | `OPSEC/` |
| Field playbooks | `PlayBooks/` |
| Pre/post engagement checklists | `Checklists/` |
| Hardware/firmware compatibility | `firmware-hardware-compatibility.md` |
| AI/LLM security workflows | `AI/` |
| Reference PDFs | `PDF/` |
| Command references, cheat sheets | `Documentation/` |

---

## 🐛 Reporting Issues

Use GitHub Issues for:
- **Broken links** - title: `broken link: [description]`
- **Outdated information** - title: `outdated: [tool/section name]`
- **Missing content suggestions** - title: `suggestion: [what and where]`
- **Script bugs** - title: `bug: [script name] - [what it does wrong]`

Use the issue templates provided - they keep reports consistent and actionable.

| Issue Template | When To Use |
| --- | --- |
| [Bug Report](ISSUE_TEMPLATE/bug_report.md) | Reproducible script, guide or automation defects |
| [Content Suggestion](ISSUE_TEMPLATE/content_suggestion.md) | Coverage, discoverability and cross-reference improvements |
| [Outdated Content](ISSUE_TEMPLATE/outdated_content.md) | Outdated versions, links or instructions |
| [Verification Finding](ISSUE_TEMPLATE/verification_finding.md) | Evidence-backed errors in technical claims or commands |

[Complete Documentation Index](../DOCUMENTATION_INDEX.md) · [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md).

---

## 📬 Contact

For anything that doesn't fit a GitHub Issue:

- **GitHub:** [@Pnwcomputers](https://github.com/Pnwcomputers)

---

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)*
