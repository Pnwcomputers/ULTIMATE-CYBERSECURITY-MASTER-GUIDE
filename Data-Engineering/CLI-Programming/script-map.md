# 💻 Existing Scripts & Programs By Purpose & Language

[CLI Programming](./README.md) · [Script collection](../../Scripts/README.md) · [Tool pinning policy](../../Scripts/PINNING.md)

## 🎯 Purpose

Help readers find an existing script by purpose, and check it before use.

For every script in the repository grouped by purpose and language, see the generated [Script & Program Index](../../Programming/script-index.md). This is a reader's map, not a blanket runtime or safety endorsement. Existing entries are indexed by purpose and point straight to their code or lab instructions. Some run only on certain platforms, and some historic entries are retired. New examples are local-only and covered by [verification](./worked-labs.md#verify-the-examples).

| Purpose | Language | Start here | Notes |
|---|---|---|---|
| Search this guide offline | Python | [search_docs.py](../../tools/search_docs.py) | Repository search; see its help for options. |
| Check Markdown conventions | Python | [Code-block checks](../../tools/check_markdown_code_blocks.py), [numbered-list checks](../../tools/check_markdown_numbered_lists.py) | Read the CLI options and run against a controlled checkout; these are contributor tools. |
| Run data labs | Python | [Data lab runner](../../tools/run_data_labs.py), [Phase 1](../Phase1/README.md) | See the phase docs for lab inputs and any prerequisites. |
| Label the local operating system | Bash | [os_detect_local.sh](../../Scripts/Bash/os_detect_local.sh) | Small case-dispatch example over the local `uname` result. |
| Stage a validated offline workflow | Bash | [run_inventory.sh](./run_inventory.sh) | New wrapper for this subsection; no network dependency. |
| Convert inventory and page metadata to JSON Lines | Python | [offline_records.py](./offline_records.py) | New standard-library example; local or saved inputs only. |
| Summarize an inventory stream | JavaScript / Node.js | [backup_summary.mjs](./backup_summary.mjs) | New consumer of the versioned inventory schema. |
| Summarize a saved inventory export | PowerShell | [Get-BackupSummary.ps1](./Get-BackupSummary.ps1) | Alternate consumer for the same schema. Uses a literal path, not console redirection. |
| Observe local Windows configuration | PowerShell | [system_enum.ps1](../../Scripts/PowerShell/system_enum.ps1) | Windows only; inspect current source and module assumptions first. Output includes potentially sensitive host details. |
| Inventory Recycle Bin entries | Python | [dump_recyclebin.py](../../Scripts/Python/dump_recyclebin.py) | Windows; read-only; reports accessible entries, not their original paths or deletion times. |
| Triage stored log lines or local file types | Rust | [Log and file labs](../../Programming/Rust/labs/README.md) | Use the synthetic fixtures; triage output is not a malware or incident verdict. |
| Generate file-integrity manifests | Rust | [Integrity lab](../../Programming/Rust/labs/README.md) | Identify the bytes analyzed. Protect expected digests separately if you need trustworthy comparison. |
| Inspect language migration issues | Multi-language / archival | [Historical collection status](../../Scripts/GO/README.md) | Folder name is not language or support metadata; the archive is not a runnable Go package and is not a beginner example. |

Find adjacent guidance: [Bash patterns](../../Scripts/Bash/bash_scripting_cheat-sheet.md) · [CLI field reference](../../Documentation/devhints-cli-field-reference.md) · [Security data feeds](../../Documentation/security-public-api-catalog.md) · [Supply-chain verification](../../ContainerSecurity/software-supply-chain-assessment.md).

<a id="before-using-an-existing-script"></a>
## 💻 Before Using An Existing Script

1. Identify what it reads, writes, starts and contacts. Do not run examples just because their filename looks benign.
2. Check runtime, supported OS/architecture, required privileges and dependencies.
3. Inspect how credentials and records are handled. Test on synthetic artifacts before exercising rights in a real environment.
4. Compare output to expected results and examine exit status. Record the commit or tool version used.
5. If a script is retired or the original runtime is unsupported, do not revive it to make the catalog look complete. Add a new, bounded, offline alternative when appropriate.

## 📎 See Also

- [Tool Pinning Policy](../../Scripts/PINNING.md)
- [Worked Labs: Local Inventory, Backup Review & Saved HTML](worked-labs.md)
- [Bash Scripting Cheat Sheet](../../Scripts/Bash/bash_scripting_cheat-sheet.md)
- [CLI Field Cheat Sheet: Devhints-Informed Quick Reference](../../Documentation/devhints-cli-field-reference.md)
- [Security API Catalog & Integration Cookbook](../../Documentation/security-public-api-catalog.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
