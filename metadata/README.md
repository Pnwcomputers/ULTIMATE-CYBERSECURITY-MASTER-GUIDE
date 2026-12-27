# 🏷️ Guide Metadata

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Roles, levels, evidence status and ATT&CK references for the guides, kept in one checked file**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![Section](https://img.shields.io/badge/Section-Metadata-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Describe guides in one place without adding a block of metadata to the top of every page. GitHub draws YAML front matter as a table above the title, so the labels live here instead.

## ⚙️ Function

| File | What It Holds |
|---|---|
| [pages.yml](./pages.yml) | The labels, one block per page. This is the only file here you normally edit |
| [vocabulary.json](./vocabulary.json) | Allowed roles, levels and evidence statuses, plus the default roles for each folder |
| [duplicates-allowlist.json](./duplicates-allowlist.json) | Pages allowed to share text, with the reason and a ceiling |
| [attack-techniques.json](./attack-techniques.json) | ATT&CK technique names and status, used to check IDs offline ([license](./ATTACK-LICENSE.txt)) |
| [pages.json](./pages.json) | Generated export of every guide for scripts, search tools and AI assistants |
| [guide-template.md](./guide-template.md) | Starting point for a new guide |

## 🏆 Goal

A reader can filter guides by what they need, and no label claims more than the guide itself says.

## 📋 When To Use

- Adding a guide, or finishing a review of an existing one.
- Changing a guide's evidence status after testing it.
- Pointing a script or assistant at the guide list.

## 📑 Table Of Contents

- [Browse The Guides](#-browse-the-guides)
- [Label A Guide](#️-label-a-guide)
- [Checks](#-checks)
- [See Also](#-see-also)

<a id="browse-the-guides"></a>
## 📂 Browse The Guides

| View | Use It To |
|---|---|
| [By Role](./by-role.md) | Find the sections and guides for blue team, pentesting, OSINT, RF, networking and other work |
| [By Level](./by-level.md) | Find beginner, intermediate or advanced guides |
| [By Evidence Status](./by-evidence.md) | See which guides were lab-tested and which were checked against sources only |
| [By ATT&CK Technique](./by-technique.md) | Find guides that cite a given technique |

These lists only include guides that have been labelled so far. The [Complete Documentation Index](../DOCUMENTATION_INDEX.md) lists every page.

<a id="label-a-guide"></a>
## 🏷️ Label A Guide

1. Open [pages.yml](./pages.yml) and add a block in alphabetical order. Every field is optional; add only what the page supports.
2. Run `python tools/guide_metadata.py`. It checks the block and rebuilds the browse pages.
3. Commit `pages.yml` together with the regenerated files.

```yaml
SDR/hackrf.md:
  level: intermediate
  evidence: source
  evidence_quote: "no HackRF hardware was available to execute these procedures during authoring"
  variants: [PlayBooks/HackRFAuditPlayBook.md]
```

| Field | Rule |
|---|---|
| `roles` | Only needed when the folder's default roles do not fit |
| `level` | `beginner`, `intermediate`, `advanced` or `all-levels` |
| `time` | Such as `30 min`, `2-4 h` or `3 days`; add it only when someone has timed it |
| `evidence` | A status from the [Verification Protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md#evidence--confidence-labels); `lab` and `production` also need a Verification Record on the page or a link to the [lab matrix](../Documentation/LAB-VERIFICATION-MATRIX.md) |
| `evidence_quote` | The page's own words, copied exactly. If the page changes, the check fails until both agree again |
| `attack` | ATT&CK technique IDs the page cites. Revoked and unknown IDs are rejected |
| `variants` | On a canonical page only: shorter or alternate versions of it. Both pages must link to each other |

Titles and review dates are not entered here. They are read from each page, so they cannot drift.

> [!NOTE]
> The first labels came from what the repository already stated: difficulty from the PlayBooks and SDR indexes, evidence from each guide's own review note, and technique IDs from the text. Folder roles are an editorial choice. No guide was re-tested to add them.

<a id="checks"></a>
## ✅ Checks

| Check | What It Catches |
|---|---|
| `python tools/guide_metadata.py --check` | Unknown values, missing pages, outdated quotes, revoked technique IDs, one-way variant links and stale browse pages |
| `python tools/check_cross_file_duplicates.py` | Two guides sharing more long text than the allow-list permits |

Both run on pull requests. `pages.json` also holds every title and review date, so it is refreshed by the weekly housekeeping pull request instead of failing a pull request that edits a page.

When MITRE publishes a new ATT&CK version, follow the steps at the top of [update_attack_reference.py](../tools/update_attack_reference.py).

<a id="related-files"></a>
## 📎 See Also

- [Style & Maintenance Guide](../STYLE_GUIDE.md)
- [Contributing Guide](../.github/CONTRIBUTING.md)
- [Duplication measurement, December 2026](../Repo-Reports/audits/DUPLICATION-MEASUREMENT-2026-12-25.md)

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
