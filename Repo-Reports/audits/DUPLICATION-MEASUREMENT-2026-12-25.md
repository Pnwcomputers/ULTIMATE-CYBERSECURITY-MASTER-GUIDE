# Duplication Measurement — December 25, 2026

_Last reviewed: 2026-12-25_

Measures how much text the overlapping-looking guides really share, before deciding what to consolidate. Baseline commit: `0a63bec`.

## Method

- **Identical long blocks:** paragraphs, lists, tables and code blocks of at least 150 characters and 18 words that match exactly after links and punctuation are normalized.
- **Shared phrasing:** the share of each page's distinct eight-word sequences that also appear in the other page.
- **Limit:** both find copied text. Neither finds the same idea explained in different words, so a low number does not prove that two guides cover different topics.

## Root Master Guides

| Pair | Shared Phrasing (First / Second) | Identical Long Blocks |
|---|---|---:|
| Ultimate / Enhanced | 0.9% / 0.5% | 1 |
| Ultimate / Cliff Notes | 0.4% / 0.8% | 0 |
| Enhanced / Cliff Notes | 0.2% / 0.6% | 0 |
| Ultimate / Specialized Topics | 0.2% / 0.1% | 0 |
| The other eleven pairs, including both Advanced Techniques parts | 0.2% or less | 0 |

**Result:** no copied text worth consolidating. The one shared block between the Ultimate and Enhanced guides is the authorization notice. No change made.

## Playbook Variants

| Pair | Shared Phrasing (First / Second) | Identical Long Blocks |
|---|---|---:|
| Purple Team Simple / Multi-Platform Scripts | 12.5% / 11.8% | 3 |
| Purple Team Simple / Detailed | 0% / 0% | 0 |
| Purple Team Detailed / Multi-Platform Scripts | 0% / 0% | 0 |
| Incident Response Simple / Enhanced | 16.6% / 10.3% | 3 |

**Result:** the identical blocks are the standard authorization and legal-use notice. The procedures differ, so every variant stays. No change made.

## Other Pairs

| Pair | Shared Phrasing (First / Second) | Identical Long Blocks | Decision |
|---|---|---:|---|
| HackRF playbook / HackRF guide | Near-complete copy | 127 | Consolidated: [the guide](../../SDR/hackrf.md) is canonical and [the playbook](../../PlayBooks/HackRFAuditPlayBook.md) is a run sheet |
| Arch / Linux cheat sheets | 38.2% / 42.8% | 13 | Kept. The Arch page states that it mirrors the Linux page section for section |
| uConsole CM4 / CM5 setup | 21.6% / 21.8% | 5 | Kept as standalone bench guides |
| Network architecture size profiles | Not measured | 4 per pair | Kept as a shared template |
| Seven case studies | Not measured | 3 per pair | Kept as a shared template |
| Data Engineering Phase 2 and Phase 3 guides | Not measured | 3 for most pairs | Kept as a shared template |

Kept pairs are recorded in the [allow-list](../../metadata/duplicates-allowlist.json) with a ceiling. `tools/check_cross_file_duplicates.py` fails a pull request that goes past a ceiling or adds a new pair.

## HackRF Consolidation Record

- The two pages had the same headings. The guide was the newer revision (1.2 against 1.1), with five more figures and corrected sweep-timestamp and antenna-measurement wording.
- One passage existed only in the playbook: the direct-receive `rtl_433` command. It was merged into [section 6.1](../../SDR/hackrf.md#61-sub-ghz-sensors-weather-stations--telemetry) of the guide.
- Text not carried over was wording the guide had already corrected, or notes about where the playbook file should live.
- Every heading address on the old playbook page still resolves, and each one links to the matching section of the guide.

## Open Item

The notice in several playbooks and command references begins its first bullet with "Marauder Use", including pages that have nothing to do with Marauder. It reads like a copied line and is left for an editorial decision.

---

[Audit Records](./README.md) | [Repository Reports](../README.md) | [Guide Metadata](../../metadata/README.md) | [Master Index](../../README.md)
