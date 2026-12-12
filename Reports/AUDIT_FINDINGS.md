# 🔎 Audit Findings Register

> **Historical assessment (August 2026):** These findings describe the earlier review, not the current tree. See the [archived September review](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/de8f58798d20db4fb07f5a9e996ec41ce8f86d6a/REVIEW_2026-09-21.md) for later defects and remediation status.

*Deliverable C of the repository audit. A living register of verified,
evidence-backed findings with recommended corrections, confidence levels, and
proposed actions. Update the **Status** column as items are resolved.*

**Last updated:** 2026-08-03
**Scope of this pass:** repository-wide structural, navigation, and link
integrity. Per-domain factual/safety review (audit scope items 2 & 4) is an
open workstream tracked at the bottom, not yet reflected as line-item findings.

---

## How findings were verified

- **Relative links** — offline resolver over every tracked `.md` file
  (matches the CI `Internal links (offline)` lychee gate). Currently clean.
- **Heading anchors** — a faithful reimplementation of GitHub's `github-slugger`,
  **cross-checked against GitHub's own renderer** via the `POST /markdown` API and
  the live rendered `Accept: application/vnd.github.html+json` output for
  `OSINT/README.md` and `LEGAL.md`. Every anchor claim below was confirmed against
  GitHub's actual generated `id` attributes, not a guessed algorithm.
- **Orphans / missing indexes / insecure links** — filesystem + `grep` sweeps,
  excluding the gitignored nested `osint/` repo and `.git`.

Confidence levels: **High** = mechanically verified against an authoritative
source; **Medium** = verified pattern but individual instances need a human call;
**Low/Editorial** = judgment or preference.

---

## Summary

| ID | Priority | Category | Finding | Count | Confidence | Status |
|----|----------|----------|---------|-------|------------|--------|
| F-01 | High | Navigation | Manual TOC anchors don't match GitHub-generated heading slugs | 198 links / 33 files | High | ✅ Fixed (#24) |
| F-02 | Medium | Navigation | Content directories with no `README.md` index | 9 dirs | High | ✅ Resolved — no action (#26) |
| F-03 | Medium | Navigation | Orphaned docs / broken TOC entry not reachable from any index | 4 | High | ✅ Fixed (#24, #26) |
| F-04 | Medium | Tooling | CI anchor-checking (`--include-fragments`) disabled, so F-01 can regress silently | 1 | High | ✅ Fixed (#24) |
| F-05 | Low | Link hygiene | External links using `http://` where `https://` may be available | 6 hosts | Medium | ✅ Fixed (#25) |
| F-06 | Low | Content | `TODO` / placeholder / `TBD` markers left in published docs | 9 | High | ✅ Resolved — intentional (#25) |
| F-07 | Editorial | Structure | Very large monolithic guides are candidates for splitting | 4 docs | Low | ⏸️ Deferred by owner |
| F-08 | Medium | Duplication | Core topics duplicated across several root "master guide" docs with no canonical source | 6+ topics | High | ✅ Fixed (canonical cross-links) |
| F-09 | Medium | Safety | Inconsistent prominence of the safety/authorization header on offensive docs | ~3 docs | Medium | ✅ Fixed |
| F-10 | Low | Link hygiene | Dead/retired external links (scope 10, online sweep) | 4 fixed, 4 flagged | High | ✅ Fixed dead links; 4 flagged for manual review |
| F-11 | Low | Contradiction | Deprecated tools recommended without caveat in some docs while flagged deprecated in others | 3 tools | High | ✅ Fixed (central GLOSSARY note + inline caveats) |

*Findings F-08–F-09 come from the second audit pass (scope 2/4/11). The
remediation approach for both lives in [AUDIT_REPORT.md](./AUDIT_REPORT.md)
(Cross-Linking Plan and Implementation Roadmap).*

---

## F-01 — Manual TOC anchors don't match GitHub's generated heading slugs

- **Priority:** High **Category:** Navigation / broken internal links
  **Confidence:** High **Status:** ✅ Fixed (#24)
- **Files:** 33 (see per-file breakdown). **Occurrences:** 198 anchor links.
- **Issue:** Hand-authored / tool-generated "Table of Contents" links point at
  anchors that GitHub does not generate, so clicking a TOC entry jumps nowhere.
  The content is still reachable by scrolling, which is why this is High rather
  than Critical.
- **Evidence (authoritative, from GitHub's renderer):**
  - `OSINT/README.md` heading `## 🎯 Overview` renders as
    `id="user-content--overview"` (anchor `#-overview`, **leading dash** from the
    emoji's space), but the TOC links `href="#overview"` — no match.
  - `LEGAL.md` heading `## 📄 Purpose of This Document` renders as
    `id="user-content--purpose-of-this-document"`; the TOC links
    `#purpose-of-this-document` — no match.
- **Three confirmed root causes:**
  1. **Emoji-prefixed headings (bulk: 153 of 198).** `## 🎯 Overview` →
     GitHub anchor `#-overview`. The TOC omits the leading dash. Uniform and
     bulk-fixable.
  2. **Literal `​ - ​` inside a heading (subset of the remaining 45).**
     `### Chapter 1: The New Attack Surface - Thinking in Graphs` → GitHub
     collapses nothing and yields `...surface---thinking...` (triple dash); the
     TOC wrote a single dash. Seen across `AI/offensive_ai.md` (13),
     `Documentation/TOR.md`, `uConsole/*-SETUP.md`, etc.
  3. **Missing / renamed target heading (content-level).** e.g.
     `Tradecraft/network-detection.md:29` links `#tcpdump-field-reference`, but no
     such heading exists — the section is `### tcpdump Essentials`. This one is
     also logged as F-03 because it is a genuine dead TOC entry, not a slug quirk.
- **Recommended correction (pick one, repo-wide for consistency):**
  - **(A) Regenerate the TOCs with a GitHub-accurate slugger** so anchors match
    exactly (including the leading dash for emoji headings). Preserves the emoji
    house style. Recommended.
  - **(B) Drop the manual TOCs** and rely on GitHub's built-in file-header
    table-of-contents button. Lowest maintenance, but removes in-page TOCs for
    readers cloning the repo.
  - **(C) Remove emoji from TOC-target headings only.** Cleanest anchors, but
    changes the visual style the author chose.
- **Proposed action:** implement (A) as a scripted, reviewable pass — one PR per
  file or per section — then enable F-04 to lock it in. Do **not** hand-edit 198
  links; use the verified slugger from the audit tooling.

### F-01 per-file breakdown

| File | Broken anchors | Dominant cause |
|------|----------------|----------------|
| `LEGAL.md` | 20 | emoji headings |
| `Documentation/wireshark.md` | 18 | emoji headings (+1 duplicate `Overview` heading) |
| `AI/offensive_ai.md` | 13 | literal ` - ` in chapter titles |
| `uConsole/README.md` | 10 | emoji headings + ` - ` |
| `SpaceSecurity/README.md` | 8 | emoji headings |
| `OPSEC/README.md` | 8 | emoji headings |
| `Mobile/README.md` | 8 | emoji headings |
| `HardwareHacking/README.md` | 8 | emoji headings |
| `SDR/README.md` | 7 | emoji headings + `&` |
| `PlayBooks/README.md` | 7 | emoji headings |
| `PDF/README.md` | 7 | emoji headings |
| `OSINT/README.md` | 7 | emoji headings |
| `IncidentResponse/SIEM/README.md` | 7 | emoji headings |
| `Checklists/README.md` | 7 | emoji headings |
| `AI/README.md` | 7 | emoji headings |
| `Scripts/README.md` | 6 | emoji headings |
| `IncidentResponse/Endpoint-Visibility/README.md` | 6 | emoji headings |
| `IncidentResponse/Digital-Forensics/README.md` | 6 | emoji headings |
| `ENHANCED_MASTER_GUIDE.md` | 6 | `&` / word-joined section links |
| `IncidentResponse/README.md` | 5 | emoji headings |
| `Homelab/README.md` | 5 | emoji headings |
| `SPECIALIZED_TOPICS_GUIDE.md` | 3 | ` - ` / `+` in headings |
| `SDR/sdr_hacking.md` | 3 | `&` in chapter titles |
| `Documentation/TOR.md` | 3 | ` - ` in headings |
| `Documentation/VPN.md` | 2 | ` - ` in headings |
| `Documentation/README.md` | 2 | emoji headings |
| `Documentation/flipper_zero_guide.md` | 2 | ` - ` in headings |
| `advanced_techniques_supplement.md` | 2 | word-joined section links |
| `uConsole/CM5-SETUP.md` | 1 | ` - ` in heading |
| `uConsole/CM4-SETUP.md` | 1 | ` - ` in heading |
| `Tradecraft/network-detection.md` | 1 | missing target heading (see F-03) |
| `Documentation/references.md` | 1 | emoji heading |
| `advanced_techniques_part2.md` | 1 | word-joined section link |

*Note: a small number may be second-order (e.g. `wireshark.md` has both
`## 🎯 Overview` and a later `## Overview`, so `#overview` currently lands on the
wrong section rather than nowhere). Treat the per-file counts as the work list;
each fix should be visually confirmed in GitHub's preview.*

---

## F-02 — Content directories with no README index

- **Priority:** Medium **Category:** Navigation **Confidence:** High **Status:** ✅ Resolved — no action (#26)
- **Resolution:** Verified that every file in these directories is already linked
  or table-listed from its parent section README, so per-directory index stubs
  would duplicate existing navigation (filler the audit brief forbids). No stubs
  added, confirmed by the maintainer.
- **Issue:** These directories contain published `.md` content but no
  `README.md`, so GitHub shows a bare file list instead of an index. The repo
  already has a strong folder-index house style (see `OSINT/README.md`,
  `IncidentResponse/SIEM/README.md`) to match.
- **Directories (file count):**
  - `IncidentResponse/Digital-Forensics/Disks` (1)
  - `IncidentResponse/Digital-Forensics/LiveData` (1)
  - `IncidentResponse/Digital-Forensics/Memory` (1)
  - `IncidentResponse/Endpoint-Visibility/Linux` (2)
  - `IncidentResponse/Endpoint-Visibility/Windows` (1)
  - `Mobile/OnePlus_A6003` (3)
  - `OSINT/scripts` (3 — files are linked from `OSINT/README.md`, but the folder has no index)
  - `Homelab/workflows` (1)
  - `Scripts/Bash` (1)
- **Recommended correction:** add a short folder-index `README.md` to each,
  following the established template. Single-file leaf dirs (the forensic
  subfolders) are lower priority since the parent section README already links
  them; batch them or fold their content upward.
- **Proposed action:** one PR adding the indexes, grouped by parent section.

---

## F-03 — Orphaned documents and dead TOC entry

- **Priority:** Medium **Category:** Navigation **Confidence:** High **Status:** ✅ Fixed (#24, #26)
- **Resolution:** The Homelab wireless-lab playbook is now linked and correctly
  labelled in `Homelab/README` (#26); the dead `#tcpdump-field-reference` TOC
  entry was repointed to `#tcpdump-essentials` (#24). The remaining scanner
  "orphans" are non-issues: `.github/*` templates are unlinked by design,
  `Documentation/references.md` is table-listed in its section index, and
  `Scripts/GO/shells/README.md` sits under the root-linked `Scripts/GO`.
- **Issue:** Content not reachable from any index page (excludes `.github/*`
  templates, which are correctly unlinked by design).
- **Instances:**
  - `Documentation/references.md` — not linked from `Documentation/README.md` or
    any index. **Action:** add to the Documentation index, or merge into it.
  - `Homelab/workflows/self-hosted_network_attacks.md` — not linked from
    `Homelab/README.md`. **Action:** link from the Homelab index (and give
    `Homelab/workflows/` an index per F-02).
  - `Scripts/GO/shells/README.md` — a nested index whose parent `Scripts/GO/`
    has no README to point at it. **Action:** add a `Scripts/GO/` index or link
    from `Scripts/README.md`.
  - `Tradecraft/network-detection.md:29` — TOC entry `#tcpdump-field-reference`
    targets a heading that does not exist (actual section: `### tcpdump
    Essentials`). **Action:** repoint the link or rename the heading.
- **Recommended correction:** cross-link each from the nearest index; no content
  removal.

---

## F-04 — CI anchor-checking is disabled

- **Priority:** Medium **Category:** Tooling / maintenance **Confidence:** High **Status:** ✅ Fixed (#24)
- **Evidence:** `.github/workflows/link-check.yml` intentionally omits
  `--include-fragments`, and `.markdownlint.jsonc` disables `MD051`
  (link-fragments) — both with comments citing emoji-heading false positives.
- **Issue:** With anchor validation off in both tools, F-01 can regress silently;
  new TOCs won't be caught.
- **Recommended correction:** once F-01 is fixed, enable lychee
  `--include-fragments` (and optionally re-enable `MD051`). Because GitHub's
  slugger keeps the leading dash for emoji headings, the anchors must be made
  correct **first**, or the check will fail on existing files.
- **Proposed action:** sequence after F-01; add as the final PR of that workstream.

---

## F-05 — Insecure `http://` external links

- **Priority:** Low **Category:** Link hygiene **Confidence:** Medium **Status:** ✅ Fixed (#25)
- **Issue:** External links use `http://` where an `https://` equivalent may
  exist. Confidence is Medium because some legacy hardware-vendor sites are
  genuinely HTTP-only — each must be checked, not blindly rewritten.
- **Hosts:** `www.arrl.org/getting-licensed` (×2),
  `dangerousprototypes.com/docs/Bus_Pirate` (×2), `www.xgecu.com/en/download.html`,
  `www.qdkingst.com/en/download`, `www.baudline.com`, `spyonweb.com`.
- **Recommended correction:** verify each host supports HTTPS, then update; if a
  host is HTTP-only, leave it and note why.
- **Proposed action:** low-priority link-hygiene PR.

---

## F-06 — Leftover `TODO` / placeholder markers

- **Priority:** Low **Category:** Content completeness **Confidence:** High **Status:** ✅ Resolved — intentional (#25)
- **Issue:** 9 `TODO` / `FIXME` / `TBD` / placeholder markers remain in published
  docs (excludes the intentional `🔨 Planned` status markers, which are a
  deliberate roadmap convention).
- **Recommended correction:** resolve or convert to tracked issues / `🔨 Planned`
  entries so nothing reads as unfinished mid-page.
- **Proposed action:** triage list; fold into the relevant domain PRs.

---

## F-07 — Very large monolithic guides (editorial)

- **Priority:** Editorial **Category:** Information architecture **Confidence:** Low **Status:** ⏸️ Deferred by owner
- **Issue:** Several root guides are large enough to be hard to navigate in a
  single page: `ENHANCED_MASTER_GUIDE.md` (~123 KB), `LEGAL.md` (~115 KB),
  `SPECIALIZED_TOPICS_GUIDE.md` (~87 KB), `advanced_techniques_supplement.md`
  (~37 KB).
- **Note:** this is a judgment call, explicitly a "do not reorganize for cosmetic
  reasons" area per the audit brief. Splitting has real cost (every inbound link
  and anchor must be updated — and see F-01).
- **Recommended action:** decide per document whether to split into a folder +
  index or keep as-is with a solid in-page TOC (post-F-01). Needs owner input
  before any move.

---

## F-08 — Core topics duplicated across "master guide" docs (no canonical source)

- **Priority:** Medium **Category:** Duplication (scope 11) **Confidence:** High **Status:** ✅ Fixed — additive canonical cross-links were added first (no content removed); the 2026-11-28 canonical-source pass then migrated unique, verified content into the canonical sources and reduced duplicated master-guide sections to summary + canonical link (see the corrected table in [AUDIT_REPORT.md § E](./AUDIT_REPORT.md#e-cross-linking-plan))
- **Issue:** Several core topics are covered in 2–3 root-level guides with no
  designated canonical source, so updates must be repeated or the copies drift.
  Observed overlap (by section headings):
  - **Metasploit** — `ultimate_cybersecurity_master_guide.md`,
    `cybersecurity_cliff_notes.md`, `advanced_techniques_supplement.md`
  - **Buffer overflow / exploit dev** — `ultimate_cybersecurity_master_guide.md`,
    `advanced_techniques_part2.md`
  - **Bash / Python for security** — `ultimate_cybersecurity_master_guide.md`,
    `advanced_techniques_supplement.md`
  - **Mobile** — `ultimate_cybersecurity_master_guide.md`,
    `advanced_techniques_part2.md`, and the `Mobile/` section
  - **OSINT** — `ENHANCED_MASTER_GUIDE.md` (OSINT Mastery) vs the `OSINT/` section
- **Evidence:** H2 heading inventory of the six root guides (documented in the
  Cross-Linking Plan).
- **Recommended correction:** designate a canonical source per topic and convert
  the other copies to a short summary + "canonical reference" link. Full mapping
  in [AUDIT_REPORT.md](./AUDIT_REPORT.md) § E.
- **Proposed action:** one PR per topic; no content deleted — copies become
  summaries that link to the canonical source.

---

## F-09 — Inconsistent safety/authorization header on offensive docs

- **Priority:** Medium **Category:** Safety (scope 4) **Confidence:** Medium **Status:** ✅ Fixed — standard header added to `STYLE_GUIDE.md` §4 and applied to the 5 offensive root guides
- **Issue:** Offensive documents all *reference* authorized use, but the
  prominence is inconsistent — from a full warning block (`SDR/README.md`,
  `SPECIALIZED_TOPICS_GUIDE.md`: ~38 warning-related lines) down to a single
  "authorized" mention in a Goal line (`advanced_techniques_supplement.md`: ~7).
- **Evidence:** warning-term density scan across the offensive root guides.
- **Not** a claim that any doc is warning-*free* — it is a **consistency** issue.
- **Recommended correction:** define one standard safety/authorization header in
  `STYLE_GUIDE.md` and apply it near the top of each offensive doc.
- **Proposed action:** add the standard to the style guide, then apply per doc.
  This **adds** warnings/context; it removes nothing.

---

## F-11 — Deprecated tools referenced without caveat (scope 11, contradiction)

- **Priority:** Low **Category:** Contradiction / consistency (scope 11) **Confidence:** High **Status:** ✅ Fixed
- **Issue:** Three tools are flagged as deprecated in one authoritative place but
  presented as current, without caveat, in other docs — a reader following the
  latter would be misled. Severity varies by how broken each tool is:
  - **CrackMapExec** — caveated in `README.md` and `Tradecraft/active-directory.md`,
    but used without a note in ~10 other files (Homelab 14×, PlayBooks 7×,
    advanced_techniques_part2 5×, ENHANCED 3×, Mobile SOP 3×, others). **Low
    severity** — it is a maintained drop-in rename (`nxc`), so the commands still
    work.
  - **twint** — caveated in `Tradecraft/osint-threat-intel.md`, but listed in an
    `ENHANCED_MASTER_GUIDE.md` install set without a note. **Higher severity** —
    genuinely broken since X's 2023 API lockdown.
  - **gr-gsm** — caveated in `SDR/sdr.md`, but listed without a note in
    `SPECIALIZED_TOPICS_GUIDE.md` and `SDR/README.md` tables. **Higher severity** —
    does not build on GNU Radio 3.10+.
- **Fix (proportionate to severity):**
  - Added a central **"Deprecated / Renamed Tooling"** section to `GLOSSARY.md`
    covering all three — one authoritative, repo-wide status reference. This
    resolves the CrackMapExec case centrally (a rename; per-line notes across 10
    files would be noise).
  - Added inline caveats to the genuinely-broken **gr-gsm** table rows in
    `SPECIALIZED_TOPICS_GUIDE.md` and `SDR/README.md`.
- **Not changed:** individual `crackmapexec` command examples (they work as `nxc`;
  the GLOSSARY now states this), and the `twint` install-list line (mid-code-block;
  covered by the GLOSSARY + the existing osint-threat-intel caveat).
- **Verdict:** contradiction resolved; nothing removed.

---

## F-10 — Dead / retired external links (scope 10, online sweep)

- **Priority:** Low **Category:** Link hygiene **Confidence:** High **Status:** ✅ Dead links fixed; 4 flagged for manual review
- **Method:** full online link sweep (lychee) over all tracked Markdown, then every
  failure re-verified by hand (browser user-agent + DNS check) to separate truly
  dead domains from bot-blocking / transient timeouts. Of ~2040 unique links,
  most "errors" were bot-blocks; the following were confirmed.
- **Fixed — confirmed dead or retired, repointed to verified successors:**
  - `farsightsecurity.com` (NXDOMAIN — Farsight acquired by DomainTools 2021) →
    DomainTools DNSDB. `OSINT/OSINT_TOOLS_CATALOG.md`
  - `community.riskiq.com` (RiskIQ acquired by Microsoft; portal retired) →
    Microsoft Defender Threat Intelligence. `OSINT_TOOLS_CATALOG.md`,
    `Tradecraft/osint-threat-intel.md`
  - `onion.link` (Tor2web deprecated 2019, gateway defunct) → Ahmia.
    `OSINT_TOOLS_CATALOG.md`
  - `zonefiles.io` (NXDOMAIN) → entry kept, dead link removed, alternatives noted
    (WhoisXML API / Whoisds). `OSINT_TOOLS_CATALOG.md`
- **Flagged for manual review — host resolves but blocked automated checks (likely
  fine for humans; NOT changed to avoid breaking working links):**
  `abusix.org` (connection reset — WAF), `emailcrawlr.com` (TLS eof),
  `threatjammer.com` (connection reset), `got-hacked.wtf` (serves a default
  "Plesk" TLS cert — genuinely misconfigured HTTPS, worth a look).
- **Note:** `qdkingst.com` failed in the automated sweep but verified **working**
  by hand — no action (the F-05 HTTPS upgrade stands).

---

## Second-pass verification notes (scope 2/3 — sampled clean)

The second pass **sampled** factual/currency claims; the sample held up, so no
findings were raised for it. Recorded here for honesty about what was checked:

- Version references that looked stale on a grep were individually verified as
  correct: `Python 3.7+` is a *minimum* for Volatility 3; `Ubuntu 18.04/20.04/
  23.04/23.10` appear as *compatibility/availability notes*, not recommendations;
  `Kali 6.12` is a kernel version. **No EOL software is recommended.**
- This was a sample, **not** exhaustive verification — see the open workstream
  below for the remaining systematic accuracy review.

---

## Domain review log (scope 2 & 4, per-domain)

The systematic per-domain review runs one domain at a time; results recorded here
as each completes.

### IncidentResponse — Digital Forensics (2026-08-03)

- **Scope 2 (accuracy):** ✅ Clean. Verified the Volatility 3 command surface in
  `Memory/volatility_cheatsheet.md` against upstream — plugin namespacing
  (`windows.pslist/pstree/psscan/cmdline/netscan/malfind/hashdump/lsadump/
  cachedump`, `windows.registry.*`), render flags (`-r json`), dump syntax
  (`-o <dir> … --dump`), the symbol-pack URL, and acquisition tools (DumpIt,
  WinPMEM, FTK Imager, Magnet, LiME, AVML) are all correct.
- **Scope 4 (safety/forensic soundness):** Strong at the domain level — the
  README, disk, and live-data guides cover order of volatility, write-blocking,
  chain of custody, and hashing. **Fixed:** the memory guide's acquisition
  section didn't remind the reader to hash the acquired image; added an integrity
  / chain-of-custody note cross-linking the README's evidence-handling guidance.
- **Currency:** ✅ Fixed — WinPMEM was attributed to the defunct Rekall project;
  updated to Velocidex (current maintainer).
- **Verdict:** high-quality, factually sound; two small additive corrections.

### IncidentResponse — Endpoint Visibility (2026-08-03)

- **Scope 2 (accuracy):** verified Sysmon install/config commands (`-accepteula -i`,
  `-c`, schemaversion 4.90), auditd rule syntax (`-w … -p wa -k`,
  `-a always,exit -S execve`, `augenrules`, `systemctl … auditd`), and the Sysmon
  and SwiftOnSecurity config download URLs — all correct/live.
- **Fixed (currency / dead links) in `Linux/osquery.md`:**
  - `osquery.io/schema/5.14.0/` returned 404 (verified with curl **and** lychee;
    site content changed since the F-10 sweep) → replaced with the actively
    maintained [Fleet tables reference](https://fleetdm.com/tables).
  - `github.com/kolide/fleet` is **archived** → repointed to the active
    `fleetdm/fleet` (the `fleetdm.com` landing was already linked separately).
- **Scope 4:** deployment-impact / tuning / noise-baseline guidance is present in
  all three endpoint guides — adequate.
- **Verdict:** sound; two dead/stale links fixed in the osquery guide.

### IncidentResponse — SIEM + log aggregation (2026-08-03)

- **Scope 2 (accuracy):** verified install/repo commands, ports, and config across
  Splunk, ELK, Graylog, and Wazuh guides. Splunkbase app IDs and the Elastic /
  Wazuh package repos are valid. `elk_stack.md` pins Elastic `8.12.0` with an
  **exemplary** explicit note pointing at the 9.x line — left as a model to copy.
- **Fixed:**
  - `wazuh.md`: the standalone `wazuh/wazuh-ruleset` repo is **archived** → link
    repointed to the ruleset in the main `wazuh/wazuh` repo.
  - `wazuh.md`: the guide pins Wazuh `4.7.0` (current `4.14.x`, `5.0` beta) with
    no note — added a currency note mirroring the ELK one (pinned artifacts were
    verified still live, so the guide still works as written).
  - `log_agg.md`: the "SANS Log Management Cheat Sheet" link (a blog tag page)
    now 404s → replaced with the authoritative **NIST SP 800-92**.
- **Scope 4:** SIEM guides are defensive infrastructure; risk is deployment/config
  rather than offensive — no safety-header gap.
- **Verdict:** sound; three stale/dead links fixed, one currency note added.
  **IncidentResponse domain review complete.**

### Tradecraft (2026-08-03)

- **Scope 2 (accuracy):** command syntax and tool references check out.
  Deprecations are already well-handled in-place — CrackMapExec carries a note
  that it is archived and `nxc` (NetExec) is the successor; twint/snscrape carry a
  note about X's 2023 API lockdown. No factual defects.
- **Scope 4 (safety):** applied the standard authorization header (F-09) to the
  three dual-use offensive guides that lacked one — `active-directory.md`,
  `av-edr-evasion.md`, `lolbins-lolbas.md`. `c2-frameworks.md` and
  `osint-threat-intel.md` already had one; `network-detection.md` is defensive
  (Zeek/Suricata/packet analysis) and doesn't need the offensive header.
- **Fixed (dead links):** two more rotted SANS blog-tag pages (404) →
  `network-detection.md` now cites **NIST SP 800-86**; `osint-threat-intel.md`
  now points at the stable SANS **posters** landing.
- **Verdict:** sound; safety-header coverage completed for the offensive guides,
  two dead links fixed. **Tradecraft domain review complete.**

### OSINT (2026-08-03)

- **Scope 2 (accuracy):** ✅ well-maintained. Tool-install repos are correct and
  active (theHarvester, sherlock, spiderfoot, Photon — none archived); no
  undocumented dead tools (twint's X-API breakage is already noted). The tools
  catalog had 4 dead links fixed earlier (F-10).
- **Scope 4 (legal/ethical):** ✅ exceptionally strong — 100+ legal/ethical/
  authorization references in `OSINT/README.md` alone, plus per-guide framing.
- **Still flagged (unchanged):** the 5 F-10 hosts in `OSINT_TOOLS_CATALOG.md`
  (abusix.org, threatjammer.com, emailcrawlr.com, got-hacked.wtf, spyonweb.com)
  still resolve but block automated requests even with a browser UA. abusix.org
  is a known-active company, so these read as WAF / datacenter-IP blocking rather
  than dead sites — **not** changed, to avoid removing working resources on weak
  evidence. Worth a human eyeball.
- **Verdict:** high quality; no changes needed beyond the repo-wide SANS sweep.

### SDR / RF (2026-08-03)

- **Scope 2 (accuracy):** ✅ sound. RF/regulatory claims check out (FCC framing,
  APRS 144.390 MHz, band references); tool references current; `gr-gsm`'s
  upstream-unmaintained status is already noted.
- **Scope 4 (safety):** ✅ strong — the domain treats RF transmission as the
  high-risk activity it is. `SDR/README.md` carries a prominent federal-offense
  transmission warning; both `sdr.md` and `sdr_hacking.md` have early RF-safety
  framing and high warning density (jamming/GPS-spoofing/licensing/Faraday-load).
  `sdr_hacking.md` already had a dedicated legal notice — **added the missing
  link to `LEGAL.md`** (the one gap).
- **Links:** ✅ online check clean (0 errors).
- **Verdict:** high quality; one legal-notice link added. **SDR review complete.**

### Mobile (2026-08-03)

- **Scope 2 (accuracy):** **Fixed a factual error** — the OnePlus 6 (codename
  `enchilada`) is model **A6003**, but the directory and most docs used the
  transposed **A3006**. The repo's own `Nethunter_SOP.md` correctly said
  `A6000/A6003`, confirming the typo. Renamed `Mobile/OnePlus_A3006/` →
  `Mobile/OnePlus_A6003/` and corrected every `A3006` reference repo-wide
  (text + ~8 cross-links from START_HERE, wireshark, Ducky/BashBunny READMEs,
  NetworkAuditPlayBook). Rooting commands (`fastboot oem unlock`, dtbo/boot
  flashing, LineageOS 22.2 / TWRP `enchilada`) verified correct.
- **Scope 4 (safety):** ✅ strong — `Rooting.md` is exemplary: an up-front "every
  phase wipes data, back up first, the very first step erases everything" warning
  plus per-phase wipe notes. `mobile_pentest_sop.md` opens with a Legal & Scope
  Verification section.
- **Links:** online check clean (0 errors); all renamed paths re-verified.
- **Verdict:** sound; one real factual fix (device model / directory rename).
  **Mobile review complete.**

### HardwareHacking (2026-08-03)

- **Scope 2 (accuracy):** ✅ verified — the electrical fundamentals are correct
  and precise (logic-level thresholds for 5V TTL / 3.3V LVTTL / 1.8V; the
  level-shifter damage warning; the UART `0x55`='U' framing example). Device and
  tool references (Bus Pirate, GreatFET, JTAGulator, LA1010, T48) are current.
- **Scope 4 (safety):** ✅ strong — high density of electrical/physical safety
  content (ESD, voltage, damage-on-mismatch, fault-injection cautions).
- **Links:** the only failures are Amazon `503` bot-blocks (work for humans) and
  the flaky-but-live `qdkingst.com` — no real dead links.
- **Verdict:** high quality; no changes needed.

### AI (2026-08-03)

- **Scope 2 (accuracy):** ✅ model references current (Claude, Gemini, Groq /
  Llama 3.3 70B, Ollama); 0 dead links.
- **Scope 4 (safety):** strong framing overall ("authorized, ethical, supervised
  use only"). **Fixed:** `offensive_ai.md` (primary-offensive adversarial-ML
  guide) mentioned "authorized" only in prose — added the standard F-09
  authorization header.
- **Verdict:** sound; one safety-header added.

### Remaining domains — batch review (2026-08-03)

SpaceSecurity, uConsole, Documentation, Homelab, Checklists, PlayBooks, Scripts,
PDF reviewed together:

- **Links:** ✅ across 1,393 links the only failure is
  `kookarai.idocker.hacking-lab.com` (a Hacking-Lab training instance with a
  self-signed cert — expected for a lab platform, works for users who accept it).
  No dead links.
- **Scope 4:** every offensive / dual-use doc already carries substantial
  authorization framing (7–124 framing lines each: Scripts/README's legal-warning
  section, GO/shells' "AUTHORIZED USE ONLY" banner, the PlayBooks' legal sections,
  the HID-payload READMEs). No header gaps — no changes needed.
- **Verdict:** this was a screening pass for prominent authorization framing, not a systematic review of technical accuracy or destructive-command safety. Later reviews and remediation supersede these observations.

### Repo-wide dead-link sweeps (2026-08-03)

- **SANS `/blog/tag/*` link rot (systematic):** SANS reorganised their blog and
  removed all tag pages. Fixed every occurrence found repo-wide —
  `log_agg.md`, `network-detection.md`, `osint-threat-intel.md`, and
  `Digital-Forensics/Disks/autopsy_kape.md` (→ NIST SP 800-86 / SP 800-92 /
  SANS course & poster landings). No `sans.org/blog/tag/` links remain.

---

## Open workstreams (not yet itemized as findings)

At the time of this August 2026 snapshot, the deeper reviews below remained open.
The earlier domain screening was limited and did not constitute comprehensive
technical verification. Later work supersedes the status statements in this section.

- **Factual & technical accuracy (scope 2)** — a currency pass plus a second-pass
  **sample** have run; the sample was clean (see verification notes above). A
  systematic per-domain verification against vendor/CISA/NIST/OWASP sources is
  still outstanding (roadmap Phase 4).
- **Safety review (scope 4)** — header *consistency* is now tracked as F-09. A
  systematic audit of destructive commands for backup/privilege/rollback notes is
  still outstanding at that time. Later safety remediation superseded the earlier
preference to keep every script functional: scripts with unacceptable risk may be
retired in place as inert notices, with inventories and links updated.
- **Duplication & contradiction (scope 11)** — overlap is now mapped and tracked
  as **F-08**, with a remediation plan in the report. *Contradiction* detection
  (conflicting advice between docs) is still outstanding.
- **Coverage gaps (scope 12)** — assessed; see the Content Expansion Plan in
  [AUDIT_REPORT.md](./AUDIT_REPORT.md) § G (Web App, Cloud, Containers, Crypto,
  Compliance identified as gaps).

---

## Remaining audit deliverables (status)

| Deliverable | Status |
|-------------|--------|
| A. Executive Summary | ✅ [AUDIT_REPORT.md](./AUDIT_REPORT.md) § A |
| B. Repository Map | ✅ Inventory in [AUDIT_REPORT.md](./AUDIT_REPORT.md) § F + per-file breakdown here |
| **C. Findings Register** | **This document** |
| D. Broken-Link Report | Covered here (F-01, F-03, F-05); link-check CI green for relative links |
| E. Cross-Linking Plan | ✅ [AUDIT_REPORT.md](./AUDIT_REPORT.md) § E |
| F. Proposed Information Architecture | ✅ [AUDIT_REPORT.md](./AUDIT_REPORT.md) § F (proposal; owner-gated) |
| G. Content Expansion Plan | ✅ [AUDIT_REPORT.md](./AUDIT_REPORT.md) § G |
| H. Style Guide | Exists (`STYLE_GUIDE.md`); reconciliation with findings tracked in report § G |
| I. Implementation Roadmap | ✅ [AUDIT_REPORT.md](./AUDIT_REPORT.md) § I |
| J. Proposed Changes | Findings F-01–F-06 implemented (PRs #24–#26); F-07 deferred; F-08/F-09 implemented (see summary table) |

---

[Reports index](README.md) · [Master Guide](../README.md)
