# 📏 ULTIMATE CYBERSECURITY MASTER GUIDE - Style & Maintenance Guide

## 1. Documentation & Heading Standards
**External writing references:** [Curated technical docs](./Documentation/curated-technical-docs.md) links to [Diátaxis](https://diataxis.fr/) for tutorials/how-tos/references/explanations, the [Google Developer Documentation Style Guide](https://developers.google.com/style) and other examples collected in [Beautiful Docs](https://github.com/matheusfelipeog/beautiful-docs). Treat these as inspiration; repository conventions below take precedence.

- **Title & Headers:** Every Markdown file must begin with a single Level 1 Heading (`# Title`).
- **Heading Title Case:** Capitalize the first letter of each significant word in Markdown headings and use `&` instead of the standalone word `and`. Preserve legitimate casing of technical acronyms and product names (for example, OSINT, SIEM, Wireshark, nzyme, uConsole, IoT, and README.md). Do not modify source code, link destinations, file names, or literal identifiers to enforce display style.
- **Section Headers:** Use Level 2 (`##`) and Level 3 (`###`) headings logically. Do not skip levels (e.g. going from `#` straight to `####`).
- **GitHub Alerts:** Use standard GitHub markdown alerts for notes, tips, warnings, and disclaimers:
  ```markdown
  > [!NOTE]
  > Helpful context or background information.

  > [!TIP]
  > Optimization, shortcut, or best practice.

  > [!WARNING]
  > Prerequisites, software version constraints, or connectivity risks.

  > [!CAUTION]
  > High-risk actions, potentially destructive commands, or legal disclaimers.
  ```

---

### Reader-First Landing Pages

- Put a short purpose and three to six task-oriented entry links before dense reference tables. Section indexes should route to canonical deep guides rather than repeat their contents.
- Use a restrained set of meaningful badges; label exactly what each check verifies. Keep branding and readable headings consistent. Prefer two-column navigation tables and avoid repeated decorative graphics.
- Preserve existing anchors and stable paths. Large README size (48 KiB or more) is a review candidate, not an automatic failure: move or condense duplicated material only after checking inbound links and wiki rendering.
- The editorial inventory reports H1 and large-index signals; review exceptions for templates, image-first introductions, historical records and generated catalogs. Do not bulk-reformat code, evidence or literal identifiers.

## 2. File Naming & Directory Structure

- **Relative Links Only:** Never use root-relative paths starting with `/` (e.g., `/IncidentResponse/SIEM`). Always use relative paths starting with `./` or `../`.
- **Spaces & Special Characters:** Avoid spaces, ampersands (`&`), commas, or non-ASCII characters in filenames. Use hyphens (`-`) or underscores (`_`) instead (e.g., `command-and-control.md`).
- **Case Sensitivity:** Keep folder and file names consistent across OS platforms. Avoid creating duplicate directories differing only by case (e.g. `OSINT/` vs `osint/`).

---

## 3. Script & Code Block Standards

- **Language Specifier:** Always specify the syntax language in fenced code blocks (e.g. `bash`, `python`, `powershell`, `sql`).
- **Safety Disclaimers:** Any script performing credential capture, privilege escalation, or defense evasion must include an explicit disclaimer header:
  ```bash
  # ==============================================================================
  # DISCLAIMER & LEGAL NOTICE:
  # This script is provided STRICTLY for authorized security testing, defense
  # evaluation, and educational purposes in controlled lab environments.
  # ==============================================================================
  ```
- **Preserve useful examples where safe:** Do not remove scripts solely for style or preference. When code presents unacceptable risk (for example, credential theft, persistence, malware delivery, or unbounded disruptive activity), retire it in place with a clear inert notice, preserve the path where practical, and update inventories and links. Warnings alone do not make unsafe functionality appropriate to keep runnable.

---

## 4. Offensive-Content Safety Header

Any guide whose primary subject is offensive or dual-use tradecraft (exploitation,
post-exploitation, evasion, credential attacks, RF transmission, etc.) must open
with a standard authorization callout, placed immediately after the H1 (and any
badge/image block), before the Purpose block. Use the existing alert convention:

```markdown
> [!CAUTION]
> **Authorized use only.** The techniques below are for authorized security
> testing, education, and defensive research. Testing outside your authorization
> may violate applicable law, contracts, or policy; legal requirements depend on
> jurisdiction and circumstances. Obtain written authorization and stay within
> scope. See [LEGAL.md](LEGAL.md).
```

This is a **document-level** complement to the per-script disclaimer in §3 — a
reader landing anywhere in an offensive guide should see the authorization
boundary near the top. It **adds** context; it never replaces or removes content.

---

## 5. Cross-Referencing & Navigation

- **Resource Navigation Tables:** Use two-column Markdown tables (`Resource | Description` or `Goal | Recommended Route`) for collections of navigation links rather than dense inline link paragraphs. Keep one clearly named entry per row and a useful description; for longer task routes, use a numbered `Step | Guide / Activity` table. Keep actual checklists and commands in their appropriate list or code formats.
- **Mobile Readability:** Prefer short labels and two columns in navigation tables; avoid long unbroken URL strings and excessive links in a single cell. Do not convert every instructional list into a table.
- **Anchor Compatibility:** If renaming a heading changes the GitHub-generated fragment, preserve old incoming links with a unique explicit `<a id="old-fragment"></a>` anchor and update local table-of-contents text and targets.
- **Navigation QA:** Run `python tools/audit_documentation_reachability.py --require-discovery` for reachability and review the pull request’s **Internal links (offline)** check for paths and fragments. These checks are complementary: a reachable page can still contain a broken fragment. For emoji headings, copy the fragment from the GitHub-rendered heading link; emoji such as ⚠️ may leave an invisible variation selector in the rendered fragment.
- **Useful Backlinks:** A topic page should link to a prerequisite or next practical step where it helps a reader decide what to do. Add a return link from the related guide when the relationship is useful in both directions. Avoid bulk keyword-based crosslinks.
- **Section landing-page layout:** Use the existing section-title and centered subject-banner pattern, with concise badges, a purpose statement, function, goal, when-to-use guidance, and a task-oriented guide index where useful. Keep existing heading anchors, technical content, review metadata and diagrams intact. For all section/subsection README files, add a marked navigation line immediately below the title and a marked footer at the end. Include the nearest parent section where applicable. For the networking reference library, include a direct Networking Hub return link. Keep utility indexes compact and do not invent verification claims for badges.
- **Navigation Markers:** The following example is for a root-level section directory. Adjust relative depth for nested files. Existing local navigation may remain where it adds distinct topic links.
  ```markdown
  <!-- section-navigation -->
  [Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
  <!-- /section-navigation -->
  ```
- **Navigation Footer:** Long guides should end with a standard navigation footer. Section/subsection README files use the marked variant and the same destinations as their header:
  ```markdown
  ---
  <!-- section-footer -->
  [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
  <!-- /section-footer -->
  ```
- **Networking Navigation:** The [Networking Hub](./Networking/README.md) is the root subject index. The network CLI and architecture directories retain their canonical locations. Add marked `networking-navigation` return links to these guides and to specifically selected network references, not to unrelated documents based on keyword matches. Validate the header/footer and return links with `python tools/check_section_navigation.py` in addition to the full offline link and discoverability checks.
- **Index Coverage:** New guides need a clickable link from their nearest section index. New sections need a route from the root README and a relevant START_HERE.md entry. Keep related-guide links useful and include a return route to the section index.
- **Canonical Pages:** Keep one full copy of a procedure and link to it. When two pages must repeat text, such as standalone field guides, record the reason in [`metadata/duplicates-allowlist.json`](./metadata/duplicates-allowlist.json). When merging a page into another, keep the old file and its heading addresses, pointing to the canonical sections.
- **Moved Content:** Update referring links and the moved document's own relative paths; verify that links labeled as the master index actually target the root README.
- **Authoritative Sources:** When citing CVEs, standards, or vendor documentation, provide direct reference URLs (NIST, CISA, OWASP, MITRE ATT&CK).
- **Related-Content Blocks:** Where useful, guides should end (above the navigation footer) with a `## See also` list of related guides, and advanced guides should open with a short `**Prerequisites:**` line linking to the fundamentals a reader needs first. Define acronyms on first use and link them to [GLOSSARY.md](GLOSSARY.md).

---

## 6. Review Metadata

For actionable validation criteria, evidence statuses, safe placeholders, and closure records, use the [Repository Verification & Content Completeness Protocol](Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md). A heading/date is editorial metadata; it must not imply hardware, production or external API testing that did not take place.

- **Last-Reviewed Line:** Reference and install/tool docs should carry a review date near the top, immediately under the H1 (or under any badge/image block):

  ```markdown
  _Last reviewed: YYYY-MM-DD_
  ```

- **No Front Matter:** Do not add YAML front matter to guides; GitHub draws it as a table above the title. Roles, levels, evidence status and ATT&CK references go in [`metadata/pages.yml`](./metadata/README.md), and `tools/guide_metadata.py` checks them against the page.
- **New Guides:** Start from the [guide template](./metadata/guide-template.md). Existing guides move to it only when they are being rewritten anyway.
- **Meaning:** The date asserts that, as of then, a maintainer verified the doc's links resolve and its commands / versions / product names are current. Update it whenever you re-verify a doc.
- **Rollout:** Apply the line as each doc receives a review pass — do not back-date docs that have not actually been checked.

---

[Master Index](./README.md) | [Start Here](./START_HERE.md) | [Documentation Index](./DOCUMENTATION_INDEX.md) | [Legal Notice](./LEGAL.md)
