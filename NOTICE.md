# Licensing Notice

Copyright © 2025–2026 Jon-Eric Pienkowski, [Pacific Northwest Computers](https://pnwcomputers.com).

This repository uses two licenses for **original work by the copyright holder**, and leaves
third-party material under its owners' terms. When a file's own header or a nearby notice
says something different, that statement wins over this page.

_Last reviewed: 2026-12-07_

## What each license covers

| Material | License | File |
|---|---|---|
| Original written content: Markdown guides, playbooks, checklists, templates, glossary and the SVG diagrams in `assets/diagrams/` | [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/) | [LICENSE](./LICENSE) |
| Original source code and configuration: scripts and programs (`.py`, `.sh`, `.ps1`, `.go`, `.rs`, `.c`, `.js`, `.mjs`, `.scad`), lab code, `tools/`, `tests/`, GitHub Actions workflows and the `Makefile` | [MIT License](https://opensource.org/license/mit) | [LICENSE-CODE](./LICENSE-CODE) |

Code blocks inside Markdown guides may be used under either license.

### How to give credit (CC BY 4.0)

Attribution that satisfies CC BY 4.0 looks like this:

> "Guide title" by Jon-Eric Pienkowski / Pacific Northwest Computers, from the
> [Ultimate Cybersecurity Master Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE),
> licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes were made.

Say whether you changed the material, and link to the license.

## Not covered by either license

The licenses above grant nothing for the following. Each item stays under its owner's terms.

### Files that carry their own copyright or license header

Any file whose header names another author or license keeps that author's terms. This includes
the archived `Scripts/GO/` collection, where many files carry headers such as
"Copyright (c) 2012–2016, AverageSecurityGuy", "LCI Technology Group, LLC" or
"Tenable Network Security". See the [archive inventory](./Scripts/GO/ARCHIVE-INVENTORY.md)
for per-file attribution.

### Code adapted from *Violent Python*

These files are adapted from the code for *Violent Python* by TJ O'Connor (Syngress, 2012),
by way of a Python 3 conversion whose repository states no license. They are **not** offered under
the MIT License:

`Scripts/Python/` — `anon_browser.py`, `anon_google.py`, `geo_ip.py`, `geo_print.py`,
`google_earth_pcap.py`, `google_json.py`, `google_jumbled.py`, `image_mirror.py`,
`kitten_test.py`, `link_parser.py`, `port_scan.py`, `proxy_test.py`, `twitter_class.py`,
`twitter_geo.py`, `twitter_interests.py`, `twitter_recon.py`, `useragent_test.py`,
`view_page.py`

### MITRE ATT&CK data

`metadata/attack-techniques.json` and the technique names in `metadata/by-technique.md` come from
[MITRE ATT&CK](https://attack.mitre.org/) and stay under [MITRE's terms](./metadata/ATTACK-LICENSE.txt).
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

### Third-party PDFs

Every PDF in [`PDF/`](./PDF/README.md) and the two PDFs in `Documentation/` were written by
others. They are kept as offline references, and the [PDF source register](./PDF/README.md#-source-register)
names each author and original source where it could be identified. The copyright stays with
those authors.

### AI-generated images

The raster images in `assets/` (JPG, PNG and WebP files, apart from the items under *Names, logos and
likeness* below) were generated with AI tools. Under current US law, material generated entirely by AI
without sufficient human authorship is not protected by copyright, so **no copyright is claimed in them**
and you may reuse them freely. To the extent any rights exist in them anywhere, they are offered under
CC BY 4.0 like the rest of the written content. AI images can contain technical errors; see the
[asset index](./assets/README.md#raster-illustrations-in-the-hardware-chapters) for known issues.

### Names, logos and likeness

The Pacific Northwest Computers and PNWC names and logos, the repository banner
(`assets/cybersecurityguide.png`), `assets/pnwc-winpe-builder-header.webp` and the photograph
`assets/jon-pienkowski.webp` are not licensed for reuse. CC BY 4.0 does not grant trademark or
publicity rights in any case.

### Quotations, links and other people's work

Short quotations, product names, linked projects and the books in the bibliography belong to
their owners. Listing them is an acknowledgment, not a license or an endorsement.

## Found something mislabeled?

If a file is yours, or is marked here as original but came from somewhere else, open a
[verification finding](./.github/ISSUE_TEMPLATE/verification_finding.md) issue or use the
contact details on [pnwcomputers.com](https://pnwcomputers.com). It will be corrected or removed.

## Contributions

By opening a pull request you agree that your contribution is offered under the same license as
the material it changes: CC BY 4.0 for written content and MIT for code. See the
[contributing guide](./.github/CONTRIBUTING.md).

## Related Files

- [LICENSE](./LICENSE) (CC BY 4.0) · [LICENSE-CODE](./LICENSE-CODE) (MIT) · [LEGAL.md](./LEGAL.md) (responsible-use notice)

---

[Master Index](./README.md) | [Start Here](./START_HERE.md) | [Documentation Index](./DOCUMENTATION_INDEX.md) | [Legal Notice](./LEGAL.md)
