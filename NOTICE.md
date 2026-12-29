# Licensing Notice

Copyright © 2025–2026 Jon-Eric Pienkowski, [Pacific Northwest Computers](https://pnwcomputers.com).

This repository uses two licenses for **original work by the copyright holder**, and leaves
third-party material under its owners' terms. When a file's own header or a nearby notice
says something different, that statement wins over this page.

_Last reviewed: 2026-12-28_

## What each license covers

| Material | License | File |
|---|---|---|
| Original written content: Markdown guides, playbooks, checklists, templates, glossary and the SVG diagrams in `assets/diagrams/` | [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/) | [LICENSE](./LICENSE) |
| Original source code and configuration: scripts and programs (`.py`, `.sh`, `.ps1`, `.go`, `.rs`, `.c`, `.js`, `.mjs`, `.scad`), lab code, `tools/`, `tests/`, GitHub Actions workflows and the `Makefile`, except the files listed under *Not covered by either license* | [MIT License](https://opensource.org/license/mit) | [LICENSE-CODE](./LICENSE-CODE) |

Code blocks inside Markdown guides may be used under either license.

### How to give credit (CC BY 4.0)

Attribution that satisfies CC BY 4.0 looks like this:

> "Guide title" by Jon-Eric Pienkowski / Pacific Northwest Computers, from the
> [Ultimate Cybersecurity Master Guide](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE),
> licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes were made.

Say whether you changed the material, and link to the license.

## Not covered by either license

The licenses above, as granted by Pacific Northwest Computers, do not cover the following. Each item
stays under its owner's terms, which are named where they are known.

### Files that carry their own copyright or license header

Any file whose header names another author or license keeps that author's terms. This includes
the archived `Scripts/GO/` collection, where many files carry headers such as
"Copyright (c) 2012–2016, AverageSecurityGuy", "LCI Technology Group, LLC" or
"Tenable Network Security". See the [archive inventory](./Scripts/GO/ARCHIVE-INVENTORY.md)
for per-file attribution.

### Code adapted from *Violent Python*

These files are adapted from the code for *Violent Python* by TJ O'Connor (Syngress, 2012),
by way of the Python 3 conversion in [EONRaider/violent-python3](https://github.com/EONRaider/violent-python3).
That project's own notice says "NO OPEN-SOURCE LICENSE IS GRANTED" and points to the publisher for
any use beyond personal study. The files are **not** offered under the MIT License:

`Scripts/Python/` —
`anon_browser.py`, `anon_google.py`, `bt_find.py`, `bt_scan.py`, `dup.py`, `exif_fetch.py`,
`find_ddos.py`, `fire_catcher.py`, `geo_ip.py`, `geo_print.py`, `google_earth_pcap.py`,
`google_json.py`, `google_jumbled.py`, `image_mirror.py`, `kitten_test.py`, `link_parser.py`,
`ninja_print.py`, `nmap_scan.py`, `pdf_read.py`, `port_scan.py`, `print_direction.py`,
`proxy_test.py`, `rfcomm_scan.py`, `sdp_scan.py`, `send_mail.py`, `skype_parse.py`,
`sniff_hidden.py`, `sniff_probe.py`, `spoof_detect.py`, `test_domain_flux.py`,
`test_fast_flux.py`, `test_sniff.py`, `twitter_class.py`, `twitter_geo.py`,
`twitter_interests.py`, `twitter_recon.py`, `uav_sniff.py`, `useragent_test.py`, `view_page.py`,
`virus_check.py`, `vuln_scanner.py`.

### Code from *Black Hat Bash*

These files are copied or lightly changed from the code for *Black Hat Bash* by Nick Aleks and
Dolev Farhi (No Starch Press, 2024), published at
[dolevf/Black-Hat-Bash](https://github.com/dolevf/Black-Hat-Bash). They stay under that project's
MIT License, **Copyright (c) 2024 Dolev Farhi**. The full notice is in
[Black-Hat-Bash-MIT.txt](./Scripts/third-party-licenses/Black-Hat-Bash-MIT.txt), and each file's first
lines name its source:

- `Scripts/Bash/` —
  `Examples/file_search.sh`, `Examples/if_else.sh`, `Examples/integer_compare.sh`,
  `Examples/local_scope.sh`, `Examples/string_compare.sh`, `Examples/until_loop.sh`,
  `Examples/user_input.sh`, `Examples/while_loop.sh`, `check_root_user.sh`, `curl_banner_grab.sh`,
  `curl_fetch_robots_txt.sh`, `directory_indexing_scanner.sh`, `exercise_solution.sh`,
  `exit_codes.sh`, `gtfobins_search.sh`, `home_DIR_accesschk.sh`, `host_notify.sh`,
  `http_status_code.sh`, `ip_check.sh`, `multi-host_ping.sh`, `multi_host_ping.sh`,
  `netcat_banner_grab.sh`, `network_port_watch.sh`, `nmap_to_portfiles.sh`, `nmap_to_profile.sh`,
  `os_detect_local.sh`, `os_detection.sh`, `ping_with_arguments.sh`, `port_services_scan.sh`,
  `port_watchdog.sh`, `robottxtfetch.sh`, `server_site_DIR_scan.sh`
- `Scripts/C/` — `get_user.c`, `getuser.c`, `system_sleep.c`, `systemsleep.c`

### PowerShell port scanners (GPL-3.0)

`Scripts/PowerShell/port-scan-tcp.ps1`, `port-scan-tcp-compat.ps1` and `port-scan-udp.ps1` are modified
versions of the scanners in
[InfosecMatter/Minimalistic-offensive-security-tools](https://github.com/InfosecMatter/Minimalistic-offensive-security-tools).
The originals are licensed under the GNU General Public License, version 3, so these three files are
too, and **not** under MIT. The license text is in
[InfosecMatter-GPL-3.0.txt](./Scripts/third-party-licenses/InfosecMatter-GPL-3.0.txt).

### Code from averagesecurityguy/scripts

`Scripts/Bash/bad_service.sh`, `Scripts/Bash/nmapscan.sh` and much of the archived `Scripts/GO/`
collection come from [averagesecurityguy/scripts](https://github.com/averagesecurityguy/scripts).
Unless a file says otherwise, they stay under that project's terms, Copyright LCI Technology Group, LLC,
kept in [averagesecurityguy-scripts-LICENSE.txt](./Scripts/third-party-licenses/averagesecurityguy-scripts-LICENSE.txt).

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
