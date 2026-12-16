# External Link Recheck — December 3, 2026

_Follow-up to the [November 11 audit](EXTERNAL-LINK-AUDIT-2026-11-11.md) for [issue #187](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/187). Source: the scheduled **External links (online, informational)** job, [run 46500083519](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46500083519) on November 30, 2026 (lychee summary: 255 errors; 169 distinct URLs in its per-file list)._

This record covers status and page identity only. It does not certify vendor claims, versions or terms on any page.

## How Each Group Was Checked

| Group (distinct URLs) | Method | Result |
|---|---|---|
| GitHub file links reported 503 (46) | This repository's files through the GitHub contents API; third-party files through `raw.githubusercontent.com` at the same ref and path | 45 exist. The 503s were GitHub throttling the unauthenticated checker. One (Ghidra `InstallationGuide.html`) is a real 404 and is replaced below. |
| Reported 404 (11) | Fetched each page; for moved pages, fetched the replacement or confirmed the source file in the publisher's repository | 6 replaced, 4 load normally, 1 removed with its section (below). |
| Reported 502, connection errors and timeouts (17) | Fetched each page once | See the last table. |
| Reported 403 (87) and 429 (5) | Fetched each page once | 67 load and match, 1 redirect unconfirmed, 24 refused the fetcher; none confirmed dead. See below. |

## Replaced Links

| File | Old URL | Replacement | Evidence |
|---|---|---|---|
| `Algorithms/hexadecimal-and-binary-analysis.md` | `https://vimhelp.org/xxd.txt.html` | `https://github.com/vim/vim/blob/master/runtime/doc/xxd.1` | vimhelp.org has no xxd page; the Vim repository ships the xxd manual page. |
| `Checklists/Linux-Privilege-Escalation.md` (LPE-04) | `hacktricks.wiki/en/linux-hardening/privilege-escalation/wildcards-spare-tricks.html` | `hacktricks.wiki/en/linux-hardening/interesting-files-permissions/wildcards-spare-tricks.html` | Path confirmed in the HackTricks source `src/SUMMARY.md` and `src/linux-hardening/interesting-files-permissions/wildcards-spare-tricks.md`. |
| `Checklists/Linux-Privilege-Escalation.md` (LPE-06, LPE-07) | `hacktricks.wiki/en/linux-hardening/privilege-escalation/index.html` | `hacktricks.wiki/en/linux-hardening/linux-basics/linux-privilege-escalation/index.html` | Path confirmed in `src/SUMMARY.md`; the page has "Writable PATH abuses" and "Scheduled/Cron jobs" sections, named in the checklist. The hacktricks.wiki host refused automated fetches, so the rendered page was not loaded. |
| `Documentation/esp32-security-firmware-catalog.md` | `.../esp32s3/api-guides/ble/ble-introduction.html` | `.../esp32s3/api-guides/ble/overview.html` | ESP-IDF stable page states ESP32-S3 supports Bluetooth LE and that Bluedroid on ESP32-S3 does not support Classic Bluetooth. |
| `ENHANCED_MASTER_GUIDE.md` | `ghidra/blob/master/InstallationGuide.html` | `ghidra/blob/master/GhidraDocs/GettingStarted.md` | File exists on `master`; it contains the "Installing Ghidra" section and the JDK requirement. |
| `SDR/README.md`, `SPECIALIZED_TOPICS_GUIDE.md` | `uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title47-section333...` | `https://www.govinfo.gov/link/uscode/47/333` | GPO permalink loads "§ 333. Willful or malicious interference". |

## Reported 404 But Working

The four NXP links (PN532 data sheet and product page, PN7160 product page, UM10204 I²C specification) load normally in a fetcher. The PN532 page still shows "Not Recommended for New Designs" and recommends PN7160, matching the guide. The 404s were NXP answering the automated checker.

## Removed: Destiny Verify

`ContainerSecurity/software-supply-chain-assessment.md` (added in #822) linked `https://github.com/karany97/destiny` as an MIT-licensed Python 3.10+ CLI. On December 3, `git ls-remote` asked for credentials and raw file requests returned 404, while one web fetch showed a single-commit repository describing a different macOS tool. The link no longer supported the guide's description, so the repository owner had the section and its references in `Compliance/README.md` and `PDF/README.md` removed on December 3.

## Reported 403 And 429: December 3 Recheck

All 92 distinct URLs that lychee reported as 403 (87) or 429 (5) on November 30 were fetched once each on December 3, 2026. No cache, archive or mirror was used for a page that refused the fetcher.

| Result | URLs |
|---|---|
| Loaded and matched the guide's description | 67 |
| Redirected; target not confirmed | 1 |
| Refused the automated fetcher | 24 |
| Not found (404) or different page | 0 |

No link was confirmed dead, so none was replaced.

- **Redirect:** Arm's Serial Wire Debug page (`developer.arm.com/documentation/101416/0100/Debug-ports/Serial-Wire-Debug`) now redirects to the same path on `support.arm.com`, which served a script-only page with no readable content.
- **Withdrawn standard:** `SDR/rfid.md` links ISO/IEC 15693 to `iso.org/standard/73602.html`, which loads but lists ISO/IEC 15693-3:2019 as withdrawn. The page names no replacement; check for the current part before relying on it.
- **Attribution detail:** the DIA statement linked as the "1.7 million document estimate" in `ENHANCED_MASTER_GUIDE.md` loads; the 1.7 million figure appears in Sen. Collins's question in that hearing record rather than in Director Flynn's answer.

These refused the fetcher on December 3 and remain unverified. Other pages on several of the same hosts loaded normally, so these are most likely bot filtering, not removed pages. Check them in a browser.

| URL | Used in |
|---|---|
| `https://docs.nordicsemi.com/bundle/nRF24L01P_PS_v1.0/raw/resource/enus/nRF24L01P_PS_v1.0.pdf` | `Documentation/esp32-security-firmware-catalog.md` |
| `https://doi.org/10.1080/01611194.2022.2160677` | `Cryptography/Classical/mary-queen-of-scots.md`, `Reports/REVIEW_2026-11-19.md` |
| `https://forums.hak5.org/forum/94-bash-bunny/` | `Scripts/Bash/BashBunny/README.md` |
| `https://ftdichip.com/wp-content/uploads/2020/08/DS_FT232R.pdf` | `HardwareHacking/BitPirate.md` |
| `https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF` | `ContainerSecurity/kubernetes.md` |
| `https://media.defense.gov/2026/Jan/12/2003855345/-1/-1/0/20260112_NAGL-HACKETT_RUSSIA-UKRAINEWAR2023_ONLINE_FINAL.PDF` | `SpaceSecurity/PartI.md` |
| `https://mitpress.mit.edu/9780262549028/cryptography/` | `Cryptography/Classical/deciphering-workbook.md` |
| `https://osintteam.blog/master-real-world-web-app-enumeration-with-curl-wget-and-bash-a-step-by-step-guide-5f74ab34e795` | `OSINT/OSINT_CHEATSHEET.md` |
| `https://securitytrails.com/corp/apidocs` | `Documentation/security-public-api-catalog.md` |
| `https://tineye.com/` | `OSINT/awesome-osint-list-curated.md` |
| `https://www.blackhat.com/us-20/briefings/schedule/#a-decade-after-stuxnet-satcom-is-still-broken-20511` | `SpaceSecurity/README.md` |
| `https://www.cisco.com/c/en/us/solutions/small-business/resource-center/networking/how-to-set-up-vlan.html` | `Documentation/network-segmentation-dmz-acl-vlan.md` |
| `https://www.iso.org/standard/27001` | `Compliance/README.md`, `Compliance/frameworks.md` and others |
| `https://www.keysight.com/us/en/cmp/device-security.html` | `HardwareHacking/README.md` |
| `https://www.kroll.com/en/services/cyber/reactive-services/kroll-artifact-parser-and-extractor-kape` | `IncidentResponse/Digital-Forensics/Disks/autopsy_kape.md` |
| `https://www.kroll.com/kape` | `IncidentResponse/Digital-Forensics/README.md` |
| `https://www.ohchr.org/en/publications/policy-and-methodological-publications/berkeley-protocol-digital-open-source` | `OSINT/bellingcat-source-verification.md` |
| `https://www.silabs.com/developer-tools/wireless/bluetooth` | `Documentation/bluetooth-radio-adapter-guide.md` |
| `https://www.tek.com/en/documents/application-note/probing-techniques-accurate-voltage-measurements-power-converters-oscillos` | `HardwareHacking/Chapter2.md` |
| `https://www.tek.com/en/documents/primer/evaluating-oscilloscopes` | `HardwareHacking/Chapter2.md` |
| `https://www.tindie.com/stores/justcallmekoko/` | `Documentation/WiFiMarauder_Guide.md` |
| `https://x.com/vxunderground` | `ReverseEngineering/vx-underground.md` |
| `https://www.gnu.org/software/bash/manual/` | `Documentation/devhints-cli-field-reference.md` |
| `https://www.gnu.org/software/bash/manual/bash.html` | `Scripts/Bash/bash_scripting_cheat-sheet.md` |

## Other Errors From The November 30 Run

| URL | December 3 result |
|---|---|
| `https://mh-nexus.de/en/hxd/`, `https://www.sigstore.dev/`, Analog Devices LTspice page, EM Microelectronic EM4095 page and EM4200 data sheet, `https://nanovna.com/`, `https://tejte.com/?p=38093` | Load normally |
| `https://crt.sh/`, `https://www.inno-maker.com/product/la1010/`, `https://www.smartmontools.org/` | Site up but refuses automated fetches |
| `https://www.qdkingst.com/en/download`, `https://www.beidou.gov.cn/`, `https://www.xgecu.com/EN/`, `https://www.xgecu.com/MiniPro/T48_List.txt` | Unreachable from the checking environment; may be regional or network filtering. Check by hand. |
| Three Washington Post articles in `ENHANCED_MASTER_GUIDE.md` | Refused the automated fetcher (lychee had reported an HTTP/2 protocol error). Check by hand. |

## December 15 Follow-up (Scoped)

Three findings above were revisited against public primary-source content. The historical December 3 observations are retained unchanged.

| Finding | December 15 observation and disposition |
|---|---|
| Withdrawn ISO edition | [ISO/IEC 15693-3:2026](https://www.iso.org/standard/90286.html) identifies itself as edition 4, published May 2026, and lists the 2019 edition as withdrawn. Updated the RFID reference to part 3 specifically. Full normative text and device compliance were not evaluated. |
| Arm SWD redirect | Direct access to the replacement Arm support page returned no readable content in the checking tool. Arm's [Pico learning example](https://learn.arm.com/learning-paths/embedded-and-microcontrollers/rpi_pico/debug/) loaded and identifies SWCLK, SWDIO and ground. Replaced the two guide references with this clearly scoped example and corrected the signal name; no generic pinout or hardware validation inferred. |
| Document estimate attribution | The official [February 11, 2014 Senate hearing](https://www.govinfo.gov/content/pkg/CHRG-113shrg93412/html/CHRG-113shrg93412.htm) contains Clapper's distinction between documents looked at and the unknown number taken. Replaced the misleading DIA link label and clarified the estimate. Direct DIA retrieval remained unavailable. |
| ISO 27001 reference | The [publisher's ISO/IEC 27001 page](https://www.iso.org/standard/27001) loaded and identifies the 2022 ISMS requirements edition. No replacement needed; this does not verify every clause, amendment or compliance claim. |
| Remaining refused links | Direct retrieval of the two GNU Bash manual URLs and the OHCHR Berkeley Protocol page still failed in this checking environment. No dead-link conclusion or replacement without evidence. |

This was a targeted content review, not a new full online link scan. No claim that issue #187 is resolved or that all external references are live. Do not bypass access restrictions; retain inaccessible references for authorized manual review.

---

[Audits index](README.md) · [November 11 Audit](EXTERNAL-LINK-AUDIT-2026-11-11.md) · [HTTP Link Classification](../maintenance/HTTP-LINKS-CLASSIFICATION.md) · [Documentation Index](../../Documentation/README.md)
