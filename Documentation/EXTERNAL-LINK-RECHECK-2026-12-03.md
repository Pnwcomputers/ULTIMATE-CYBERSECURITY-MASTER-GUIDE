# External Link Recheck — December 3, 2026

_Follow-up to the [November 11 audit](EXTERNAL-LINK-AUDIT-2026-11-11.md) for [issue #187](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/issues/187). Source: the scheduled **External links (online, informational)** job, [run 46500083519](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46500083519) on November 30, 2026 (lychee summary: 255 errors; 169 distinct URLs in its per-file list)._

This record covers status and page identity only. It does not certify vendor claims, versions or terms on any page.

## How Each Group Was Checked

| Group (distinct URLs) | Method | Result |
|---|---|---|
| GitHub file links reported 503 (46) | This repository's files through the GitHub contents API; third-party files through `raw.githubusercontent.com` at the same ref and path | 45 exist. The 503s were GitHub throttling the unauthenticated checker. One (Ghidra `InstallationGuide.html`) is a real 404 and is replaced below. |
| Reported 404 (11) | Fetched each page; for moved pages, fetched the replacement or confirmed the source file in the publisher's repository | 6 replaced, 4 load normally, 1 needs an owner decision (below). |
| Reported 502, connection errors and timeouts (17) | Fetched each page once | See the last table. |
| Reported 403 (87) and 429 (5) | Not rechecked one by one | Still unverified host restrictions, as in the November 11 record. |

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

## Open: Destiny Verify

`ContainerSecurity/software-supply-chain-assessment.md` (added in #822) links `https://github.com/karany97/destiny` as an MIT-licensed Python 3.10+ CLI. On December 3, `git ls-remote` asked for credentials and raw file requests returned 404, while one web fetch showed a single-commit repository describing a different macOS tool. The link no longer supports the guide's description. Keeping, rewriting or removing the section (also referenced from `Compliance/README.md` and `PDF/README.md`) is left to the repository owner.

## Other Errors From The November 30 Run

| URL | December 3 result |
|---|---|
| `https://mh-nexus.de/en/hxd/`, `https://www.sigstore.dev/`, Analog Devices LTspice page, EM Microelectronic EM4095 page and EM4200 data sheet, `https://nanovna.com/`, `https://tejte.com/?p=38093` | Load normally |
| `https://crt.sh/`, `https://www.inno-maker.com/product/la1010/`, `https://www.smartmontools.org/` | Site up but refuses automated fetches |
| `https://www.qdkingst.com/en/download`, `https://www.beidou.gov.cn/`, `https://www.xgecu.com/EN/`, `https://www.xgecu.com/MiniPro/T48_List.txt` | Unreachable from the checking environment; may be regional or network filtering. Check by hand. |
| Three Washington Post articles in `ENHANCED_MASTER_GUIDE.md` | Not rechecked (lychee reported an HTTP/2 protocol error, not a status code). |

---

[November 11 Audit](EXTERNAL-LINK-AUDIT-2026-11-11.md) · [HTTP Link Classification](HTTP-LINKS-CLASSIFICATION.md) · [Documentation Index](README.md)
