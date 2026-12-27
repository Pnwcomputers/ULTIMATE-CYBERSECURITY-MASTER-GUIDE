<a id="printable-network-references"></a>

# 🖨️ Printable Network References

<!-- section-navigation -->
[Networking Hub](../../../Networking/README.md) · [Parent Section](../README.md) · [Master Index](../../../README.md) · [Start Here](../../../START_HERE.md) · [Documentation Index](../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Offline field references, command sheets and evidence worksheets**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../README.md) · [Networking & Network Engineering](../../../Networking/README.md)*

![Focus](https://img.shields.io/badge/Focus-Printable_References-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Practical_Reference-green?style=for-the-badge)
![Use](https://img.shields.io/badge/Use-Authorized_Only-orange?style=for-the-badge)

</div>

---

_Last reviewed: 2026-12-11_

> [!NOTE]
> The sheets are compiled from this library's pages, which are documentation reviews, not tests on live devices. Confirm a command against your platform and software version before relying on it.

## 🎯 Purpose

Provide printable quick references derived from the canonical network guides.

Seven reference sheets laid out for US Letter paper, which also fit A4. Each is a single HTML file with its styles built in: no scripts, no fonts or images fetched from anywhere, so it opens and prints the same without a network connection.

## ⚙️ Function

Index locally viewable HTML sheets and explain how to print and regenerate them.

## 🏆 Goal

Keep concise troubleshooting and protocol references at hand without relying on connectivity.

## 📋 When To Use

Preparing a field kit, study desk or technician reference binder.

## 📑 Table Of Contents

- [The Sheets](#-the-sheets)
- [How To Print](#️-how-to-print)
- [How The Sheets Are Built](#️-how-the-sheets-are-built)
- [What The Sheets Leave Out](#️-what-the-sheets-leave-out)
- [See Also](#-see-also)

<a id="the-sheets"></a>
## 📄 The Sheets

| Sheet | Orientation | Pages, Letter and A4 | What It Covers |
|---|---|---|---|
| [Network troubleshooting triage](troubleshooting-triage.html) | Portrait | 1 | Ground rules, layer-by-layer questions, symptom-to-playbook map, host display commands |
| [Switch inspection commands](switch-commands.html) | Landscape | 1 | Version, port status, VLANs, trunks, MAC table, neighbors and configuration on twelve platforms |
| [Router & firewall inspection commands](router-firewall-commands.html) | Landscape | 1 | Interfaces, ARP, routes, log and configuration on seventeen platforms |
| [Wireshark display filters](wireshark-filters.html) | Landscape | 2 | Seventy-four filters grouped by protocol; print double-sided |
| [Protocol numbers, ports & addresses](protocol-numbers.html) | Portrait | 1 | EtherTypes, IP protocol numbers, ports, multicast and Layer 2 addresses, ICMP and DHCP types |
| [Subnetting & MTU](subnet-mtu.html) | Portrait | 1 | IPv4 prefix table, reserved ranges, IPv6 prefixes, encapsulation overhead, sized-ping arithmetic |
| [Evidence worksheet](evidence-worksheet.html) | Portrait | 1 | A fill-in record of the problem, the flow, observations, reasoning and change control |

GitHub shows HTML files as source. To use a sheet, download or clone the repository and open the file in a browser.

<a id="how-to-print"></a>
## 🖨️ How To Print

1. Open the HTML file in a current browser.
2. Print, with paper size **Letter** or **A4**. The sheet sets its own orientation and 0.45-inch margins and leaves the paper size to the print dialog.
3. Set scale to 100% and turn off the browser's own headers and footers.
4. Print the Wireshark sheet double-sided, flipped on the long edge.

Page counts in the table were measured twice by printing each sheet to PDF: with headless Microsoft Edge on Windows on 2026-12-11 at Letter, and with headless Chromium 158 on Linux on 2026-12-12 at both Letter (8.5 × 11 inches) and A4 (210 × 297 mm). The counts were the same in every case, and the Linux run used substitute fonts (Liberation Sans and DejaVu Sans Mono) because the preferred ones are not installed there. Other browsers and fonts can still shift a line or two. The sheets were not printed on paper for this review.

<a id="how-the-sheets-are-built"></a>
## 🏗️ How The Sheets Are Built

All content lives in [sheets.json](sheets.json). [build_printables.py](build_printables.py) turns it into the HTML files and refuses to build when:

- a command in a platform table does not appear, as written, on the platform page named for its row;
- a Wireshark filter is not in the [filter catalog](../protocols/wireshark-filters.tsv), which CI compiles with TShark;
- a table row has the wrong number of cells, or a block type is unknown.

The check is by exact text. It proves that a sheet says nothing the library does not; it does not prove the library is right about a device.

```bash
python build_printables.py            # check that the HTML matches sheets.json
python build_printables.py --write    # regenerate after editing sheets.json
python -m unittest discover -s . -p "test_*.py"
```

Edit `sheets.json`, never the HTML. CI fails when the two disagree.

<a id="what-the-sheets-leave-out"></a>
## ⚠️ What The Sheets Leave Out

- Commands that change state. Those stay on the platform pages, next to their warnings.
- Platform cells the library has no reviewed command for, shown as a dash. A dash does not mean the platform lacks the feature.
- Vendor-specific defaults and timers, which vary by release.

<a id="see-also"></a>
## 📎 See Also

- [Field cheat sheet](../cheat-sheet.md), the on-screen companion to these sheets
- [Troubleshooting playbooks](../troubleshooting/README.md)
- [Protocol library](../protocols/README.md)
- [Wireshark cheat sheet](../../wireshark-cheatsheet.md)
- **Nearby pages:** [Troubleshooting playbooks](../troubleshooting/README.md) · [Protocol library](../protocols/README.md) · [Practice labs](../labs/README.md)

---

<!-- section-footer -->
[Networking Hub](../../../Networking/README.md) | [Parent Section](../README.md) | [Master Index](../../../README.md) | [Start Here](../../../START_HERE.md) | [Documentation Index](../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../LEGAL.md)
<!-- /section-footer -->
