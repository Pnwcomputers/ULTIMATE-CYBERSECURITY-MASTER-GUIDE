# Printable Network References

_Last reviewed: 2026-12-11_

[Network CLI library](../README.md) · [Troubleshooting playbooks](../troubleshooting/README.md) · [Protocol library](../protocols/README.md) · [Practice labs](../labs/README.md)

Seven reference sheets sized for US Letter paper. Each is a single HTML file with its styles built in: no scripts, no fonts or images fetched from anywhere, so it opens and prints the same without a network connection.

> [!NOTE]
> The sheets are compiled from this library's pages, which are documentation reviews, not tests on live devices. Confirm a command against your platform and software version before relying on it.

## The Sheets

| Sheet | Paper | Pages | What It Covers |
|---|---|---|---|
| [Network troubleshooting triage](troubleshooting-triage.html) | Letter, portrait | 1 | Ground rules, layer-by-layer questions, symptom-to-playbook map, host display commands |
| [Switch inspection commands](switch-commands.html) | Letter, landscape | 1 | Version, port status, VLANs, trunks, MAC table, neighbors and configuration on twelve platforms |
| [Router & firewall inspection commands](router-firewall-commands.html) | Letter, landscape | 1 | Interfaces, ARP, routes, log and configuration on seventeen platforms |
| [Wireshark display filters](wireshark-filters.html) | Letter, landscape | 2 | Seventy-four filters grouped by protocol; print double-sided |
| [Protocol numbers, ports & addresses](protocol-numbers.html) | Letter, portrait | 1 | EtherTypes, IP protocol numbers, ports, multicast and Layer 2 addresses, ICMP and DHCP types |
| [Subnetting & MTU](subnet-mtu.html) | Letter, portrait | 1 | IPv4 prefix table, reserved ranges, IPv6 prefixes, encapsulation overhead, sized-ping arithmetic |
| [Evidence worksheet](evidence-worksheet.html) | Letter, portrait | 1 | A fill-in record of the problem, the flow, observations, reasoning and change control |

GitHub shows HTML files as source. To use a sheet, download or clone the repository and open the file in a browser.

## How to Print

1. Open the HTML file in a current browser.
2. Print, with paper size **Letter**. The sheet sets its own orientation and 0.45-inch margins.
3. Set scale to 100% and turn off the browser's own headers and footers.
4. Print the Wireshark sheet double-sided, flipped on the long edge.

Page counts in the table were measured by printing each sheet to PDF with headless Microsoft Edge on Windows on 2026-12-11; every page came out at 8.5 × 11 inches. Other browsers and missing fonts can shift a line or two. The sheets were not printed on paper for this review, and A4 was not tested.

## How the Sheets Are Built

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

## What the Sheets Leave Out

- Commands that change state. Those stay on the platform pages, next to their warnings.
- Platform cells the library has no reviewed command for, shown as a dash. A dash does not mean the platform lacks the feature.
- Vendor-specific defaults and timers, which vary by release.

## See Also

- [Field cheat sheet](../cheat-sheet.md), the on-screen companion to these sheets
- [Troubleshooting playbooks](../troubleshooting/README.md)
- [Protocol library](../protocols/README.md)
- [Wireshark cheat sheet](../../wireshark-cheatsheet.md)

---
[⬅️ Back to Master Index](../../../README.md) | [🎯 Role Navigation](../../../START_HERE.md) | [Legal Notice](../../../LEGAL.md)
