# 🛡️ HPE Aruba Networking AOS-8 — Wireless Controller CLI

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Inspection Cheat Sheet](#️-inspection-cheat-sheet)

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Give inspection commands and a safe approach to configuration changes for ArubaOS 8 wireless controllers.

Scope: ArubaOS 8 Mobility Conductor and managed devices; AOS-10 Central and Instant have separate workflows. Documentation-based reference, reviewed 2026-12-11; not executed on devices. Confirm installed version, model, role and privilege before using commands. Examples assume approved lab or administered systems.

<a id="inspection-cheat-sheet"></a>
## ⌨️ Inspection Cheat Sheet

| Command | Purpose |
|---|---|
| `show version` | Image version |
| `show switches` | Managed device inventory on Conductor |
| `show ap database` | Registered access points |
| `show ap active` | Active APs and radio information |
| `show ap radio-database` | Radio and channel inventory |

<a id="wireless-controller-operations"></a>
## 🛡️ Wireless Controller Operations

Select the correct management node and distinguish inherited settings from local configuration. AOS-8 uses hierarchical configuration, so a parent-node change can affect many devices. Use the supported configuration backup and restore procedure; preserve node context and confirm the intended scope before applying changes. Client and AP outputs can include sensitive identifiers; redact them.

Lab: compare expected lab AP count with the registered and active AP tables. An AP registered in the database may not be active. Verify channel, uptime and expected SSID from the management interface and a test endpoint. For AOS-10 use Central's supported workflows rather than assuming AOS-8 command compatibility.

<a id="references"></a>
## 📚 References

- [AP database](https://arubanetworking.hpe.com/techdocs/ArubaOS/oxygen/AOS-8%20Command%20Line%20Interface%20Guide/s/show-ap-database.html)
- [Active APs](https://arubanetworking.hpe.com/techdocs/ArubaOS/oxygen/AOS-8%20Command%20Line%20Interface%20Guide/s/show-ap-active.html)
- [Managed devices](https://arubanetworking.hpe.com/techdocs/ArubaOS/oxygen/AOS-8%20Command%20Line%20Interface%20Guide/s/show-switches.html)

<a id="see-also"></a>
## 📎 See Also

- [HPE Aruba Networking AOS-CX — Switch CLI](./aruba-aos-cx.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
