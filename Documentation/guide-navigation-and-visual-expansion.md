# 🖼️ Guide Navigation & Visual Expansion

[Documentation index](README.md) · [Start Here](../START_HERE.md) · [Full documentation index](../DOCUMENTATION_INDEX.md) · [Visual asset index](../assets/README.md) · [Verification protocol](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md)

## 🎯 Purpose

Record how navigation and diagrams are planned across the guides.

<a id="what-this-pass-covers"></a>
## ❓ What This Pass Covers

The initial repository-wide census at `f65a682` covered 532 Markdown pages and 392 SVGs. All Markdown pages were reachable from the main reading paths without relying on the generated index; the census also checked whether each nested README had a link from its nearest parent index. A separate local-link pass checked 13,438 file, image and reference destinations and 2,831 Markdown fragments, finding one broken emoji-heading link in the visual index. The destination now has an explicit `theft-patterns` anchor so future heading decoration won't break it.

These numbers are a point-in-time baseline. They do not say that external websites still respond, that linked third-party programs are safe, or that every page with no diagram needs one.

After integration, the same checks covered 539 Markdown pages, 7,236 contextual edges, 13,576 local destinations, and 2,840 Markdown fragments, with no unresolved internal destinations or fragments. All 399 SVGs were embedded and indexed; static validation reported no broken embeds, invalid or unsafe SVGs, or missing accessibility metadata. Seven original SVGs were rendered locally. External HTTP responses, production cabling, and live tenant behavior were not exercised.

<a id="fill-gaps-along-a-reading-path"></a>
## 📚 Fill Gaps Along A Reading Path

| Reader's question | New or existing reading path | What would strengthen it next |
|---|---|---|
| How do I turn a one-off command into repeatable work? | [CLI Programming & Automation](../Data-Engineering/CLI-Programming/README.md) → [Scripts index](../Scripts/README.md) → [pipeline testing](../Data-Engineering/Phase3/pipeline_testing_cicd.md) | Add runtime-specific compatibility tests for Linux, macOS and Windows. Keep a runnable fixture and a documented failure case for every new worked example. |
| Is my cable actually suitable, and what failed? | [Cable Selection & Signal Integrity](../HardwareHacking/CircuitDesign/cable-selection-and-signal-integrity.md) → [Circuit Design](../HardwareHacking/CircuitDesign/README.md) → [network taps](network-taps-and-packet-visibility.md) or [RF measurement](../SDR/nanovna/06-cables-filters-other-uses.md) | Add a worked acceptance record from an authorized installation, including end-to-end negotiated rate, measured loss where applicable, instruments and environmental assumptions. |
| Did my identity evidence arrive at the SIEM, or is it only configured? | [Identity Log Sources](../Cloud/Identity/identity-log-sources.md) → [Identity Detections](../Cloud/Identity/detections/README.md) → [log aggregation](../IncidentResponse/log_agg.md) | Pair one safe canary event with a receiver-side record, raw and normalized fields, clock assumptions, retention, and a negative control in a disposable tenant. Distinguish fixture results from observed delivery. |
| Which tools and evidence belong on my daily Windows host? | [Windows Security Workstation](../Homelab/windows-security-workstation.md) → [Homelab Setup](../Homelab/HomeLab_Setup.md) → [DFIR](../IncidentResponse/Digital-Forensics/README.md) | Verify each VM network mode and file-transfer boundary against the actual hypervisor. Show a known-good transfer and a deliberately blocked one using synthetic evidence. |
| How can I tell what a packet capture did **not** see? | [VLANs and segmentation](network-segmentation-dmz-acl-vlan.md) → [network taps](network-taps-and-packet-visibility.md) → [Wireshark casework](wireshark-defensive-investigations.md) | Use one synthetic connection and observations on both sides of a policy boundary. Record mirror limits and capture drops before inferring what traversed the link. |

<a id="place-a-diagram-where-it-answers-a-question"></a>
## 🖼️ Place A Diagram Where It Answers A Question

1. Choose the smallest diagram that explains a decision, boundary or flow. Keep exact numerical limits and device exceptions in the adjacent table or prose so they are searchable and easier to update.
2. Embed the image next to the paragraph that interprets it. Use descriptive alternative text and mark examples as conceptual unless they show measurements or other observed evidence.
3. Add an entry in the [visual asset index](../assets/README.md), and add one or two contextual links from the chapters where readers are most likely to get stuck. Prefer branch-relative file links and explicit, stable anchors for cross-chapter deep links.
4. Run the [repository verification checks](../Repo-Reports/maintenance/REPOSITORY-VERIFICATION-PROTOCOL.md), including Markdown discoverability, local link and fragment validation, and visual safety. Preview new SVGs as rendered images, not just as XML. Rebuild the documentation index after adding or renaming pages.

Keep text-only checklists and templates text-only when a diagram would merely restate the fields. Prioritize diagrams when they expose a missing step or distinguish cases that a reader might otherwise confuse.

<a id="see-also"></a>
## 📎 See Also

- [Visual Reference Notes and Original Captions](../assets/imageplacement.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
