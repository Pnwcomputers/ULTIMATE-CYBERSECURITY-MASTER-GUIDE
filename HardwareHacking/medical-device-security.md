# ⚕️ Medical Device Security

*Part of [Hardware Hacking](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!CAUTION]
> **Patient safety comes first.** Never scan, test or modify a medical device that is connected to a patient or in clinical use. Security research on medical devices needs the manufacturer's coordinated disclosure process, written authorization and a lab device. Work through the healthcare organization's clinical engineering (biomed) team. See [LEGAL.md](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

Help IT staff and consultants who support clinics and hospitals protect networked medical devices they cannot patch or reconfigure freely, and explain what the FDA now requires of manufacturers.

<a id="why-medical-devices-are-hard-to-secure"></a>
## 🛡️ Why Medical Devices Are Hard To Secure

| Challenge | Why |
|---|---|
| Long life | Infusion pumps, imaging systems and monitors stay in service for 10–20 years |
| Regulated configuration | Changing software can affect the device's FDA clearance; patches often require the manufacturer |
| Legacy operating systems | Imaging and lab systems may run unsupported Windows versions |
| Clinical uptime | Taking a device offline can delay care |
| Shared ownership | Clinical engineering, IT, the vendor and the clinicians all have a stake |

Research such as [Barnaby Jack's insulin-pump and pacemaker work](../CaseStudies/notable-hackers-and-researchers.md#barnaby-jack) helped push manufacturers and the FDA toward today's requirements.

<a id="what-the-fda-requires-of-manufacturers"></a>
## 🔧 What The FDA Requires Of Manufacturers

| Requirement | Detail |
|---|---|
| **Section 524B of the FD&C Act** (added by the PATCH Act, effective March 29, 2023) | Manufacturers of "cyber devices" must include cybersecurity information in premarket submissions: a plan to monitor and address vulnerabilities, processes giving reasonable assurance the device is cybersecure, and a **software bill of materials (SBOM)** |
| "Cyber device" | A device that includes software, can connect to the internet, and could be vulnerable; the FDA reads this broadly |
| FDA premarket cybersecurity guidance | Finalized June 27, 2025, then superseded in February 2026 by a version aligned with the FDA's Quality Management System Regulation ([FDA guidance page](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-networked-medical-devices-containing-shelf-ots-software), [Federal Register, June 2025](https://www.govinfo.gov/content/pkg/FR-2025-06-27/html/2025-11669.htm)) |

For healthcare organizations, the practical benefit is that newer devices come with an SBOM and a documented vulnerability-handling process you can ask for.

<a id="protecting-devices-in-a-clinic-or-hospital"></a>
## 🛡️ Protecting Devices In A Clinic Or Hospital

| Control | How |
|---|---|
| **Inventory** | List every networked device: make, model, software version, IP/MAC, location, owner, whether it stores ePHI. Passive network discovery helps |
| **Ask for documentation** | Manufacturer Disclosure Statement for Medical Device Security (MDS2 form), SBOM, end-of-support dates |
| **Segment** | Put medical devices on their own VLANs with firewall rules allowing only required traffic ([segmentation guide](../Documentation/network-segmentation-dmz-acl-vlan.md)) |
| **Control vendor remote access** | One approved method, MFA, logged sessions, enabled only when needed ([vendor risk](../Hardening/vendor-and-third-party-risk.md)) |
| **Patch through the manufacturer** | Track vendor advisories and CISA ICS medical advisories; apply only validated patches |
| **Monitor** | Passive monitoring for new devices and unusual connections; alert on medical VLAN traffic to the internet |
| **Procurement** | Require an SBOM, a support period and a vulnerability-disclosure policy in purchase contracts |
| **Plan for downtime** | Clinical downtime procedures if devices or networks must be isolated during an incident |

<a id="sources"></a>
## 📚 References

- [FDA: Cybersecurity resources for medical device manufacturers](https://www.fda.gov/medical-devices/medical-device-cybersecurity/cybersecurity-resources-medical-device-manufacturers-guidance-resources-and-faqs)
- [Federal Register: final premarket cybersecurity guidance (June 27, 2025)](https://www.govinfo.gov/content/pkg/FR-2025-06-27/html/2025-11669.htm) · [FDA guidance listing (February 2026 version)](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-networked-medical-devices-containing-shelf-ots-software)
- [RAPS: FDA replaces cybersecurity guidance (2025)](https://www.raps.org/resource/fda-replaces-cybersecurity-guidance-for-medical-de.html) · [Emergo by UL summary](https://emergobyul.com/news/fda-releases-final-guidance-medical-device-cybersecurity)

<a id="related-guides"></a>
## 📎 See Also

- [HIPAA Security Rule](../Compliance/hipaa-security-rule.md)
- [OT, ICS & SCADA Security](../Hardening/ot-ics-security.md), which covers similar "can't patch, must stay up" constraints
- [Ransomware Response Playbook](../PlayBooks/ransomware-response-playbook.md)
- [Automotive & CAN Bus Security](./automotive-can-bus-security.md), the same regulator-driven secure-by-design shift in vehicles

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
