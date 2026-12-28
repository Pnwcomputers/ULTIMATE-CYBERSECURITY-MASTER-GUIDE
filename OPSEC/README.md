# 🔒 OPSEC (Operational Security)

<!-- section-navigation -->
[Master Index](../README.md) · [Start Here](../START_HERE.md) · [Documentation Index](../DOCUMENTATION_INDEX.md) · [Legal Notice](../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Comprehensive operational security practices for cybersecurity professionals and security researchers**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../README.md)*

![OPSEC](https://img.shields.io/badge/OPSEC-Operational%20Security-red?style=for-the-badge)
![Privacy](https://img.shields.io/badge/Privacy-Protection-blue?style=for-the-badge)
![Anonymity](https://img.shields.io/badge/Anonymity-Best%20Practices-green?style=for-the-badge)

</div>

---

## 🎯 Purpose

Document operational security practices for cybersecurity professionals, including identity separation, network privacy, virtualization, portable operating systems, communications security, and device hygiene.

## ⚙️ Function

Organize controls across five layers: **identity**, **network**, **endpoint**, **operational procedures**, and **communications**. Provide a starting point for the general OPSEC guide and the dedicated **Whonix + Kicksecure** and **Tails OS** USB setup guides.

## 🏆 Goal

Help practitioners protect client information, separate professional and personal activities, and reduce exposure from operational mistakes. Select controls according to the information being protected and the capabilities of the expected adversary.

## 📋 When To Use

- Preparing an authorized engagement requiring client confidentiality and operational separation.
- Building an isolated research environment or reviewing an existing lab.
- Choosing a portable privacy environment for temporary or persistent work.
- Learning OPSEC concepts for training, research, or personal privacy.

> [!IMPORTANT]
> **No operating system guarantees anonymity.** Encryption, Tor routing, VM isolation, and temporary sessions address different risks. Accounts, documents, behavior, compromised hardware, and traffic analysis can still expose identity. [^tails-warnings]

## 📑 Table Of Contents

- [Overview](#-overview)
- [What Is OPSEC?](#-what-is-opsec)
- [Current Documentation](#-current-documentation)
  - [Press Freedom, Source Protection & Duress Planning](#press-freedom)
- [Whonix vs. Tails: How They Work](#-whonix-vs-tails-how-they-work)
- [Feature Comparison](#-feature-comparison)
- [Pros & Cons](#️-pros--cons)
- [Which Setup Should You Choose?](#-which-setup-should-you-choose)
- [VPN Recommendations By Environment](#-vpn-recommendations-by-environment)
- [Core OPSEC Principles](#️-core-opsec-principles)
- [OPSEC Guidelines By Activity](#️-opsec-guidelines-by-activity)
- [Location Privacy During Wireless Surveys](#-location-privacy-during-wireless-surveys)
- [Verification Checklist](#-verification-checklist)
- [Security & Legal Considerations](#️-security--legal-considerations)
- [Incident Response For OPSEC Breaches](#-incident-response-for-opsec-breaches)
- [Contributing](#-contributing)
- [Resources](#-resources)
- [See Also](#-see-also)

<a id="overview"></a>
## 🧭 Overview

This directory covers **operational security for authorized security work and privacy-focused computing**.

**What You'll Find Here:**

- 🛡️ Threat modeling and OPSEC fundamentals.
- 🎭 Identity and account separation.
- 🌐 Network privacy, Tor, and segmentation.
- 🖥️ Virtualization and compartmentalization.
- 💾 Portable USB operating systems.
- 🔐 Encryption, selective persistence, and backups.
- 📋 Verification, maintenance, and incident response.

**Start with the threat model:** What must remain confidential? Who might obtain it? What access do they have? What would failure cost? The answers determine whether you need an ordinary client VM, a persistent Whonix workstation, a temporary Tails session, or a separate malware lab.

<a id="what-is-opsec"></a>
## 🔎 What Is OPSEC?

**Operational Security (OPSEC)** is a process for identifying sensitive information, understanding how it could be exposed, and applying proportionate safeguards.

### The Five-step OPSEC Process

| Step | Question | Example |
|------|----------|---------|
| 1. Identify critical information | What needs protection? | Client data, account ownership, research notes, engagement timelines. |
| 2. Analyze threats | Who could obtain or misuse it? | Malicious websites, a compromised endpoint, an unauthorized insider. |
| 3. Analyze vulnerabilities | How could exposure happen? | Shared accounts, document metadata, unrestricted VM networking. |
| 4. Assess risk | How likely and damaging is exposure? | Prioritize a stolen unlocked laptop over a low-impact tracking cookie. |
| 5. Apply and review controls | What reduces the risk, and how will it be checked? | Encryption, separation, network restrictions, and recovery exercises. |

### Protection Goals Are Different

| Goal | What it addresses | What it does not establish |
|------|-------------------|-----------------------------|
| Confidentiality | Who can read sensitive information. | Whether an activity can be linked to you. |
| Anonymity | Whether activity can be linked to an identity. | Whether the endpoint is free of malware. |
| Compartmentalization | How far a mistake or compromise can spread. | Perfect separation when accounts or files reconnect compartments. |
| Amnesia | How much session state remains locally. | Erasure of remote records or files deliberately saved elsewhere. |
| Encryption at rest | Protection of locked stored data. | Protection of data while unlocked and accessible. |

<a id="documentation"></a>
## 📂 Current Documentation

### OPSEC Guides

| File | Description | Primary Coverage |
|------|-------------|------------------|
| **[OPSEC_guide.md](./OPSEC_guide.md)** | General OPSEC and virtualized security environment guide. | Field and home-lab workflows, host security, VM architecture, network segmentation, and research practices. |
| **[whonix-kicksecure-usb-guide.md](./whonix-kicksecure-usb-guide.md)** | Install Kicksecure on an encrypted external drive and run Whonix-Gateway and Whonix-Workstation in VirtualBox. | Trusted downloads, installation, encryption checks, VM routing, persistent/live modes, updates, and recovery. |
| **[tails-usb-setup-guide.md](./tails-usb-setup-guide.md)** | Create a bootable Tails USB with optional encrypted Persistent Storage. | Installation from Windows/Linux/macOS, Tor connection, session reset, selective persistence, backups, and recovery. |
| **[Encrypted USB Drives and Removable Storage](../Cryptography/encrypted-storage.md)** | Choose vetted encrypted storage, back up and validate recovery. | BitLocker, LUKS, VeraCrypt, hardware drives, PhantomDrive research limits, and client evidence handling. |
| **[Hardware Security Keys and Passkeys](../Cryptography/security-keys-passkeys.md)** | Protect accounts used in portable field workflows. | FIDO2, SoloKeys, device-bound/synced passkeys, token custody and recovery. |
| **[press-freedom/README.md](./press-freedom/README.md)** | Protect journalists, newsrooms and confidential sources. | [Computers/phones/networks](./press-freedom/device-network-protection.md), [retention/disposal](./press-freedom/data-retention-removal.md), and [duress/seizure response](./press-freedom/duress-seizure-response.md). |
| **[five-nine-fourteen-eyes.md](./five-nine-fourteen-eyes.md)** | What the Five, Nine and Fourteen Eyes intelligence alliances are, who belongs, what they do and how they are overseen. | UKUSA history, member agencies, SSEUR/SSPAC, FIORC oversight, myths vs facts, UK/Australia/US lawful-access laws, provider-choice guidance. |
| **[anonymity-layering.md](./anonymity-layering.md)** | Choose network routes and compartments by task and threat model; VPN use is optional. | Threat-model-driven layering, self-owned VPS exits, paid residential proxy workflows, proxychains-ng leak prevention. |

| **[Proxy types and Froxy research](./proxy-reference-froxy.md)** | Understand HTTP/HTTPS/SOCKS, DNS leaks and free-list discovery risks. | Lab-only Froxy library review; why untrusted proxies are inappropriate for client evidence and source protection. |

<a id="press-freedom"></a>
<a id="press-freedom-source-protection-and-duress-planning"></a>
### Press Freedom, Source Protection & Duress Planning

For journalists, newsroom security and confidential sources, use the dedicated [Press Freedom & Source Protection hub](./press-freedom/README.md). It covers [desktop, laptop, cellphone and network security](./press-freedom/device-network-protection.md), [lawful data minimization, retention, media sanitization and legal holds](./press-freedom/data-retention-removal.md), and [personal safety, coercion, detention and device-seizure response](./press-freedom/duress-seizure-response.md). Pair these with [encrypted storage](../Cryptography/encrypted-storage.md) and [FIDO2 passkeys/security keys](../Cryptography/security-keys-passkeys.md).

> [!IMPORTANT]
> Establish retention and backup policies *before* an incident. Do not use emergency deletion to defeat legal preservation duties; seek local counsel for compelled access questions.

### Suggested Reading Order

1. Read the principles and comparison below.
2. Review the general guide for broader lab and engagement context.
3. Follow the dedicated setup guide for your chosen operating system.
4. Complete that guide's acceptance checks before sensitive use.
5. Recheck upstream documentation when versions or hardware change.

**Repository recommendation:** Treat VPN use as optional and threat-model dependent. Use one when a specific requirement or organizational policy justifies the additional provider and routing dependency. The Tor Project generally advises against combining a VPN with Tor unless you understand the configuration and tradeoffs. Whonix documents an optional VPN-before-Tor setup; it is not a default requirement or automatic privacy improvement. NAT is not malware containment, and Tor Browser should not receive arbitrary fingerprinting modifications.

<a id="whonix-vs-tails"></a>
## 🧭 Whonix vs. Tails: How They Work

**Tails emphasizes temporary live sessions. Whonix separates applications from the Tor gateway and supports an ongoing workspace.** Both use Tor, but their operating models differ.

**Comparison scope:** The Whonix column below describes this repository's **Kicksecure host on an encrypted external USB drive with VirtualBox**. The Tails column describes **Tails booted directly from USB**. Whonix also supports other deployments; these are not universal claims about every Whonix platform.

<a id="whonix--kicksecure-a-host-and-two-vms"></a>
### Whonix + Kicksecure: A Host & Two VMS

- **Kicksecure** is the physical computer's host operating system in this setup. It runs VirtualBox and manages physical networking and storage.
- **Whonix-Gateway** runs Tor and provides the Workstation's network path.
- **Whonix-Workstation** runs applications on an isolated virtual network connected to the Gateway. Its supplied configuration prevents ordinary direct Internet access. [^whonix-design]

The host is installed onto the external drive; this is a full installation with VM disk images, rather than simply flashing a Whonix USB image. Host disk encryption must be selected and verified during installation. [^whonix-usb]

**Important boundary:** Installing Whonix does not automatically send Kicksecure host applications through Tor. Perform the intended anonymous activity inside Whonix-Workstation.

**Installer and naming:** The LXQt build flavors are `whonix-gateway-lxqt` and `whonix-workstation-lxqt`; the shared installer uses `--guest=whonix --interface=lxqt`. Its inspected VirtualBox branch imports both VMs, while KVM import remains a placeholder. See [guest names](./whonix-kicksecure-usb-guide.md#guest-names), [VirtualBox versus KVM/libvirt](./whonix-kicksecure-usb-guide.md#hypervisor-selection), and [invalid guest version diagnostics](./whonix-kicksecure-usb-guide.md#guest-version-error) for dated source evidence and the manual KVM route.

The separate Gateway helps contain direct IP leaks from Workstation applications. This assumes the isolation remains intact: host, hypervisor, or Gateway compromise can undermine it. Malware can still steal documents or account credentials through the permitted Tor connection.

### Tails: A Live OS Booted Directly From USB

Tails starts directly on compatible hardware, independently of the installed everyday operating system. It does not need a separate desktop host and hypervisor for this setup.

Ordinary session changes are temporary. **Persistent Storage** is an optional encrypted partition for selected files and supported settings; users can leave it locked at startup. It is neither hidden storage nor encryption of the whole bootable USB. [^tails-persistence]

Tails uses Tor for normal Internet application activity. The **Unsafe Browser is an explicit exception**: it connects without Tor and exposes the connection's public IP address to websites. Use it only for its documented captive-portal or trusted local-network purpose, then close it. [^unsafe-browser]

### Persistent Vs. Live Is A Separate Choice

Whonix normally retains changes. Optional live modes exist at the **guest** and **host** layers; guest-only live mode does not establish that the host leaves no artifacts. The Gateway requires an initial persistent boot for Tor entry-guard setup. Updates and baseline maintenance must also survive restart. [^whonix-live]

Tails starts from a temporary-session model, with selected persistence added when needed. Restarting does not delete its Persistent Storage, documents saved to other media, or records kept by websites and network operators.

<a id="feature-comparison"></a>
## 📊 Feature Comparison

| Category | Whonix + Kicksecure USB | Tails USB |
|----------|-------------------------|-----------|
| Operating model | Kicksecure host plus Gateway and Workstation VMs. | A live OS booted directly on the computer. |
| Main design emphasis | Separate application execution from Tor routing. | Temporary sessions with optional selected persistence. |
| Default retention | Installed host and VM disks retain changes. | Ordinary session changes are discarded; enabled persistence is retained. |
| Optional live use | Host and guest live modes require deliberate setup and verification. | Live operation is the normal workflow. |
| Encryption | Configure host storage encryption and verify VM disks, snapshots, and backups are covered. | Optional Persistent Storage is encrypted; bootable system files are not covered by that partition. |
| Network boundary | Workstation reaches the Internet through Gateway; host traffic is a separate concern. | OS-level Tor routing restrictions, with documented exceptions such as Unsafe Browser. |
| Application compromise | Separate Gateway limits direct network exposure if isolation holds; files and credentials remain at risk. | No separate Gateway VM boundary; an OS compromise can undermine routing protections. |
| Hardware burden | Runs a host and two VMs; needs virtualization support and sufficient RAM/storage. | Avoids two-VM overhead; still requires supported processor, graphics, and networking hardware. |
| USB workflow | Full external-drive installation; an external SSD is a practical choice for VM workloads. | Image a USB stick, boot it, and optionally create Persistent Storage. |
| Customization | More suited to maintaining a persistent set of research applications. | Bundled tools and supported Additional Software; extensive customization needs caution. |
| Maintenance | Maintain host, hypervisor, Gateway, and Workstation. | Follow the Tails upgrade process and maintain persistence backups. |
| Local network identifier | Physical MAC-address policy belongs on the host; changing a guest MAC does not change it. | MAC address anonymization is enabled by default, subject to hardware support. |
| Identity separation | Separate Workstations can help organize contexts; shared accounts, host, and Gateway still matter. | Restart between contexts; separate USBs may be appropriate where persistent data must stay apart. |
| VPN recommendation | Use the supplied Workstation → Gateway → Tor route by default. Add VPN-before-Tor only for a defined need and after reviewing the configuration tradeoffs. | Keep Tails' supported Tor configuration. An upstream VPN router is optional and separately managed; see below. |
| Tor performance | Subject to Tor latency, service blocking, and protocol limitations. | Subject to the same Tor tradeoffs. |
| Likely best fit | An ongoing research workspace with retained tools and controlled VM separation. | Portable browsing or document work with limited retained state. |

Architecture and retention details: [Whonix design](https://www.whonix.org/wiki/Technical_Introduction), [USB installation](https://www.whonix.org/wiki/USB_Installation), [live mode](https://www.whonix.org/wiki/Live_Mode), and [Tails persistence](https://tails.net/doc/persistent_storage/index.en.html). Hardware, MAC policy, software, and maintenance references are listed under [Resources](#resources). “Best fit” judgments are practical recommendations for the setups in this repository.

<a id="pros-and-cons"></a>
<a id="️-pros-and-cons"></a>
## ⚖️ Pros & Cons

| Setup | ✅ Pros | ⚠️ Cons and Tradeoffs |
|-------|---------|----------------------|
| **Whonix + Kicksecure USB** | Separate Tor gateway; persistent tools and workspace; VM compartments and snapshots; encrypted external storage when configured; optional live modes. | More components to configure and update; greater resource and storage demands; host remains a trusted component; retained disks and snapshots need protection; live-mode behavior requires careful checks. |
| **Tails USB** | Direct live boot; fewer setup layers; temporary sessions by default; selective encrypted persistence; portable workflow with bundled privacy tools. | Hardware compatibility varies; unsaved work is lost on shutdown; customization is more constrained; persistent data still creates retained records; no separate Gateway VM boundary. |

**Shared limits:** Neither fixes identity reuse, a malicious document, an unlocked stolen device, compromised firmware, or a sufficiently capable traffic-correlation adversary. Neither is a dedicated malware-detonation sandbox. A USB drive provides portability, not trust in the computer it boots on.

<a id="choose-a-setup"></a>
## 🧰 Which Setup Should You Choose?

| Your Main Requirement | Starting Point | Reason |
|-----------------------|----------------|--------|
| Temporary browsing with little local retention | **Tails** | Temporary sessions are its normal operating model. |
| A few saved documents or settings alongside live sessions | **Tails with selected persistence** | Retain only the features you need. |
| Ongoing research with installed tools and saved project state | **Whonix + Kicksecure** | Persistent Workstations fit a maintained workspace. |
| Separate application execution from Tor routing | **Whonix** | Gateway and Workstation are different VMs. |
| Portable use with fewer installation steps | **Tails**, after compatibility checks | Avoids installing a host, hypervisor, and two guests. |
| Client testing requiring a VPN, direct protocols, or agreed source IPs | **Dedicated engagement VM** | Follow the client's approved network design; anonymity systems may not fit. |
| Executing unknown malware | **A dedicated isolated analysis lab** | Requires containment and monitoring beyond Tor routing. |
| Suspected firmware or hardware compromise | **Replace or remediate the hardware first** | Neither USB setup makes compromised hardware trustworthy. |

**Practical recommendation:** Choose the simplest setup that meets your threat model and that you can reliably maintain. “More layers” alone is not evidence of better protection.

<a id="vpn-recommendations"></a>
## 🌐 VPN Recommendations By Environment

**A VPN is optional.** Use one only when your threat model or organizational policy identifies a specific benefit and accounts for the provider, routing, and failure risks. A VPN does not inherently improve Tor anonymity; the Tor Project generally does not recommend combining VPN and Tor except for advanced users who understand the configuration and tradeoffs. [^tor-vpn]

A correctly configured full-tunnel VPN encrypts traffic between the device and the VPN endpoint and reduces direct exposure to the local network and ISP. The provider becomes another party you must trust. Judge that trust on logging, ownership, audits and the laws that can compel the provider, not on alliance labels alone; see [Five, Nine & Fourteen Eyes](./five-nine-fourteen-eyes.md). Continue using HTTPS, supported updates, endpoint protections, and identity separation.

| Environment | Recommended Approach | Important Qualification |
|-------------|----------------------|-------------------------|
| **Windows, macOS, and general-purpose Linux** | Use a maintained VPN when a defined threat-model or organizational need calls for one; otherwise keep the OS and applications maintained and use HTTPS. | A VPN shifts trust to its provider. Verify DNS, IPv6, application routing, and interruption behavior; it does not prevent account-based tracking. |
| **Ordinary research VMs** | Use a VPN only when a defined threat-model or organizational need calls for it; otherwise document and verify the intended VM egress. | Bridged networking, split tunneling, and VPN exclusions can bypass an intended route. A VPN adds provider trust and does not replace VM isolation. |
| **Whonix on Kicksecure** | Keep the supplied Workstation-to-Gateway Tor path. VPN-before-Tor is an optional advanced configuration for a defined need. | Follow Whonix's current configuration guidance and preserve Gateway/Workstation isolation. Do not add a direct Workstation adapter or arbitrary Workstation VPN. |
| **Tails booted directly from USB** | Keep Tails' standard Tor configuration. If a VPN layer is desired and feasible, manage it on an upstream router. | Tails does not support a conventional VPN client inside the OS. Router VPN operation is separate from Tails and must be verified independently. |
| **Client and business environments** | Use the organization's approved VPN and routing policy. | A commercial privacy VPN must not conflict with required access, monitoring, or approved testing source IPs. |
| **Malware labs** | Consider an approved VPN only at controlled egress when Internet access is authorized. | Keep samples isolated from the host, LAN, and business VPN; containment takes priority over tunnel availability. |

### Optional Whonix VPN-before-Tor Configuration

The default Whonix Workstation path uses the Gateway and Tor; a host VPN is not required. If a specific threat model calls for VPN-before-Tor, the external path can be **computer → VPN server → Tor network → destination**. Configure it only using the [Whonix VPN-before-Tor documentation](https://www.whonix.org/wiki/Tunnels/Connecting_to_a_VPN_before_Tor), which describes an optional configuration and its tradeoffs. Host applications use the VPN path, while Workstation applications use Tor through the Gateway; the host VPN does not route host applications through Tor.

![Whonix and Kicksecure USB network and storage boundaries](../assets/diagrams/whonix-kicksecure-usb-boundaries.svg)

*The diagram shows the Whonix Gateway and Workstation path. A host VPN is an optional upstream layer; assess provider trust and failure behavior before adding it. See also the [Tails network and storage boundaries](../assets/diagrams/tails-storage-and-network-boundaries.svg), where Unsafe Browser is a direct-network exception.*

When this optional configuration is active, the ISP sees the VPN connection and the VPN provider can associate your source connection with Tor use. Websites reached through Tor still see a Tor exit, not the VPN server. If the VPN fails without effective blocking, Tor may reconnect directly through the ISP. That is a failure of the intended VPN layer even if Workstation traffic still uses Tor. Review the [tunnel tradeoffs](https://www.whonix.org/wiki/Tunnels/Introduction).

### Tails: Respect Its Supported Network Design

Tails' [VPN FAQ](https://tails.net/support/faq/index.en.html#vpn) says it does not work with VPNs directly. Do not retrofit a VPN client or alter its firewall to add a VPN layer. A separately configured upstream VPN router can provide the VPN-before-Tor layer, but Tails cannot verify or enforce that router's tunnel. Tor bridges are another documented option when direct Tor access is blocked.

### Verify The VPN Layer

- Check provider trust, supported clients, security maintenance, and configuration documentation. Treat logging claims as claims to evaluate, not guarantees.
- Prefer full-tunnel routing for the intended coverage. Document any split-tunnel or LAN-access exceptions.
- Test DNS and IPv6 handling as well as the visible public IP; a browser IP check alone cannot validate every application or VM.
- Test controlled VPN interruption, reconnection, network changes, and reboot using non-sensitive activity. Confirm covered Internet traffic remains blocked when the tunnel is unavailable; account for necessary tunnel/bootstrap traffic.
- If you intentionally configure VPN-before-Tor for Whonix, check the host VPN and Gateway egress separately from the Workstation's Tor check. A Tor exit address alone does not prove the optional VPN layer is working.
- When a captive portal or authorized workflow requires a routing exception, pause sensitive activity, keep the change narrow, and restore and recheck the intended route before continuing.

<a id="principles"></a>
## 🛡️ Core OPSEC Principles

### 1. Compartmentalization

![Illustrative virtual machine workload compartmentalization boundaries](../assets/vm_compartmentalization.png)

*Example VM compartment boundaries. A VM does not guarantee containment or anonymity: host compromise, shared folders, USB passthrough, clipboard sharing, bridging and shared identities can connect environments.*

- Separate personal, client, and research accounts and files.
- Use a dedicated workspace for each sensitive context.
- Treat clipboard sharing, shared folders, USB passthrough, and file transfers as deliberate connections between compartments.
- Remember that logging into a known personal account identifies that activity even when the connection uses Tor.

### 2. Defense In Depth

- Combine verified software, supported updates, encryption, restricted networking, and secure communications.
- Add a VPN only for a defined threat-model or organizational need; treat the provider and routing configuration as additional trust dependencies and verify failure behavior.
- A VPN shifts trust to its operator; it does not automatically improve Tor anonymity, replace HTTPS, or conceal account identity.
- Avoid ad hoc VPN/Tor/proxy chains. Review the chosen project's supported configuration and test the resulting routing.

### 3. Assume Compromise Is Possible

- Keep recoverable encrypted backups and protect their keys.
- Minimize sensitive data available during a session.
- Use snapshots for recovery, while recognizing that snapshots can retain secrets and compromised state.
- Rebuild from trusted sources when compromise is suspected; rollback is not proof of eradication.

### 4. Minimize Attack Surface

- Install only necessary software and disable unneeded integrations.
- Keep the Tor Browser configuration close to its supported defaults. Do not add arbitrary extensions, user-agent randomizers, or fingerprint-spoofing tools.
- Use supported browser security levels for script restrictions rather than accumulating custom tweaks.
- Treat NAT as a networking mode, not as proof that a VM cannot contact the host, LAN, or Internet. [^virtualbox]

<a id="5-need-to-know-and-data-minimization"></a>
### 5. Need-to-know & Data Minimization

- Grant access only to people who need the information.
- Keep client material out of unrelated accounts and devices.
- Review metadata and visible contents before sharing a file.
- Define retention, backup, and disposal requirements before collecting data.

<a id="activities"></a>
## 🗂️ OPSEC Guidelines By Activity

### Penetration Testing

**Before the engagement:**

- [ ] Confirm written authorization, scope, time windows, approved source infrastructure, and emergency contacts.
- [ ] Prepare a patched client-specific VM and clean recovery baseline.
- [ ] Configure the approved connection method and test network boundaries. Use the client-approved VPN where required; keep a privacy VPN active for other compatible traffic only when the engagement permits it. Do not stack tunnels or change agreed source IPs without approval.
- [ ] Establish encrypted storage, reporting channels, and evidence retention requirements.

**During and after the engagement:**

- [ ] Stay within scope and maintain appropriate activity records.
- [ ] Protect collected credentials, samples, and client data.
- [ ] Report critical findings using agreed procedures.
- [ ] Deliver findings securely and revoke temporary access.
- [ ] Preserve required evidence; dispose of remaining data under the agreed retention policy.

<a id="osint-and-privacy-focused-research"></a>
### OSINT & Privacy-focused Research

- Keep research accounts, recovery contacts, and browser state separate from personal identities.
- Select Tails, Whonix, or an ordinary isolated research VM based on the task.
- Choose a VPN only when a specific research requirement or policy justifies it. For Whonix, the Gateway-to-Tor route is the default; VPN-before-Tor is optional. For Tails, follow its supported network design and the exception below.
- Use Tor Browser as supplied when Tor browsing is needed; ordinary privacy browsers do not provide an equivalent anonymity model.
- Treat account identifiers, writing patterns, uploaded documents, and behavioral overlap as potential links.
- Do not assume frequent IP changes, extra proxy hops, or a new browser identity erase earlier links.
- Review downloaded files before moving them into another compartment.

### Malware Analysis

> [!WARNING]
> **Neither NAT nor Tor is a malware-containment strategy.** A VM using NAT can initiate outbound connections. Host-only networking includes the host. A VLAN requires enforced routing and firewall rules to create the intended boundary. [^virtualbox]

- Use a dedicated analysis environment separate from privacy and client workspaces.
- Begin with disconnected or tightly controlled internal networking and simulated services where appropriate.
- If Internet access is necessary, explicitly approve, restrict, and monitor egress; prevent access to management and production networks. Use an approved VPN at the controlled egress point when practical and permitted by the provider, while preserving containment and monitoring. Do not give a sample access to a corporate VPN or use a VPN as the containment boundary.
- Disable unneeded shared folders, clipboard integration, and device passthrough.
- Capture evidence and analyze it from an appropriate clean environment.
- Use clean baselines and controlled recovery; do not assume a snapshot repairs an escaped infection.

### Defensive Operations

- Separate management, sensor, and analysis networks.
- Use an organization-approved VPN for remote administration where policy requires it. Follow approved egress policy on analyst workstations; treat a privacy VPN as optional, and do not reroute sensor collection or production traffic indiscriminately.
- Protect SIEM and monitoring administration with least privilege and strong authentication.
- Encrypt sensitive telemetry and backups; define retention and access auditing.
- Monitor the monitoring infrastructure itself.
- Keep response communications and recovery credentials available through an independent trusted channel.

<a id="verification"></a>
## 📍 Location Privacy During Wireless Surveys

Wardriving records may couple wireless device identifiers with operator routes, client buildings and timestamps. Review the [Wardriving collection and data-handling guide](../Wardriving/data-handling.md) before uploading to WiGLE or disclosing GNSS-tagged observations; see the [Wardriving index](../Wardriving/README.md) for individual tools. VPNs do **not** remove GPS coordinates deliberately embedded in uploads.

## ✅ Verification Checklist

Use the detailed tests in the selected setup guide. These are acceptance checks, not certification of anonymity.

| Check | Whonix + Kicksecure | Tails |
|-------|---------------------|-------|
| Trusted installation | Verify host and Whonix downloads using official methods. | Verify the Tails image using the official workflow. |
| Storage behavior | Confirm VM files, snapshots, and relevant host data are on the intended encrypted storage. | Confirm selected features persist and ordinary test files disappear after restart. |
| Boot behavior | Confirm the external installation boots independently of the internal OS. | Confirm the machine boots the intended Tails USB. |
| Network behavior | Verify supplied VM adapters and Gateway dependency; Workstation should lose Internet access when Gateway is stopped. | Complete Tor Connection and check Tor Browser; keep Unsafe Browser out of anonymous work. |
| Retention mode | Test the actual host/guest persistent or live combination being used. | Test both locked and unlocked Persistent Storage sessions. |
| Updates | Maintain all four layers: host, hypervisor, Gateway, and Workstation. | Use the supported Tails upgrade workflow. |
| VPN behavior | Confirm host and VM egress follow the intended tunnel; test disconnect, reconnect, and reboot behavior. | If an upstream VPN router is used, verify its routing and kill switch there; retain Tails Tor protections. |
| Recovery | Restore a non-sensitive test backup before relying on it. | Verify a persistence backup can recover a non-sensitive test file. |

A successful Tor check confirms the connection observed by that check. It does not prove every application is correctly configured or that identity cannot be inferred.

<a id="security-and-legal"></a>
## ⚠️ Security & Legal Considerations

Use these practices for personal privacy, authorized research, education, and legitimate defensive or assessment work. Obtain appropriate authorization before testing systems belonging to others and comply with the engagement's scope and data-handling requirements.

Privacy tools do not create permission to access systems or remove accountability. Legal obligations depend on jurisdiction and circumstances; consult the [repository legal notice](../LEGAL.md) and qualified advice where needed.

### Technical Limits To Plan Around

- **Physical access:** An unlocked system exposes data regardless of storage encryption.
- **Hardware and firmware:** Booting from USB does not neutralize a hardware keylogger or compromised firmware.
- **Remote records:** Restarting a live system does not erase service, account, or network logs.
- **Traffic analysis:** Tor is not a guarantee against an observer able to correlate traffic at both ends.
- **Compartment links:** Shared credentials, documents, or recovery methods can reconnect separated activities.
- **Retention and disposal:** Follow evidence-preservation requirements before deleting data. Ordinary file deletion is not a reliable sanitization method for flash media.

<a id="incident-response"></a>
## 🚨 Incident Response For OPSEC Breaches

1. **Stop affected activity** and avoid entering new credentials on the suspect system.
2. **Isolate the affected environment** according to the response plan.
3. **Record what happened** and preserve relevant evidence. Decide whether to shut down with the incident lead; rebooting or powering off may destroy volatile evidence.
4. **Assess exposure:** accounts, documents, client information, identity links, and other connected systems.
5. **Notify the appropriate contacts** using a trusted channel and the applicable engagement procedures.
6. **Rotate exposed credentials and keys from a clean device**, including revoking active sessions where supported.
7. **Rebuild or remediate from trusted sources** and verify recovery before resuming.
8. **Review the failure** and update the controls, documentation, and acceptance checks.

Changing an IP address or rebooting into a clean session does not undo information already disclosed.

<a id="contributing"></a>
## 🤝 Contributing

Contributions should follow the repository's documentation style and include:

- Purpose, scope, prerequisites, and a clear protection model.
- Procedures that identify the affected host, guest, drive, or account.
- Verification steps, failure conditions, and recovery guidance.
- Primary-source references for technical claims.
- Tested versions and hardware where testing occurred.
- A clear distinction between documentation review and hands-on validation.
- Working relative links and an updated documentation table when files are added or renamed.

Avoid guarantees such as “untraceable,” “zero leaks,” or “leaves no evidence.” Report security concerns without publishing credentials, client information, or sensitive operational details.

<a id="resources"></a>
<a id="-resources-and-related-files"></a>
<a id="-resources--related-files"></a>
## 📚 Resources

### Repository Navigation

- [General OPSEC Guide](./OPSEC_guide.md)
- [Whonix + Kicksecure USB Setup Guide](./whonix-kicksecure-usb-guide.md)
- [Tails USB Setup Guide](./tails-usb-setup-guide.md)
- [Anonymity Layering for OSINT & Active Engagements](./anonymity-layering.md)
- [Five, Nine & Fourteen Eyes: Intelligence-Sharing Alliances](./five-nine-fourteen-eyes.md)
- [Tradecraft](../Tradecraft/)
- [Master Index](../README.md)

<a id="official-whonix-and-kicksecure-documentation"></a>
### Official Whonix & Kicksecure Documentation

- [Whonix technical design](https://www.whonix.org/wiki/Technical_Introduction)
- [Whonix USB installation](https://www.whonix.org/wiki/USB_Installation)
- [Whonix live mode](https://www.whonix.org/wiki/Live_Mode)
- [Whonix system requirements](https://www.whonix.org/wiki/System_Requirements)
- [Whonix hardening checklist and host MAC policy](https://www.whonix.org/wiki/System_Hardening_Checklist)
- [Kicksecure documentation](https://www.kicksecure.com/wiki/Documentation)

### Official Tails Documentation

- [Installation and hardware preparation](https://tails.net/install/index.en.html)
- [System requirements](https://tails.net/doc/about/requirements/index.en.html)
- [Security warnings and limitations](https://tails.net/doc/about/warnings/index.en.html)
- [Persistent Storage](https://tails.net/doc/persistent_storage/index.en.html)
- [Additional Software](https://tails.net/doc/persistent_storage/additional_software/index.en.html)
- [MAC address anonymization](https://tails.net/doc/first_steps/welcome_screen/mac_spoofing/index.en.html)
- [Unsafe Browser](https://tails.net/doc/anonymous_internet/unsafe_browser/index.en.html)
- [Upgrading Tails](https://tails.net/doc/upgrade/index.en.html)

### Off-grid Secure Messaging (Separate From Tor Anonymity)

- [Reticulum](https://github.com/markqvist/Reticulum) is a cryptography-based transport/network stack for experimenting with resilient low-bandwidth links.
- [Sideband](https://github.com/markqvist/Sideband) is an LXMF-compatible messaging client for supported platforms, useful for explicitly scoped off-grid communications exercises.

Neither is a substitute for Whonix/Tails identity separation, nor does encryption alone guarantee anonymity, metadata protection or uncompromised endpoints. Read the **original author's** documentation, licensing and device-support notices; test with non-sensitive accounts and traffic before any operational use. See the [homelab](../Homelab/README.md) for isolated lab planning.

### Broader References

- [Tor Browser manual](https://tb-manual.torproject.org/)
- [EFF Surveillance Self-Defense](https://ssd.eff.org/)
- [VirtualBox networking documentation](https://www.virtualbox.org/manual/ch06.html)
- [REMnux documentation](https://docs.remnux.org/)
- [FLARE-VM](https://github.com/mandiant/flare-vm)

### Source Notes

[^whonix-design]: [Whonix: Technical Introduction](https://www.whonix.org/wiki/Technical_Introduction). Gateway/Workstation architecture and Tor routing.
[^whonix-usb]: [Whonix: USB Installation](https://www.whonix.org/wiki/USB_Installation). Kicksecure host installation and Whonix deployment on external storage.
[^whonix-live]: [Whonix: Live Mode](https://www.whonix.org/wiki/Live_Mode). Host/guest distinction, default persistence, and initial Gateway setup.
[^tails-persistence]: [Tails: Persistent Storage](https://tails.net/doc/persistent_storage/index.en.html). Selective encrypted storage and its visibility.
[^tails-warnings]: [Tails: Warnings](https://tails.net/doc/about/warnings/index.en.html). Identity exposure, Tor limitations, and hardware/firmware threats.
[^tor-vpn]: [Tor Project: Tor Browser with VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/). VPN/Tor configuration tradeoffs and recommendation.
[^unsafe-browser]: [Tails: Unsafe Browser](https://tails.net/doc/anonymous_internet/unsafe_browser/index.en.html). Direct connectivity and intended uses.
[^virtualbox]: [VirtualBox: Virtual Networking](https://www.virtualbox.org/manual/ch06.html). NAT, internal networking, and host-only networking boundaries.

---


_Whonix/Tails comparison reviewed: 2026-09-30. Off-grid project references checked: 2026-10-26. Hardware installation and isolation tests were not performed for this README update._

## 📎 See Also

- **Fictional identity and investigation study:** [Stealing the Network defensive controls](../CaseStudies/Stealing-the-Network/tactics-and-controls.md) emphasizes privacy, corroboration and identity verification.
- **Development resources:** [AI-assisted & self-hosted coding](../Programming/ai-assisted-development.md) · [Program lifecycle & self-cleanup](../Programming/program-lifecycle-and-cleanup.md).

---

<div align="center">

**🔒 Protect identities. Separate activities. Verify assumptions.**

**Maintained by:** [Pacific Northwest Computers](https://github.com/Pnwcomputers)

**Documentation:** General OPSEC, portable-workstation, privacy and press-freedom guides, plus this directory index.

</div>

---

<!-- section-footer -->
[Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /section-footer -->
