# 🏋️ Deliberately Vulnerable Systems & Practice Ranges — Turnkey, DIY & Logging

_Last reviewed: 2026-12-26_

**Evidence status:** source review of each project's upstream repository, site or
documentation on 2026-12-26. No range was deployed, exploited or log-validated here.
Project maintenance status, system requirements and install steps change — confirm
each on the official source before you build.

> [!CAUTION]
> **Authorized, isolated use only.** The systems below are *intentionally*
> insecure. Running them exposes real, exploitable services. Never place one on
> the public internet, a work or home production network, or any network you do
> not fully control, and never reuse real credentials or data on them. A
> training lab is not authorization to test anyone else's systems. See
> [LEGAL.md](../LEGAL.md).

**Prerequisites:** [Cybersecurity Virtual Machines & Lab Environments](./virtualmachines.md)
for the host/guest/network choices, and the [Homelab setup guide](../Homelab/HomeLab_Setup.md)
for VLAN and segment design.

## 🎯 Purpose

Collect the vulnerable **targets** you attack to learn and to validate detection —
turnkey all-in-one ranges and DIY single-app/VM options — and show how to isolate
them and collect the data and logs that make the practice useful.

## 📋 When To Use

- Building a home or team lab to practice exploitation, then to test whether your
  own monitoring **catches** it (purple-team).
- Reproducing a CVE in a disposable environment to understand it or validate a patch.
- Choosing between a one-command range and hand-built targets.
- For **deception** decoys that detect intruders on a real network — a different job —
  use the [Honeypot deployment guides](../IncidentResponse/HoneyPot/readme.md) instead.
  The distinction matters: see [Honeypot vs. vulnerable target](#honeypot-vs-vulnerable-target).

## 📑 Table Of Contents

- [Honeypot vs. Vulnerable Target](#-honeypot-vs-vulnerable-target)
- [Pick A Target Type](#-pick-a-target-type)
- [Turnkey Ranges](#-turnkey-ranges)
- [DIY Vulnerable Apps & VMs](#-diy-vulnerable-apps--vms)
- [Active Directory Ranges](#️-active-directory-ranges)
- [Cloud Ranges](#️-cloud-ranges)
- [Isolation & Network Design](#-isolation--network-design)
- [Data & Log Collection](#-data--log-collection)
- [Build A Minimal Purple-Team Lab](#-build-a-minimal-purple-team-lab)
- [Teardown & Hygiene](#️-teardown--hygiene)
- [References](#-references)
- [See Also](#-see-also)

<a id="honeypot-vs-vulnerable-target"></a>
## 🎯 Honeypot vs. Vulnerable Target

Both are deliberately exposed, but the goal is opposite, and so is the placement.

| | Vulnerable target (this guide) | Honeypot ([that section](../IncidentResponse/HoneyPot/readme.md)) |
|---|---|---|
| Purpose | A thing **you** attack to learn or to test detection | A decoy **attackers** touch, so you get an alert |
| Placement | Isolated lab segment, no inbound from production | Watched segment of a network you defend |
| Interaction | Full, real, exploitable services | Usually controlled/emulated; limits blast radius |
| Who connects | You and your tooling | Anyone probing; any touch is suspicious |
| Example | DVWA, Metasploitable, GOAD | Cowrie, OpenCanary, T-Pot |

A vulnerable target on a production network is a liability, not a sensor. A
honeypot in your attack lab just logs you. Keep the two in separate segments.

<a id="pick-a-target-type"></a>
## 🔀 Pick A Target Type

![Choosing a vulnerable-target type by learning goal, from single web apps through full ranges, with the isolation and logging each needs](../assets/diagrams/device-firmware-compatibility-selection.svg)

*Reuse of a generic decision-gate diagram; the text below is authoritative.*

| You want to practice… | Start with | Form factor |
|---|---|---|
| Web/API vulnerabilities | DVWA, OWASP Juice Shop, WebGoat | Single container or small VM |
| A specific CVE, hands-off | Vulhub | `docker compose` per CVE |
| Host/service exploitation & post-exploitation | Metasploitable 2/3, VulnHub boxes | VM |
| Active Directory attack chains | GOAD (and variants) | Several Windows VMs |
| Cloud and Kubernetes attack paths | CloudGoat, GCPGoat, Kubernetes Goat, Pwned Labs | Your own cloud account or cluster, or hosted |
| A repeatable multi-host range + detection | Ludus, DetectionLab (sunset) | Automated multi-VM |
| A guided, hosted path (no lab to run) | TryHackMe, Hack The Box, PortSwigger Academy | Hosted |

<a id="turnkey-ranges"></a>
## 🔑 Turnkey Ranges

One-command or near-one-command environments. Each is powerful and resource-hungry;
read its requirements and isolation notes first.

| Project | What it is | Notes & limits |
|---|---|---|
| [Vulhub](https://github.com/vulhub/vulhub) | A large collection of pre-built vulnerable environments, each a `docker compose` stack reproducing a specific CVE | Two commands per environment; tear down with `docker compose down -v`. x86 only (no ARM); "testing only, never production". Each folder has its own README. |
| [T-Pot](../IncidentResponse/HoneyPot/tpot.md) | All-in-one *multi-honeypot* platform | Listed here because it is often called a "range", but it is deception, not a target. Follow the repo's honeypot guide. |
| [Ludus](https://ludus.cloud/) | A self-hosted system that builds whole ranges from one config file, on Proxmox, via Packer + Ansible, with built-in WireGuard access ([docs](https://docs.ludus.cloud/)) | AGPLv3. Ships blueprints for GOAD and Elastic-instrumented ranges. Not the archived, unrelated `cisagov/Ludus`. Needs a dedicated Proxmox host. |
| [DetectionLab](https://github.com/clong/DetectionLab) | A Packer/Vagrant lab pre-wired for defender tooling (Splunk, Sysmon, osquery, Velociraptor) | **Unmaintained since 2023-01-01** (sunset). Useful as a reference design; for a running build prefer a maintained fork such as [DetectionLabRevamped](https://github.com/hasamba/DetectionLabRevamped) or a Ludus blueprint. |

<a id="diy-vulnerable-apps--vms"></a>
## 🎯 DIY Vulnerable Apps & VMs

Hand-placed single targets. Smallest blast radius, easiest to reason about.

| Target | Focus | Source |
|---|---|---|
| DVWA (Damn Vulnerable Web Application) | Classic web vulns at selectable difficulty | [github.com/digininja/DVWA](https://github.com/digininja/DVWA) — its maintainers warn against any internet-facing deployment; use a VM/container |
| OWASP Juice Shop | Modern JavaScript web/API vulns, gamified | [owasp.org/www-project-juice-shop](https://owasp.org/www-project-juice-shop/) |
| OWASP WebGoat | Lesson-driven web security | [github.com/WebGoat/WebGoat](https://github.com/WebGoat/WebGoat) |
| Metasploitable 2 | Ubuntu 8.04 with weak everything (FTP, SSH, Telnet, MySQL `msfadmin:msfadmin`, open Samba) | [Rapid7 docs](https://docs.rapid7.com/metasploit/metasploitable-2) |
| Metasploitable 3 | Rapid7-maintained Windows & Linux vulnerable images, built with Packer/Vagrant (BSD license) | [github.com/rapid7/metasploitable3](https://github.com/rapid7/metasploitable3) |
| VulnHub boxes | Community boot-to-root VMs across skill levels | [vulnhub.com](https://www.vulnhub.com/) |
| OWASP VWAD | A directory to *find* vetted vulnerable apps by technology | [owasp.org Vulnerable Web Applications Directory](https://owasp.org/www-project-vulnerable-web-applications-directory/) |

For more learning paths (CTFs, PortSwigger Academy, crypto/reversing), use the
[ethical training-lab pathways](../PlayBooks/security-training-lab-pathways.md).

<a id="active-directory-ranges"></a>
## 🖥️ Active Directory Ranges

AD attack chains need several Windows hosts, so these are their own category.

| Project | Scope | Notes |
|---|---|---|
| [GOAD (Game of Active Directory)](https://github.com/Orange-Cyberdefense/GOAD) | Orange Cyberdefense's vulnerable-by-design AD lab; variants **GOAD** (5 VMs, multi-forest), **GOAD-Light** (3 VMs), **MINILAB** (2 VMs), **SCCM** and the **NHA** challenge | GPL-3.0; provisioned with Ansible across VirtualBox/VMware/Azure/Ludus. Resource-heavy (the full lab is tens of GB plus snapshots). Uses free 180-day Windows evaluation images. **Extremely vulnerable — isolate; never expose or clone into production.** [Docs](https://orange-cyberdefense.github.io/GOAD/). |
| [BadBlood](https://github.com/davidprowe/BadBlood) | Fills a *test* AD domain with thousands of realistic objects and misconfigurations | Not a range by itself; run it against a throwaway DC to make any AD lab look lived-in. |

GOAD ships an `elk.yml` playbook to stand up an ELK stack for the AD side, and
Ludus pairs GOAD with Elastic Agent so detection is on from first boot — see
[Data & log collection](#data--log-collection).

<a id="cloud-ranges"></a>
## ☁️ Cloud Ranges

Self-hosted cloud targets run in an account you pay for. Use a separate account or
project with a billing alert, and destroy the resources after each session.

| Project | Scope | Notes |
|---|---|---|
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | Capture-the-flag scenarios for AWS and Azure | Needs Python and Terraform. Its README warns against deploying it in a production environment or beside sensitive resources. |
| [GCPGoat](https://github.com/ine-labs/GCPGoat) | Google Cloud IAM, Cloud Storage, Cloud Functions and Compute Engine | Needs Python, Terraform and a billing account. Last commit October 2024. |
| [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) | Kubernetes cluster scenarios | Needs `kubectl`, Helm and admin access to a test cluster. |
| [Pwned Labs](https://pwnedlabs.io/explore) | Hosted labs for AWS, Azure, Entra ID, Google Cloud, Kubernetes and AI | Nothing to deploy. Free and paid; [Reveal Hidden Files in Google Storage](https://pwnedlabs.io/explore/reveal-hidden-files-in-google-storage) is one of the free labs and needs a free account. |

<a id="isolation--network-design"></a>
## 🌐 Isolation & Network Design

Treat every target as hostile. The goal is: you can reach it, it cannot reach
anything that matters.

- **A dedicated, segmented network.** Put targets on their own VLAN/virtual switch
  with no route to your LAN, management network or the internet, except what an
  exercise explicitly needs. Build it with the VLAN/firewall design in the
  [Homelab setup guide](../Homelab/HomeLab_Setup.md) and the
  [segmentation guide](./network-segmentation-dmz-acl-vlan.md).
- **Never bridge a vulnerable VM to your home/office LAN.** Use host-only or an
  internal switch; see [VM network modes and isolation](./virtualmachines.md#vm-network-modes-and-isolation).
- **Block egress by default.** Deliberately vulnerable hosts are easily turned into
  a pivot or a bot. Allow outbound only to the attacker VM and the log collector.
- **Snapshot before each exercise** so you can restore a clean, known state.
- **Dummy identities and data only.** No real passwords, keys, PII or customer data,
  ever — on the target or the attacker box.
- **Containers are a convenience, not a boundary.** A container on a vulnerable host
  shares a kernel; keep the whole host in the isolated segment regardless.

<a id="data--log-collection"></a>
## 📜 Data & Log Collection

A target you attack but don't observe teaches only half the lesson. Decide, per
exercise, where evidence comes from and where it lands.

**Sources to capture**

| Layer | What to collect | How |
|---|---|---|
| Endpoint (Windows) | Process, file, network, registry events | Sysmon + Windows Event Logs, forwarded by an agent |
| Endpoint (Linux) | Auth, process, file integrity | auditd / the agent's own modules |
| Network | Full packets and session metadata | a [TAP or SPAN/mirror](./network-taps-and-packet-visibility.md) feeding [Zeek/Suricata](../IncidentResponse/IDS%26IPS/readme.md); save PCAP |
| Service/application | App and service logs from the target itself | ship the target's own logs to the collector |

**Where it lands** — reuse the repo's existing detection stack rather than inventing one:

- [Wazuh](../IncidentResponse/SIEM/wazuh.md) for agent-based endpoint/log collection and
  rules — the same manager used in the [honeypot telemetry guide](../IncidentResponse/HoneyPot/wazuh-honeypot-integration.md).
- [SIEM & log aggregation](../IncidentResponse/log_agg.md) for centralizing and searching events.
- [Detection engineering](../IncidentResponse/DetectionEngineering/README.md) to turn an
  exercise into a tested rule, with the [Wazuh + Suricata canary lab](../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md)
  as a worked, engine-verified example.
- Turnkey option: a [Security Onion](../IncidentResponse/IDS%26IPS/security-onion.md) sensor on the target VLAN's
  mirror port for packets, Zeek and Suricata in one build; or **ELK/Elastic** as GOAD's
  `elk.yml` and the Ludus + Elastic blueprint deploy it.

Always record, per exercise: your authorization and scope, the target version, the
exact commands and UTC timestamps, and file hashes of any captured artifact — the
[training-lab standard report](../PlayBooks/security-training-lab-pathways.md#standard-report-for-each-exercise)
covers this, and the [findings lifecycle](../PlayBooks/assessment-findings-lifecycle.md)
carries it into real work.

<a id="build-a-minimal-purple-team-lab"></a>
## 🧪 Build A Minimal Purple-Team Lab

A first lab that fits on one machine and still closes the attack-to-detection loop:

1. **Hypervisor + segment.** One host (Proxmox, ESXi, VirtualBox or VMware). Create an
   isolated internal network with no uplink to your LAN.
2. **Target.** Start with one DVWA or Juice Shop container, or a Metasploitable 2 VM.
   Snapshot it clean.
3. **Attacker.** A [Kali or Parrot](./virtualmachines.md) VM on the same isolated segment.
4. **Collector.** A Wazuh manager (or Security Onion) VM on that segment; install the
   Wazuh agent + Sysmon on the target, point the agent at the manager.
5. **Run the loop.** Attack the target, then confirm the event shows up in the collector.
   If it doesn't, that gap is the exercise — tune the rule, re-run.
6. **Scale up** only once that loop works: swap in Vulhub per-CVE stacks, Metasploitable 3,
   or a GOAD AD lab (via Ludus for repeatability).

<a id="teardown--hygiene"></a>
## ♻️ Teardown & Hygiene

- Restore the clean snapshot, or destroy the VM/stack (`docker compose down -v`,
  `vagrant destroy`, `ludus range rm`), after each session.
- Confirm no listener is still exposed: re-check the target's and host's listening
  ports (see [localhost vs. 0.0.0.0](./localhost-127-0-0-1-vs-0-0-0-0.md#check-what-is-listening)).
- Remove test credentials and datasets; keep only the sanitized evidence you meant to keep.
- Re-verify the isolated segment still has no route to production before the next build.

<a id="references"></a>
## 📚 References

- [OWASP Vulnerable Web Applications Directory](https://owasp.org/www-project-vulnerable-web-applications-directory/) · [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) · [DVWA](https://github.com/digininja/DVWA) · [WebGoat](https://github.com/WebGoat/WebGoat)
- [Vulhub](https://github.com/vulhub/vulhub) · [Metasploitable3](https://github.com/rapid7/metasploitable3) · [VulnHub](https://www.vulnhub.com/)
- [GOAD](https://github.com/Orange-Cyberdefense/GOAD) and its [documentation](https://orange-cyberdefense.github.io/GOAD/) · [BadBlood](https://github.com/davidprowe/BadBlood)
- [Ludus](https://ludus.cloud/) ([docs](https://docs.ludus.cloud/)) · [DetectionLab](https://github.com/clong/DetectionLab) (sunset 2023) and [DetectionLabRevamped](https://github.com/hasamba/DetectionLabRevamped)
- Hosted practice: [PortSwigger Web Security Academy](https://portswigger.net/web-security), [TryHackMe](https://tryhackme.com/), [Hack The Box](https://www.hackthebox.com/)

<a id="see-also"></a>
## 📎 See Also

- [Honeypot deployment guides](../IncidentResponse/HoneyPot/readme.md) — the deception counterpart
- [Cybersecurity Virtual Machines & Lab Environments](./virtualmachines.md)
- [Homelab setup guide](../Homelab/HomeLab_Setup.md) and [Homelab index](../Homelab/README.md)
- [Ethical CTF, research & assessment training pathways](../PlayBooks/security-training-lab-pathways.md)
- [SIEM](../IncidentResponse/SIEM/README.md) · [Detection engineering](../IncidentResponse/DetectionEngineering/README.md) · [Network segmentation, DMZ, ACLs & VLANs](./network-segmentation-dmz-acl-vlan.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
