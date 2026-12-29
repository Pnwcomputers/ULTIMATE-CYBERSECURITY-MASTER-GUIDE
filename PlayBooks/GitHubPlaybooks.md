# 🛡️ GitHub Security Playbooks & DevSecOps Resources

## 🎯 Purpose

A curated pointer list to community-vetted GitHub repositories for blue team, red team, and purple team operations - organized so you can go from "I need X category of tooling" to a specific, starred repository without re-searching GitHub from scratch each time.

## ⚙️ Function

This is a **resource index, not a procedure** - unlike the other files in this folder, it doesn't walk through a specific incident type step-by-step. Instead it groups external repositories by team function (Blue/Red/Purple), with a one-line description of what each repo actually does and why it's useful, plus star counts as a rough signal of community adoption (snapshot from the GitHub API on 2026-11-28; check each repo's current stars and last commit date, since some of these lists are no longer updated often).

## 🏆 Goal

Give you a fast, categorized starting point when you need to add a new tool or reference to your kit - e.g., "I need an ATT&CK-mapped test library" points straight at `atomic-red-team` instead of a generic search.

## 📋 When To Use

- Building out a new blue/red/purple team toolkit from scratch
- Looking for a specific category of tool (DFIR, offensive recon, purple team exercise frameworks) without knowing exact repo names
- Periodic toolkit refresh - revisit this list to check for newer/better-maintained alternatives

<a id="blue-team-playbooks--resources"></a>
## 👥 Blue Team Playbooks & Resources

- **awesome-cybersecurity-blueteam** by fabacab (5.7 k ★)
    
    A comprehensive, community-curated collection of defensive resources, tools, frameworks, and best practices for incident response and DFIR teams. [github.com](https://github.com/fabacab/awesome-cybersecurity-blueteam)
    
- **BlueTeam-Tools** by A-poc (5.0 k ★)
    
    70 categorized tools and resources (per its README at time of writing) for real-world Blue Team operations, from network discovery and monitoring to forensics and threat hunting. [github.com](https://github.com/A-poc/BlueTeam-Tools)
    
- **Blue-Team-Notes** by Purp1eW0lf (1.8 k ★)
    
    Bite-sized one-liners, small scripts (PowerShell, Bash), and tips covering DFIR, threat hunting, log analysis, and more. [github.com](https://github.com/Purp1eW0lf/Blue-Team-Notes)

<a id="red-team-playbooks--toolkits"></a>
## 👥 Red Team Playbooks & Toolkits

- **Red-Teaming-Toolkit** by infosecn1nja (10.9 k ★)
    
    A living list of cutting-edge open-source offensive tools spanning reconnaissance, initial access, persistence, lateral movement, exfiltration, and more. [github.com](https://github.com/infosecn1nja/Red-Teaming-Toolkit)
    
- **atomic-red-team** by redcanaryco (12.9 k ★)
    
    A library of small, MITRE ATT&CK–mapped “atomic” tests you can run to validate your detections and simulate adversary techniques. [github.com](https://github.com/redcanaryco/atomic-red-team)
    
- **Red-Team-Playbooks** by 0xsyr0 (494 ★)
    
    Detailed, phase-by-phase playbooks (Recon, Weaponization, Delivery, Exploitation, C2, Actions on Objectives) with tools and TTPs for full engagements. [github.com](https://github.com/0xsyr0/Red-Team-Playbooks)

<a id="purple-team-playbooks--frameworks"></a>
## 👥 Purple Team Playbooks & Frameworks

- **purple-team-exercise-framework** by scythe-io (830 ★)
    
    A structured framework for running collaborative “attack-detect-respond” exercises, with guidance on planning, execution, and metrics. [github.com](https://github.com/scythe-io/purple-team-exercise-framework)
    
- **PurpleTeamPlaybook** by mvelazc0 (121 ★)
    
    Active Directory–focused JSON playbooks designed to drive PurpleSharp simulations, originally presented at the SANS Purple Team Summit. [github.com](https://github.com/mvelazc0/PurpleTeamPlaybook)
    
- **AtomicPurpleTeam** by DefensiveOrigins (BSD-3-Clause)
    
    A business-oriented framework and lifecycle (“Attack-Detect-Defend” exercises) for operationalizing Purple Team functions within an organization. [github.com](https://github.com/DefensiveOrigins/AtomicPurpleTeam)

*****

<a id="security-and-ethical-considerations-️"></a>
## ⚠️ Security & Ethical Considerations

**IMPORTANT**: Use these tools only for authorized security testing. Activity outside
your authorization may violate applicable law, contracts, or policy; requirements
depend on jurisdiction and circumstances. Obtain written authorization, confirm
scope, and see [LEGAL.md](../LEGAL.md).

* **Marauder Use:** Get **written permission** before testing any network. Only test networks you own or have explicit authorization to test.
* **Cracking Use:** All cracking attempts (Hashcat) must be done in an **isolated lab environment** against hashes you are authorized to possess.
* **Legal Compliance:** Strictly comply with all local laws and regulations.

**Legal Use Cases:**
* Penetration testing with client authorization.
* Testing your own home or lab network security.
* Security research in isolated lab environments.

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - PlayBooks section index
- [Cybersecurity Operational Playbooks](./cybersecurity_playbooks.md)
- [Debugging, Testing, Secure Delivery & Maintenance](../Programming/testing-and-delivery.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
