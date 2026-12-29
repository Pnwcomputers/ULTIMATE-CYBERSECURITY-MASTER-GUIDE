# 📡 Command & Control

**⚡ Jump to:** [Checklist](#️-checklist)

## 🎯 Purpose

A survey of covert communication channels an implant can use to phone home once execution is achieved, organized by carrier protocol/service rather than by C2 framework. Where [Tradecraft/c2-frameworks.md](../Tradecraft/c2-frameworks.md) covers *which tool* to run (Cobalt Strike, Sliver, Havoc), this checklist covers *which channel* the traffic rides on - DNS, HTTPS, WebDAV, cloud storage APIs, social media, even images and JavaScript as a transport.

_C2 channel techniques and covert communication methods for red team infrastructure, organized by protocol/channel. Most items link to a specific pentestlab.blog write-up. C2-005, C2-011, C2-012, and C2-021 have no dedicated article, so they link to the general pentestlab.blog Command & Control category (★ general reference)._

## 📋 When To Use

For authorized red or purple team work, validate one in-scope channel at a time with an approved benign emulation or vendor-supported test. Coordinate expected telemetry and stop conditions in advance. Blue teams can compare intended controls with observed events and record coverage gaps. Do not infer detection from assumed firewall or SaaS behavior.

## ☑️ Checklist

* [C2-001 - ICMP](https://pentestlab.blog/2017/07/28/command-and-control-icmp/)
* [C2-002 - DNS](https://pentestlab.blog/2017/09/06/command-and-control-dns/)
* [C2-003 - DropBox](https://pentestlab.blog/2017/08/29/command-and-control-dropbox/)
* [C2-004 - Gmail](https://pentestlab.blog/2017/08/03/command-and-control-gmail/)
* [C2-005 - Github ★](https://pentestlab.blog/category/red-team/command-and-control/)
* [C2-006 - Twitter](https://pentestlab.blog/2017/09/26/command-and-control-twitter/)
* [C2-007 - Website Keyword](https://pentestlab.blog/2017/09/14/command-and-control-website-keyword/)
* [C2-008 - PowerShell](https://pentestlab.blog/2017/08/19/command-and-control-powershell/)
* [C2-009 - Windows COM](https://pentestlab.blog/2017/09/01/command-and-control-windows-com/)
* [C2-010 - WebDAV](https://pentestlab.blog/2017/09/12/command-and-control-webdav/)
* [C2-011 - Error Pages ★](https://pentestlab.blog/category/red-team/command-and-control/)
* [C2-012 - Active Directory ★](https://pentestlab.blog/category/red-team/command-and-control/)
* [C2-013 - HTTPS](https://pentestlab.blog/2017/10/04/command-and-control-https/)
* [C2-014 - Kernel](https://pentestlab.blog/2017/10/02/command-and-control-kernel/)
* [C2-015 - Website](https://pentestlab.blog/2017/11/14/command-and-control-website/)
* [C2-016 - WMI](https://pentestlab.blog/2017/11/20/command-and-control-wmi/)
* [C2-017 - WebSocket](https://pentestlab.blog/2017/12/06/command-and-control-websocket/)
* [C2-018 - Images](https://pentestlab.blog/2018/01/02/command-and-control-images/)
* [C2-019 - Web Interface](https://pentestlab.blog/2018/01/03/command-and-control-web-interface/)
* [C2-020 - JavaScript](https://pentestlab.blog/2018/01/08/command-and-control-javascript/)
* [C2-021 - Instagram ★](https://pentestlab.blog/category/red-team/command-and-control/)
* [C2-022 - Browser](https://pentestlab.blog/2018/06/06/command-and-control-browser/)

## ⚙️ Function

These channels may be used to carry C2 traffic and can resemble legitimate activity, but visibility and blocking vary by environment. Coverage depends on resolver and egress policy, sensor placement, TLS inspection, SaaS controls, endpoint telemetry, and the specific implementation. Do not assume a protocol is uninspected, a SaaS service is allowed, or encrypted traffic is invisible.

```mermaid
flowchart LR
    scope["Set authorization, channel, and stop conditions"] --> simulate["Select an approved benign emulation"]
    simulate --> observe["Record expected network, endpoint, DNS, and proxy telemetry"]
    observe --> compare["Compare observed events with control and detection expectations"]
    compare --> result{"Was the event visible and handled as intended?"}
    result -->|Yes| record["Record evidence and validated coverage"]
    result -->|No or unclear| gap["Document the gap, sensor limits, and follow-up owner"]
```

*Defensive validation flow: test only the approved channel using a harmless simulation or vendor test, and distinguish a missing network view from a total absence of telemetry.*

## 🏆 Goal

Use the list to identify which channels are in scope for a defensive coverage review, then document the telemetry and controls the environment actually has. A missing network-content view does not establish that other detection sources are absent.

<a id="related-files"></a>
## 📎 See Also

<a id="-full-deep-dives-cobalt-strike-etc-architecture-detection-etc-tradecraftc2-frameworksmd"></a>

**📖 Full Deep-dives (Cobalt Strike, etc; Architecture, Detection, etc):** [Tradecraft/c2-frameworks.md](../Tradecraft/c2-frameworks.md)

- [README.md](README.md) - Checklists section index

<div align="center">

**📖 Use These Checklists Responsibly: Authorization is MANDATORY**

*Attack techniques are powerful - use them ethically and legally.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

---

⚠️ **Authorized testing only: confirm authority and scope before active testing.** ⚠️

⚠️ **Legal consequences depend on the conduct and applicable law; see [18 U.S.C. §1030](https://uscode.house.gov/us/usc/119-134/t18/s1030/) and [DOJ CFAA charging policy](https://www.justice.gov/jm/jm-9-48000-computer-fraud).** ⚠️

⚠️ **For systems you do not own or administer, confirm authorization in advance and document scope in writing where policy, law, or contract requires it.** ⚠️

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
