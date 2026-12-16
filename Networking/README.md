# Networking & Network Engineering

A root-level entry point for network design, administration, security, troubleshooting and reproducible practice. Existing canonical guides remain in place so their links, tools and CI paths continue to work.

## Learning Path

| Level | Topics | Start here |
|---|---|---|
| Foundations | Physical media, addressing, Ethernet, ARP, DNS, DHCP, TCP/UDP, IPv6 | [Cabling](../Cabling/README.md) · [Protocol library](../Documentation/Network-CLI/protocols/README.md) · [IT Manual](https://pnw-computers.github.io/IT-Manual/) |
| Administration | Switching, routing, vendor CLI, configuration and troubleshooting | [Multivendor CLI](../Documentation/Network-CLI/README.md) · [Troubleshooting](../Documentation/Network-CLI/troubleshooting/README.md) |
| Architecture | Site design, redundancy, segmentation, WAN, racks and deployment | [Architecture handbook](../Documentation/Network-Architecture/README.md) · [Segmentation](../Documentation/network-segmentation-dmz-acl-vlan.md) · [Redundancy](../Documentation/redundant-network-architecture.md) |
| Security | Firewalls, trust boundaries, inventory, wireless security and monitoring | [Network audit](../PlayBooks/NetworkAuditPlayBook.md) · [IDS/IPS](../IncidentResponse/IDS%26IPS/readme.md) · [Wireless](../Wardriving/README.md) |
| Engineering | Automation, configuration drift, network modeling and acceptance testing | [Python network automation](../Documentation/Network-CLI/python-network-automation.md) · [Configuration management](../Documentation/Network-CLI/configuration-management.md) · [Graphs and routing](../Algorithms/graphs-and-routing.md) |
| Practice | Simulated networks, PCAPs, detection and evidence | [Network labs](../Documentation/Network-CLI/labs/README.md) · [Expanded evidence labs](../CaseStudies/Stealing-the-Network/expanded-evidence-labs.md) |

## Reference Library

| Domain | Canonical resources |
|---|---|
| Physical infrastructure | [Copper and PoE](../Cabling/copper-network-cabling.md), [Fiber and transceivers](../Cabling/fiber-optics-and-transceivers.md), [Racks and infrastructure](../Documentation/Network-Architecture/physical-infrastructure.md) |
| Protocols and packets | [Protocol pages](../Documentation/Network-CLI/protocols/README.md), [Wireshark filter catalog](../Documentation/wireshark-master-filters.md), [Wireshark field reference](../Documentation/wireshark-cheatsheet.md) |
| Platforms | [Vendor command references](../Documentation/Network-CLI/README.md), [Printable sheets](../Documentation/Network-CLI/printables/README.md) |
| Network services and topology | [Design profiles](../Documentation/Network-Architecture/README.md), [Specialized industries](../Documentation/Network-Architecture/specialized-industries.md), [Deployment templates](../Documentation/Network-Architecture/deployment-templates.md) |
| Wireless | [Wireless surveying](../Wardriving/README.md), [Wireless toolkit](../Documentation/wireless-toolkit-reference.md), [RF and coax](../Cabling/rf-antenna-and-coax.md) |
| Monitoring | [TAPs and SPAN](../Documentation/network-taps-and-packet-visibility.md), [Discovery and inventory](../Documentation/network-device-discovery-comparison.md), [Unified visibility](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md) |
| Defense and investigations | [Detection engineering](../IncidentResponse/DetectionEngineering/README.md), [Wireshark investigations](../Documentation/wireshark-defensive-investigations.md), [Purple team](../PlayBooks/purple-team-detection-validation.md) |
| Virtual and cloud networks | [Cloud security](../Cloud/README.md), [Container security](../ContainerSecurity/README.md), [Homelab](../Homelab/README.md) |

## Organization Policy

This hub owns discovery, not duplicate technical content. Network-CLI and Network-Architecture remain at their existing canonical paths for this phase. Cabling, wireless surveying, cloud, incident response and hardware retain their own subject hubs. A later physical migration should inventory inbound links, relative links, source imports, CI path filters, generated indexes and external bookmarks; use separate reviewed changes with compatibility entry points and regression tests.

Do not treat a diagram or synthetic capture as a deployed network. Record exact versions, approved scope, expected and observed results and rollback before applying configuration changes. See [legal and responsible use](../LEGAL.md).

[Master guide](../README.md)
