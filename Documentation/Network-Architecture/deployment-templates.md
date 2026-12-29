# 📦 Network Deployment Templates & Documentation Pack

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-15. Editable planning templates with fictional data, not deployable configuration files._

[Architecture handbook](./README.md) · [Physical infrastructure](./physical-infrastructure.md) · [Configuration workbook](./configuration-workbook.md)

## 🎯 Purpose

Provide reusable documents for planning, handing over and recording a network deployment.

<a id="download--reuse"></a>
## 🔄 Download & Reuse

Open a CSV file below and use GitHub's download/raw option to save it, or clone the repository and copy the template folder to a restricted project workspace. Import CSV into Excel, LibreOffice Calc, Google Sheets or an approved IPAM/inventory system. Use UTF-8 and comma delimiters with quoted fields; treat interface IDs, VLANs, serial references, IP addresses and dates as text when necessary to preserve formatting. Delete example rows or replace them with authorized project data. These files have no macros, formulas or credentials.

| Worksheet | Use |
|---|---|
| [IP address plan (CSV)](./templates/ip-address-plan.csv) | Site blocks, CIDR, gateways/VIPs, DHCP, DNS and routing domains |
| [VLAN, SSID & port plan (CSV)](./templates/vlan-ssid-port-plan.csv) | Access/trunk roles, tagged and untagged VLANs, APs and PoE |
| [Firewall policy (CSV)](./templates/firewall-policy.csv) | Ordered rule intent, objects, owners, approval and tests |
| [Equipment inventory (CSV)](./templates/equipment-inventory.csv) | Rack locations, model/firmware, power, support and backup references |
| [Cable & port map (CSV)](./templates/cable-port-map.csv) | Both-end labels, pathway, media and certification evidence |
| [Rack power budget (CSV)](./templates/rack-power-budget.csv) | Measured W/VA, feeds, PoE accounting, runtime objectives |
| [WAN circuit inventory (CSV)](./templates/wan-circuit-inventory.csv) | Handoffs, capacity, failover monitoring, power and failure domains |
| [Acceptance test log (CSV)](./templates/acceptance-test-log.csv) | Expected vs observed results, rollback and sign-off |
| [Network handoff template (Markdown)](./templates/network-handoff.md) | As-built architecture, dependencies, recovery and operations |

> [!WARNING]
> The sample IPv4 networks are fictional RFC1918 examples; the IPv6 sample uses documentation-only 2001:db8::/32 and must be replaced with an appropriate real allocation before deployment. Do not import these sample rows directly as device configurations. They are not vendor-specific firewall or switch commands.

<a id="workbook-workflow"></a>
## 📚 Workbook Workflow

1. Assign unique site, asset, subnet, cable, circuit, policy and test identifiers. Use the same identifiers across sheets.
2. Populate the address plan; check overlaps between sites, VPN partners and cloud networks. Reserve static, DHCP and HA addresses without collisions.
3. Map switch ports, SSIDs, VLANs and physical cable IDs. Document native/untagged behavior explicitly; semicolon-delimited values in the CSV represent a list, not a platform command.
4. Define firewall policy, business ownership and approval. The firewall worksheet is intentionally partial: add explicit infrastructure, internet, state/return and IPv6 rules required by the site. Verify rule order and default action on the actual platform.
5. Inventory hardware, WAN handoffs, power and cabling. Do not count switch PoE load twice; measure at the wall when possible and use UPS manufacturer runtime curves.
6. Link test IDs to each approved policy and change. Record actual evidence; do not mark a test passed from the example or an expected result alone.
7. Complete the handoff record with diagrams, restricted recovery references, owner sign-off and residual risks.

<a id="data-handling--validation"></a>
## ✅ Data Handling & Validation

| Record | Validation |
|---|---|
| IP plan | CIDR valid, gateway in subnet, DHCP ranges nonoverlapping, IPv6 prefix and policy reviewed |
| Port plan | Unique device/interface pairs, matching trunk/native settings, known VLANs and expected peer |
| Firewall | Unique rule IDs, approved order, explicit source/destination/address family, owner, expiry, positive and negative tests |
| Equipment | Unique asset ID, rack U availability, supported firmware, secure management/backup references |
| Cable | Unique cable ID, two distinct endpoints, documented path and test result |
| Power | Confirm W and VA, surviving-path load, supported PSU mode and actual runtime |
| WAN | Independent failure domains verified, route and monitor tested, cellular cap and carrier restrictions |
| Evidence | Timestamp, test owner, observed result, restricted evidence pointer and acceptance/rollback status |

Use a controlled vocabulary such as PLANNED, APPROVED, DEPLOYED and RETIRED for assets and NOT_RUN, PASS, FAIL, BLOCKED for tests. Keep sample identifiers separate from real ones. Use UTC for evidence timestamps and explicit time zones for change windows. For untrusted CSV inputs, guard against spreadsheet formula injection (cells starting with formula-trigger characters); import as text or sanitize before opening. Do not overwrite evidence or silently change observed results.

Real management addresses, serials, physical cable routes, carrier account data, credentials, customer records and sensitive diagrams belong in access-controlled systems. Store secret-manager record references rather than actual passwords, keys or tokens. Never commit populated customer worksheets or live configurations to this public repository. Review exports for sensitive metadata before sharing.

<a id="integration--handoff"></a>
## 📝 Integration & Handoff

For larger environments, an IPAM/DCIM platform such as NetBox can be the source of truth; map fields to the installed version and use supported imports rather than assuming these CSVs match its API. Use [configuration management & drift](../Network-CLI/configuration-management.md) to compare intended and observed state; use [network audit playbook](../../PlayBooks/NetworkAuditPlayBook.md) for acceptance and authorized review.

The pack is a starting point for technicians, internal IT departments and managed service providers, not a complete compliance record. Adapt the worksheets to the organization's approval, privacy and retention rules.

## 📎 See Also

- [Physical Network Infrastructure & Structured Cabling](physical-infrastructure.md)
- [Network Configuration Design Workbook](configuration-workbook.md)
- [Network Configuration Management & Drift Detection](../Network-CLI/configuration-management.md)
- [Wireless & Network Security Audit Playbook](../../PlayBooks/NetworkAuditPlayBook.md)
- [Specialized Industry Network Architectures](specialized-industries.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
