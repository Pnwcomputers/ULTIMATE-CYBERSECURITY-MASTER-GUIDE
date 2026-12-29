# 🚨 Network Configuration Management & Drift Detection

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

[Library](README.md) · [Field cheat sheet](cheat-sheet.md) · [Python automation](python-network-automation.md) · [Legal notice](../../LEGAL.md)

## 🎯 Purpose

Set up configuration backups and drift detection for network devices.

Reviewed 2026-12-11. Distinguish intended configuration, collected running state, startup configuration and verified forwarding behavior.

| Tool | Role | Boundary |
|---|---|---|
| NetBox | Inventory, IPAM, DCIM and source of intent | Does not inherently collect or enforce every device configuration |
| Oxidized | Device configuration collection and version history | Model support, access permissions and redaction vary |
| RANCID | Configuration collection and change tracking | Verify device-type support and schedule |
| Git | Versioned review and diff history | Not a secret vault or automatic rollback engine |
| Ansible/Nornir | Orchestration and validation | Writes require separate approval and platform-specific recovery |

<a id="design"></a>
## 🏗️ Design

1. Maintain a scoped inventory with stable device IDs, model, OS, management address, owner and site.
2. Render expected configuration from reviewed templates and inventory data; version both.
3. Collect read-only snapshots with verified device identities; store raw configuration in a protected encrypted repository, never a public Git project.
4. Normalize only documented volatile lines. Preserve rule order, duplicate statements, interface context and other semantically significant details.
5. Compare observed versus intended state and classify drift as approved change, unauthorized change, expected runtime difference or unknown/collection failure.
6. Send a redacted diff and review ticket; never automatically restore a historical configuration merely because it differs.

<a id="operational-cautions"></a>
## ⚠️ Operational Cautions

A successful configuration backup does not establish restore compatibility or complete policy enforcement. Preserve encrypted off-device backups and test restoration. Limit collector credentials, isolate customer inventories and protect job logs. Never silently remove secrets from a backup that is intended for recovery; separate protected original from redacted evidence. Treat missed collection as unknown, not compliant.

Use the [offline drift lab](automation-labs.md) to practice a safe diff without equipment. For a real collection integration, use a dedicated read-only account and verify supported device models.

<a id="references"></a>
## 📚 References

- [NetBox with Oxidized and RANCID](https://netboxlabs.com/docs/learn/guides/netbox-with-config-backup-tools/)
- [Network source of truth](https://netboxlabs.com/docs/learn/concepts/network-source-of-truth/)
- [Configuration from source of intent](https://netboxlabs.com/docs/learn/guides/configuration-from-source-of-intent/)
- [Oxidized project](https://github.com/ytti/oxidized)
- [RANCID project](https://www.shrubbery.net/rancid/)

<a id="see-also"></a>
## 📎 See Also

- [Cisco IOS & IOS XE CLI Instructions & Reference](./cisco-ios-xe.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
