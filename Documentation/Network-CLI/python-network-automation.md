# 🐍 Python Network Automation — Multivendor Operations

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

[Library](README.md) · [Cross-vendor cheat sheet](cheat-sheet.md) · [Legal Notice](../../LEGAL.md)

## 🎯 Purpose

Choose a Python library for network automation, and start with read-only collection.

Reviewed 2026-12-11; library documentation reviewed. Examples are illustrative; no live device or dependency execution.

<a id="select-the-interface"></a>
## 🔀 Select The Interface

| Tool | Use | Caveat |
|---|---|---|
| Netmiko | SSH CLI on supported network OSes | Prompt and pagination handling; platform driver must match |
| NAPALM | Common getters across supported drivers | Getter and transaction support vary; check matrix |
| Ansible | Inventory, reproducible tasks and network collections | network_cli, netconf or httpapi per platform; check mode is not universal |
| Nornir | Python inventory, tasks and bounded runners | Requires suitable connection plugins; not a protocol |
| Junos PyEZ | Junos NETCONF/RPC workflows | Validate RPC and OS compatibility |
| Vendor HTTPS API | UniFi and OPNsense supported operations | Verify endpoints, TLS and account privileges |
| OpenWrt ubus | Structured local service state | SSH to approved devices; discover object/method availability |

Do not use a generic Cisco CLI driver on a firewall appliance. EdgeOS, RouterOS and OpenWrt require platform-appropriate drivers or interfaces; check the exact supported versions. Prefer official APIs for UniFi and OPNsense and supported GUI workflows for pfSense.

<a id="setup-and-workflow"></a>
## 📦 Setup & Workflow

Create a dedicated venv using python -m venv .venv. Activate it for your OS, review supported Python versions and lock a tested Netmiko release and dependencies before deployment. Install into the venv, not onto network devices. Establish known_hosts from independently verified device fingerprints before running. Use a least-privilege account and a known target inventory, no discovery or automatic target expansion.

<a id="worked-read-only-netmiko-example"></a>
## 🧪 Worked Read-Only Netmiko Example

Save as inventory_read.py. This single-target script permits only the explicit lab profiles and a fixed version command. Replace the documentation addresses only with authorized targets; select the exact platform with the second argument. No secrets are printed and no raw output is written by default.

```python
import argparse
import getpass
import json
from datetime import datetime, timezone

PROFILES = {
    "cisco": ("cisco_ios", "show version"),
    "junos": ("juniper_junos", "show version"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host", choices=["192.0.2.10", "192.0.2.11"])
    parser.add_argument("platform", choices=PROFILES)
    parser.add_argument("--username", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    device_type, command = PROFILES[args.platform]
    result = {
        "schema_version": 1,
        "host": args.host,
        "platform": args.platform,
        "command": command,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "planned",
    }
    if not args.execute:
        print(json.dumps(result))
        return 0

    from netmiko import ConnectHandler

    password = getpass.getpass("Device password: ")
    try:
        with ConnectHandler(
            host=args.host,
            device_type=device_type,
            username=args.username,
            password=password,
            ssh_strict=True,
            system_host_keys=True,
            conn_timeout=10,
            auth_timeout=10,
            banner_timeout=15,
        ) as connection:
            output = connection.send_command(command, read_timeout=20)
        # Output receipt is not proof of command or policy validity.
        result["status"] = "received_unvalidated" if output.strip() else "empty"
        result["output_length"] = len(output)
    except Exception as exc:
        result["status"] = "failed"
        result["error_type"] = type(exc).__name__
    print(json.dumps(result))
    return 0 if result["status"] == "received_unvalidated" else 1


if __name__ == "__main__":
    raise SystemExit(main())
```

Start with python inventory_read.py 192.0.2.10 cisco --username lab-auditor. This prints a plan without connecting or importing Netmiko. Only after verifying scope and keys, add --execute. Driver session preparation may adjust terminal settings; use accounts with appropriate read privileges. No configuration commands are issued. The script intentionally does not output the device response; add reviewed parsing and a protected evidence sink before relying on it for inventory. A transport success may still contain a CLI error or partial output.

<a id="structured-data-and-orchestration"></a>
## 🤖 Structured Data & Orchestration

NAPALM's get_facts and get_interfaces can normalize supported platforms. Check each getter in the support matrix; configure driver-specific host-key validation before opening connections. Always close sessions and distinguish unavailable from empty data. For Ansible, select the vendor collection and appropriate connection plugin, verify inventory with ansible-inventory --graph, and constrain execution with --limit. Use command or facts modules for inspection; do not presume check mode makes an arbitrary task harmless. For Nornir, begin with a single host and serial runner; increase concurrency only after observing load and error behavior.

<a id="offline-practice"></a>
## 🏋️ Offline Practice

Use the [executable configuration drift lab](automation-labs.md) and [configuration management guide](configuration-management.md) before connecting to hardware.

<a id="verification-plan"></a>
## ✅ Verification Plan

- Offline: test argument validation, dry-run JSON, unsupported platforms and fixed command selection.
- Mock: exercise timeouts, authentication errors, unknown host keys, empty or error-containing output, and cleanup.
- Lab: compare facts against the GUI or local console; confirm a mismatched key fails closed.
- Deployment: collect timestamp, OS version, target, transport status, parse status and evidence reference; redact IPs and serials when sharing.
- Changes: use a separate reviewed workflow with candidate diffs, backups, approval, one-device canary, reachability tests and platform-specific rollback. Never silently retry failed writes.

<a id="official-references"></a>
## 📚 References

- [Netmiko examples](https://github.com/ktbyers/netmiko/blob/develop/EXAMPLES.md)
- [Netmiko connection API](https://ktbyers.github.io/netmiko/docs/netmiko/cisco/cisco_ios.html)
- [NAPALM support matrix](https://napalm.readthedocs.io/en/latest/support/)
- [Ansible network getting started](https://docs.ansible.com/projects/ansible/latest/network/getting_started/)
- [Ansible connection options](https://docs.ansible.com/projects/ansible/latest/network/getting_started/network_connection_options.html)
- [Nornir plugins and runners](https://nornir.readthedocs.io/en/latest/plugins/index.html)
- [Junos NETCONF](https://www.juniper.net/documentation/us/en/software/junos/netconf/topics/ref/tag/netconf-commit.html)

## 📎 See Also

- [Network Device CLI — Cross-Vendor Field Cheat Sheet](cheat-sheet.md)
- [Network Automation — Offline Drift Lab](automation-labs.md)
- [Network Configuration Management & Drift Detection](configuration-management.md)
- [Arista EOS CLI](arista-eos.md)
- [HPE Aruba Networking AOS-CX — Switch CLI](aruba-aos-cx.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
