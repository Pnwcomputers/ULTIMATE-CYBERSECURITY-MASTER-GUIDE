# 📶 netool.io Lite & Pro2: Find The Switch Port, VLAN & DHCP Fault

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Evidence status:** checked against the vendor's current manuals, datasheets and product pages on December 29, 2026; no netool.io unit was operated. Items marked *2023 manual* come from an older vendor manual that a distributor still hosts.

## 🎯 Purpose

Read which switch, port and VLAN a jack belongs to, and find DHCP or routing faults, from a phone.

## 📋 When To Use

- You need the switch name, port and VLAN behind a wall jack.
- A jack has link but no address, or the wrong address.
- For wiremap, length or tone, use a [Klein Scout](./klein-scout.md), [Pockethernet](./pockethernet.md) or [LPM-10C](./fnirsi-lpm-10c.md). The netool.io [test list](https://netool.io/docs/netoolio_Lite_Datasheet.pdf) has no cable tests.

## 📦 Which Model You Have

| Item | Lite (NE1E) | Pro2 (NE1D) |
|---|---|---|
| App | netool.io Lite | NetoolPro2 |
| LLDP, CDP, DHCP, VLAN tags, ping, traceroute, 802.1X | Yes | Yes |
| Port flash, tags, PDF report, netool.cloud | Yes | Yes |
| Change a switch port's VLAN from the app | No | Yes |
| ARP and TCP port scan | No | Yes |
| Packet capture to a USB drive | No | Yes |
| Serial console (Rconsole cable) | No | Yes |
| Wiremap, length, tone, PoE load, throughput | No | No |

Sources: [Lite page](https://netool.io/lite), [Pro2 page](https://netool.io/pro), [Lite datasheet](https://netool.io/docs/netoolio_Lite_Datasheet.pdf), [Pro2 datasheet](https://netool.io/docs/netool_Pro2_Datasheet.pdf). The apps do not cross over: the Lite app [will not connect](https://netool.io/manuals/netool-io-lite.html) to a Pro-series unit. The original Standard and Pro models are [listed as legacy](https://netool.io/app/).

There is no screen. The Lite has three LEDs: link flashing green, power solid blue, and battery green, orange or amber as it drains. Hold the power button 5 seconds for on or off (*[2023 manual](https://ikeriri.ne.jp/develop/netool/img/netool.io%20Lite%20Manual%20_%20docs.netool.io.pdf)*).

## 🔒 Before Plugging Into A Client Network

All settings are in the Lite app under **Settings** ([Lite manual](https://netool.io/manuals/netool-io-lite.html)).

| Setting | Do This | Why |
|---|---|---|
| **DP Read Only** (Toggle Switches) | Turn on when you should not appear in the switch's neighbor list | The tester otherwise announces itself. Detection is slower with it on |
| **Simple Router Mode** | Check that it is off | It forwards traffic between the tester's Wi-Fi and the client's wired network. The current manual gives no default; the 2023 manual says it is on |
| **Management over LAN** | Leave off unless you need it | Makes the tester reachable from the wired network |
| **Wi-Fi password** | Change it, 8 characters or more | The tester runs its own WPA2 access point |
| **Cloud sync** | Leave off unless the client agrees | Tagged readings and the last dashboard are uploaded to netool.cloud |

The tester has its own MAC address. On a port with sticky MAC or a one-device limit, it can trip port security, so ask first.

## ⚡ First Reading

1. Hold the power button until the blue LED is solid, then plug the Ethernet port into the jack.
2. Open the app, go to **Devices**, and tap the unit under **Bluetooth**.
3. On **Info**, wait for **ETH UP** under **NIC Status**. No **ETH UP** means a dead or unpatched jack, a bad cable or a disabled port.
4. Read **Ethernet IP** for address, gateway, DNS and DHCP server.
5. Wait a full minute for the **Switch** section. LLDP normally arrives within 30 seconds and CDP within 60.
6. Tap **Tag**, name it after the room and jack, and save.

Bluetooth is slower. For full speed, read the network name and key under **Settings → Wi-Fi**, join it from the phone, then pick the unit under **Network / Wi-Fi**.

## 🔎 Find The Switch Port

1. In the **Switch** section read **Hostname**, **Port**, **Port Description** and **VLAN ID**.
2. If nothing appears after a minute, check **Settings → Toggle Switches** for CDP, EDP, FDP and SONMP.
3. Still nothing: the switch is unmanaged, or discovery is turned off. Tap **Flash port**, then **Turn On**, and look for the blinking port LED.
4. Tap **Flash port** again and choose **Turn Off**.

> [!WARNING]
> Flash port drops everything using that connection, and some switches disable a port that flaps too often. The vendor says to use it briefly and on access ports only.

If the wrong switch shows, a desk phone or small switch is sitting between you and the wall port.

<a id="dhcp-readings"></a>
## 🩺 DHCP Readings

| Reading | Likely Cause | Next Check |
|---|---|---|
| Link up, no address | Wrong VLAN, missing DHCP relay, full pool, or 802.1X | **VLAN ID**, then look for **EAP Detected** |
| `169.254.x.x` | No DHCP reply | Same as above |
| Address from an unexpected **DHCP Server** | Rogue server, often a home router plugged in backwards | Find its port and unplug it |
| Address correct, gateway ping fails | Wrong gateway in the scope, or the VLAN interface is down | Compare **LAN Gateway** with the subnet |
| Gateway answers, internet fails | DNS, firewall or upstream routing | **LAN DNS**, then traceroute |
| Management ping fails, gateway answers | Management VLAN is not routed, or an access list blocks it | Normal on many networks |

Tap **Retest** after each fix. For the protocol side, see [DHCP](../../Documentation/Network-CLI/protocols/dhcp.md) and the [DNS & DHCP playbook](../../Documentation/Network-CLI/troubleshooting/dns-dhcp.md).

## 🏷️ VLAN Checks

**See which tagged VLANs reach the port:** wait for the tagged-VLAN timer (30 seconds by default) and open **802.1Q**. A VLAN that is allowed but quiet may not show, so lengthen **Tagged VLAN IDs** under **Discovery timers** and try again.

**Test DHCP on a tagged VLAN,** such as voice: **Settings → Ethernet Port → Tagged VLAN**, enter the ID, apply, then **Retest**. Turn it off afterwards.

## 🔌 PoE Reading & Its Limit

The app shows a PoE chip in **NIC Status**, plus the watts and class the switch advertises over LLDP-MED. No vendor page lists a voltage measurement or a load test. A passive injector may show nothing.

To prove a port can run a device, use the [PoE Texas inline meter](./poe-texas.md) with the real device attached.

## 💾 Save, Share & Update

- **History** holds tagged readings. **Export PDF report** makes a shareable file.
- **Autosave** with a prefix, under **Toggle Switches**, records each jack as you walk a floor.
- **Update firmware:** export or sync first, because an update [erases the tags stored on the unit](https://netool.io/manuals/netool-io-lite.html). Keep it on the charger, open **Settings → Updates**, and check the build under **About** afterwards.
- **Factory reset** (*2023 manual*): with the unit booted, hold the small button between the two USB-C ports for more than 10 seconds. The manual does not say what is erased, so export first.

## 🧰 Pro2 Extras

| Feature | What To Know |
|---|---|
| Switch configuration | Sets access VLAN, trunk and description over SSH. It changes a live switch, so treat it as a [controlled change](../../Documentation/Network-CLI/configuration-management.md) |
| ARP and port scan | Works over the Wi-Fi connection only |
| Packet capture | Needs a USB drive and a reboot into capture mode. Captures can hold client data |
| Rconsole | 9600 8N1 for most switches; some routers and firewalls use 115200 |

Sources: [Pro2 page](https://netool.io/pro), [Pro2 manual](https://netool.io/manuals/netoolpro2.html).

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| Unit not listed under Bluetooth | Turn on phone Bluetooth, allow **Nearby devices** on Android, move closer |
| Settings greyed out | You are in cloud mode, which is read-only. Tap **Direct** |
| Cloud data is old | The unit is off, or its VLAN has no internet |
| Tags gone after an update | Expected. Sync or export before updating |
| Speed looks right but the device is slow | The field shows what the switch advertises and negotiated with the tester. It does not prove the cable carries gigabit |

## ⚠️ Limitations

- It identifies ports and networks. It does not test cable.
- The vendor does not publish the speed of its Ethernet port.
- A Pro3 is named once in the Lite manual, as a unit the Lite app rejects. No Pro3 product page was found, so it is not covered here.

## 📚 References

- [netool.io Lite manual](https://netool.io/manuals/netool-io-lite.html)
- [NetoolPro2 manual](https://netool.io/manuals/netoolpro2.html)
- [netool.cloud manual](https://netool.io/manuals/netool-cloud.html)

## 📎 See Also

- [Pockethernet](./pockethernet.md): network readings plus cable tests
- [Accessories & Spares](./accessories.md)
- [LLDP & LACP](../../Documentation/Network-CLI/protocols/lldp-lacp.md)
- [Ethernet & VLANs](../../Documentation/Network-CLI/protocols/ethernet-vlan.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
