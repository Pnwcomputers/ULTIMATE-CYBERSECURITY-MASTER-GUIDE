# 📱 Pockethernet 1 & 2: Cable & Network Tests From A Phone

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Quick Test Without The Phone](#-quick-test-without-the-phone) · [Troubleshooting](#-troubleshooting)

**Evidence status:** checked against the vendor's manuals, firmware pages and shop on December 29, 2026; no Pockethernet was operated. Steps are for Pockethernet 2 on firmware 32 unless marked v1.

> [!IMPORTANT]
> The Pockethernet 2 app and firmware were [rebuilt in November 2026](https://pockethernet.com/manual/#changelog). Older videos and guides show different menus, LED colors and update steps.

## 🎯 Purpose

Test a cable run and the network behind it with one pocket tool and a phone. The product is written *Pockethernet*, though it is often called "Pocket Ethernet".

## 📋 When To Use

- You want wiremap, length, PoE, switch port and DHCP from one tool.
- You need a saved PDF report for each jack.
- For the watts a device really draws, use the [PoE Texas meter](./poe-texas.md).

## 📦 Which Version You Have

| Check | Pockethernet 1 | Pockethernet 2 |
|---|---|---|
| Charging port | Micro-USB | USB-C |
| End panels | Clear | Grey, with a lanyard point |
| LEDs | Power plus four pair LEDs | Network, Link, Cable/PoE, Power |
| App | Pockethernet | Pockethernet 2 |
| Numbered wiremap adapters | No | IDs 1 to 8 |
| 2.5G, 5G and 10G | No | Reads what the port advertises; links at up to 1G |

Sources: [vendor comparison](https://pockethernet.com/), [v1 manual](https://pockethernet.com/manual-pockethernet-1/), [v2 manual](https://pockethernet.com/manual/). The vendor sells only v2. It still updates v1: firmware 41 is [dated December 2026](https://pockethernet.com/update-v1/).

## ⚠️ Before You Connect

- **Never use USB and Ethernet together.** Unplug Ethernet while charging.
- **Indoor cabling only.** The vendor rules out telephone networks, cable TV systems and any cable that leaves the building.
- Only one phone can connect at a time.

Source: [v2 manual, notices](https://pockethernet.com/manual/#notices).

## ⚡ First Test

1. Hold the power button for about half a second until the Power LED lights.
2. Open the app and tap **Connect**. No Bluetooth pairing is needed on v2. With several testers nearby, press and hold **Connect** to choose.
3. On the **Test** tab, tick the tests. The app ticks anything they depend on.
4. Tap **Measure**. The button flashes green for complete or red for errors.
5. Tap **Save**, fill in the site, room and port, then **Save** or **Save & Share**.

All test settings are in the **Setup** sheet beside **Measure**. On v1 for Android, pair the tester first by long-pressing **Connect**.

## 🔌 Cable Tests

### Wiremap

1. Plug a **Pockethernet** wiremap adapter into the far end. Other makers' remotes do not work.
2. Tick **Wiremap** and tap **Measure**.
3. Read the result: straight, crossover or rollover pass; **Miswire**, **Open** and **Short** fail, with pin numbers.
4. With numbered adapters, read the **Wiremap ID** under the drawing.

A switch or PC on the far end reads as shorts. An empty jack reads open.

### Length & Fault Distance (TDR)

1. **Unplug the far end.**
2. Tick **TDR** and tap **Measure**.
3. Read each pair.

| Result | Meaning |
|---|---|
| **Open** | The pair ends or is broken at that distance |
| **Short** | The two wires of the pair touch at that distance |
| **Terminated** | No echo. The far end is in a port, or is beyond about 150 m. No distance is given |
| **Mixed results** | The pairs disagree, which usually marks a bad termination or a damaged pair |

The impedance graph rises at an open or loose contact and dips at a short. A split pair shows as a peak in the crosstalk graph.

Vendor accuracy is typically within 25 cm up to 10 m, then within 3% plus 25 cm. **Set NVP for better lengths:** test a known length with its far end open, then move **Setup → General → NVP %** until the reading matches. The range is 60 to 80%, and the default is 71%.

### PoE

1. Plug into the port, tick **PoE**, and tap **Measure**. It can take 20 seconds.
2. Read the source type, maximum class, open-circuit voltage, voltage under load, and polarity on each pair.

Passive PoE counts from 10 V. The tester does not request extra power over LLDP or CDP, so a switch that grants more only after that request can read low.

### Error Rate

Fit the loopback end of the dual adapter to the far end (up to 50 m), tick **Error Rate**, and tap **Measure**. More than 1 error per million frames fails. It gives an error count, not a speed.

## 🌐 Network Tests

| Test | What You Get | Note |
|---|---|---|
| **Link** | Speed, duplex, partner capabilities, polarity, skew | Links at up to 1 Gb/s |
| **CDP / LLDP** | Switch name, port, VLAN, management address | Waits up to 70 seconds |
| **IPv4** | Address, gateway, DNS and all DHCP options | Waits up to 30 seconds |
| **IPv6** | Address from router advertisements | Does not request a DHCPv6 address |
| **Ping** | Up to three targets | Blank pings gateway, DNS and DHCP server |
| **External IP** | Public address and provider | Asks ip-api.com, so the site's public IP goes to a third party |
| **Network Discovery** | Hosts, VLANs and services | Listens only, unless **IPv4** is in the same run. Then it scans the subnet |

**VLANs:** there is no separate VLAN test on current firmware. Tick **Network Discovery** and read the **Segment** block. To test on a tagged VLAN, use **Setup → Link → Outgoing VLAN tagging**, and turn it off afterwards because it applies to every network test.

A DHCP failure on the first try can be spanning tree: a switch port without edge or PortFast mode takes about 30 seconds to forward. Run **IPv4** again before blaming DHCP.

## 🔎 Find A Cable Or Port

- **Tone:** **Tools → Toner**, choose pairs and a pattern, then follow it with an **analog** tone probe. The vendor does not mention digital probes.
- **Port blink:** **Tools → Blinker**, set **Link** to **Blink**, and look for the flashing port LED. This drops the link each time.

## 🚦 Quick Test Without The Phone

Make sure no phone is connected, plug in, and press the button once.

| LED | Color | Pockethernet 2 Meaning |
|---|---|---|
| Cable/PoE | Green | Wiremap adapter found; the other tests are skipped |
| Cable/PoE | Yellow | All pairs open |
| Cable/PoE | White | Anything else: a port, a short, a miswire |
| Cable/PoE | Blue | PoE present |
| Link | Green | Link up |
| Network | Green | DHCP address received |

![Quick Test lights on both versions. On Pockethernet 2 the lights are Network, Link, Cable/PoE and Power, and a green Cable/PoE light means the wiremap adapter was found. On Pockethernet 1 there is one light for each pair, green means the pair ends in an Ethernet port, and red means more than 10 volts.](../../assets/diagrams/pockethernet-quick-test-lights.svg)

*Check which version you are holding before you read the lights.*

> [!WARNING]
> Green means something different on v1. There, a green pair LED means the pair ends in an Ethernet port, and red means more than 10 V on the pair ([v1 manual](https://pockethernet.com/manual-pockethernet-1/#wirepairled)).

## 🔄 Firmware Update

**Pockethernet 2**

1. Switch the tester **off**.
2. Connect it with a USB-C **data** cable.
3. Open [pockethernet.com/update](https://pockethernet.com/update/) in Chrome or Edge.
4. Click **Update**, choose **Pockethernet 2**, and wait about a minute.

**Pockethernet 1:** use the [v1 update page](https://pockethernet.com/update-v1/). The pair LEDs turn blue during the update and green when it succeeds.

Install the current v1 firmware before using a v2 adapter with it. The vendor's news post and changelog give different version numbers for when that support arrived.

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| App cannot find the tester | Check the Power LED, disconnect any other phone, switch the tester off and on |
| "Update required to use all tests" | Install firmware 32 over USB |
| Wiremap shows shorts on a good cable | Fit the Pockethernet adapter; a switch port reads as shorts |
| TDR shows **Terminated** and no length | Unplug the far end |
| PoE class lower than expected | The switch may grant more only after an LLDP or CDP request |
| Will not turn on | Charge it, hold the button 16 seconds, then press it (v2) |
| v1 frozen | Hold power 10 seconds, then connect USB |
| Network, Link and Cable/PoE LEDs all red | No working firmware. Reinstall over USB |

## ⚠️ Limitations

- The published test list has no certification or throughput test.
- Copper RJ45 only: no fiber or coax port.
- The vendor does not publish the highest voltage the v2 Ethernet port tolerates.

## 📚 References

- [Pockethernet 2 manual](https://pockethernet.com/manual/)
- [Pockethernet 1 manual](https://pockethernet.com/manual-pockethernet-1/)
- [Pockethernet 1 firmware & changelog](https://pockethernet.com/update-v1/)

## 📎 See Also

- [netool.io](./netool-io.md): faster port lookup, no cable tests
- [Accessories & Spares](./accessories.md)
- [Copper Network Cabling](../../Cabling/copper-network-cabling.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
