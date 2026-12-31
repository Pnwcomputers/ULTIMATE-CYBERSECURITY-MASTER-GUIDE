# ⚡ PoE Texas & RTN PoE-T100 Testers: Measure What A PoE Device Really Draws

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Evidence status:** checked against PoE Texas, PoE-World and RTN Systems manuals and product pages on December 29 and 30, 2026; no tester was operated. PoE class figures come from the Ethernet Alliance, not the IEEE standard itself.

## 🎯 Purpose

Identify the PoE on a cable, and read the volts, amps and watts a camera, phone or access point uses while it runs.

## 📋 When To Use

- A PoE device will not start, or keeps rebooting.
- You found an unlabeled injector and need to know whether it is passive.
- For which switch port or VLAN it is, use a [netool.io](./netool-io.md) or [Pockethernet](./pockethernet.md).

## 📦 Which Model You Have

| Model | What It Does | Tell By |
|---|---|---|
| **[POE-TESTER-GEN2.5](https://shop.poetexas.com/products/poe-tester-gen2-5)** | Sits in line and shows volts, amps and watts | One scrolling LCD, one RJ45 input |
| **[POE-DETECTOR](https://shop.poetexas.com/products/poe-detector)** | Shows the PoE type with LEDs. No current reading, no data | Small, one RJ45 jack, no screen |
| **[RTN PoE-T100](https://rtnsystems.com/products/pt100-poe-and-dc-inline-tester)** | Sits in line. Shows volts, amps, watts, the powered pairs and polarity | One switch with **PD** and **Inline** positions |
| Gen2 | Earlier inline meter with the same published ranges | Looks like the Gen2.5; check the label |
| Gen1 (WS-PoE-Tester) | Original meter with a 0 to 0.5 A range per mode | [Two displays, two RJ45 inputs](https://www.gowifi.co.nz/specs/POE-Tester.pdf) |

The Gen2 and Gen1 no longer have working product pages at PoE Texas.

## 📐 Gen2.5 Ranges

| Item | Value |
|---|---|
| PoE display | 12 to 57 V, 0 to 1.5 A |
| DC barrel input display | 3.5 to 57 V, 0 to 5 A |
| Data passed through | 10/100/1000 Mb/s |
| Standards | Passive, 802.3af, 802.3at, 802.3bt |
| Batteries | None |

Source: [Gen2.5 manual](https://www.poetexas.com/poe-technical-poe-tester-gen-2/).

> [!NOTE]
> The advertised 280 W matches the DC barrel jack (56 V at 5 A). It is not a PoE rating. At 1.5 A the RJ45 side tops out near 85 W, so a fully loaded 90 W port can go past the display range.

## ⚠️ Before You Plug In

- **Source to the input, device to the output.** The PoE-T100 manual warns that connecting a power source, such as a switch or injector, to its output can damage it.
- **Keep laptops and other non-PoE devices off the output.** The PoE-T100 and PoE-World manuals both warn that PoE can reach them.
- **Test PoE or DC, never both at once.** On the PoE Texas design, PoE voltage also appears on both DC barrel jacks.
- **Check the plug before a DC test.** The PoE Texas design needs center positive, and reversed power damages it.
- **Stay inside the ranges.** The PoE-World manual says that tester has no fuse.

Sources: [PoE-T100 manual](https://cdn.shopify.com/s/files/1/0720/3763/0265/files/PoE-T100_PoE_DC_Inline_ethernet_tester_manual.pdf?v=1739595933), [PoE-World tester manual](https://poe-world.com/pdf/PoE-Tester2.pdf).

> [!NOTE]
> The barrel jack, polarity and fuse warnings come from PoE-World's manual for what looks like the earlier version of the PoE Texas meter. PoE Texas's Gen2.5 page does not print them, so assume they still apply.

![Two ways to connect an inline PoE tester. To check a port, connect the switch or injector to the input, leave the output empty and set the tester to act as a device. To measure a running device, connect the switch or injector to the input and the camera, phone or access point to the output, and set the tester to pass through.](../../assets/diagrams/inline-poe-tester-connections.svg)

*Check the port with the output empty, then put the device in line.*

<a id="check-an-unknown-cable-first"></a>
## 🔎 Check An Unknown Cable First

Passive PoE is always on and can damage equipment that does not expect it. Check before connecting anything.

**With the POE-DETECTOR:** plug the cable into its jack and read the LEDs.

| LED | Meaning |
|---|---|
| Green, solid | Passive 24 V |
| Blue, solid | Passive 48 or 56 V |
| Flashing | Standard 802.3af/at |
| Red, solid | Reversed polarity on pins 4,5 and 7,8 |
| No light | No PoE on that cable |

Source: [detector manual](https://www.poetexas.com/poe-detector/). It cannot tell 802.3af from 802.3at, and PoE Texas does not say how it behaves on 802.3bt.

**With the Gen2.5:** leave **Power Out** empty and **Simulate PoE Device** OFF, then plug the cable into **Power In**. A voltage straight away points to passive PoE. A standard port should stay dark until a device or Simulate asks for power. PoE Texas does not publish this as a procedure; it follows from how the two kinds of PoE work.

<a id="measure-a-live-device"></a>
## 🛠️ Measure A Live Device

1. Unplug the cable from the camera, phone or access point.
2. Plug that cable into **Power In**.
3. Run a short patch lead from **Power Out** to the device.
4. Set **Simulate PoE Device** to **OFF**. If the device does not start, try **ON**: the manual and an older vendor answer disagree.
5. Read volts, amps, watts and mode as the screen scrolls.
6. Watch through the whole boot, then under real load: IR lights on, motor moving, radios busy.

| Reading | What It Suggests |
|---|---|
| 48 to 56 V and steady watts | Normal standard PoE |
| About 24 V | A passive system |
| Watts climb, fall to zero, repeat | The device is rebooting, often from too little power |
| Watts near the device's class limit | No margin. Check the switch's class and total budget |
| Volts much lower at the device than at the switch | Loss in the cable. Look for long, thin or copper-clad aluminum cable |

A device-end reading in the 40s can still be in spec. The Ethernet Alliance lists 42.5 V as the lowest a Class 4 device must accept on a Type 2 source. See [PoE classes](../../Cabling/copper-network-cabling.md#power-over-ethernet-poe).

## 🧪 Test A Jack With No Device

1. Set **Simulate PoE Device** to **ON**.
2. Run a patch lead from the wall jack to **Power In**.
3. The tester asks for power as a device would, and the screen shows the voltage.
4. Set the switch back to **OFF**.

This proves the port turns on. It does not prove the port can carry a heavy load.

> [!WARNING]
> Do not leave Simulate ON with a laptop or other non-PoE device on **Power Out**. The [Gen1 leaflet](https://studyres.com/doc/16865532/ws-poe-tester-insert..---wifi) says that mode lets a non-PoE device receive power. PoE Texas does not repeat the warning for the Gen2.5, so assume it applies.

<a id="rtn-poe-t100"></a>
## 🔁 RTN PoE-T100

One switch chooses the job: **PD** makes the tester act as a device, and **Inline** passes power through to a real one.

| Item | Value |
|---|---|
| Input | 12 to 57 V |
| PoE current | 1 A on two pairs, 2 A on four pairs |
| DC current | 1 A. The manual's warnings section says 1.5 A, so use the lower figure |
| Standard shown | In **PD** mode only |
| Polarity | Shown for the powered pairs |

**Check a port:** set **PD**, connect the port to the input and leave the output empty. Read the standard, pairs and voltage. A blank standard means passive PoE.

**Measure a device:** set **Inline**, connect the port to the input and the device to the output. Watch volts, amps and watts through the boot and under load.

**Check a DC supply:** unplug every Ethernet cable first, then use the DC input. The PD and Inline switch does not matter for DC, and the screen shows which part of the plug is positive.

Source: [PoE-T100 manual](https://cdn.shopify.com/s/files/1/0720/3763/0265/files/PoE-T100_PoE_DC_Inline_ethernet_tester_manual.pdf?v=1739595933).

## 🔌 Which Pins Carry Power

| Mode | Pins | Typical Source |
|---|---|---|
| **A** | 1,2 and 3,6 | Many PoE switches |
| **B** | 4,5 and 7,8 | Many midspan injectors |
| **Both** | All four pairs | 802.3bt at Class 5 and up |

The Gen2.5 reads either polarity on Mode A, but only 4,5 positive and 7,8 negative on Mode B. Some Cambium gear reverses Mode B and will not read. The manual calls for a pair of **WS-CS-RJ45** reversing cables for those.

## 🔋 Test A DC Power Supply

Plug the supply into the DC side of **Power In** for voltage. To read current, run the included 5.5 x 2.1 mm jumper from the DC side of **Power Out** to the device.

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| Screen blank on a known PoE port | Set **Simulate** ON, or connect a device |
| Voltage shows but no amps | Nothing is drawing power on **Power Out** |
| Known-good injector does not read | Reversed Mode B. Confirm with the detector or PoE-T100, then use reversing cables |
| PoE-T100 shows no standard | Normal in **Inline** mode and with passive PoE. Use **PD** mode |
| Link drops from 2.5G to 1G | The tester passes 10/100/1000 only. Remove it after testing |

## ⚠️ Limitations

- It shows what the device draws now, not the switch's total or remaining budget, or the class assigned.
- PoE Texas publishes no accuracy, fuse or maximum input voltage figure for the Gen2.5. The PoE-T100 manual lists no accuracy figure.
- It is not a load tester. Use the real device as the load.

## 📚 References

- [Gen2.5 manual](https://www.poetexas.com/poe-technical-poe-tester-gen-2/)
- [PoE Detector manual](https://www.poetexas.com/poe-detector/)
- [RTN PoE-T100 manual](https://cdn.shopify.com/s/files/1/0720/3763/0265/files/PoE-T100_PoE_DC_Inline_ethernet_tester_manual.pdf?v=1739595933)
- [PoE-World tester manual](https://poe-world.com/pdf/PoE-Tester2.pdf)
- [Hands-on comparison of PoE testers](https://wlanprofessionals.com/comparing-poe-testers-2025/), which includes both meters
- [PoE Texas guide to portable testing](https://www.poetexas.com/a-guide-to-portable-poe-testing/)
- [Ethernet Alliance 802.3bt overview](https://ethernetalliance.org/wp-content/uploads/2019/12/WP_EA_Overview8023bt_V2p1_FINAL.pdf)

## 📎 See Also

- [Copper Network Cabling](../../Cabling/copper-network-cabling.md#power-over-ethernet-poe): PoE standards, classes and planning
- [Power, Signal Loss & Amplification](../../Cabling/power-signal-loss-and-amplification.md): voltage drop
- [Accessories & Spares](./accessories.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
