# 🧰 FNIRSI LPM-10C: Trace, Wiremap, Length, PoE & Ping

<!-- networking-navigation -->
[Networking Hub](../README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

**Evidence status:** checked against FNIRSI's manual V1.4, product page and firmware page on December 29, 2026; no LPM-10C was operated. Rows marked *owner report* come from independent hands-on reviews and are not vendor statements.

## 🎯 Purpose

Trace, map, measure and ping a cable run with a two-piece tester that needs no phone.

## 📋 When To Use

- You need to pick one cable out of a bundle, and wiremap it in the same visit.
- You want a quick PoE, link speed or ping check.
- For the switch name, port or VLAN, use a [netool.io](./netool-io.md) or [Pockethernet](./pockethernet.md). The LPM-10C has no LLDP, CDP or VLAN function.

## 📦 Which Model You Have

| Model | FNIRSI Name | Difference |
|---|---|---|
| LPM-10A | Basic | No **PING** or **IP SCAN** |
| LPM-10B | Laser | Listed in an [early manual](https://cdn.shopify.com/s/files/1/0694/8310/2426/files/LPM-10_User_Manual_EN.pdf?v=1760667378) with fiber functions; dropped from the current one |
| **LPM-10C** | Network | Adds **PING** and **IP SCAN** |

The front only says "LPM-10". Look for the extra jack marked **PING IP / IP**: that is the C ([owner report](https://mysku.club/blog/aliexpress/109309.html)).

**In the kit:** main unit, receiver (probe), USB-C cable, RJ45 lead, RJ45-to-alligator lead, RJ45-to-RJ11 lead, earphones and a bag ([product page](https://www.fnirsi.com/products/lpm-10c)). If you own an A and a C, label the receivers. Owners report that digital tracing only works with the matching one.

## 🔌 Use The Right Jack

The main unit has four RJ45 jacks. The screen marks the one to use for the selected test.

| Test | Jack | Far End |
|---|---|---|
| **Cable Test** | QC / wire-alignment side jack | Receiver, or a switch |
| **QC Test** | QC / wire-alignment side jack | Nothing needed |
| **Length** | Length / Flash / POE side jack | **Unplugged** |
| **FLASH**, **SPEED**, **POE** | Length / Flash / POE side jack | Live switch or router |
| **SCAN** (tone) | Scan jack | Anything, traced with the receiver |
| **PING**, **IP SCAN** | PING IP / IP jack | Live network |

> [!WARNING]
> FNIRSI's manual gives no voltage limit and no PoE warning for any jack. Sellers quote 60 V protection, but no FNIRSI page read confirms it. Run **POE** first on an unknown cable, and keep powered cables out of the Scan and QC jacks.

Main unit keys: arrows select, **M** starts, a long press of power is on or off, a short press goes back. The status LED is blue at idle, green for correct and red for a fault. Source: [manual V1.4](https://cdn.shopify.com/s/files/1/0694/8310/2426/files/LPM-10_User_Manual_New_EN.pdf).

## 🛠️ Run Each Test

### Cable Test (Wiremap)

1. Plug the cable into the QC side jack and the far end into the **receiver's** RJ45 port.
2. Open **Cable Test** and press **M**.
3. Choose **Far end** for the receiver, or **Switch** if the cable ends in network gear.
4. Read the map by **pin number**.

Choosing **Far end** on a cable that ends in a switch shows every wire shorted. A red X on **G** only means there is no shield connection, which is normal on unshielded cable. The line colors do not match real wire colors. These three points are owner reports ([1](https://mysku.club/blog/aliexpress/109113.html), [2](https://mysku.club/blog/aliexpress/109049.html), [3](https://mysku.club/blog/aliexpress/109309.html)).

The manual lists wrong order, shorts and crossovers. It does not list split pairs.

### SCAN (Trace A Cable)

1. Plug the cable into the Scan jack.
2. Open **SCAN**, choose **Normal** (analog) or **Noiseless** (digital, for noisy places), and press **M**.
3. Turn on the receiver and press its trace button until you hear the tone. **Both ends must be in the same mode,** and the receiver does not show which one it is in ([owner report](https://mysku.club/blog/aliexpress/109113.html)).
4. Start with the knob turned clockwise for high sensitivity, find the area, then turn it down.
5. The loudest cable is the one.

### Length

1. **Unplug the far end** and leave it open.
2. Plug into the Length side jack, open **Length**, pick units with left and right, and press **M**.

| Cable Length | Published Tolerance |
|---|---|
| Up to 20 m | ±1.6 m |
| 20 to 100 m | ±2.4 m |
| Over 100 m | ±3.2 m |

An owner who left the far end in a switch got over 60 m on a 10 m lead. Use the reading to tell runs apart or to find roughly where a break is.

### FLASH (Port Blink)

Plug into the Length side jack, open **FLASH**, press **M**, and look for the blinking switch port. It drops and raises the link, so whatever uses that cable goes offline.

### QC Test (Crimp Check)

Plug one finished connector into the QC side jack and open **QC Test**. Green is contact, red is a bad or missing contact. If a pop-up appears, long-press the right key to calibrate. It shows contact only, not crimp quality.

### SPEED & POE

- **SPEED** shows 10, 100 or 1000 Mb/s and duplex for a live port. It is not a throughput test.
- **POE** shows which pairs carry power, standard or non-standard supply, mode, protocol and power level. FNIRSI does not say whether it identifies 802.3bt.

### PING & IP SCAN

1. Plug into the PING IP jack.
2. Set the tester's own address (see the warning below).
3. Enter the target and count for **PING**, or the range for **IP SCAN**, and press **M**.

**IP SCAN** lists the addresses that answer a ping. Hosts that block ping do not show, and there is no MAC address or name.

### NCV (Receiver)

Press **NCV** and move the probe near a wire. It sounds near live equipment. Never use it as proof that a circuit is dead.

<a id="dhcp-address-warning"></a>
## ⚠️ DHCP Address Warning

Owners report that early firmware ignored the DHCP address it was given. It used an address ending in `.100`, or `192.168.31.100`, without checking whether another device had it. On a client network that can knock a real device offline.

- One reviewer says transmitter firmware [2.0.8 fixes it](https://mysku.club/blog/aliexpress/109113.html).
- Another owner still [had trouble](https://mysku.club/blog/aliexpress/109309.html) on 10.x and 172.16.x networks after updating.

**On a client network, enter a static address you know is free.** If you use DHCP, check the address on screen against the subnet before pressing **M**.

## 🔄 Firmware Update

> [!CAUTION]
> The wrong file or the wrong computer can brick it. FNIRSI [supports Windows 10 and 11 only](https://www.fnirsi.com/pages/manuals-firmwares?category=environmental-home) and warns that updating from a Mac can leave the unit dead.

1. Note both versions in **SETTING → About**.
2. Download the **LPM-10C** package from FNIRSI and extract the whole ZIP. LPM-10A files do not fit.
3. Check the major version. FNIRSI says V1.x hardware cannot take V2.x, and mixing V2.x and V3.x gives a black screen ([firmware page, Chinese](https://www.fnirsi.cn/firmware/pid/52.html)).
4. **Main unit:** power off, hold **M** and power until the update screen appears, then connect USB-C. Copy the **Tx** file to the drive that appears, then long-press power.
5. **Receiver:** it needs its own **Rx** file. FNIRSI's manual gives no receiver steps. [One owner's method](https://mysku.club/blog/aliexpress/108890.html) is to hold the trace button while plugging in USB-C, then copy the Rx file to the drive.

## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| Every wire shows shorted | Change **Far end** to **Switch**, or fit the receiver |
| Length far too long | Unplug the far end |
| No tone heard | Match **Normal** or **Noiseless** on both units |
| Tone on many cables | Turn the receiver knob down |
| **IP SCAN** finds nothing | Check the tester's own address and range |
| Nothing happens on a test | Check the jack marked on the screen |

## ⚠️ Limitations

- One receiver means one wiremap at a time. No numbered remotes were found.
- It does not certify cable, and the manual lists no crosstalk or return-loss measurement.
- FNIRSI's product page and manual swap the two battery sizes. The manual gives 3000 mAh for the main unit and 1500 mAh for the receiver.

## 📚 References

- [LPM-10A/C manual V1.4](https://cdn.shopify.com/s/files/1/0694/8310/2426/files/LPM-10_User_Manual_New_EN.pdf)
- [LPM-10C product page](https://www.fnirsi.com/products/lpm-10c)
- [FNIRSI manuals & firmware](https://www.fnirsi.com/pages/manuals-firmwares?category=environmental-home)

## 📎 See Also

- [Klein Scout Family](./klein-scout.md): split pairs, coax and numbered remotes
- [PoE Texas Testers](./poe-texas.md): watts under real load
- [Accessories & Spares](./accessories.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
