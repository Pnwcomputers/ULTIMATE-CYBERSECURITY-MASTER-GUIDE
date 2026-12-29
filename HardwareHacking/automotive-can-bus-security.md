# 🚗 Automotive & CAN Bus Security

*Part of [Hardware Hacking](./README.md) · [Master Guide](../README.md)*

_Last reviewed: 2026-12-10_

> [!CAUTION]
> **Authorized use only.** Work only on vehicles you own or have written permission to test, on a bench or off public roads. Injecting messages into a moving vehicle can disable brakes, steering or airbags. Tampering with emissions or safety systems can be illegal. See [LEGAL.md](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

Explain how in-vehicle networks work, why they are vulnerable, what regulations now require of manufacturers, and how to learn safely with a simulator.

<a id="how-a-cars-network-is-built"></a>
## 🌐 How A Car's Network Is Built

Modern vehicles contain dozens of electronic control units (ECUs) for the engine, brakes, airbags, body, infotainment and more. They talk over buses:

| Bus | Use | Security Note |
|---|---|---|
| **CAN** (Controller Area Network) | Most powertrain and body messages | **No sender authentication or encryption**: any node can send any message ID |
| CAN FD | Faster CAN with larger payloads | Same trust model unless the manufacturer adds AUTOSAR SecOC message authentication |
| LIN | Low-speed sensors, switches | Simple, unauthenticated |
| Automotive Ethernet | Cameras, driver assistance, central computers | Can use standard network security (MACsec, TLS) |
| OBD-II port | Diagnostics; legally required access under the dashboard | Direct path onto one or more buses, often through a gateway |

Because CAN lacks message authentication, a device that reaches the bus can impersonate an ECU ([recent analysis, arXiv](https://arxiv.org/pdf/2611.20293)).

<a id="attack-surfaces"></a>
## ⚔️ Attack Surfaces

```mermaid
flowchart LR
    R[Remote: cellular telematics, Wi-Fi, Bluetooth, apps] --> H[Head unit / telematics ECU]
    P[Physical: OBD-II, exposed wiring] --> G[Gateway]
    H --> G
    G --> C[Safety-critical CAN: brakes, steering, engine]
```

*Original conceptual diagram. A well-designed gateway filters what reaches safety-critical buses.*

| Case | What Happened | Lesson |
|---|---|---|
| Miller & Valasek, Jeep Cherokee (2015) | Remote control through an open port on the cellular-connected head unit; about 1.4 million vehicles recalled | Remote interfaces must not reach safety buses; see [their profile](../CaseStudies/notable-hackers-and-researchers.md#charlie-miller) |
| "CAN injection" thefts (reported 2023) | Thieves pulled a headlight connector to reach CAN wiring and injected fake "key is present" messages with a cheap device | Physical access to *any* wire on the bus can be enough |
| Tesla Model S key fob (2018) | Weak proprietary fob cryptography | See the [case study](../CaseStudies/hardware/tesla-model-s-key-fob-2018.md) |

<a id="regulations--standards"></a>
## ⚖️ Regulations & Standards

| Item | What It Requires |
|---|---|
| **UN Regulation No. 155** (UNECE WP.29) | A certified Cyber Security Management System covering development, production and post-production; required for type approval in the EU, UK, Japan, Korea and other adopting markets (all new vehicles in the EU from July 2024) |
| **UN Regulation No. 156** | A Software Update Management System for safe, secure over-the-air and workshop updates |
| **ISO/SAE 21434:2021** | Cybersecurity engineering process, including threat analysis and risk assessment (TARA); the usual way to meet R155 |
| **U.S. Commerce/BIS connected-vehicle rule** (effective March 17, 2025) | Prohibits connectivity and automated-driving **software** with a China or Russia nexus from model year 2027, and connectivity **hardware** from model year 2030; manufacturers file Declarations of Conformity ([BIS](https://www.bis.gov/connected-vehicles), [DLA Piper](https://www.dlapiper.com/en/insights/publications/2026/04/connected-vehicles-rule-takes-effect)) |
| NHTSA Cybersecurity Best Practices (U.S.) | Voluntary guidance for manufacturers |

<a id="learn-safely-simulated-can-on-linux"></a>
## 🧪 Learn Safely: Simulated CAN On Linux

You can practice with no car at all using Linux's virtual CAN interface and a simulator such as ICSim (Instrument Cluster Simulator).

```bash
# Create a virtual CAN interface (Linux, run as root)
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0

# Install can-utils (Debian/Ubuntu)
sudo apt install can-utils

# Watch traffic, see which bytes change, and record a log
candump vcan0
cansniffer -c vcan0
candump -l vcan0          # writes candump-<date>.log

# Send one frame (ID 0x123, 8 data bytes) on the virtual bus
cansend vcan0 123#DEADBEEF00000000
```

On a real vehicle, start with **read-only** logging through the OBD-II port with a supported adapter (for example a CANable/CANtact-style USB interface with SocketCAN), with the engine off, and never transmit without a plan, authorization and a safe environment.

<a id="defenses-manufacturers-use"></a>
## 🛡️ Defenses Manufacturers Use

| Defense | Purpose |
|---|---|
| Central gateway with filtering | Limits which messages cross from infotainment to safety buses |
| AUTOSAR SecOC | Adds message authentication codes and freshness counters to CAN/CAN FD frames |
| Intrusion detection on the bus | Flags unexpected IDs, timing or rates |
| Signed firmware and secure boot on ECUs | Blocks malicious reflashing |
| Secure OTA updates (R156) | Patch fleets quickly |

<a id="sources"></a>
## 📚 References

- [UN Regulation No. 155 (EUR-Lex)](https://eur-lex.europa.eu/eli/reg/2025/5/oj) · [INCIBE-CERT guide to R155 & R156 (2024)](https://www.incibe.es/sites/default/files/2024-06/INCIBE-CERT_VEHICLES_CYBERSECURITY_REGULATIONS_2024_GUIDE_v1.0_0.pdf) · [CNR comparative analysis of R155 and ISO/SAE 21434](https://iris.cnr.it/bitstream/20.500.14243/418225/1/prod_474034-doc_193290.pdf)
- [BIS: Connected Vehicles rule](https://www.bis.gov/connected-vehicles) · [DLA Piper: software provisions effective March 2026](https://www.dlapiper.com/en/insights/publications/2026/04/connected-vehicles-rule-takes-effect)
- [Linux kernel SocketCAN documentation](https://docs.kernel.org/networking/can.html)

<a id="related-guides"></a>
## 📎 See Also

- [Hardware Threat Modeling (Chapter 1)](./Chapter1.md)
- [SDR Security](../SDR/README.md) (key fobs and RF)
- [Tesla Model S key-fob case study](../CaseStudies/hardware/tesla-model-s-key-fob-2018.md)
- [Medical Device Security](./medical-device-security.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
