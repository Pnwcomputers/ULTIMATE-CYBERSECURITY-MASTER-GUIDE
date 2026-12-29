# 🔌 USB-to-UART Adapter (CH340 / FT232R)

## 🎯 Purpose

A USB-to-UART serial bridge for observing or communicating with an authorized target's documented UART console. Common CH340- and FT232R-based adapters provide serial/UART interfaces; they are not general-purpose SPI programmers.

## ⚙️ Function

Provides a USB serial connection to a target UART. It may expose boot messages, a diagnostic console, or no useful output. A shell and its privilege level depend on the target's configuration and are not guaranteed.

## 🏆 Goal

Identify and safely document UART output or an explicitly authorized console on a device you own or are approved to assess. Do not assume UART access bypasses authentication or grants a shell.

## 📋 When To Use

- When a device exposes a UART header on its PCB (IP cameras, routers, smart home devices)
- During physical hardware assessments when network attack surface is limited
- Testing for improperly secured boot console access

<a id="looking-for-esp32-bit-pirate"></a>
## 🔌 Looking For ESP32 Bit Pirate?

Use the dedicated [ESP32 Bit Pirate firmware guide](./esp32-bit-pirate.md) for
the geo-tp project, formerly ESP32 Bus Pirate. The legacy adapter discussion below
does not identify a particular hardware product and must not be used as that
firmware's pin map, voltage specification or command reference.

## 📖 Description

A CH340- or FT232R-based USB adapter converts USB host communication to serial UART signals. It does not provide SPI mode by itself. A separate multi-protocol instrument such as the [Bus Pirate](BusPirate.md) supports UART, SPI, I²C, and other documented modes. The ESP32 Bit Pirate firmware project is a separate product (see the section below).

<a id="-reference-links"></a>
## 📚 References

* [WCH CH340](https://www.wch.cn/products/CH340.html) — USB-to-serial bridge documentation.
* [FTDI FT232R datasheet](https://ftdichip.com/wp-content/uploads/2020/08/DS_FT232R.pdf) — USB-to-UART interface.
* [Bus Pirate command reference](https://docs.buspirate.com/docs/command-reference/) — multi-protocol tool modes including UART, SPI, and I²C.

<a id="uart-observation-workflow"></a>
## 🔌 UART Observation Workflow

Use this workflow only on hardware you own or are explicitly authorized to assess.

![Safe UART observation: confirm authorization and voltage, cross TX/RX, share ground, leave VCC disconnected, then record the output](../assets/diagrams/usb-uart-safe-observation.svg)

<a id="1-identify-and-check-levels"></a>
### 1. Identify & Check Levels
* Identify the adapter chipset and its documented signal voltage. Verify the target UART pins and logic level from board documentation or measurement.
* Do not connect if the voltage or pinout is uncertain. USB-to-UART adapters can expose VCC pins; the target should remain separately powered unless its documentation explicitly requires otherwise.

### 2. Connect
* For receive-only boot-log observation, connect adapter `GND` to target `GND` and adapter `RX` to target `TX`; leave adapter `TX` disconnected so the adapter cannot send input to the target.
* Connect adapter `TX` to target `RX` only for a separately authorized interactive session after confirming the target console behavior.
* Leave adapter `VCC` disconnected unless both device and adapter documentation explicitly call for a power connection and the voltage/current plan is understood.

### 3. Observe
* Open a serial terminal with the documented baud rate and framing settings; do not assume one baud rate works for all targets:
   ```bash
   serial_device='/dev/ttyUSB0'  # Replace with the identified local serial device.
   baud_rate=115200              # Example only. Use the documented board baud rate.
   screen "$serial_device" "$baud_rate"
   ```
* Power on the authorized test device and record the output and settings. A boot log may appear; no output can also result from incorrect pins, voltage, baud, or an inactive UART.
* Do not attempt to bypass login controls. A prompt, if present, does not by itself establish authorization or privilege.

<a id="similar-name-different-platform-esp32-bit-pirate"></a>
## 🔌 Similar Name, Different Platform: ESP32 Bit Pirate

The [ESP32 Bit Pirate firmware](https://github.com/geo-tp/ESP32-Bit-Pirate) is a distinct ESP32-based project. **Do not assume that its pins, firmware, command syntax or supported buses match a generic USB-UART adapter.** Start with its upstream board map and power requirements; use appropriate logic-level conversion and verify the ground reference before connecting any signals.

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - HardwareHacking section index: all tools and chapter guide
- [BusPirate.md](BusPirate.md) - Multi-protocol instrument with documented SPI/I²C/UART modes
- [JTAGulator.md](JTAGulator.md) - Identifies which pins are UART/JTAG before connecting a Bit Pirate or Bus Pirate
- [HiLetgo.md](HiLetgo.md) - Logic analyzer to verify TX/RX signals and identify baud rate before connecting
- [Chapter2.md](Chapter2.md) - Electrical fundamentals: UART signal levels, voltage compatibility, and baud rate concepts

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
