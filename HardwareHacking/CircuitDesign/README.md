# Circuit Design & Device Engineering

[Hardware Hacking](../README.md) · [Repository Index](../../README.md)

Design a low-voltage embedded device from a block diagram through PCB bring-up. The running example is a handheld environmental and GNSS logger with USB-C, an ESP32-S3 module, an I²C sensor, a small SPI display and microSD. A first revision can run from USB. Add battery power once the basic board works.

## Requirements & Architecture

Write down the available input power, run time, peak current, USB role, display resolution, logging rate, connector positions and firmware recovery method. Draw a pin map with GPIO number, net name, voltage, direction, reset state and peripheral assignment. Reserve boot straps, flash/PSRAM pins and the programming interface before assigning the display and storage.

```mermaid
flowchart TD
  USB["USB-C receptacle"] --> Protect["Input protection"]
  Protect --> Path["Charger and power path"]
  Cell["Protected 1S battery"] <--> Path
  Path --> Rail["3.3 V regulator"]
  Rail --> MCU["MCU module"]
  USB --> PHY["USB data and ESD protection"]
  PHY --> MCU
  MCU --> UI["Display and controls"]
  MCU --> SD["microSD"]
  MCU --> Sensors["I²C sensors and UART GNSS"]
```

The battery branch is optional. A USB-only board feeds the regulator from protected VBUS. Give each schematic block a named supply and annotate its maximum voltage and current. Track worst-case simultaneous loads, such as a backlight at full brightness, a card write and MCU activity.

## Power Supplies, Charging & Protection

| Circuit | When to use it | What to review |
|---|---|---|
| LDO | Small voltage drop, modest current or a low-noise sensor rail | Verify dropout at peak current and temperature, allowed output capacitor and heat. Dropping 5 V to 3.3 V at 300 mA dissipates about 0.51 W in the regulator. |
| Buck | Input stays above the output with enough headroom and efficiency matters | Use the reference layout. Keep the input capacitor and high-current switching loop close, and keep feedback away from the switch node. |
| Boost | Output must exceed input across its operating range | Check input current at minimum battery voltage, output disconnect and how a short is handled. |
| Buck-boost | Input crosses the output voltage in normal operation | A 1S cell can cross a 3.3 V rail as it discharges. Size for peak current at low cell voltage and check quiescent draw. |
| Load switch | A display, card or sensor needs sequencing or power cycling | Check inrush, reverse current and whether GPIOs can back-power the device while its rail is off. |
| Fuse or eFuse | An input can be overloaded or shorted | Match its ratings to the source and downstream parts. Check current-limit tolerance, startup behavior, thermal limits and fault recovery. |
| Ideal diode or power mux | More than one supply can feed the board | Check reverse blocking, priority and switchover. Verify that external power cannot feed into USB VBUS. |
| TVS or ESD diode | User-accessible connectors can receive transient discharges | Match the working voltage and clamp behavior to the protected circuit. Use low-capacitance protection on fast data lines and a short return path near the connector. |

Use local decoupling at each IC and size bulk capacitance for actual load steps and regulator stability. Account for DC-bias derating of ceramic capacitors. For runtime, estimate usable battery energy in Wh, multiply by average conversion efficiency and divide by average load power in W. Measure actual sleep and active current at the battery input to refine the estimate.

For a rechargeable handheld, start with a documented protected single-cell pack and a charger matched to its chemistry, termination voltage, charge current and temperature limits. Pack protection and charger regulation serve separate functions. Prefer a charger with a system power path for charge-while-running. A load attached directly across the battery can confuse termination on a basic charger. Follow the charger reference schematic for the thermistor, input limit, thermal pad and system output. Check the system output range against the downstream regulator. A linear charger can throttle when the battery is low and the enclosure traps heat. For initial bring-up, leave the pack disconnected and use a current-limited bench source on the designated input. Verify charger behavior with a suitable battery simulator or the specified pack and manufacturer test procedure.

[TI BQ24074 power-path charger & datasheet](https://www.ti.com/product/BQ24074)

### Turn Power Calculations Into Bench Checks

- **Power budget.** A 180 mA logic load on a 3.3 V rail uses 594 mW. At 85% conversion efficiency and 3.7 V input, the converter draws about 189 mA before accounting for separate loads. Repeat at minimum input voltage and peak simultaneous load, then measure the rail under load.
- **Capacitor response.** For an ideal capacitor, a 100 mA load step lasting 20 µs discharges 47 µF by about 43 mV. Add the immediate ESR drop and account for effective capacitance, wiring inductance and regulator response. Scope at the load rather than only at the regulator output.
- **Transistor as a switch.** For a low-side MOSFET driving a backlight or buzzer, pick a part with on-resistance specified at your actual gate drive voltage. Add a gate bias that keeps it off during reset. Use an appropriate flyback path for inductive loads.

## USB-C Data, Power & PD

| Port role | Schematic decisions | Bench checks |
|---|---|---|
| USB-C sink with USB 2.0 device data | For a fixed sink with resistor-based CC detection, use a separate nominal 5.1 kΩ Rd from CC1 and CC2 to ground. Join each duplicate receptacle USB 2.0 signal to its matching D+ or D− net near the connector. Use the MCU vendor's PHY circuit, VBUS-sense scheme and ESD guidance. | Enumerate with both plug orientations and more than one known data cable. Check attach, detach and backfeed with external power present. |
| USB-C sink with PD | Choose a sink controller whose requested profiles match the load. Design the VBUS path for the highest negotiated voltage and the startup state before a contract. Feed high-voltage VBUS to input stages rated for it. An MCU USB PHY still handles USB data. | Test default 5 V startup, unsupported profiles, renegotiation and detach. Verify VBUS before enabling a load that needs a higher contract. |
| USB host or dual-role port | Budget a protected VBUS source switch, current limiting and role control. Confirm that the controller, PHY and firmware support the required roles. | Test role transitions, overcurrent behavior and a powered peripheral. |

USB data capability, Type-C current advertisement and USB PD contracts are separate. Make the board work within the source's allowed current and do not assume that seeing 5 V grants 3 A. Keep D+/D− over a continuous reference plane and follow the PHY and fabricator stackup for differential impedance. Minimize stubs and avoid routing through plane gaps. Place connector-side protection first in the signal path. A power-only Type-C sink still needs valid CC termination.

[USB-IF specifications](https://www.usb.org/documents) · [Espressif ESP32-S3 Hardware Design Guidelines](https://documentation.espressif.com/esp-hardware-design-guidelines/en/latest/esp32s3/index.html)

## Memory, Storage & Displays

| Block | Design choices | First test |
|---|---|---|
| NOR flash & PSRAM | Select an MCU module with the required flash and RAM for the first revision. Verify the specific SKU, memory voltage, reserved GPIOs and boot configuration. Budget flash for firmware, two update slots if required, and configuration. Budget RAM independently for queues and framebuffers. | Read the detected capacity and run a memory test before connecting peripherals. |
| EEPROM or FRAM | Use for settings, calibration or counters. Check voltage, addressing, write endurance, and persistence under brownout. Use versioned records and a checksum. | Interrupt power during a settings write and verify recovery to a valid record. |
| microSD in SPI mode | Uses clock, MOSI, MISO and chip select. Verify startup bias, card supply range and socket detection. On shared SPI check MISO release, inactive chip selects and per-device clock/mode settings. | Mount a known card, write and read back a file, then repeat while refreshing the display. |
| microSD in native SD mode | Use an MCU host supporting the chosen bus width. Follow host guidance for bias, routing, I/O voltage and supported speed modes. Check card power transients at the socket. | Test multiple supported cards, sustained writes and recovery after abrupt power loss. |
| eMMC | Consider for soldered storage when the MCU supports it. Check I/O and core rails, package assembly and manufacturing access. | Verify cold boot, sustained transfers and failure reporting. |
| SPI TFT or I²C OLED | Verify controller, supply and logic voltage, reset timing and pinout. A TFT may need a separate backlight current driver. For SPI, account for display refresh traffic sharing the bus. | Draw color bars and verify full-brightness current and sleep current. |
| Parallel RGB, MIPI DSI or HDMI | Match the processor's display peripheral and the panel's exact timings, pinout and voltage. DSI and HDMI require compatible PHYs or bridges and vendor routing guidance. Check panel enable, reset and backlight sequencing. | Start with a fixed test pattern, then test across power cycles and cable movement. |

A 320 × 240 RGB565 framebuffer uses 153,600 bytes before alignment or double buffering. A clipped update or line buffer can reduce RAM use and bus load. For removable storage, keep write batches bounded and close or sync files at defined intervals. Test removal and sudden power loss using disposable media. A filesystem sync request alone cannot guarantee that a card has finished internal writes.

[SD Association simplified specifications](https://www.sdcard.org/downloads/pls/)

## Signal Chains, Buses & External Interfaces

| Interface | Typical circuit | Layout or bring-up check |
|---|---|---|
| I²C | Open-drain SDA/SCL with one effective pull-up per line for each voltage domain. Use a suitable bidirectional translator between incompatible domains. | Account for all breakout pull-ups in parallel and all bus capacitance. Check address conflicts, voltage and rise times with an oscilloscope. |
| SPI | SCLK, output, input and one chip select per peripheral. Park inactive selects during reset. | Check mode, clock limit and MISO tri-state. Provide source-series resistor footprints where edge ringing warrants tuning. |
| UART | Cross TX/RX between endpoints and share ground. Use the correct logic level or a transceiver for RS-232/RS-485. | Verify idle polarity, baud and reset output. Give GNSS time pulse a dedicated input if the application uses it. |
| CAN or RS-485 | Use a bus transceiver and follow its reference design for protection and termination. | Terminate at the physical ends as specified for the network. Verify topology, polarity, common-mode range and reference path. |
| Analog input | Sensor or divider → protection and/or buffer → RC anti-alias filter → ADC. | Verify input range, source impedance against ADC acquisition time, reference noise and calibration. Keep sensitive traces away from switching nodes and digital clocks. |
| Buttons, LEDs & buzzers | Define input bias during reset. Set LED current with a resistor or driver. Drive inductive loads with an appropriately rated transistor and clamp. | Check active polarity, debounce, reset behavior and worst-case GPIO current. |

For I²C, estimate the upper pull-up resistance as allowed rise time divided by 0.8473 × bus capacitance. Estimate the lower bound as (pull-up voltage − maximum low-level voltage) divided by the permitted sink current of the least capable device. Select within both bounds and measure on the assembled board. A logic analyzer can decode transactions, while a scope can show slow edges and ringing.

[NXP UM10204 I²C specification](https://www.nxp.com/docs/en/user-guide/UM10204.pdf)

### Worked Example — Measure a 1S Battery With an ADC

![Schematic of a battery voltage divider with two 47 kΩ resistors and a 100 nF capacitor from the sense node to ground](../../assets/diagrams/adc-battery-sense.svg)

In this conceptual circuit, a 4.2 V battery gives a nominal 2.1 V at the ADC. The divider draws about 45 µA and presents 23.5 kΩ to the ADC. With 100 nF, the RC time constant is about 2.35 ms. Budget roughly 12 ms for five time constants after a step before taking a baseline reading. Check that 2.1 V is within the selected ADC range and that the ADC can settle at that source impedance. Compare readings against a DMM at several voltages and account for resistor tolerance, ADC calibration and leakage. If the battery stays connected while the MCU is off, verify the ADC pin's unpowered limits or isolate the sense path. This circuit measures voltage and the pack still needs its independent protection.

## Device Programming & Firmware Recovery

- Expose the MCU's supported ROM boot path. On the ESP32-S3, follow Espressif's schematic for EN/reset, boot straps and programming. Keep a usable boot/recovery path with peripherals connected, including a UART header or pads where practical.
- For other MCU families, check vendor pinouts for SWD or JTAG. A basic SWD connector generally needs SWDIO, SWCLK, ground and target voltage reference, with reset as appropriate. Confirm whether the voltage reference is an input on the probe before connecting power.
- Give each processor on a dual-MCU design its own documented reset, programming access and firmware target. Define which processor owns each shared peripheral and when pins become high impedance.
- Record hardware revision, pin map, memory SKU, partition layout, required programmer and expected boot log. For updates, test a corrupted image, interrupted update, version mismatch and recovery. Validate signed boot and locking options on development hardware before irreversible production provisioning.
- Add labeled test points for ground, input power, each rail, reset and programming signals. Ensure they are reachable with the enclosure open and the battery disconnected.

[Espressif esptool documentation](https://docs.espressif.com/projects/esptool/en/latest/esp32s3/) · [Bus Pirate guide](../BusPirate.md)

## Design Software & Component Libraries

| Tool or source | Use |
|---|---|
| [KiCad](https://www.kicad.org/) & [official libraries](https://www.kicad.org/libraries/) | Open-source schematic capture, PCB layout, ERC/DRC, 3D fit checks and manufacturing exports. |
| [EasyEDA](https://easyeda.com/) | Schematic and layout with supplier-linked libraries. Check exact stock part, package and assembly availability independently. |
| [Altium Designer](https://www.altium.com/altium-designer) | Commercial PCB design with managed libraries and team workflows. |
| [LTspice](https://www.analog.com/en/resources/design-tools-and-calculators/ltspice-simulator.html) & [ngspice](https://ngspice.sourceforge.io/) | Simulate filters, regulator transients and circuit behavior with appropriate models. Validate assumptions on hardware. |
| [SnapMagic Search](https://www.snapeda.com/) & [Ultra Librarian](https://www.ultralibrarian.com/) | Download candidate symbols, footprints and models when the built-in library lacks a part. |
| Manufacturer datasheets, evaluation board files & CAD downloads | Verify pinout, package variant, land pattern, exposed-pad connection and actual mechanical dimensions. |

Save verified symbols and footprints with the project. For every imported part, compare pin numbers, pin 1, pad sizes, body outline, polarity and connector orientation against the exact datasheet and mechanical drawing. A correct-looking 3D model says little about pad numbering. Confirm the pick-and-place rotation and the manufacturer part number in the BOM before ordering.

## PCB Layout, Fabrication & Bring-Up

1. **Prototype the interfaces.** Prove the firmware against modules you can inspect. Change one peripheral at a time and log the current draw and timing under load.
2. **Place by mechanics and current loops.** Set connector, screen, switch and mounting positions first. Follow module antenna keepouts across the required layers and check the enclosure and battery position. Place the switcher loop, connector protection and local decoupling before general routing.
3. **Review the board as a system.** Give fast traces a continuous ground reference. Check ground returns, voltage isolation between rails, copper widths, polarity, pin conflicts and USB or SD constraints. A four-layer stackup with a solid ground plane can simplify return paths. Confirm stackup and dimensions with the fabricator.
4. **Prepare release files.** Run ERC and DRC, inspect Gerbers and drills in a separate viewer, compare BOM and placement files to the board, and check enclosure fit before ordering. Version the schematic, layout, BOM, firmware pin map and assembly notes together.
5. **Power incrementally.** Inspect for shorts and solder defects with power off. Apply a current-limited supply with the cell disconnected. Measure each rail, reset and idle current before attaching peripherals. Flash a small test image, then bring up USB, sensors, display and card one at a time.
6. **Test combined loads and faults.** Scope the 3.3 V rail at the MCU and card while logging and refreshing the display. Try both USB plug orientations, repeated boots, SD removal with disposable media and reset with every peripheral connected. Test charging and enclosure temperature as an independent step on the battery revision.

## Community Projects as Design References

| Project | What to study | What to verify for your board |
|---|---|---|
| [AWOK Dual C5](../../Wardriving/awok-dual-c5-biscuit.md) | Two processors in one enclosure, shared GNSS as documented for the Mini, and separate firmware identities. | UART ownership and reset states, input and regulator budget, antenna spacing and independent factory programming. The vendor listing is a product reference. |
| [ESP32 Marauder by justcallmekoko](../../Wardriving/esp32-marauder.md) | Hardware targets differ by display, pin map, chip family, storage and GNSS. | Compare the exact supported board against your schematic and confirm boot, display and storage using your own firmware test image. |
| [Biscuit Ecosystem](../../Wardriving/biscuit.md) | Phone-managed designs and board-specific flash, storage and firmware constraints. | Compare the exact board revision and firmware target. Decide early whether the phone or board owns GNSS, storage and configuration. |

[AWOK Dual C5 Mini product page](https://awokdynamics.com/products/dual-c5-mini) · [Marauder Supported Hardware wiki](https://github.com/justcallmekoko/ESP32Marauder/wiki/Supported-Hardware) · [Biscuit DIY wiki](https://codehedge.github.io/Biscuit-Wiki/devices/diy.html)

When adapting community hardware, look for a schematic, layout, BOM and hardware license separately. A firmware repository or public pinout may be sufficient to plan an interface. Verify design-file availability and reuse rights before adapting a board.

## Recommended Reading

Paul Scherz and Simon Monk, *Practical Electronics for Inventors*, 4th ed., McGraw Hill, 2016, ISBN 9781259587542. Use its component and circuit theory for the regulator, divider and transistor examples here. Its treatment of sensors, digital electronics and microcontrollers complements the signal-chain and prototyping sections. Use the USB-IF specifications, datasheets and MCU design guides above for part- and protocol-specific limits. The schematic and calculations in this guide are original worked examples. [Publisher reference](https://www.mheducation.com/highered/mhp/product/practical-electronics-inventors-fourth-edition.html)
