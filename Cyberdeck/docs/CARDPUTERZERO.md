# M5Stack CardputerZero Field Guide

[Portable Device Checkouts](../../Documentation/portable-device-checkouts.md) · [SD Card Data & Resources](../../Documentation/portable-device-sd-data.md)

[Main Repository](../../README.md) · [Cyberdeck Home](../README.md) · [Device & Firmware Catalog](../../Documentation/device-firmware-list.md) · [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md) · [Wireshark Filters](../../Documentation/wireshark-master-filters.md)

Use the CardputerZero as a pocket Linux terminal for network troubleshooting, supervised administration, offline packet review and field notes. Procedures below target the M5Stack CardputerZero image and use an isolated lab or a known, authorized endpoint. Hardware controls were checked against M5Stack documentation. The labs require validation on your image and hardware before field deployment.

## Hardware & Compatibility

| Component | What to expect |
| --- | --- |
| Compute | Raspberry Pi Compute Module 0, quad-core Cortex-A53 at 1 GHz, 512 MB RAM. Choose ARM packages that match the installed userspace. |
| Storage | Linux boots from microSD. Standard includes a 32 GB card. Lite requires a separate card. |
| Controls | 46-key keyboard and 320 × 170 display. Use the built-in CLI for short commands and a workstation for large output. |
| Network | Built-in 2.4 GHz Wi-Fi, Bluetooth and 10/100 Ethernet. Plan around the documented bands and shared USB hub. |
| Power | 1,750 mAh internal battery. M5Stack recommends 5 V / 2 A. Charge through USB-C2. |
| Standard vs. Lite | The standard unit includes a built-in camera. Lite omits it. Check the exact variant before relying on camera or compass workflows. |
| Original Cardputer / ADV | ESP32-S3 devices with their own firmware targets. Use M5 Imager for CardputerZero Linux images. ESP32 binaries and Cardputer ADV accessory compatibility do not carry over. |

[M5Stack hardware specifications](https://docs.m5stack.com/en/CardputerZero) · [M5Stack model lineup](https://docs.m5stack.com/en/products)

### USB Roles & Expansion

| Task | Mode | Connection |
| --- | --- | --- |
| USB peripherals or wired networking | Host, switch right/down | USB-A, USB-C1, supported top expansion USB or built-in Ethernet |
| ADB or USB recovery from a trusted computer | Device, labeled Slave in M5Stack docs, switch left/up | USB-C2 on the right side |
| Charging | Either | USB-C2 |

The switch changes where the CM0 USB connection goes. In device mode, expect the internal hub and its Ethernet path to be unavailable. For Cap modules, shut down and turn off the device before fitting or removing the module. Fit the matching accessory, then enable its supply via **Settings → ExtPort** if required. M5Stack documents the top EXT connector and a Grove connector with I²C/UART. Check the pinout and voltage before wiring bare hardware.

| Accessory | Benign checkout | Success criterion |
| --- | --- | --- |
| Cap LoRa-1262 | Open GPS outdoors and wait for a fix | Fix status and coordinates appear. Keep coordinates out of shared notes. |
| Cap CC1101 | Open NFC and present your own blank practice tag | Reader information appears and the tag details match your test inventory. |
| USB storage | In host mode, attach a spare drive containing a test text file. Run `lsblk -o NAME,SIZE,TRAN,MOUNTPOINTS` and open the file in Files once mounted. | Expected USB disk and file appear. Unmount before removing. |

[M5Stack usage and interface guide](https://docs.m5stack.com/en/compute/cardputerzero/usage)

```mermaid
flowchart TD
  Role{"What are you connecting?"}
  Role -->|"Peripheral or Ethernet"| Host["Host mode · switch right/down"]
  Role -->|"Workstation for recovery"| Device["Device mode · switch left/up"]
  Role -->|"Charger"| Charge["Either mode · USB-C2"]
  Host --> Hub["USB-A, USB-C1, expansion USB or Ethernet"]
  Device --> Cable["USB-C2 data cable"]
```

For the difference between a USB device connection, charge input and negotiated power, see [USB-C Data, Power & PD](../../HardwareHacking/CircuitDesign/README.md#usb-c-data-power--pd).

For recovery and accessory cables, see [Wiring, Network Connectors & Data Cables](../../HardwareHacking/CircuitDesign/README.md#wiring-network-connectors--data-cables).

## Install & Recover The System

1. For a stock standard unit, first try its supplied card. For Lite or a clean installation, use a spare microSD and a reader on a trusted computer. Back up any existing data before writing.
2. Download [M5 Imager](https://github.com/CardputerZero/m5stack-imager/releases) for the workstation OS. Select **CardputerZero** and the corresponding vendor image. Record the selected version and verify a publisher-provided digest if available.
3. Match the storage target to the card's capacity and name. Writing the image overwrites the selected disk. Set a unique username and strong password, select an approved Wi-Fi network if needed and enable inbound SSH only if you plan to use it.
4. Start writing and let the imager complete verification if offered. Eject the card, insert it with the handheld powered off and turn the device on.
5. Allow extra time for first boot. Complete the first-run wizard if customization was skipped, then restart when prompted. Open **FactoryTest** and check the display, keyboard and hardware you intend to use.
6. Keep a known-good spare card. After software shutdown, move the physical power switch left to finish powering off before swapping cards. Back up logs and any local configuration before reinstalling on the same card.

**USB recovery if no card reader is available.** With a microSD inserted, set USB to device mode and connect a USB-C **data** cable from USB-C2 to a trusted workstation. Start the vendor-documented Raspberry Pi `rpiboot` build. Hold Boot, move the power switch to ON and hold Boot for more than five seconds before releasing. Once the card is exposed as a disk, write the image using M5 Imager and double-check the destination. If the workstation offers to format an unfamiliar partition, decline. If enumeration fails, use a card reader.

[M5Stack flashing guide and rpiboot version instructions](https://docs.m5stack.com/en/compute/cardputerzero/image)

## Daily Controls & Preflight

| Action | Control |
| --- | --- |
| Navigate and open an app | `fn + F/X/Z/C` for up/down/left/right, then `OK` / `ENTER` |
| Help and exit | `fn + H` in apps with help. Hold `ESC` for Home. |
| Symbols and modifiers | `sym` for blue symbols, `shift` for capitals and `fn` for orange functions. Tap once for the next keystroke, twice to latch, again to release. |
| Terminal wide output | `fn + 6` toggles the CLI viewport. Use `fn + 4/5/7/8` to pan. |
| Lock and wake | Hold `TAB` on Home. Wake with a key, then `TAB`, then `ENTER`. This launcher sequence provides no credential prompt. |
| File actions | Open **Files**, select an item, then press `TAB` for file operations. |

In **CLI**, take a small baseline before installing packages or changing network settings:

```bash
cat /etc/os-release
uname -r
dpkg --print-architecture
free -h
df -h /
ip -br address
ip route
timedatectl status
ss -lntu
```

Record the image build, installed architecture and kernel with your notes. Before collecting evidence, check time synchronization and free space. Keep vendor app updates (Settings → System → Software) and OS maintenance in the same maintenance window, but review Debian package changes with `apt list --upgradable` after `sudo apt update` before accepting them on the vendor image. Check the display, keyboard, networking and clean shutdown after changes. Retain the bootable spare until those checks pass.

## Apps & Store

CardputerZero software is a set of Linux apps opened from the HOME launcher. Nothing here is flashed firmware, and ESP32 Cardputer binaries do not apply. Apps come from three places: the system image, the on-device **Store**, and `.deb` packages you install yourself. App details below were read from the upstream pages on 2026-12-26. None of these apps was installed or run for this guide.

### Built-In Apps

| Group | Apps | Notes |
| --- | --- | --- |
| System & development | Settings, Store, CLI, Python, ZClaw, SSH Client, IP Panel, Files | Python opens a Python 3 REPL. ZClaw is an AI assistant that talks to an AI service you configure with a URL and API key, kept in `~/.zeroclaw/zclaw_providers.tsv`. Treat that file as a credential and keep client data out of prompts. |
| Camera & audio | Camera, Rec, Music, Piano | Camera uses the built-in camera or a supported USB camera. Lite has no built-in camera. |
| Sensors, infrared & utilities | Compass, IR Remote, IR Chat, Calculator | Compass is not supported on Lite. IR Remote records and replays remote signals; use it on your own equipment. |
| Games & tests | Snake, Tank, Keyboard Guide, FactoryTest | FactoryTest is the hardware check used in [Install & Recover The System](#install--recover-the-system). |
| Needs Cap LoRa-1262 | GPS, LoRa | GPS shows fix status, coordinates and altitude. LoRa sends and receives text. |
| Needs Cap CC1101 | NFC, SubG Chat | NFC reads a tag held near the module. SubG Chat exchanges short messages between devices that each carry the Cap. |

Update the preinstalled apps under **Settings → System → Software**. Source for the built-in apps is in the [CardputerZero GitHub organization](https://github.com/CardputerZero#os-built-in-apps).

[M5Stack built-in app reference](https://docs.m5stack.com/en/compute/cardputerzero/usage)

### Store & Sideloaded Field Apps

Connect to a network, open **Store**, open an app's details page and follow the prompts. Installed apps appear on the HOME screen. Several projects publish a four-character share code for finding their Store entry. The apps below are the CardputerZero entries from the [Device-First Firmware List](../../Documentation/device-firmware-list.md#m5stack-devices).

| App | What it does | Extra hardware | Install | Limits to know |
| --- | --- | --- | --- | --- |
| [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) | Wi-Fi and Bluetooth wardriver that scans on every attached radio and writes WiGLE-format logs. Adds nodes, aircraft and LoRa mesh logging, Drive Alerts and Recon. | A GPS (USB, gpsd, Cap LoRa-1262 or Grove unit). RTL-SDR for aircraft. Cap LoRa-1262 for mesh. Optional ESP32-C5/C3/C6/S3 boards as scanning nodes. | Store, share code **WARD**, or the upstream CardputerZero `.deb`. | Restart once after the first install. Logs upload to WiGLE, WDGWars and Wardrift on their own once keys are set, so decide on uploads before any client work. The CardputerZero package is not for a Raspberry Pi. |
| [LORA Tunnel](https://github.com/valleytechsolutions/LORA-Tunnel/blob/main/cardputer-zero/README.md) | LoRa, Wi-Fi and BLE wardriver with Meshtastic and MeshCore decoding, Recon and channel messaging. | Cap LoRa-1262 (U214), or a LoRaPipe USB radio. | Store, press `5` and enter share code **LORA**, or the upstream `.deb`. | Transmit is off by default and needs an explicit opt-in. Sessions are saved under `~/LoRaTunnel/sessions/`. This is the Linux app, separate from the ESP32 binaries for the Cardputer ADV. |
| [RaspyJack](https://github.com/7h30th3r0n3/Raspyjack) | Offensive network toolkit with a payload launcher and WebUI. | Optional Cap and USB radios per payload. | Store, share code **RJAK**. | Runs as root through `sudo`. Upstream reports it can fail to launch after a reboot on images where the first user lacks passwordless sudo. Isolate it and follow the [RaspyJack checkout](../../Documentation/portable-device-checkouts.md#raspyjack-raspijack) first. |
| [PM0 (PM-Zero)](https://github.com/valleytechsolutions/PM0) | Interface for the Proxmark3 client: searchable command catalog, console, connection controls and guided firmware flashing. | A Proxmark3 on USB-A or USB-C1 with the USB switch in host mode. | Not in the Store. Upstream is a public source preview that you build into a `.deb`, and it has no released ARM64 client bundle yet. | Upstream states that firmware flashing, BlueShark, BWM and Proxmark 5 operation still need physical acceptance. Do not rely on it for a flash you cannot recover from. |

**Before installing a field app.**

1. Record the app version and the image build in your notes. Each project versions its CardputerZero package separately from its other platforms.
2. Prefer the Store or a release `.deb` with a published checksum, and verify the checksum when one is provided. Read an upstream install command before running it with `sudo`.
3. Fit a Cap only with the device powered off, then enable its supply under **Settings → ExtPort** if the app needs it.
4. Check what the app stores and sends: saved logs, upload keys and any automatic uploads. Apply the [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md) rules to wardriving and RFID output.
5. Passive logging and any transmit feature both require authorization for the site and the radio band. Read [LEGAL.md](../../LEGAL.md).

**Quartermaster Node firmware.** Quartermaster is the one app here that also flashes firmware, onto separate ESP32 boards and never onto the CardputerZero. **Node → Flash a node** writes the node firmware to a supported ESP32-C5, C3, C6 or S3 board over USB, and the board then scans Wi-Fi beside the Zero's own adapters. A C5 covers 2.4 and 5 GHz and the others 2.4 GHz only. One plugged-in node can act as a hub for battery-powered wireless nodes, and a Stamp-C5 can be wired to the top port, where it takes the UART that a Cap or Grove GPS would use. Supported boards and limits are in the [Quartermaster Node boards row](../../Documentation/device-firmware-list.md#quartermaster-node-boards) and the upstream [nodes guide](https://github.com/valleytechsolutions/Quartermaster/blob/main/docs/guide/nodes.md).

To publish your own app, see the [CardputerZero developer documents](https://cardputer.cc/#/documents) and [AppBuilder](https://github.com/CardputerZero/AppBuilder).

## Lab 1 — Trace A Known Network Path

1. In host mode, connect Ethernet to an approved lab port, or join an approved **2.4 GHz** SSID. Open **IP Panel** and record the address of the link you intend to test.
2. In CLI, inspect the route to a known lab server. These IPs and hostname are placeholders for your own lab. Use a service that you already know is running and approve a single connection to it.

   ```bash
   ip -br link
   ip -br address
   ip route get 192.0.2.10
   getent ahostsv4 lab.example.test
   curl --connect-timeout 5 --max-time 10 --head https://lab.example.test/
   ```

3. Check the route's `dev` and `src` against IP Panel. If the interface is down, check cabling, USB mode or the Wi-Fi association. If the interface is up but has no expected address, check DHCP and the access port or SSID. If route and IP are correct but name lookup fails, check the lab DNS configuration. If HTTPS fails after resolution, record the error and check time, certificate name, trust chain and server status. Keep certificate validation enabled.
4. Save the interface, UTC time and shortest useful output in the ticket. When both Ethernet and Wi-Fi are present, use the route result to document which path was actually tested. An HTTP response such as 405 can still confirm the network and TLS path when the endpoint rejects HEAD.

## Lab 2 — Use The Zero As An SSH Console

1. Use a trusted admin network and an approved low-privilege account on a single known lab server. Obtain the server's host-key fingerprint by a trusted channel, such as its local console. For an Ed25519 host key, an admin can run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that server.
2. Open **SSH Client** on the CardputerZero, or use CLI. Save connection details only if your handling policy allows it. Compare any first-connect fingerprint prompt to the independently recorded fingerprint before accepting.

```bash
ssh -o ConnectTimeout=5 operator@lab.example.test
```

3. Run a read-only check such as `hostname` and `uptime`, document the outcome, then `exit`. Investigate unexpected host-key changes through the trusted channel before reconnecting.
4. Enable inbound SSH to the CardputerZero only for workstation management, with a trusted management network and key authentication. Check the listener with `ss -lnt` and test key login before tightening any server settings. Leave ADB disabled when unused. For local debugging, follow the vendor's Developer menu and use USB-C2 in device mode.

## Lab 3 — Review A Small Packet Capture Offline

Use a short approved capture exported from your own sensor, or a synthetic capture from a classroom lab. Keep the original on the evidence workstation and copy only the necessary review sample to the Zero. For production monitoring, use a dedicated sensor with an approved mirror/TAP or compatible radio. The built-in wired connection on a normal switch port shows traffic at that port's vantage point. Listening to Wi-Fi as a client does not establish raw 802.11 monitor-mode support.

1. In the vendor image, check for `tshark --version`. If absent and the vendor image uses Debian package repositories, install via `sudo apt update` then `sudo apt install tshark`. Decline permission for regular users to capture packets if you only need offline analysis.
2. With your normal account, create a private case directory outside the repository and place a preapproved sample named `sample.pcapng` there. Work from that directory. If a digest came with the sample, verify it before review.

   ```bash
   umask 077
   TZ=UTC date -Is
   sha256sum -- sample.pcapng > SHA256SUMS
   tshark -n -r sample.pcapng -c 20
   tshark -n -r sample.pcapng -Y 'dns.flags.response == 1' -T fields \
     -e frame.number -e dns.qry.name -e dns.flags.rcode
   ```

3. Match frame numbers to your lab timeline. DNS response code 0 is NOERROR, 2 is SERVFAIL and 3 is NXDOMAIN. An empty result can mean the trace lacked matching DNS responses or contained only encrypted DNS traffic. Open the same file in workstation Wireshark and apply the same display filter to confirm.
4. Verify the digest with `sha256sum -c SHA256SUMS`. Label notes with the capture vantage point, tool version, time basis and source digest. A matching hash checks byte integrity relative to the recorded value. Move the report and necessary artifacts to approved encrypted storage. Follow the engagement retention policy for remaining copies.

[Wireshark filter reference](../../Documentation/wireshark-master-filters.md) · [Cyberdeck evidence handling](EVIDENCE_AND_PRIVACY.md)

## Troubleshooting & Field Checklist

| Symptom | Check in order |
| --- | --- |
| Blank display after imaging | Confirm charge, a verified vendor image and fully seated microSD. Allow time for first boot, then test the known-good card. |
| Internal Ethernet disappeared | Return USB switch to host mode. Inspect link LEDs if available and compare `ip -br link` before and after plugging in. Check switch port policy and cable. |
| Device absent in ADB or rpiboot | Set device mode, use USB-C2 and try a known data cable. Confirm the ADB setting for debugging or the Boot-button sequence for recovery. |
| Terminal output truncates | Use viewport mode, redirect to a local file, or review over SSH. |
| Offline review is slow | Check RAM and storage with `free -h` and `df -h /`. Restrict work to short approved samples and move heavy analysis to a workstation. |
| Cap missing in the app | Power down, confirm exact Cap model and orientation, reseat, boot, check ExtPort power and verify app/image support. |
| Time jumps or logs disagree | Check `timedatectl status` and compare to a trusted UTC clock. Record any known offset or uncertainty before correlating. |

Before leaving for a job, verify boot and shutdown, keyboard modifiers, the intended network path, a known SSH host key, one small offline trace and a valid export hash. Carry a known-good spare card, data cable and power source. Use minimal evidence on removable boot media and avoid storing client secrets there. The launcher lock is for casual screen access and provides no encryption at rest.

## Related Guides & Upstream Documentation

- [Cyberdeck assessment workflow](ASSESSMENT_WORKFLOW.md) and [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md)
- [Device & Hardware Firmware List](../../Documentation/device-firmware-list.md) and [Wireshark Master Filters](../../Documentation/wireshark-master-filters.md)
- [M5Stack CardputerZero specs](https://docs.m5stack.com/en/CardputerZero), [usage](https://docs.m5stack.com/en/compute/cardputerzero/usage) and [flashing](https://docs.m5stack.com/en/compute/cardputerzero/image)
- [CardputerZero community apps and development tools](https://github.com/CardputerZero) and [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
