# ⚡ WiFi Marauder (Firmware-Dependent) Cheat Sheet 📡

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

**Reference index and audit status:** [Reviewed cheat sheets and references](../Repo-Reports/audits/CHEATSHEET-REFERENCE-AUDIT-2026-10-31.md).

> [!NOTE]
> **Reviewed October 31, 2026.** Menu names and features vary by Marauder firmware, ESP32 variant, display/Flipper companion and radio support. See [upstream ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) and the repo's [hardware-specific Wardriving guide](../Wardriving/esp32-marauder.md). Start with an isolated test AP and verify scan/channel/GPS/logging functionality before use. The following *active* functions require separate explicit authorization and cause interference.

## 🎯 Purpose

On-device command reference for ESP32 Marauder firmware - the pocket-sized WiFi and Bluetooth security testing platform. Covers the capture workflow (on-device) and the post-capture processing pipeline (on Kali/Linux).

## 📋 When To Use

- Authorized WiFi security assessments requiring a small, portable capture device
- On-site handshake capture when a Kali laptop would be conspicuous
- Wardriving with GPS-tagged AP discovery
- Quick deauth/beacon demonstrations for client security awareness

### Basic Workflow: On-Device Capture

> [!CAUTION]
> Deauthentication, beacon spam and other transmission/injection commands are **not passive**. They can disrupt nearby devices and may fail against properly protected management frames (PMF). Do not run on networks outside the written test scope. The [Wi-Fi deauth detection guide](./wifi-deauthentication-detection.md) covers observation and verification without sending disconnects.

The Marauder handles the packet capture and attack functions directly via its menu. Menu labels below were checked against the upstream v1.21.0 menu source (`MenuFunctions.cpp` / `lang_var.h`); labels differ on older releases and some boards, so confirm on your device.

**1. Set Target Channel**
```text
CLI: channel -s <channel>
```

<a id="v1210-has-no-on-device-set-channel-menu-item-set-the-channel-over-the-serial-cli-channel--s-channel-to-match-the-target-aps-channel"></a>v1.21.0 has no on-device "Set Channel" menu item; set the channel over the serial CLI (`channel [-s <channel>]`) to match the target AP's channel.

**2. Scan for Networks (Reconnaissance)**
```text
Menu: WiFi -> Sniffers -> Scan AP/STA
```

<a id="find-bssid-ap-mac-and-channel-of-the-target-network"></a><a id="find-bssid-ap-mac--channel-of-the-target-network"></a>Find BSSID (AP MAC) and Channel of the target network.

**3. Capture Handshakes & PMKID (Saved to SD Card)**
```text
Menu: WiFi -> Sniffers -> EAPOL/PMKID Scan
```

<a id="primary-capture-mode-may-collect-some-wpa2-psk-pmkideapol-evidence-depending-on-ap-client-and-firmware-wpa3-sae-is-not-equivalent-to-a-wpa2-psk-handshake-and-cannot-simply-be-cracked-as-hashcat-22000"></a><a id="primary-capture-mode-may-collect-some-wpa2-psk-pmkideapol-evidence-depending-on-ap-client--firmware-wpa3-sae-is-not-equivalent-to-a-wpa2-psk-handshake--cannot-simply-be-cracked-as-hashcat-22000"></a>Primary capture mode: May collect some WPA2-PSK PMKID/EAPOL evidence, depending on AP, client and firmware. **WPA3-SAE is not equivalent to a WPA2-PSK handshake and cannot simply be cracked as Hashcat 22000.**

<a id="verify-actual-file-naming-storage-path-and-pcappcapng-format-in-your-firmware-build-before-processing"></a><a id="verify-actual-file-naming-storage-path--pcappcapng-format-in-your-firmware-build-before-processing"></a>Verify actual file naming, storage path and PCAP/PCAPNG format in your firmware build before processing.

**4. Deauth Attack (Force Handshake Capture)**
```text
Menu: WiFi -> Attacks -> Deauth Flood
```

<a id="choose-the-target-aps-and-target-mode-eg-broadcast--all-stations--pick-stations-when-prompted"></a><a id="choose-the-target-aps--target-mode-eg-broadcast--all-stations--pick-stations-when-prompted"></a>Choose the target AP(s) and target mode (e.g. Broadcast / All Stations / Pick Stations) when prompted.

<a id="this-forces-clients-to-re-authenticate-which-triggers-a-handshake-capture-step-3"></a>This forces clients to re-authenticate, which triggers a handshake capture (Step 3).

<a id="advanced-on-device-techniques"></a>
## 🔌 Advanced On-Device Techniques

**Beacon Spam / Reconnaissance**
```text
Menu: WiFi -> Attacks -> Beacon Spam List / Beacon Spam Random
```

<a id="broadcasts-many-fake-aps-used-for-client-probe-request-collection-or-dos"></a>Broadcasts many fake APs (used for client probe request collection or DoS).

<a id="funny-ssid-beacon-same-menu-is-the-funny-ssids-mode-for-social-engineering-tests"></a>`Funny SSID Beacon` (same menu) is the 'Funny SSIDs' mode for social engineering tests.

**AirTag/BLE Tracking Device Detection (Defensive)**
```text
Menu: Bluetooth -> Sniffers -> FindMy Monitor
```

<a id="v1210-label-older-builds-airtag-monitor-lists-apple-find-my-style-advertisements-check-the-installed-build-for-which-fields-eg-last-seen-time-it-shows"></a>v1.21.0 label (older builds: "AirTag Monitor"). Lists Apple Find My-style advertisements; check the installed build for which fields (e.g. 'Last-Seen' time) it shows.

**Quick Network Triaging**
```text
Menu: WiFi -> Scanners -> ARP Scan / SSH Scan / Telnet Scan
```

<a id="quickly-probe-devices-on-a-known-local-network-to-assess-active-services"></a>Quickly probe devices on a known local network to assess active services.

**GPS-Tagged Site Survey (Wardriving)**
```text
Menu: WiFi -> Sniffers -> Wardrive   (shown only when a GPS is attached)
Menu: GPS -> GPS POI -> Mark POI
```

<a id="logs-all-captured-data-with-gps-coordinates-to-the-sd-card-for-mapping"></a>Logs all captured data with GPS coordinates to the SD card for mapping.

<a id="poi-points-of-interest-marks-specific-locations-for-later-review"></a>POI (Points of Interest) marks specific locations for later review.

<a id="post-capture-workflow-requires-linuxkali"></a>
## 🌐 Post-Capture Workflow (Requires Linux/Kali)

After capturing the `.pcap` file on the Marauder's SD card, transfer it to a Linux machine to process it for cracking.

**1. Convert Marauder PCAP to Hashcat Format**
```bash
# hcxpcapngtool replaced hcxpcaptool, which was removed from hcxtools in Sept 2020 (before v6.1.2)
# Hashcat 22000 is the WPA-PBKDF2-PMKID+EAPOL format for compatible captures,
# NOT a general password recovery method for WPA3-SAE.
# -o: output file, -E: create ESSID list for targeted cracking
hcxpcapngtool -o marauder_hash.hc22000 -E essid_list.txt /path/to/marauder/capture.pcap
```

**2. WPA/WPA2/WPA3 Cracking with Hashcat**
```bash
# Dictionary attack against the converted hash file
hashcat -m 22000 marauder_hash.hc22000 /path/to/wordlist.txt

# Hybrid attack (Wordlist + 4 digits at the end)
hashcat -m 22000 marauder_hash.hc22000 wordlist.txt -a 6 ?d?d?d?d

# Start a named session, then resume it later
hashcat -m 22000 marauder_hash.hc22000 wordlist.txt --session=last_run --status
hashcat --session=last_run --restore
```

**3. File Analysis & Cleaning**
```bash
# Show info on the captured file: hcxpcapngtool prints a summary (frame/EAPOL/PMKID counts)
# for every input; --csv writes per-AP details. (The old wlanhcxinfo was removed in 2020;
# --info=stdout is an hcxhashtool option for an existing .hc22000 file, not for pcaps.)
hcxpcapngtool --csv=aps.csv /path/to/marauder/capture.pcap
hcxhashtool -i marauder_hash.hc22000 --info=stdout
```

### Convert Multiple Capture Files Together
```bash
# Pass every file to the converter; hcxtools warns that merging captures first destroys hash values
hcxpcapngtool -o all_hashes.hc22000 capture-*.pcap
```

*****

<a id="security-and-ethical-considerations-️"></a>
## ⚠️ Security & Ethical Considerations

**IMPORTANT**: Use these tools only for authorized security testing. Activity outside
your authorization may violate applicable law, contracts, or policy; requirements
depend on jurisdiction and circumstances. Obtain written authorization, confirm
scope, and see [LEGAL.md](../LEGAL.md).

* **Marauder Use:** Get **written permission** before testing any network. Only test networks you own or have explicit authorization to test.
* **Cracking Use:** All cracking attempts (Hashcat) must be done in an **isolated lab environment** against hashes you are authorized to possess.
* **Legal Compliance:** Strictly comply with all local laws and regulations.

**Legal Use Cases:**
* Penetration testing with client authorization.
* Testing your own home or lab network security.
* Security research in isolated lab environments.

## ⚙️ Function

Organized in two phases: on-device capture using the Marauder menu system (AP scanning, handshake/PMKID capture, deauth, beacon spam, GPS wardriving), and post-capture processing using hcxpcapngtool to convert `.pcap` files to Hashcat mode 22000 format for cracking. See [WiFiMarauder_Guide.md](WiFiMarauder_Guide.md) for the full guide with hardware selection, installation, and advanced scenarios.

## 🏆 Goal

Capture WPA2 handshakes and PMKIDs from target networks (authorized testing only), transfer the `.pcap` to a Linux workstation, and crack the pre-shared key with Hashcat.

<a id="related-files"></a>
## 📎 See Also

- [README.md](README.md) - Documentation section index: all guides and cheat sheets in this directory
- [WiFiMarauder_Guide.md](WiFiMarauder_Guide.md) - Full Marauder guide: hardware selection, firmware installation, advanced attack scenarios
- [hcxtoolshashcat.md](hcxtoolshashcat.md) - Complete hcxtools + Hashcat mode 22000 cracking workflow
- [Aircrack-ng_Commands.md](Aircrack-ng_Commands.md) - Aircrack-ng suite for deauth-forced handshake capture workflows
- [flipper_zero_guide.md](flipper_zero_guide.md) - Flipper Zero + ESP32 Dev Board: running Marauder via the Flipper
- [evil_m5.md](evil_m5.md) - M5Cardputer Evil-M5Project: keyboard-driven WiFi attack platform (sibling to Marauder)
- [pwnagotchi_cheatsheet.md](pwnagotchi_cheatsheet.md) - Pwnagotchi: passive handshake capture on Pi (same pcapng output format)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
