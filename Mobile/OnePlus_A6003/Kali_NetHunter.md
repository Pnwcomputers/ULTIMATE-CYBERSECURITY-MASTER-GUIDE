# 🐉 Kali NetHunter On OnePlus 6 A6003 / "Enchilada"

**⚡ Jump to:** [5. Quick Reference / Gotchas](#-5-quick-reference--gotchas)

## 🎯 Purpose

Install and configure Kali NetHunter on the OnePlus 6 A6003 ("enchilada") running LineageOS 22.2 with Magisk root and TWRP already in place.

## ⚙️ Function

Step-by-step install guide covering the LineageOS prerequisite (NetHunter images are built against LOS, not OxygenOS), both Magisk module and TWRP flash methods, first-boot configuration, app/metapackage selection, chroot update workflow, and service auto-start setup.

## 🏆 Goal

Produce a fully operational Kali NetHunter environment on the OnePlus 6 for mobile penetration testing - wireless attacks, HID/BadUSB, Bluetooth Arsenal, Wardriving, and full Kali chroot available from the NetHunter app.

## 📋 When To Use

- Initial NetHunter installation after rooting the OnePlus 6
- After a LineageOS upgrade that requires reflashing the NetHunter image
- Troubleshooting a broken chroot or missing kernel features

---

### Overview & Setup Guide

_Reviewed against Kali's official image index on November 19, 2026. Release filenames change; check the live index before each installation._

This guide assumes you're starting from where you are now: bootloader unlocked, TWRP installed, Magisk root working. It covers what NetHunter actually is, the OnePlus-6-specific prerequisite you need to check first, installing the image, and post-install configuration (updates, apps, auto-starting services).

<a id="1-what-kali-nethunter-is"></a>
## 🚨 1. What Kali NetHunter Is

NetHunter is Kali Linux's mobile penetration testing platform. On a rooted Android device like yours it runs as an overlay: a full Kali filesystem ("chroot") living alongside Android, controlled through the **NetHunter app**. That app is the control panel for everything - starting/stopping Kali services, launching attack tools (HID, BadUSB, Bluetooth Arsenal, Wardriving, MITM, etc.), and getting a Kali terminal.

There's a second, different product called **NetHunter Pro**: a separate pure Kali Linux build, not an Android overlay. Kali lists OnePlus 6 (enchilada) as supported. Its current QCOM instructions write a Kali root filesystem image to `userdata` and flash a device-specific boot image; devices with A/B partitions may need a slot selected during flashing. A/B slot selection is an optional device detail, not the defining NetHunter Pro installation method. Follow the current official steps for the exact device and image. Since you're already rooted with TWRP, the standard Android-based NetHunter path is the one this guide covers. [Kali NetHunter Pro installation guide](https://www.kali.org/docs/nethunter-pro/).

![Comparison of the rooted Android NetHunter overlay with NetHunter Pro's pure Kali rootfs and device-specific boot image installation](../../assets/diagrams/nethunter-android-vs-pro-install-model.svg)

*Conceptual installation-model comparison based on Kali's current documentation. Partition layout, image name, slot selection, and flashing steps are device-specific; this diagram is not a flashing recipe.*

<a id="2-important-oneplus-6-specific-prerequisite-lineageos-required"></a>
## 📱 2. Important OnePlus-6-Specific Prerequisite: LineageOS Required

This is the detail most guides gloss over and the one most likely to trip you up: **the current official Kali NetHunter image entry for the OnePlus 6/6T targets named LineageOS bases, not stock OxygenOS.**

Per Kali's official pre-built image list, the OnePlus 6/6T entry is:

- Codename: `oneplus6`
- Supported base choices shown in the live index: LineageOS 19.1 or LineageOS 22.2
- Select the current OnePlus 6/6T image from Kali's [live image index](https://nethunter.kali.org/images.html). Confirm device (`oneplus6`), ROM, Android version, and rootfs match before downloading; the filename changes by release.

If your phone is currently on stock OxygenOS, do not flash an image labeled for LineageOS. Select one exact supported base from the live index and install the matching NetHunter image. This walkthrough uses LineageOS 22.2, but 22.2 is not the only base listed by Kali, and merely running some LineageOS release does not establish compatibility.

Check your current ROM under **Settings → About phone**. If it says OxygenOS and you are following this 22.2 walkthrough, stop and follow [Phase 3 of the companion rooting guide](Rooting.md#phase-3---install-lineageos-222), which uses the release-matched Lineage Recovery and official `enchilada` installation flow. Do not substitute a generic TWRP ROM-flash recipe; then return here only after confirming the installed base and selected NetHunter image match.

<a id="3-installation"></a>
## 📦 3. Installation

```mermaid
flowchart TD
    A[Confirm device model and ROM] --> B[Select matching official image]
    B --> C[Verify published SHA-256]
    C --> D[Review image-specific storage requirements]
    D --> E[Back up data and chroot]
    E --> F[Follow current Kali install method]
    F --> G[Verify boot and change default credentials]
    G --> H[Enable only required services]
```

### 3.1 Prerequisites Checklist
_[OnePlus 6 A6003 Rooting Guide:](Rooting.md)_

- Bootloader unlocked ✅ (already done)
- TWRP installed ✅ (already done)
- Magisk root ✅ (already done)
- Running LineageOS 22.2 (Android 15) for this walkthrough, with an image whose live index metadata explicitly matches that base
- Developer Mode + USB Debugging enabled (Settings → About phone → tap Build number 7×, then Developer options → enable Advanced Reboot and Android Debugging)
- **Image-specific storage requirement:** Kali's current pre-created image index marks the OnePlus 6/6T build with an `Install Disable_Dm-Verity_ForceEncrypt` note. Confirm the exact release's installation instructions before changing device encryption. Disabling force-encryption and formatting data erase user data and weaken at-rest protection; back up first and proceed only if required by that exact build. Do not treat this as a general Android or NetHunter prerequisite.
- Battery reasonably charged, screen-awake settings adjusted (Android will kill background installs if the screen locks mid-flash)

### 3.2 Download The Image

The image list is updated independently of this guide; the current filenames and checksums are maintained by Kali.
From Kali's [official image index](https://nethunter.kali.org/images.html), open the [current download directory](https://kali.download/nethunter-images/current/) and select the exact OnePlus 6 image matching the ROM/Android version confirmed above. Verify the archive against the published `SHA256SUMS` before transferring or flashing it; do not rely on a filename alone.

Transfer the zip to your phone's internal storage.

### 3.3 Install - Two Supported Methods

**Method A: Magisk module (current recommended method)**

1. Open Magisk → Modules → Install from storage → select the NetHunter zip.
2. Keep the screen awake during install (Android may kill the installer if the screen locks).
3. Reboot.

**Method B: TWRP recovery flash (older, more mature, requires reboot to recovery)**

1. Reboot into TWRP.
2. Flash the NetHunter zip like any other TWRP zip.
3. Reboot to system.

Either method is fine on your setup since you already have both TWRP and Magisk; the Magisk module route is what Kali currently calls out as "the new and recommended method." Method B also depends on TWRP working on LineageOS 22.2 (Android 15). The latest official enchilada TWRP build is Android 11-based, and that compatibility is unconfirmed (see [Rooting.md Phase 4](Rooting.md#phase-4---install-twrp-replacing-lineage-recovery)), so prefer Method A.

### 3.4 First Boot

1. Launch the **NetHunter app**. It will finish setting up the chroot on first run.
2. **Update the NetHunter app from the NetHunter Store immediately after flashing.** This is flagged as "Important" specifically for the OnePlus 6/6T image - Android's scoped storage changes broke the app's original config storage location, and updating the app is the workaround until Kali fully migrates it.
3. Verify the default account and credentials for the exact NetHunter image from Kali's current documentation. Do not try credential variants; change any default credential before enabling a remote service.

<a id="4-post-install-configuration"></a>
## 📦 4. Post-Install Configuration

### 4.1 Keeping It Updated

Before a major package update, back up the chroot with Chroot Manager or another verified method. From a NetHunter terminal (or via the app's terminal tool), review the update and package changes:

```bash
sudo apt update
sudo apt full-upgrade
```

Do this regularly - it pulls the latest tool versions and security patches into your Kali chroot, separate from Android's own update cycle.

For managing the chroot itself (not just packages), use the **NetHunter Chroot Manager** inside the app. It can download/reinstall the chroot, back it up, restore it, or remove it entirely - useful if an update ever breaks something and you need to roll back.

Back up your chroot periodically with the Chroot Manager's backup function (stop any running NetHunter sessions first).

> Note: the command `tar -cJf kali-arm64.tar.xz kali-arm64 && mv kali-arm64.tar.xz storage/downloads` that circulates in guides comes from Kali's [NetHunter Rootless](https://www.kali.org/docs/nethunter/nethunter-rootless/) tips and is meant to be run from the Termux home directory. It does not apply as-is to this rooted install, whose chroot lives under the NetHunter system path rather than Termux's home.

<a id="42-apps-and-tool-packages-to-install"></a>
### 4.2 Apps & Tool Packages To Install

**Kali metapackages** (installed via `apt install <name>` inside the chroot, or via the Chroot Manager's metapackage option):

- NetHunter rootfs metapackages - Kali's Chroot Manager docs refer to a "kali-nethunter" metapackage that contains everything needed to run NetHunter; in the current Kali archive the packages are `kali-nethunter-core`, `kali-nethunter-nano`, and `kali-nethunter-full` (rootfs variants). Don't add extra metapackages unless you actually need them, especially if storage is tight.
- `kali-linux-default` - the broader default toolset from Kali's standard desktop images, if you want the full "normal Kali" tool selection.
- `kali-linux-nethunter` - now a transitional package that simply depends on `kali-nethunter-full`.

**NetHunter Store apps** worth grabbing (install via the NetHunter App Store - `store.nethunter.com` - either through the store app or by sideloading APKs):

- **NetHunter KeX** - gives you a full Kali desktop GUI (XFCE) over VNC, useful when you want a real Linux desktop rather than just a terminal.
- **Bluetooth Arsenal** - recon, spoof, and eavesdrop on nearby Bluetooth devices.
- **Wardriving** - merges GPS + wireless radios into Kismet for geotagged RF/Wi-Fi mapping.
- **DuckHunter HID / HID Keyboard Attacks** - Rubber Ducky-style keystroke injection.
- **BadUSB MITM Attack** - USB-based man-in-the-middle.
- **NMap Scan** - quick Nmap front-end.
- **Metasploit Payload Generator (MPG)** - generate MSF payloads on the fly.
- **SearchSploit** - offline Exploit-DB search.
- **WifiPumpkin** - rogue AP with captive portal.
- **Hacker's Keyboard** - not a Kali tool, but strongly recommended for anyone using a terminal on a touchscreen (adds proper arrow/Ctrl/Esc/Tab keys).

Install only what you'll actually use - each tool set adds storage and, for wireless attack tools, depends on your Wi-Fi/BT chipset actually supporting monitor mode/injection (check Kali's Wireless Cards and NetHunter compatibility notes if a specific attack won't work - chipset support varies).

### 4.3 Auto-Starting Services On Boot

Open the NetHunter app → **Kali Services** pane. This tab lets you start/stop chrooted services (SSH, Apache/HTTP, OpenVPN, etc.) and - critically - has a toggle to **enable each service at boot time**, so e.g. SSH comes up automatically every time the phone boots instead of you having to open the app and tap Start manually.

Before enabling any service at boot:

1. **Change the default Kali password first** (`passwd` in the chroot terminal). Kali ships with a well-known default password and the docs explicitly warn against exposing remote access before changing it.
2. Only enable auto-start for services you'll actually use - every enabled service is a listening port on your phone whenever it's on.

For anything beyond the built-in service toggles - custom scripts, one-tap tool launches, etc. - use the **NetHunter Custom Commands** tab. It lets you define your own buttons/commands (e.g., a one-tap Wifite launch or a scripted mfoc card-clone command) beyond the few examples it ships with.

<a id="5-quick-reference--gotchas"></a>
## 🚫 5. Quick Reference / Gotchas

- **Verify the exact image's default account and change any default credential** before enabling SSH or another remote service.
- **Update the NetHunter app right after flashing** - required workaround for Android scoped-storage issues on this device.
- **Storage encryption:** follow the requirement for the exact OnePlus 6 image and ROM. The current image index flags the disabler for this device, but disabling force-encryption reduces at-rest protection and formatting data erases user files. Back up and verify the image-specific instructions before proceeding.
- Wireless attack tools (injection, monitor mode) depend on your Wi-Fi chip's driver support - not every attack works out of the box on every device/kernel combo.
- Keep the chroot backed up via Chroot Manager before major `apt` upgrades, in case something breaks.

<a id="6-alternative-nethunter-pro-for-reference"></a>
## 🚨 6. Alternative: NetHunter Pro (For Reference)

NetHunter Pro is a separate product that boots Kali Linux rather than running as an Android overlay. For OnePlus 6/6T, use Kali's current [QCOM Android device instructions](https://www.kali.org/docs/nethunter-pro/) and verify the exact device, release, and partition steps before flashing. Do not copy partition commands from older community guides: incorrect partition names or images can make the phone unbootable. Back up the device first; NetHunter Pro is a different install path from the rooted-Android setup above.

---

### Sources

- [Installing Kali NetHunter](https://www.kali.org/docs/nethunter/installing-nethunter/)
- [Kali NetHunter Pre-created Images](https://nethunter.kali.org/images.html)
- [NetHunter Kali Services](https://www.kali.org/docs/nethunter/nethunter-kali-services/)
- [NetHunter Chroot Manager](https://www.kali.org/docs/nethunter/nethunter-chroot-manager/)
- [NetHunter Custom Commands](https://www.kali.org/docs/nethunter/nethunter-custom-commands/)
- [Kali Linux Metapackages](https://www.kali.org/docs/general-use/metapackages/)
- [Kali NetHunter Pro](https://www.kali.org/docs/nethunter-pro/)
- [Kali NetHunter download index](https://kali.download/nethunter-images/current/)
- [NetHunter App Store](https://store.nethunter.com/packages/)
- [Kali NetHunter Pro guide for OnePlus 6/6T (community)](https://github.com/PhucHauDeveloper/Kali-nethunter-pro-for-OnePlus-6-6T)

<a id="related-files"></a>
## 📎 See Also

- [Rooting.md](Rooting.md) - Phase-by-phase guide to get the OnePlus 6 to the state this guide assumes
- [Nethunter_SOP.md](Nethunter_SOP.md) - Field SOPs for operating NetHunter tools during engagements
- [../README.md](../README.md) - Mobile section index

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
