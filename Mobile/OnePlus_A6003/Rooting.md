# 📱 OnePlus 6 (A6003 / "enchilada")

## 🎯 Purpose

Root an OnePlus 6 A6003 ("enchilada") from stock OxygenOS to a rooted LineageOS 22.2 system with TWRP and Magisk - the exact prerequisite state for Kali NetHunter.

## ⚙️ Function

Phased walkthrough: bootloader unlock, dtbo partition flash (OnePlus 6-specific requirement), LineageOS 22.2 install via Lineage Recovery sideload, TWRP install using the temporary-boot method, and Magisk root via boot image patching. Firmware prerequisites and all destructive steps are gated against current device-specific instructions. Includes exact fastboot/adb commands and safety notes for each phase.

## 🏆 Goal

Reach: unlocked bootloader + TWRP as recovery + LineageOS 22.2 (Android 15) + Magisk root. That state is the starting point for the Kali NetHunter install guide.

## 📋 When To Use

- Starting fresh from stock OxygenOS on an OnePlus 6 A6003
- After a factory reset that reverts the device to a partially-set-up state
- Preparing a new OnePlus 6 unit for NetHunter deployment

---

### Bootloader Unlock, TWRP, LineageOS 22.2 & Magisk Root

This is the prep guide that gets you to the exact state the NetHunter guide assumes: unlocked bootloader, TWRP installed, running LineageOS 22.2, rooted with Magisk. Do these phases in order - don't skip ahead.

**Read the whole guide once before starting.** Every phase here wipes data at least once. Back up anything you care about (photos, app data via a cloud backup, etc.) before you begin - the very first step erases everything.

<a id="phase-and-stop-gates"></a>
## 🔄 Phase & Stop Gates

This map summarizes the destructive sequence for the NetHunter preparation target in this guide. Follow the current device-specific upstream instructions at each gate; the map does not replace their commands.

```mermaid
flowchart TD
    A[Confirm exact stock-firmware requirement] -->|Unknown or mismatch| X[Stop and verify]
    A -->|Verified| B[Back up data and test recovery copy]
    B -->|Backup not verified| X
    B -->|Verified| C[Unlock bootloader; expect data wipe]
    C --> D[Apply only required device-specific partition steps]
    D --> E[Install LineageOS using its supported recovery]
    E --> F[Verify OS boots and setup completes]
    F --> G[Use current TWRP device procedure for this guide's NetHunter target]
    G --> H[Patch the matching boot image with current Magisk instructions]
    H --> I[Verify recovery, root state, and rollback plan]
    D -. Partition or firmware uncertain .-> X
    G -. Device/release not supported .-> X
```

<a id="phase-0---before-you-start"></a>
## ⚠️ Phase 0 - Before You Start

- Charge to at least 50%.
- On your PC, install the Android SDK Platform Tools (adb + fastboot): https://developer.android.com/studio/releases/platform-tools
- On the phone: **Settings → About phone**, tap **Build number** 7 times to unlock Developer options.
- **Settings → System → Developer options**: enable **USB debugging**, **OEM unlocking**, and **Advanced reboot**.
- Before updating OxygenOS or unlocking, verify the exact stock-firmware baseline required by the current [LineageOS enchilada installation guide](https://wiki.lineageos.org/devices/enchilada/install/). The guide specifies an Android 11-era firmware requirement. Do **not** install the latest OTA by default; stop if the installed version is unknown or does not match the guide.

<a id="phase-1---unlock-the-bootloader"></a>
## 💾 Phase 1 - Unlock The Bootloader

**This wipes all data on the phone.**

1. Connect the phone to your PC via USB.
2. Reboot to bootloader:
   ```bash
   adb reboot bootloader
   ```
   (or power off, then hold Volume Up + Power)
3. Confirm the PC sees the device:
   ```bash
   fastboot devices
   ```
4. Unlock:
   ```bash
   fastboot oem unlock
   ```
5. Use the volume keys to select **Yes** on the on-screen warning, then the power button to confirm.
6. The phone wipes itself and reboots. Go back through initial setup, then re-enable Developer options → USB debugging (it resets every time the bootloader state changes).

<a id="phase-2---flash-the-extra-partition-lineageos-needs-dtbo"></a>
## 🗄️ Phase 2 - Flash The Extra Partition LineageOS Needs (dtbo)

The OnePlus 6/6T platform needs an extra `dtbo.img` flashed before a custom recovery will work correctly on it. Skipping this is one of the most common causes of "recovery won't boot" on this device.

1. Download `dtbo.img` from the official LineageOS device downloads page for `enchilada`: https://download.lineageos.org/devices/enchilada (grab it from the same listing as the recovery/build files).
2. Boot to bootloader (Volume Up + Power while off).
3. Flash it:
   ```bash
   fastboot flash dtbo dtbo.img
   ```
4. Reboot to bootloader again:
   ```bash
   fastboot reboot bootloader
   ```

<a id="phase-3---install-lineageos-222"></a>
## 📦 Phase 3 - Install LineageOS 22.2

LineageOS's own install process uses its own recovery ("Lineage Recovery") rather than TWRP for the actual OS flash - the project explicitly warns other recoveries may not sideload the package correctly. So: use Lineage Recovery to get LineageOS installed, then swap in TWRP afterward (Phase 4) for your day-to-day custom recovery (which is also what you'll use later to flash NetHunter).

1. From https://download.lineageos.org/devices/enchilada, download:
   - The **recovery image**, named `boot.img` (this is Lineage Recovery, not your final boot image)
   - The **LineageOS 22.2 zip** for enchilada
2. Flash the recovery:
   ```bash
   fastboot flash boot boot.img
   ```
3. Boot into recovery from the bootloader menu (volume keys to navigate, power to select). Confirm you see the LineageOS logo - if you see stock recovery instead, you flashed/booted the wrong thing.
4. In Lineage Recovery: **Factory Reset → Format data / factory reset**, and confirm. This removes encryption and wipes internal storage - expected and required at this stage.
5. Back at the main recovery menu: **Apply update → Apply from ADB**.
6. On the PC:
   ```bash
   adb sideload lineage-22.2-*-enchilada-signed.zip
   ```
   (replace with your actual downloaded filename)
7. When it finishes, **don't reboot yet** if you also want Google apps or other add-ons - sideload those the same way (**Apply from ADB** again for each add-on zip). If not, skip to the next step.
8. Reboot into the OS: back arrow → **Reboot system now**. First boot can take up to ~15 minutes.
9. Complete LineageOS setup.

At this point you're running LineageOS 22.2, one of the bases currently listed for the OnePlus 6/6T NetHunter entry. Before installing NetHunter, select an archive whose live image metadata explicitly matches LineageOS 22.2; the index also lists LineageOS 19.1, so a device name alone is not enough. Your recovery is currently Lineage Recovery, not TWRP.

<a id="phase-4---install-twrp-replacing-lineage-recovery"></a>
## ♻️ Phase 4 - Install TWRP (Replacing Lineage Recovery)

TWRP's official [OnePlus 6 install guide](https://twrp.me/oneplus/oneplus6.html) documents this procedure for enchilada:

> **Compatibility check (at time of review, November 2026):** the newest official enchilada image on [dl.twrp.me](https://dl.twrp.me/enchilada/) is `twrp-3.7.0_11-0-enchilada.img` (2022-10-04), an Android 11-based build, and its listed support thread is the Android 11 thread. Neither page states support for Android 15 / LineageOS 22.2 or for decrypting its `/data`. This guide has not confirmed it. Check the maintainer's support thread first. If TWRP cannot boot or decrypt on your build, skip this phase, keep Lineage Recovery, and use NetHunter's Magisk-module install method (which does not need TWRP).

1. Download the current TWRP image for `enchilada` from https://dl.twrp.me/enchilada/ (rename to `twrp.img` and place it next to your platform-tools, and also copy it to the phone's storage).
2. Reboot to bootloader:
   ```bash
   adb reboot bootloader
   ```
3. **Temporarily** boot the TWRP image (don't flash yet):
   ```bash
   fastboot boot twrp.img
   ```
4. Once TWRP boots, go to **Advanced → Flash Current TWRP**. This installs the image you just booted permanently, overwriting Lineage Recovery.
5. Still in Advanced, run **Fix Recovery Bootloop** - TWRP's own instructions call this out as required on enchilada to avoid boot-looping after a permanent TWRP install.
6. Reboot to system, then reboot back to recovery once to confirm TWRP now loads instead of Lineage Recovery.

⚠️ Don't `fastboot flash boot twrp.img` directly - TWRP's own docs warn that flashing (rather than temporarily booting first) can leave you needing to reflash a factory boot image to recover. Always `fastboot boot` first, then use the in-recovery "Flash Current TWRP" option.

<a id="phase-5---root-with-magisk"></a>
## 🔄 Phase 5 - Root With Magisk

Magisk's currently recommended method is patching the boot image directly (their custom-recovery flashable-zip method is deprecated). You need a copy of the **boot.img actually used by your installed LineageOS 22.2** - not the Lineage Recovery image from Phase 3.

1. Get the LineageOS boot image. The straightforward way: extract it from the same LineageOS 22.2 zip you sideloaded in Phase 3, using a payload dumper (the zip contains a `payload.bin`; tools like `payload-dumper-go` extract `boot.img` from it). Copy the resulting `boot.img` to your phone.
2. Install the latest Magisk app APK on the phone (from Magisk's GitHub releases).
3. Open Magisk → **Install** → **Select and Patch a File** → choose the `boot.img` you copied over.
4. Let it patch. It'll drop a `magisk_patched_[random].img` in your Downloads folder.
5. Pull it to your PC:
   ```bash
   adb pull /sdcard/Download/magisk_patched_[random].img
   ```
6. Reboot to bootloader and flash it to the boot partition:
   ```bash
   fastboot flash boot magisk_patched_[random].img
   ```
7. Reboot to system, open the Magisk app - it'll finish setting itself up (may prompt a further reboot to fix its environment).

Never reuse a patched image from another device or another phone of the "same model" - always patch on the exact device you're installing it to.

<a id="verifying-youre-ready-for-nethunter"></a>
## ✅ Verifying You're Ready For NetHunter

- **Settings → About phone** shows LineageOS 22.2 (Android 15).
- Magisk app shows root granted, no errors.
- Rebooting into recovery shows TWRP, not Lineage Recovery.
- The bootloader screen explicitly reports **unlocked**. `fastboot flashing get_unlock_ability` reports whether unlocking is allowed; it does not report the device's current lock state.

That's the exact state the NetHunter install guide assumes - you're ready to move on to flashing the current OnePlus 6 LineageOS/Android 15 (`oneplus6-los-fifteen`) NetHunter image (at the time of review: `kali-nethunter-2026.3-oneplus6-los-fifteen-full.zip`; the release number changes, so take the filename and checksum from the [current download index](https://kali.download/nethunter-images/current/)).

---

### Sources

- [How to Unlock the Bootloader on Your OnePlus 6 (Gadget Hacks)](https://oneplus.gadgethacks.com/how-to/unlock-bootloader-your-oneplus-6-0185473/)
- [TWRP for OnePlus 6 (enchilada) - official](https://twrp.me/oneplus/oneplus6.html)
- [TWRP downloads for enchilada](https://dl.twrp.me/enchilada/)
- [LineageOS Wiki - Install on enchilada](https://wiki.lineageos.org/devices/enchilada/install/)
- [LineageOS downloads - enchilada](https://download.lineageos.org/devices/enchilada)
- [Magisk official installation guide](https://topjohnwu.github.io/Magisk/install.html)

<a id="related-files"></a>
## 📎 See Also

- [Kali_NetHunter.md](Kali_NetHunter.md) - NetHunter install guide - next step after completing this guide
- [Nethunter_SOP.md](Nethunter_SOP.md) - Field SOPs for operating NetHunter during engagements
- [../README.md](../README.md) - Mobile section index

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
