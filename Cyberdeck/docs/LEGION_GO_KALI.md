# 🎮 Legion Go & Kali Linux Setup Guide

_Last reviewed: 2027-01-01_

**⚡ Jump to:** [Troubleshooting](#-troubleshooting)

> [!CAUTION]
> **Authorized use only.** The tools below are for authorized security
> testing, education, and defensive research. Testing outside your authorization
> may violate applicable law, contracts, or policy; legal requirements depend on
> jurisdiction and circumstances. Obtain written authorization and stay within
> scope. See [LEGAL.md](../../LEGAL.md).

**Prerequisites:** [Cyberdeck Home](../README.md), a USB keyboard, a USB-C hub, and a backup of anything on the drive.

**Evidence status:** Checked on one original Legion Go (model 83E1, Ryzen Z1 Extreme) with Kali Rolling 2026.4, KDE Plasma 6.7.4 on Wayland and kernel 7.3.7. The install and encryption steps follow Kali's documentation and were not repeated for this guide. Other Legion Go models were not tested.

## 🎯 Purpose

Turn a Lenovo Legion Go into a handheld Kali computer with working Bluetooth, controllers, touchpad, stick lights and on-screen keyboard, safe remote access and a touch menu.

## 📋 When To Use

- Setting up a Legion Go as a portable Kali device for a lab or authorized field work.
- Fixing Bluetooth, remote access or input problems after installing Kali on one.
- For a smaller terminal, see the [CardputerZero guide](CARDPUTERZERO.md). For a complete kit, start with [Build & Operations](BUILD_AND_OPERATIONS.md).

## 📑 Table Of Contents

- [What Works](#-what-works)
- [Install Kali](#️-install-kali)
- [Turn On The Services You Need](#-turn-on-the-services-you-need)
- [Set Up Safe Remote Access](#-set-up-safe-remote-access)
- [Controllers & Touchpad](#️-controllers--touchpad)
- [Screen Rotation & Login Screen](#-screen-rotation--login-screen)
- [On-Screen Keyboard](#️-on-screen-keyboard)
- [Add A Touch Menu](#-add-a-touch-menu)
- [Keep It Awake On Power](#-keep-it-awake-on-power)
- [Before Field Use](#-before-field-use)
- [Troubleshooting](#-troubleshooting)
- [Undo The Changes](#️-undo-the-changes)
- [Verification Record](#-verification-record)
- [References](#-references)
- [See Also](#-see-also)

<a id="what-works"></a>
## 🧩 What Works

| Part | Result On The Tested Device |
|---|---|
| Screen and touch | Worked; Plasma showed the portrait panel in landscape |
| Automatic rotation and login screen | Needed the [fix below](#-screen-rotation--login-screen) |
| Wi-Fi and Bluetooth (MediaTek MT7922) | Worked with Kali's firmware packages; the Bluetooth service had to be enabled |
| Controllers | Detected as an Xbox-style gamepad |
| Right controller touchpad | Detected, but switched off inside the controller; see [Controllers & Touchpad](#️-controllers--touchpad) |
| Stick lights | Worked with the example script |
| Power modes | Low power, balanced and performance available |
| Sleep | `s2idle` only |
| Battery charge limit | Not offered by the tested kernel |
| Built-in Wi-Fi monitor mode | Listed by the driver; capture and injection were not tested |

Lenovo lists 16 GB of soldered memory, one M.2 2242 PCIe 4.0 SSD, a microSD reader, two USB4 ports and a 49.2 Wh battery for the [Legion Go 8APU1](https://psref.lenovo.com/Product/Legion/Legion_Go_8APU1).

<a id="install-kali"></a>
## 🛠️ Install Kali

> [!CAUTION]
> Installing Kali to the internal drive can erase Windows and all files. Create Lenovo or Windows recovery media first.

1. Download Kali and check its signature with [Kali's instructions](https://www.kali.org/docs/introduction/download-images-securely/).
2. Connect the hub, keyboard and installer USB drive.
3. Follow [Kali's hard disk installation guide](https://www.kali.org/docs/installation/hard-disk-install/). Choose **guided, encrypted LVM** when asked about partitions, and **KDE Plasma** for the desktop.
4. Update, then restart:

   ```bash
   sudo apt update && sudo apt full-upgrade
   ```

**Encrypt the drive during installation.** A handheld is easy to lose, and it may hold scan results, saved logins and remote access keys. Encryption is much harder to add later. You will need a keyboard to type the passphrase each time it starts.

<a id="services"></a>
## 🔌 Turn On The Services You Need

Kali [leaves network services off by default](https://www.kali.org/docs/policy/kali-linux-network-service-policy/), even after you install them. On the tested device Bluetooth, SSH and Tailscale were all off after a restart until they were enabled.

```bash
sudo systemctl enable --now bluetooth
systemctl is-enabled bluetooth && systemctl is-active bluetooth
```

Expect `enabled` and `active`. Enable only what you use.

<a id="remote-access"></a>
## 🔐 Set Up Safe Remote Access

A private network such as [Tailscale](https://tailscale.com/kb/1031/install-linux) lets you reach the device without opening a port on your router. The [example setup script](../examples/legion-go-kali/setup.sh) adds an SSH rule that allows passwords only from Tailscale addresses and accepts keys from anywhere:

```text
PasswordAuthentication no
PermitRootLogin no
Match Address 100.64.0.0/10,fd7a:115c:a1e0::/48,127.0.0.1,::1
    PasswordAuthentication yes
```

> [!WARNING]
> `100.64.0.0/10` is shared carrier-grade NAT space, not only Tailscale. Some mobile and internet providers use it too. Turn passwords off completely once your keys work.

Keep your current session open, test a second login, and only then close the first.

<a id="controllers-and-touchpad"></a>
## 🕹️ Controllers & Touchpad

Linux detects the touchpad through the standard `hid-multitouch` driver. Change its speed or scrolling in **System Settings > Touchpad**. The controller also has its own on/off setting for the touchpad, which Linux can change only through the [`hid-lenovo-go` driver](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-driver-hid-lenovo-go). The tested Kali kernel was built without that driver, and the touchpad was off.

[legion_controls.py](../examples/legion-go-kali/legion_controls.py) sends the same touchpad and light commands without a kernel change. Allow access once, then run it:

```bash
cd Cyberdeck/examples/legion-go-kali
sudo bash controls-setup.sh
./legion_controls.py touchpad on
./legion_controls.py color 2777FF
./legion_controls.py
```

The last command opens a window with every option. `legion_controls.py restore` puts back your last choices, which is useful as a login item. The script sends only light and touchpad commands, never firmware, calibration or reset commands.

Plasma 6.7 includes a plugin that lets the controllers act as a mouse and keyboard. It was available but off:

```bash
kwriteconfig6 --file kwinrc --group Plugins --key gamecontrollerEnabled true
```

Log out and back in. The [plugin's source](https://invent.kde.org/plasma/kwin/-/blob/v6.7.4/src/plugins/gamecontroller/emulatedinputdevice.cpp) gives these controls:

| Control | Action |
|---|---|
| Either stick | Move the pointer |
| Right trigger | Left click |
| Left trigger | Right click |
| D-pad | Arrow keys |
| A, B, Y | Enter, Escape, Space |
| Left and right bumper | Ctrl, Alt |
| X | Meant to toggle the on-screen keyboard, but the source notes it doesn't show yet |
| Start | Application menu (Meta) |

The plugin stops sending input while another program has the controller open, so games keep normal control.

<a id="rotation-and-login-screen"></a>
## 🔄 Screen Rotation & Login Screen

Two things were wrong on the tested device:

- **Rotation was a quarter turn off.** The stock sensor map in systemd's `60-sensor.hwdb` turned the picture to portrait when the device was held in landscape.
- **The login screen was sideways.** It ran on X11, which did not rotate the portrait panel.

[setup-screen.sh](../examples/legion-go-kali/setup-screen.sh) corrects both. It reads the sensor while you hold the device in landscape, and runs the login screen on KWin so it rotates and can show an on-screen keyboard.

```bash
sudo bash setup-screen.sh
```

Restart, then turn on rotation for your desktop:

```bash
kscreen-doctor output.eDP-1.autoRotatePolicy.always
```

To lock it in landscape again:

```bash
kscreen-doctor output.eDP-1.autoRotatePolicy.never
kscreen-doctor output.eDP-1.rotation.left
```

> [!WARNING]
> A broken login screen can lock you out of the desktop. Set up SSH first. The script adds a check that returns to the old login screen if the new one does not start, and `sudo bash setup-screen.sh undo` reverses everything. If you ran a copy from before January 2, 2027, download it and run it again: its fallback did not work.

<a id="on-screen-keyboard"></a>
## ⌨️ On-Screen Keyboard

Install `plasma-keyboard`. To have it appear whenever you tap a text box, choose it in **System Settings > Keyboard > Virtual Keyboard**.

To show it **only when you ask**, use [toggle-keyboard.sh](../examples/legion-go-kali/toggle-keyboard.sh) instead. It turns the keyboard completely on or off, so it cannot pop up by itself. Add it to the taskbar or the touch menu.

Keep a USB keyboard for the startup menu and encryption passphrase, because Plasma's keyboard is not running yet.

<a id="touch-menu"></a>
## 📱 Add A Touch Menu

The [example folder](../examples/legion-go-kali/) has these short scripts:

| File | What It Does |
|---|---|
| [setup.sh](../examples/legion-go-kali/setup.sh) | Asks before each step: services, SSH rule, hardening and packages |
| [device-check.sh](../examples/legion-go-kali/device-check.sh) | Read-only check of services, updates, open ports and encryption |
| [toggle-keyboard.sh](../examples/legion-go-kali/toggle-keyboard.sh) | Turns the on-screen keyboard on or off |
| [legion_controls.py](../examples/legion-go-kali/legion_controls.py) | Sets the stick lights and the touchpad switch; [controls-setup.sh](../examples/legion-go-kali/controls-setup.sh) allows access |
| [setup-screen.sh](../examples/legion-go-kali/setup-screen.sh) | Corrects rotation and the login screen, with an undo option |
| [touch_menu.py](../examples/legion-go-kali/touch_menu.py) | Large buttons, defined in [menu.json](../examples/legion-go-kali/menu.json) |

```bash
cd Cyberdeck/examples/legion-go-kali
less setup.sh
sudo bash setup.sh
./device-check.sh
./touch_menu.py
```

Read `setup.sh` before running it. Menu buttons run whatever `menu.json` says, so keep that file writable only by you.

<a id="power"></a>
## 🔋 Keep It Awake On Power

To stop automatic sleep while plugged in, open **System Settings > Power Management**, choose **On AC Power**, and set the action when inactive to **Do nothing**. Leave sleep on for battery use.

<a id="before-field-use"></a>
## 🎒 Before Field Use

- [ ] The drive is encrypted and the passphrase is stored safely elsewhere.
- [ ] `device-check.sh` shows nothing you can't explain.
- [ ] After a restart, the services you need are running without logging in.
- [ ] You have written authorization, exact targets, exclusions, dates and a stop contact. See the [Assessment Workflow](ASSESSMENT_WORKFLOW.md).
- [ ] You ran the whole workflow on your own network first.
- [ ] Evidence has somewhere safe to go. See [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md).

Keep scans inside scope by giving Nmap files instead of typing targets. Put approved targets in `scope.txt` and exclusions in `exclude.txt`, as described in the [Nmap manual](https://nmap.org/book/man-target-specification.html):

```bash
nmap -sL -n -iL scope.txt --excludefile exclude.txt
```

`-sL` lists the targets without scanning them. Check the list before running a real scan.

<a id="troubleshooting"></a>
## 🩹 Troubleshooting

| Symptom | Fix |
|---|---|
| Bluetooth finds nothing, but the adapter exists | `sudo systemctl enable --now bluetooth` |
| Remote access stops after a restart | Enable `ssh` and `tailscaled` |
| Keyboard button does nothing | Confirm `plasma-keyboard` is installed and the session is Wayland: `echo $XDG_SESSION_TYPE` |
| Sticks don't move the pointer | Close programs using the controller, then log out and back in |
| Picture turns the wrong way | Run `setup-screen.sh`; the sensor map is a quarter turn off |
| Touchpad is listed but does nothing | Run `./legion_controls.py status`. If it says off, run `./legion_controls.py touchpad on`. Otherwise Lenovo's [user guide](https://download.lenovo.com/pccbbs/pubs/legion_go_8apu1/user_guide/en/index.html) lists a right controller reset: hold **Legion R + RB + RS** for 3 seconds |
| Wi-Fi drops in monitor mode | Expected: one radio can't do both. Use a separate USB adapter |
| New kernel doesn't start | Choose **Advanced options** in the startup menu and pick the older kernel |

<a id="undo-the-changes"></a>
## ↩️ Undo The Changes

```bash
sudo bash setup-screen.sh undo
sudo rm -f /etc/ssh/sshd_config.d/10-tailscale-passwords.conf /etc/sysctl.d/90-legion-go.conf /etc/udev/rules.d/70-legion-go-controls.rules
sudo systemctl reload ssh
sudo systemctl disable --now ssh tailscaled bluetooth
kwriteconfig6 --file kwinrc --group Plugins --key gamecontrollerEnabled --delete
```

Removing the SSH rule restores password logins from every network, so disable SSH if you don't need it. Restart to restore the kernel settings. If you are connected over SSH or Tailscale, the third command disconnects you.

<a id="verification-record"></a>
## ✅ Verification Record

| Checked On 2027-01-01 | Result |
|---|---|
| Services after a restart | Bluetooth, SSH and Tailscale were active before anyone logged in |
| SSH rule | OpenSSH 10.6 configuration test: passwords allowed from Tailscale ranges, refused from a private LAN address |
| `toggle-keyboard.sh` | Showed and hid the keyboard |
| `device-check.sh` | Ran and reported every item without changing anything |
| `touch_menu.py` | Started without a display; individual buttons were not all pressed |
| `setup.sh` | Syntax and refusal without root only. The same services, SSH rule and kernel settings were applied with an earlier script |
| Controllers | Worked as a mouse after the plugin was loaded. The button table comes from source code, not a button-by-button test |
| `legion_controls.py` | Every light setting and the touchpad switch were changed on real controllers and read back. Pointer movement after switching the touchpad on was not yet confirmed |
| `setup-screen.sh` | Rotation and the login screen worked after a real restart. The fallback was tested with simulated failures only |
| Not tested | Encrypted install, monitor-mode capture, battery life, other models |

## 📚 References

- [Lenovo PSREF: Legion Go 8APU1](https://psref.lenovo.com/Product/Legion/Legion_Go_8APU1)
- [Kali network service policy](https://www.kali.org/docs/policy/kali-linux-network-service-policy/), [hard disk installation](https://www.kali.org/docs/installation/hard-disk-install/) and [updating Kali](https://www.kali.org/docs/general-use/updating-kali/)
- [OpenSSH `sshd_config`](https://man.openbsd.org/sshd_config)
- [Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html) and [kernel sysctl](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
- [Plasma Keyboard](https://invent.kde.org/plasma/plasma-keyboard) and [KWin controller plugin](https://invent.kde.org/plasma/kwin/-/blob/v6.7.4/src/plugins/gamecontroller/emulatedinputdevice.cpp)

## 📎 See Also

- [Assessment Workflow](ASSESSMENT_WORKFLOW.md) and [Evidence & Privacy](EVIDENCE_AND_PRIVACY.md)
- [Hardware & Feature Status](HARDWARE_AND_STATUS.md)
- [CardputerZero Field Guide](CARDPUTERZERO.md)
- [Linux Cheat Sheet](../../Documentation/LinuxCheatSheet.md)

---

<!-- guide-footer -->
[Section Index](../README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
