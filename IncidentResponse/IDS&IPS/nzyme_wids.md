# 📡 DIY WiFi Intrusion Detection With Nzyme

<div align="center">

**Proxmox VM node + Raspberry Pi tap sensors, built and debugged for real**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md)*

![Blue Team](https://img.shields.io/badge/Operations-Blue_Team-blue?style=for-the-badge)
![WIDS](https://img.shields.io/badge/Framework-WIDS-darkred?style=for-the-badge)
![nzyme](https://img.shields.io/badge/Platform-nzyme-orange?style=for-the-badge)

</div>

**Section index:** [IDS & IPS Deployment Guides](readme.md)

**Alternative wireless SIEM integration:** [Kismet + Wazuh Wireless IDS Lab](./kismet-wazuh-wireless-lab.md) provides fixed-channel passive deauthentication detection, customized Wazuh rules, offline PCAP burst analysis and dashboard steps. It complements this nzyme deployment.

**Complementary deception:** [ESP32-S3 ShadowSentry/HoneyMire](../HoneyPot/esp32-s3-honeypots.md) provides low-power service honeypots, whereas nzyme taps monitor RF/network behavior. Compare detections in [Wazuh honeypot reporting](../HoneyPot/wazuh-honeypot-integration.md); treat claimed single-frame detection cautiously and corroborate AP/controller logs.

## 🎯 Purpose

Guide for deploying [nzyme](https://nzyme.org), an open-source WiFi/network defense platform, as a self-hosted Wireless Intrusion Detection System (WIDS) — node on a VM, sensors on Raspberry Pi taps with USB adapters.

## ⚙️ Function

Covers node install on Ubuntu Server + PostgreSQL, tap deployment on Pi 3B hardware with Alfa USB adapters, the 2.4/5 GHz band-split sensor strategy, out-of-tree driver fixes for chipsets that crash under channel hopping, and alert-tuning heuristics for telling real rogue-AP activity from RF noise.

## 🏆 Goal

Get a homelab operator from bare hardware to a working, alert-tuned WIDS without re-discovering the driver and Postgres gotchas that eat the most time.

## 📋 When To Use

- Standing up wireless network visibility from scratch on Pi + Proxmox hardware
- A tap's Access Points page stays empty despite the adapter showing `type monitor`
- Triaging a WiFi alert and deciding whether it's a real rogue AP or environmental noise

## 📑 Table Of Contents

- [Architecture](#-architecture)
- [Hardware & Adapter Reference](#️-hardware--adapter-reference)
- [Current nzyme Versions, Radio Coverage & Defensive Setup](#️-current-nzyme-versions-radio-coverage--defensive-setup)
- [Deployment Workflow](#-deployment-workflow)
- [Node Install (Ubuntu Server 24.04)](#-node-install-ubuntu-server-2404)
- [Tap Driver & Config](#-tap-driver--config)
- [Common Failure Modes](#-common-failure-modes)
- [Alert Triage](#-alert-triage)
- [Forwarding nzyme Alerts To Wazuh](#-forwarding-nzyme-alerts-to-wazuh)
- [Security Note On Third-Party Fixes](#️-security-note-on-third-party-fixes)
- [Resources](#-resources)
- [See Also](#-see-also)

## 🎯 Architecture

nzyme splits into two components:

| Component | Role | Where it runs |
|---|---|---|
| **nzyme-node** | Web UI, alerting/analysis engine, talks to PostgreSQL | Proxmox VM (Ubuntu Server 24.04) |
| **nzyme-tap** | Lightweight Rust capture agent, ships summarized data upstream | Raspberry Pi + USB WiFi adapter |

**Band-splitting reduces time-sharing between bands, not channel gaps.** A radio tuned or hopping within one band does not continuously observe other channels. A second tap assigned to the other band increases the time available to that band, but cannot guarantee complete capture. Avoid duplicate tap coverage at the same collection point: nzyme documents that this can duplicate data. The example below is a coverage trade-off, not redundancy or a measured performance guarantee:

| Tap | Band | Channels |
|---|---|---|
| `pi3b-wifi-1` | 2.4 GHz only | 1, 6, 11 example; verify local regulatory domain |
| `pi3b-wifi-2` | 5 GHz only | 36–165 in the example config (mixed DFS status; verify local availability) |

A channel plan must match the adapter's supported channels and the tap's local regulatory domain. The 5 GHz example list contains channels with mixed DFS status; this is not a non-DFS-only plan. Confirm local rules and the actual radio/driver behavior before enabling a channel list.

A spare board (e.g. a Pi 5) could be used as an Ethernet tap off a mirror/SPAN port or as another node, depending on traffic and placement. nzyme taps normally do not persist captured traffic to disk, so additional storage alone does not increase wireless coverage.

![nzyme architecture: separate 2.4 GHz and 5 GHz tap radios observe their assigned bands, send summarized data over HTTPS to the nzyme node, which stores state in PostgreSQL and serves the analyst web interface. Each radio still hops within its channel plan, so coverage is not continuous on every channel.](../../assets/diagrams/nzyme-band-split-tap-architecture.svg)

*Conceptual topology based on nzyme's documented architecture and this guide's example band split; actual capture depends on adapter, driver, channel plan, and placement.*

## 🗂️ Hardware & Adapter Reference

### Minimum Specs

| Role | Hardware | OS |
|---|---|---|
| Node | 4 GB RAM / 4 cores / 25 GB disk (VM) | Ubuntu Server 24.04 + PostgreSQL 16 |
| Tap | Raspberry Pi 3B or better | Raspberry Pi OS Lite 64-bit (headless) |

### Adapter Compatibility

| Status | Adapters |
|---|---|
| ✅ Known good | Alfa AWUS036NH, AWUS051NH v2, AWUS036NEH, AWUS036ACM, AWUS036AXML · Panda PAU05/06/07/09/0D · Intel AX210/AX211/AX411 (usually onboard; per nzyme's requirements page, WiFi 6 is currently unsupported because of how the driver determines its region; 2.4/5 GHz work) |
| 🟡 Community-confirmed | Alfa AWUS036ACS · CSL USB 2.0 300 Mbit |
| ❌ Known bad | Nineplus AX1800 (rtl8832au) · EDUP AX5400M (rtw8852cu) — neither enters monitor mode |

The adapter list matches the [nzyme requirements page](https://docs.nzyme.org/getting-started/requirements/) (officially tested, community-reported and known-problem adapters, checked 2026-11-28); re-check it for your release, since support depends on the exact chipset, kernel, driver, regulatory domain and nzyme-tap version. The MediaTek **AWUS036ACM** (`mt76` driver) is a reported plug-and-play option in this setup. Realtek 8812AU/8821AU adapters may need a driver change; see [Tap Driver & Config](#-tap-driver--config).

<a id="current-nzyme-versions-radio-coverage--defensive-setup"></a>
## 🛡️ Current nzyme Versions, Radio Coverage & Defensive Setup

**Source check (2026-11-24):** The linked [nzyme 2.0.0-alpha.20 release notice](https://www.nzyme.org/news/2026/10/12/release-v200-alpha-20) dates that prerelease to October 12, 2026; it does not guarantee that alpha.20 remains the newest build. Check the [official downloads](https://go.nzyme.org/downloads) and the exact release notes before installing. Node/tap configuration, secret-file permission checks, metrics and `nzyme-util` may differ between releases. Treat the hardware/Ubuntu example below as a **version-specific reference**, not a one-command deployment guarantee. Before installation consult [official requirements](https://docs.nzyme.org/getting-started/requirements/) and [upgrade notes](https://docs.nzyme.org/getting-started/upgrading/upgrading/).

| Component | Purpose | Qualifications |
|---|---|---|
| `nzyme-node` | Centralized web interface, observations and alert management | Supported Linux, correctly sized database/storage, restricted management network |
| `nzyme-tap` | Radio/other enabled sensor interfaces and collection | Supported Linux adapter/firmware, channel/band coverage, stable power |
| Wi-Fi radio | Receive 802.11 frames, management and RF observations | Actual monitor mode, chipset/driver, bands and antenna |
| Optional Ethernet feed | Collect permitted wired traffic | Correct TAP/SPAN observation point; not automatically wireless frames |
| Wazuh agent/collector | Ingest normalized events for multi-source timelines | Version-specific JSON schema and rule tests |
| Admin/analyst | Establish monitored SSID/BSSID baseline and triage | Strong access control and retention policy |

### Coverage & Sensor Qualification

1. Inventory owned WLANs with known SSIDs/BSSIDs, channels, security suites, PMF state and legitimate AP/controller list.
2. Pick the [Wi-Fi adapter](../../Documentation/wifi-adapter-selection-guide.md) based on chipset, kernel, firmware and **verified monitor mode**—not the USB brand alone.
3. Determine whether each radio will remain on a **fixed channel** for reliable event capture or hop across legal channels for broader but incomplete coverage. More radios improve independent band/channel coverage.
4. Measure actual frame count, sensor packet drops and tap→node report delivery. nzyme's [util/debug tooling](https://docs.nzyme.org/configuration/misc/nzyme-util/) is version-dependent; check the installed `--help`.
5. Enable only the wireless monitoring subscriptions needed for the lab. **Do not enable active engagement/interference features** as part of passive WIDS.
6. Record known scanner false positives: AP reboot, roaming, DFS, channel width changes, dynamic RF and PMF transition policy.
7. Verify **one synthetic alert** reaches the node, then separately test a supported webhook/syslog integration into Wazuh.

### Wireless Event Sources & Response

| Detection Area | What nzyme Can Report | Required Corroboration |
|---|---|---|
| Disconnection activity | Deauth/disassociation counts or threshold events | Fixed-channel Wireshark frame capture, AP/client logs and PMF state |
| Rogue/fake AP candidate | Unexpected BSSID, SSID security/fingerprint/RF track changes | Controller inventory and actual deployment changes |
| New SSID / AP | Radio observations | Guest/lab hotspot/neighbor network may be harmless |
| AP security drift | RSN/cipher/PMF advertisement change | AP firmware/config, legitimate transition |
| WIDS source outage | Tap stopped, channel coverage lost | Service/USB power/driver and receiver logs |
| Suspicious probe pattern | Client-originated management frames | Privacy randomization and normal discovery traffic |

**Disconnection events do not identify a physical transmitter.** See [nzyme disconnection activity](https://docs.nzyme.org/wifi/disconnection-activity/), [network monitoring](https://docs.nzyme.org/wifi/monitoring/network-monitoring/) and [channel hopping](https://docs.nzyme.org/wifi/concepts/channel_hopping/). "Blocking deauth" is not a universal feature: PMF mitigates selected forged robust frames *after association*, but no RF sensor can magically stop jamming.

### Wireshark & Wazuh Integration Acceptance

| Step | Test | Pass Condition |
|---|---|---|
| Radio | Owned AP beacon on a known channel | Frames observed with receiver ID, channel and time |
| Controller | Authorized AP reboot/roam | Alert classified appropriately, without false threat attribution |
| Event transport | Synthetic nzyme event through configured webhook/syslog | Normalized JSON arrives with actual event type and timestamp |
| Wazuh | Agent and manager parser/rule evaluation | Correct rule, severity, alert time and source |
| Dashboard | Incident timeline with Kismet/NetAlertX/endpoint data | Events join by time/site, without falsely equating MAC addresses |
| Recovery | Stop/restart sensor, restore permissions | No hardcoded default secrets, missing frames noted |

Use the [existing nzyme→Wazuh integration](./nzyme-wazuh-integration.md), [Kismet/Wazuh lab](./kismet-wazuh-wireless-lab.md), [Wireshark Defensive Investigations](../../Documentation/wireshark-defensive-investigations.md) and [Device Identification Tools](../../Documentation/network-device-discovery-comparison.md). nzyme is WIDS, not a replacement for NetAlertX's inventory history or Snort's wired signature matching.

## 🚀 Deployment Workflow

```text
1. Node Standup:
   └─> Ubuntu Server 24.04 VM, PostgreSQL 16, create nzyme DB/role.
   └─> Install nzyme-node .deb, configure listen/external URIs, migrate DB.

2. Tap Identification:
   └─> lsusb / iw dev to identify actual chipset + driver (not just adapter name).
   └─> Test monitor mode directly before writing any tap config.

3. Driver Correction (if needed):
   └─> Confirm which in-kernel driver claimed the device (rtw88_8821au vs rtw88_8812au).
   └─> Kernel 6.14+: prefer the in-kernel rtw88 driver (see the maintenance note below).
   └─> Older kernels: the lwfinger/rtw88 backport or the matching morrownr
       out-of-tree DKMS driver; reboot, re-verify.

4. Tap Configuration:
   └─> Create the tap in the node UI, copy the leader secret.
   └─> Install nzyme-tap .deb, set leader_secret/leader_uri + one active
       wifi_interfaces block per band split above.

5. Validation & Tuning:
   └─> Watch journalctl for a clean bootstrap (no kernel traces).
   └─> Confirm Access Points populates in the node UI.
   └─> Tune alerts against real traffic — see Alert Triage below.
```

## 🔧 Node Install (Ubuntu Server 24.04)

### PostgreSQL

```bash
sudo apt update && sudo apt install -y postgresql-16
```

### Database, User, Grant

```bash
sudo -u postgres psql
```

```sql
CREATE DATABASE nzyme;
CREATE USER nzyme WITH ENCRYPTED PASSWORD 'YOUR_STRONG_PW';
GRANT ALL PRIVILEGES ON DATABASE nzyme TO nzyme;
\c nzyme
GRANT CREATE ON SCHEMA public TO nzyme;
\q
```

> **The gotcha:** `GRANT CREATE ON SCHEMA public TO nzyme` is what everyone skips. On PostgreSQL 15+, `public` no longer grants `CREATE` to non-owners by default, so migration fails without it. Run `\c nzyme` **first** — running the grant while still connected to `postgres` throws a misleading `invalid integer value "ON" for connection option "port"` error from psql misparsing the paste.

Check for an existing install before assuming a clean slate:
```bash
sudo -u postgres psql -tc "\l" | grep -i nzyme
sudo -u postgres psql -tc "\du" | grep -i nzyme
```

### Install & Configure

Use the [nzyme installation instructions for your OS and architecture](https://docs.nzyme.org/getting-started/installation/ubuntu-server-2404/) to select the publisher's Debian package. After reviewing and verifying the package, replace the example filename with the downloaded file.

```bash
node_package='./nzyme-node-reviewed.deb'
sudo dpkg -i "$node_package" && sudoedit /etc/nzyme/nzyme.conf
```

| Key | Value |
|---|---|
| `general.database_path` | `postgresql://localhost:5432/nzyme?user=nzyme&password=YOUR_STRONG_PW` |
| `interfaces.rest_listen_uri` | `https://0.0.0.0:22900/` (binds on every interface; restrict with host/network firewall before starting) |
| `interfaces.http_external_uri` | `https://10.0.1.x:22900/` (VM's LAN IP) |

If the database password contains reserved URL characters, percent-encode them in the connection URI; do not paste a literal password that changes how the URI is parsed.

nzyme is **HTTPS-only** — it will not answer on plain HTTP. `/etc/default/nzyme` sets JVM heap to `-Xms1g -Xmx1g` by default; raise only if you see heap OOM under load.

> **Access control before first start:** `0.0.0.0` exposes the REST/admin listener on every interface. Before starting nzyme or creating the first admin user, configure the host/network firewall to allow TCP/22900 only from a dedicated management subnet or VPN. Do not expose this port directly to the public Internet. Verify the rule from an untrusted network before proceeding; the self-signed certificate warning does not provide access control.

### Migrate, Enable, Start

```bash
sudo nzyme --migrate-database   # run before first start and after every future upgrade
sudo systemctl enable --now nzyme
sudo journalctl -u nzyme -f     # wait for "Started web interface and REST API at [...]"
```

Visit `https://10.0.1.x:22900/` from the approved management network (the self-signed certificate warning is expected) and create your first admin user.

## 🔩 Tap Driver & Config

### 1. Identify The Actual Chipset/Driver

Don't trust the adapter's marketing name — the same USB product ID can bind to different kernel drivers.

```bash
lsusb
iw dev
readlink -f /sys/class/net/wlan1/device/driver
```

### 2. Test Monitor Mode Directly

```bash
sudo iw list | grep -A 12 "Supported interface modes"
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
iw dev wlan1 info
```

| Result | Meaning |
|---|---|
| `type monitor` shows cleanly | Stock driver handles it — skip to tap config |
| `set type monitor` errors (`Operation not supported (-95)`) | Out-of-tree driver required — see below |

### 3. Fix A Driver That Crashes Under Hopping

An adapter can report `type monitor` fine and even capture briefly, while the tap's Access Points page stays empty. Check for kernel oopses:

```bash
dmesg | grep -iE "rtw88|call trace"
```

Repeated oopses clustered right after tap startup = driver instability under channel hopping, not a config error. Adapters sold as "8812AU/8821AU" can contain different chipsets. On kernels that include the in-tree rtw88 USB drivers (added in Linux 6.13; morrownr describes them as good quality as of 6.14), USB ID `0bda:0811` binds `rtw88_8821au` (8811AU/8821AU single-stream) and `0bda:8812` binds `rtw88_8812au` (8812AU); `rtl8xxxu` does not claim these IDs. Older kernels may have no in-tree driver for them. Confirm the USB ID with `lsusb` and the bound driver with `readlink`/`dmesg` before picking a fix:

| Bound driver | Actual chipset | morrownr repo |
|---|---|---|
| `rtw88_8812au` (`0bda:8812`) | 8812AU | [`8812au-20210820`](https://github.com/morrownr/8812au-20210820) |
| `rtw88_8821au` (`0bda:0811`) | 8811AU/8821AU | [`8821au-20210708`](https://github.com/morrownr/8821au-20210708) |

> **Maintenance status (checked 2026-11-28):** both morrownr repos are not archived, but each README now opens with a notice from the maintainer that the in-kernel rtw88 driver for these chipsets is of good quality as of kernel 6.14, so there should be no need to install the out-of-tree driver on 6.14 or later (the 8821au notice adds that the repo will get no further API updates beyond 6.14 unless a user provides them). For kernels older than 6.14, the 8821au notice points to the [lwfinger/rtw88](https://github.com/lwfinger/rtw88) backport (the 8812au notice links the same repo as the place to report in-kernel driver bugs). If you switch to the in-kernel driver, run the repo's `remove-driver.sh` first. Check `uname -r` on the tap before choosing the DKMS path below.

Out-of-tree WiFi drivers execute in the kernel. Prefer a supported adapter using an in-kernel driver when practical. If a driver change is needed, review the project's provenance, maintenance, license, install script and DKMS source; select and record the exact tag or commit before running privileged code. Keep a rollback path and expect to repeat compatibility checks after kernel upgrades.

```bash
sudo apt update
sudo apt install -y linux-headers-rpi-v8 dkms git build-essential bc
# fallback order if linux-headers-rpi-v8 isn't found:
#   raspberrypi-kernel-headers, then linux-headers-$(uname -r)

git clone https://github.com/morrownr/8821au-20210708.git   # match your chipset
cd 8821au-20210708
git rev-parse HEAD
# Review the source and installer first. Check out the exact reviewed tag/commit,
# if needed, then record the resulting commit with git rev-parse HEAD.
```

Only after reviewing the exact source revision and install steps above, run the installer:

```bash
sudo ./install-driver.sh
```

The script blacklists the conflicting in-kernel driver, builds via DKMS, and prompts for reboot — accept defaults, disable power management. After reboot:

```bash
lsmod | grep -E "8821|8812|rtw88|rtl8xxxu"
```

> ⚠️ **Kernel-drift trap:** DKMS builds against the kernel running *at install time*. If `apt upgrade` staged a newer kernel than the one currently booted, the Pi reboots into a kernel the module wasn't built for. DKMS should auto-rebuild — verify with `sudo dkms status`, and if needed: `sudo dkms autoinstall && sudo modprobe 8821au`. **This recurs on every future kernel update** — check this first if a tap goes dark after a routine `apt upgrade`.

<a id="4-create-the-tap-and-configure"></a>
### 4. Create The Tap & Configure

In the node UI: **Settings → Authentication → Organizations → Default Organization → Tenants → Default Tenant → Taps → Create.** Copy the generated leader secret.

```bash
sudo dpkg -i nzyme-tap_<version>.deb
sudo nano /etc/nzyme/nzyme-tap.conf
```

### Tap-to-Node TLS Trust

The default nzyme-node certificate is self-signed. nzyme documents two choices: accept that certificate risk with `accept_insecure_certs = true`, or install a certificate the tap can trust. For production, use a properly trusted certificate and leave verification enabled (`false`). Accepting an untrusted certificate still encrypts traffic, but it does not reliably authenticate the node and can allow an on-path attacker to impersonate it. Keep the node listener restricted to the management network either way.

```mermaid
flowchart TD
    A[Tap connects to nzyme-node over HTTPS] --> B{Can the tap validate the node certificate?}
    B -->|Yes: trusted certificate| C[Set accept_insecure_certs = false]
    C --> D[Encrypted link with certificate validation]
    B -->|No: default self-signed certificate| E[Install a trusted certificate]
    E --> C
    B -->|Temporary isolated lab exception| F[Set true only after accepting the risk]
    F --> G[Traffic is encrypted, but node identity is not validated]
    G --> H[Limit exposure; replace with trusted certificate]
```

The example below uses the self-signed-certificate exception for a restricted lab only. Do not copy that setting into a production or untrusted network; install a trusted certificate and set it to `false`. The [official installation guide](https://docs.nzyme.org/getting-started/installation/ubuntu-server-2404/) describes the same choice.

```toml
[general]
leader_secret = "PASTE_LEADER_SECRET_HERE"
leader_uri = "https://10.0.1.x:22900/"
accept_insecure_certs = true # restricted lab only; use false with a trusted certificate
```

Only **one** `[wifi_interfaces.*]` block active per tap — rename the template to your real interface name from `ip link`, and set every other block `active = false`.

<table>
<tr><th>2.4 GHz tap</th><th>5 GHz tap</th></tr>
<tr><td>

```toml
[wifi_interfaces.wlan1]
active = true
channel_width_hopping_mode = "full"
channels_2g = [1, 6, 11]
channels_5g = []
channels_6g = []
```

</td><td>

```toml
[wifi_interfaces.wlan1]
active = true
channel_width_hopping_mode = "full"
channels_2g = []
channels_5g = [36,40,44,48,52,56,60,64,
  100,104,108,112,116,120,124,128,132,
  136,140,144,149,153,157,161,165]
channels_6g = []
```

</td></tr>
</table>

> `channels_6g = []` — **always empty** unless you have a genuine 6 GHz adapter. A misconfigured 6g block directly caused a crash-loop in this build.

```bash
sudo systemctl enable --now nzyme-tap
sudo journalctl -u nzyme-tap -f
```

Clean startup:
```
[nzyme_tap] Bootstrap complete.
[wireless::dot11::capture_helpers] Device [wlan1] is now down.
[wireless::dot11::capture_helpers] Enabling monitor mode on interface [wlan1] ...
[wireless::dot11::capture_helpers] Device [wlan1] is now in monitor mode.
[wireless::dot11::capture_helpers] Device [wlan1] is now up.
[nzyme_tap] Node hello submitted.
```

No kernel trace interrupting it, "Node hello submitted" at the end. **WiFi → Access Points** populates within a few minutes (reporting is batched — give it time).

## 🩹 Common Failure Modes

| Symptom | Cause | Fix |
|---|---|---|
| Adapter shows up, libpcap reports it down immediately | `wpa_supplicant`/NetworkManager fighting nzyme-tap for the interface | Stop `wpa_supplicant`, or exclude the tap's interface specifically from NetworkManager (not a blanket mask, if the Pi needs WiFi elsewhere) |
| `journalctl -u nzyme-tap` shows `-- No entries --` | Raspberry Pi OS Lite's non-persistent, in-RAM journal wiped on restart | Check `systemctl status nzyme-tap` for real uptime; `ls -la /var/log/journal/` to check persistence |
| Access Points empty, driver unclear | Need ground truth on whether the radio hears anything at all | `sudo timeout 15 tcpdump -i wlan1 -c 30` after `iw dev wlan1 set channel 6` — beacons scrolling = driver/radio fine, problem is upstream |

## 🎯 Alert Triage

| Pattern | Verdict |
|---|---|
| "Unapproved client" MAC that's your own gateway's OUI ±1 with the locally-administered bit set | Phantom — many APs present a second locally-administered MAC for a secondary radio/guest network |
| Single, repeated signal-track alert on a BSSID you control, in an RF-noisy space | Environmental — multipath + multiple APs on the same SSID at different distances, not an attack |
| **Cluster** of alert types together (unexpected BSSID + unexpected fingerprint + signal anomaly, close in time) | Treat as a real rogue-AP/evil-twin event |

**Principle:** tune thresholds around clustering, not individual blips. A lone alert of one type on a confirmed-owned BSSID is noise far more often than it's an attack.

## 📊 Forwarding nzyme Alerts To Wazuh

The [nzyme + Wazuh integration lab](./nzyme-wazuh-integration.md) builds on this deployment with a **localhost-only webhook-to-JSONL receiver**, service template, custom Wazuh severity rules, synthetic tests and a shared dashboard alongside [Kismet](./kismet-wazuh-wireless-lab.md). It uses native nzyme **Actions / Subscriptions**, so the existing nzyme-node/taps require no replacement or unsupported patched binaries.

Before forwarding alerts, configure **WiFi → Monitoring** for authorized networks, review **Disconnection Activity** and establish a realistic **Static Threshold** based on a 24-hour or longer baseline. nzyme groups alerts and may re-trigger them every five minutes; **each event is not a deauthentication packet**. The documented webhook format does not guarantee a BSSID, so verify alert details and AP/controller telemetry before source-specific correlation.

- [Official nzyme threshold and monitored network documentation](https://docs.nzyme.org/wifi/monitoring/network-monitoring/)
- [Official nzyme Webhook/Syslog Action formats](https://docs.nzyme.org/configuration/alerting/action_types/)

## ⚠️ Security Note On Third-Party Fixes

```
═══════════════════════════════════════════════════════════════
                    ⚠️ CRITICAL WARNING ⚠️
═══════════════════════════════════════════════════════════════

nzyme is under active development — its GitHub issues and Discord
are the right venue for bugs without a known fix.

► Be cautious of "fixes" that replace the actual nzyme-tap/nzyme
  binaries with third-party patched builds.
► A build process that has you silence or edit a FAILING TEST to
  force a build to "pass" is a red flag for tampered software —
  regardless of who or what produced it — and has no place on a
  security monitoring appliance.
► If in doubt: reinstall from the official .deb and file an issue
  upstream instead of running an unvetted binary you can't verify.

═══════════════════════════════════════════════════════════════
```

## 📚 Resources

- **nzyme docs:** [docs.nzyme.org](https://docs.nzyme.org)
- **nzyme downloads:** [go.nzyme.org/downloads](https://go.nzyme.org/downloads)
- **nzyme architecture:** [Architecture](https://docs.nzyme.org/getting-started/architecture/)
- **nzyme channel hopping:** [Channel Hopping](https://docs.nzyme.org/wifi/concepts/channel_hopping/)
- **morrownr driver repos:** [github.com/morrownr](https://github.com/morrownr)

---

<div align="center">

<a id="related-files"></a>
## 📎 See Also

- [network_intrusion.md](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/IncidentResponse/network_intrusion.md) - Wireless intrusion / rogue AP IR procedure once nzyme raises an alert
- [log_agg.md](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/IncidentResponse/log_agg.md) - Feeding nzyme alerts into a broader SIEM pipeline
- [Homelab/](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/blob/main/Homelab) - Homelab infrastructure this WIDS deployment lives in
- [Unified Network Visibility: Wazuh, Snort 3, nzyme, NetAlertX, Kismet & Wireshark](./unified-network-visibility-architecture.md)

---

**🛡️ Use These Resources Responsibly**

*Visibility is the foundation of security.*

**Repository**: [ULTIMATE CYBERSECURITY MASTER GUIDE](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE)

**Maintained by**: [Pacific Northwest Computers](https://github.com/Pnwcomputers)

⭐ **Star this repo if you find it useful!** ⭐

</div>

---

<!-- guide-footer -->
[Section Index](./readme.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
