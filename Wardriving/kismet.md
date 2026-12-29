# 📡 Kismet: Linux Wireless Surveys & Wardrive Mode

_Last reviewed: 2026-10-22_

> [!CAUTION]
> Kismet can collect more detail than a basic wireless inventory. Use only permitted interfaces and survey areas, secure logs, and avoid retaining unnecessary packet content. [Legal notice](../LEGAL.md).

<a id="purpose"></a>
## 🎯 Purpose

[Kismet](https://www.kismetwireless.net/) is a powerful open-source wireless detector, monitoring and logging system. For a **lightweight AP/BLE mapping run**, Kismet provides an official `wardrive` **configuration overlay**. It is *not* a separate executable and is deliberately different from Kismet's full monitoring/IDS capture.

<a id="requirements"></a>
## 🗺️ Requirements

- Linux device (laptop, Raspberry Pi or portable cyberdeck) capable of running a current Kismet release.
- At least one **Kismet-supported capture interface**, with drivers that really provide the needed mode/bands. A Wi-Fi USB adapter with monitor mode is typical.
- Optional compatible BLE source.
- GPS that Kismet can actually read (often through `gpsd`). A WiGLE CSV will contain no records without GPS.
- Adequate power and secured disk location for logs.
- Permission to operate within the proposed area.

For installation choose the maintained [Kismet Linux install guidance](https://www.kismetwireless.net/docs/readme/installing/linux/) for the *exact distribution* (including interface capabilities, `kismet` group permissions and package availability). Do not blindly assume `apt install kismet` supplies a modern version on every distro.

### Selecting A Linux Wi-Fi Capture Adapter

The repository's [Wi-Fi Adapter Comparison Matrix](../Documentation/wifi-adapter-selection-guide.md) compares named ALFA, Atheros, MediaTek and Realtek hardware by exact chipset, driver, bands, monitor mode and injection uncertainty. For separate BLE datasource hardware, consult the [Bluetooth/BLE & RF Comparison](../Documentation/bluetooth-radio-adapter-guide.md). Use only compatible Kismet capture sources; USB Wi-Fi cards and Bluetooth HCI adapters are not interchangeable.

The maintained [USB-WiFi Linux adapter reference](https://github.com/morrownr/USB-WiFi) is a useful starting point for checking **in-kernel driver support and chipset-specific limitations** before buying or assigning an adapter. Verify monitor mode, capture behavior, antenna needs and your *actual Linux kernel*; advertised chipset support or ordinary client connectivity does not prove Kismet source compatibility. Use Kismet's own [supported capture-source documentation](https://www.kismetwireless.net/docs/readme/datasources/) for the final decision.

<a id="1-identify-interfaces-and-gps"></a>
## 📡 1. Identify Interfaces & GPS

On a Linux host:

```bash
ip -brief link
iw dev
command -v kismet
kismet --version
```

Check supported data sources in [Kismet's datasources documentation](https://www.kismetwireless.net/docs/readme/datasources/). Some adapters can't stay associated to your internet network while collecting in monitor mode; plan a separate backhaul if remote access is required.

A common local `gpsd` configuration for the **Kismet override** (often `/etc/kismet/kismet_site.conf`, depending on installation) is:

```ini
gps=gpsd:host=localhost,port=2947
```

Configure gpsd to read the *actual GNSS receiver* according to the OS. Confirm it is reporting current plausible coordinates before logging. Other sources include Kismet's own serial-NMEA and TCP GPS interfaces. `localhost:2947` refers to your **local gpsd service**, not a GPS receiver magically present on the machine.

<a id="2-run-a-short-authorized-test"></a>
## ⚠️ 2. Run A Short Authorized Test

Substitute `wlan1` for **your actual supported capture interface**. This is an example, not a universal interface name:

```bash
kismet -c wlan1 -t authorized-test --override wardrive
```

The official Kismet documentation uses `--override wardrive`; it loads the shipped `kismet_wardrive.conf` overlay. The tool should announce wardrive mode and reduced logging. Open Kismet's locally reported web UI address to inspect device/AP counts and GPS fix. Use a known test AP, then stop cleanly using normal Kismet shutdown.

Do not test by scanning neighbors' networks and treating those captures as clients' assets. Reception of broadcasts and authorization for professional assessment/reporting are separate concepts.

<a id="3-decide-which-logs-to-retain"></a>
## 📜 3. Decide Which Logs To Retain

![Kismet wireless observations require a valid GPS location before WiGLE location-tagged rows can be emitted; wardrive logging can coexist with KismetDB or packet captures](../assets/diagrams/kismet-wardrive-gps-log-retention-flow.svg)

*Conceptual wardrive data-flow gate.* Kismet's [wardrive overlay](https://www.kismetwireless.net/docs/readme/configuring/wardrive/), [WiGLE CSV logging](https://www.kismetwireless.net/docs/readme/logging/wiglecsv/) and [logging configuration](https://www.kismetwireless.net/docs/readme/logging/logging/) distinguish observations, GPS availability, output selection and separately authorized sharing. A wireless observation without a usable GPS fix is not a geolocated WiGLE CSV row.

The default overlay **adds** WiGLE-compatible CSV without necessarily disabling every other configured log type:

```ini
log_types+=wiglecsv
```

For a **WiGLE-only** survey with minimal retention, set an explicit `log_types=wiglecsv` in an appropriate, verified configuration override for the same session, rather than using the additive `+=` form. Confirm effective configuration and output after starting Kismet. To retain packets or device history for separately approved analysis, use `kismet` / `pcapng` as needed and apply stricter evidence controls.

| Format | Content | Typical purpose |
| --- | --- | --- |
| `wiglecsv` | Simplified location-tagged AP/BLE rows, no raw packet payloads | Minimal mapping/sharing |
| `kismet` / KismetDB | Unified SQLite device, GPS and potentially packet/historical data | Evidence, detailed offline analysis |
| `pcapng` | Packet capture with datasource/context | More detailed authorized protocol review |

**Important:** Kismet only emits WiGLE CSV records when GPS is valid. A connected GPS with no usable fix can leave an otherwise active-looking wardrive CSV empty.

<a id="4-collect-and-verify"></a>
## ✅ 4. Collect & Verify

1. Start in a stationary authorized test location and wait for the GPS fix.
2. Confirm owned AP identifiers, channels and the appropriate source adapter.
3. Follow the approved route without manipulating the laptop or phone while driving.
4. Shut down Kismet; check log sizes and parse the resulting files.
5. Archive an unmodified original and produce a client-safe export.
6. Only share/upload after approval and redaction of out-of-scope coordinates.

<a id="5-common-failures"></a>
## 🩹 5. Common Failures

| Symptom | Checks |
| --- | --- |
| Kismet sees no Wi-Fi | Actual interface/driver monitor support, rfkill, source permissions |
| No 5 GHz results | Adapter capabilities, regdomain, channels and hopping interval |
| No position / blank WiGLE CSV | gpsd running? receiver device/path? correct time? valid outdoor fix? |
| Only KismetDB but no CSV | Was `--override wardrive` loaded? effective `log_types`? |
| Unexpected packet-rich logs | `log_types+=wiglecsv` adds, does not replace other defaults |
| Service cannot write files | Kismet user permissions, configured log prefix and disk space |
| Host slows under heavy density | Try wardrive mode, restrict interfaces and logs, compare CPU/RAM/IO |

<a id="source-documentation"></a>
## 📝 Source Documentation

- [Wardrive overlay](https://www.kismetwireless.net/docs/readme/configuring/wardrive/)
- [gpsd GPS configuration](https://www.kismetwireless.net/docs/readme/gps/gps_gpsd/)
- [GPS coordinate semantics](https://www.kismetwireless.net/docs/readme/gps/gps_intro/)
- [WiGLE CSV logging](https://www.kismetwireless.net/docs/readme/logging/wiglecsv/)
- [Logging configuration](https://www.kismetwireless.net/docs/readme/logging/logging/)
- [KismetDB](https://www.kismetwireless.net/docs/readme/logging/kismetdb/)

<a id="see-also"></a>
## 📎 See Also

For a complementary stationary WIDS using nzyme's monitored-network disconnect thresholds and Wazuh alert forwarding, see [nzyme + Wazuh Integration](../IncidentResponse/IDS%26IPS/nzyme-wazuh-integration.md). nzyme and Kismet have different collection and event schemas; do not substitute one system's event counts for the other's.

For an entirely separate **fixed-channel wireless intrusion detection** deployment forwarding Kismet alerts to Wazuh, including severity classification, packet-burst evidence and dashboards, see [Kismet + Wazuh Wireless IDS Lab](../IncidentResponse/IDS%26IPS/kismet-wazuh-wireless-lab.md). Do not confuse the wardrive overlay above with a stationary WIDS.

For fixed-channel Kismet wireless IDS use, including **DEAUTHFLOOD**, **BCASTDISCON**, PMF interpretation, Wireshark verification, and incident triage, see [Wi-Fi Deauthentication Detection](../Documentation/wifi-deauthentication-detection.md). The wardrive configuration described above is for inventory, not a substitute for fixed-channel attack monitoring.

[Field workflow](./field-workflow.md) · [Data handling](./data-handling.md) · [SDR](../SDR/README.md) · [Network Audit Playbook](../PlayBooks/NetworkAuditPlayBook.md)

- [Unified Network Visibility: Wazuh, Snort 3, nzyme, NetAlertX, Kismet & Wireshark](../IncidentResponse/IDS%26IPS/unified-network-visibility-architecture.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
