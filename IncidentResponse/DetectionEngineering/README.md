# Detection Engineering Labs

_Last reviewed: 2026-11-28 (one engine-verified lab; see its evidence section for what CI observed)_

**Prerequisites:** [Incident Response index](../README.md) · [Detection content validation](../SIEM/detection-content-validation.md) · [Wazuh deployment](../SIEM/wazuh.md).

This section holds reproducible detection labs. Each one ships its detection content, synthetic fixtures, an expectation manifest, a runner and a CI workflow that runs the real engines and keeps an evidence manifest.

## Labs

| Lab | Engines | What it proves |
| --- | --- | --- |
| [Wazuh + Suricata canary lab](./labs/wazuh-suricata/README.md) | Suricata 8.0.8, Wazuh manager 4.14.11 (`wazuh-logtest` socket), sigma-cli 4.0.1, YARA-X 1.25.0 | The engines fire, or stay silent, as expected on synthetic positive, near-miss negative, malformed and duplicate fixtures |

## Evidence Boundary

A lab result here means the engines produced the recorded output for synthetic canary inputs, as stated in that lab's evidence manifest. It does not show production coverage, that alerts reach a dashboard or indexer, or that an analyst responds. Those still need the live-lab steps in the [Lab verification matrix](../../Documentation/LAB-VERIFICATION-MATRIX.md) and the [Canary detection validator](../../Documentation/CANARY-DETECTION-VALIDATOR.md).

## See also

- [Wazuh synthetic rule validation](../../Documentation/WAZUH-SYNTHETIC-RULE-VALIDATION.md): the manual `wazuh-logtest` procedure for the Kismet, nzyme and honeypot rules
- [Suricata + Zeek validation and testing](../IDS%26IPS/suricata+zeek.md#-validation--testing): offline `suricata -r` replay guidance
- [YARA-X rule lab](../../ReverseEngineering/yara-x-rule-lab.md): YARA-X rule design and fixture prediction
- [Purple team detection validation](../../PlayBooks/purple-team-detection-validation.md): authorized behavioral emulation

---

[Incident Response index](../README.md) · [Main guide](../../README.md) · [Legal terms](../../LEGAL.md)
