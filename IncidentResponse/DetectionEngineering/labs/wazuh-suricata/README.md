# Wazuh & Suricata Canary Detection Lab

_Last reviewed: 2026-11-28 (no committed CI evidence yet; the CI results table below stays empty until an evidence manifest is committed)_

**Prerequisites:** [Detection Engineering index](../../README.md) · [Wazuh deployment](../../../SIEM/wazuh.md) · [Suricata + Zeek](../../../IDS%26IPS/suricata+zeek.md) · Python 3.12, Docker and Ubuntu 24.04 for a local engine run.

## Purpose

This lab gives each engine detection content and synthetic fixtures, then checks that the real engine fires, or stays silent, exactly as the [expectation manifest](./manifest.json) says. Engines covered:

- **Suricata 8.0.8** replays generated PCAPs offline with `-r`.
- **Wazuh manager 4.14.11** evaluates Suricata EVE alert lines through its `wazuh-logtest` socket. That includes the real `eve.json` alert Suricata wrote during the same run.
- **sigma-cli 4.0.1** validates the Sigma rule and converts it to a Splunk query.
- **YARA-X 1.25.0** scans benign canary text files.

> [!IMPORTANT]
> **Authorization & safety:** every input is a synthetic, benign canary. Addresses come from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and names fall under `example.test` or `.invalid`. Nothing in the lab sends a packet. PCAPs are written to disk and replayed with `suricata -r`. The Wazuh container publishes no ports. Do not point these rules or tools at systems you are not authorized to test.

## Layout

| Path | Content |
| --- | --- |
| `rules/suricata/pnwc_detection_lab.rules` | Two canary signatures, SIDs 1007001 (HTTP URI + Host) and 1007002 (DNS query). They sit in the local-use range 1000000-1999999 recorded at [sidallocation.org](https://sidallocation.org/) |
| `rules/wazuh/pnwc_detection_lab_rules.xml` | Rules 100601/100602, children of built-in Suricata rule 86601. Rule 100603 is a `frequency="2"` repeat rule on 100601 |
| `rules/sigma/proc_creation_win_pnwc_lab_canary.yml` | Windows `process_creation` rule for a canary binary and marker argument |
| `rules/yara/pnwc_lab_canary.yar` | Canary text marker rule |
| `fixtures/` | EVE JSON lines, a broken Sigma rule, a broken YARA rule and text files. `fixtures/pcap/` is filled by `tools/gen_pcaps.py` |
| `tools/gen_pcaps.py` | Pure-stdlib, deterministic PCAP generator. The repository `.gitignore` excludes `*.pcap`, so the PCAPs are generated, not committed. Their SHA-256 values are pinned in `manifest.json` and `--check` compares files on disk |
| `tools/logtest_client.py` | Socket client copied into the container. It uses the same 4-byte length framing as upstream `wazuh_logtest.py` |
| `run_lab.py` | Runs the engines, compares results to `manifest.json`, writes the evidence manifest and exits non-zero on any mismatch |
| `requirements-lab.txt` | Exact pins for sigma-cli, pySigma, the backend and pipelines, and yara-x |

## Run in CI

[`.github/workflows/detection-lab.yml`](../../../../.github/workflows/detection-lab.yml) runs on `ubuntu-24.04`. The runner is pinned by name because `ubuntu-latest` now means 26.04. The workflow takes these steps:

1. Run the offline contract tests and generate the PCAPs with `gen_pcaps.py`.
2. Start `wazuh/wazuh-manager:4.14.11` pinned by index digest `sha256:3d0e5752…389a6d`. The lab rule file is mounted at `/wazuh-config-mount/etc/rules/`, which the image's `0-wazuh-init` script copies into `/var/ossec/etc/rules/`.
3. Install `suricata=1:8.0.8-0ubuntu0` from `ppa:oisf/suricata-stable`, plus the pinned Python packages.
4. Run `run_lab.py --require-complete` and upload `detection-lab-evidence.json` as an artifact.

## Run Locally

```bash
cd IncidentResponse/DetectionEngineering/labs/wazuh-suricata
python3 tools/gen_pcaps.py            # writes fixtures/pcap/*.pcap
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-lab.txt
# Sigma and YARA-X only (no Docker or Suricata needed):
python3 run_lab.py --engines sigma,yara_x --evidence /tmp/lab-evidence.json
```

For the full run, install Suricata 8.0.8 and start the container the way the workflow does, with no `-p` port flags. Then run `python3 run_lab.py --require-complete --evidence /tmp/full-evidence.json`. The runner refuses to overwrite an existing evidence file.

## Expected Results

These are expectations from `manifest.json`, not observations.

| Fixture | Engine | Kind | Expected |
| --- | --- | --- | --- |
| `suricata-http-positive` | Suricata | positive | one alert, sid 1007001 |
| `suricata-http-negative` | Suricata | negative | no alert (URI `/lab-canary-7f3b`) |
| `suricata-dns-positive` | Suricata | positive | one alert, sid 1007002 |
| `suricata-dns-negative` | Suricata | negative | no alert (`…example.test.invalid` fails `endswith`) |
| `suricata-http-malformed-checksum` | Suricata | malformed | no alert: the request segment has a bad TCP checksum and the replay uses `-k all` |
| `suricata-http-duplicate` | Suricata | duplicate | one alert for two canary flows (`threshold: type limit, track by_src, count 1`) |
| `wazuh-http-positive` | Wazuh | positive | rule 100601, level 10, alert |
| `wazuh-dns-positive` | Wazuh | positive | rule 100602, level 10, alert |
| `wazuh-negative-other-sid` | Wazuh | negative | built-in rule 86601 level 3 only; no lab rule |
| `wazuh-malformed-truncated` | Wazuh | malformed | no Suricata or lab rule, no alert |
| `wazuh-http-duplicate` | Wazuh | duplicate | event 1 → 100601; event 2 in the same session → 100603 (level 12) |
| `chain-suricata-http-to-wazuh` | Wazuh | positive | the real Suricata alert line → 100601 |
| `sigma-check-valid` | Sigma | positive | `sigma check --fail-on-issues` exit 0 |
| `sigma-convert-splunk` | Sigma | positive | exact golden Splunk query (sysmon + splunk_windows pipelines) |
| `sigma-convert-without-pipeline` | Sigma | negative | exit 2, "Processing pipeline required by backend" |
| `sigma-check-malformed` | Sigma | malformed | exit 1, undefined identifier reported |
| `yara-positive` | YARA-X | positive | rule matches, `$marker` once |
| `yara-negative` | YARA-X | negative | no match |
| `yara-duplicate` | YARA-X | duplicate | rule matches once, `$marker` twice |
| `yara-malformed-rule` | YARA-X | malformed | `CompileError` E025 |

The duplicate expectations come from documented or source-read behavior:

- **Suricata:** the threshold `limit` semantics are from the Suricata 8.0.8 `thresholding.rst`.
- **Wazuh:** `frequency` is stored as N−2 in `rules.c`. The match loop is `Search_LastSids` in `eventinfo.c`, and `logtest.c` adds the event to the matched rule's list after evaluation. All three files were read at tag v4.14.11.

## Observed CI Evidence

No evidence manifest has been committed yet, so no result is claimed here. Once an evidence manifest is committed under `evidence/`, this table lists each fixture's observed status from that file. `tools/tests/test_detection_lab.py` fails if a row here disagrees with the committed evidence, or if that evidence is stale against the current fixture hashes.

| Fixture | Engine | Kind | Observed |
| --- | --- | --- | --- |

## Evidence Interpretation

- `status: pass` means the engine output equalled the manifest expectation for that synthetic input. `summary.input_hashes_match` confirms that every rule and fixture file, including the generated PCAPs, matched its pinned SHA-256.
- `engines.wazuh.lab_rules_loaded_match` confirms that the rule file inside the container is byte-identical to the committed one. `repo_digests` records the image digest actually pulled.
- `evidence_origin` is `ci-observed` only when `GITHUB_RUN_ID` was set. Local runs are `local-observed` and are never committed as CI evidence.

## Limitations

- Wazuh is exercised through `wazuh-logtest` only. Agents, `<localfile>` collection, Filebeat, the indexer and the dashboard are not part of the lab.
- Sigma is checked by validation and conversion only. No Splunk instance runs the converted query, so Sigma has no event-level positive or negative match.
- The Suricata PPA publishes only its latest build. When OISF replaces 8.0.8, the pinned install step fails loudly instead of silently testing a different version.
- The Python packages are pinned by version, not by hash.
- One malformed case per engine is covered, not every parser failure mode.

## See also

- [Wazuh synthetic rule validation](../../../../Documentation/WAZUH-SYNTHETIC-RULE-VALIDATION.md)
- [Lab verification matrix](../../../../Documentation/LAB-VERIFICATION-MATRIX.md)
- [YARA-X rule lab](../../../../ReverseEngineering/yara-x-rule-lab.md)

---

[Detection Engineering index](../../README.md) · [Main guide](../../../../README.md) · [Legal terms](../../../../LEGAL.md)
