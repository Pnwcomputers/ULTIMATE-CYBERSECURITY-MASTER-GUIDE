<a id="wazuh--suricata-canary-detection-lab"></a>

# 🐤 Wazuh & Suricata Canary Detection Lab

<!-- section-navigation -->
[Networking Hub](../../../../Networking/README.md) · [Parent Section](../../README.md) · [Master Index](../../../../README.md) · [Start Here](../../../../START_HERE.md) · [Documentation Index](../../../../DOCUMENTATION_INDEX.md) · [Legal Notice](../../../../LEGAL.md)
<!-- /section-navigation -->

<div align="center">

**Detection rules tested against real engines with synthetic canaries**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../../../README.md)*

![Section](https://img.shields.io/badge/Section-IncidentResponse-blue?style=for-the-badge)
![Type](https://img.shields.io/badge/Type-Reference-green?style=for-the-badge)

</div>

---

_Last reviewed: 2026-11-28 (20 of 20 fixtures matched in CI run 46219831976; synthetic canaries only)_

**CI dependency update (2026-12-16):** [Suricata 8.0.9](https://suricata.io/2026/12/15/suricata-8-0-9-released/) was released December 15. The 8.0.8 PPA package was unavailable in run 49857126645 (APT exit 100). The workflow now pins upstream 8.0.9, requires exactly one matching package revision from the signed OISF PPA index, installs that exact revision and checks the engine version. Fresh native-engine results are pending; the November 29 historical evidence below remains 8.0.8.

**Prerequisites:** [Detection Engineering index](../../README.md) · [Wazuh deployment](../../../SIEM/wazuh.md) · [Suricata + Zeek](../../../IDS%26IPS/suricata+zeek.md) · Python 3.12, Docker and Ubuntu 24.04 for a local engine run.

<a id="purpose"></a>
## 🎯 Purpose

This lab gives each engine detection content and synthetic fixtures, then checks that the real engine fires, or stays silent, exactly as the [expectation manifest](./manifest.json) says. Engines covered:

- **Suricata 8.0.8** replays generated PCAPs offline with `-r`.
- **Wazuh manager 4.14.11** evaluates Suricata EVE alert lines through its `wazuh-logtest` socket. That includes the real `eve.json` alert Suricata wrote during the same run.
- **sigma-cli 4.0.1** validates the Sigma rule and converts it to a Splunk query.
- **YARA-X 1.25.0** scans benign canary text files.

> [!IMPORTANT]
> **Authorization & safety:** every input is a synthetic, benign canary. Addresses come from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and names fall under `example.test` or `.invalid`. No fixture is sent over a network: PCAPs are written to disk and replayed with `suricata -r`, and EVE lines go to `wazuh-logtest` through `docker exec`. The Wazuh container publishes no ports, although in CI it keeps Docker's default outbound network access; the workflow's only intended network use is pulling the pinned image and installing packages. Do not point these rules or tools at systems you are not authorized to test.

## ⚙️ Function

Runs committed fixtures through Suricata, Wazuh, Sigma and YARA-X, compares each result with the manifest, and records the observed output from CI.

## 🏆 Goal

Prove that the example detections fire on their positive fixtures and stay silent on the negative ones, for the pinned engine versions.

## 📋 When To Use

- Learning how to test a detection rule before deploying it
- Adding a rule together with a positive and a negative fixture
- Checking what the recorded evidence does and does not show

## 📑 Table Of Contents

- [Layout](#️-layout)
- [Run In CI](#-run-in-ci)
- [Run Locally](#-run-locally)
- [Expected Results](#-expected-results)
- [Observed CI Evidence](#-observed-ci-evidence)
- [Evidence Interpretation](#-evidence-interpretation)
- [Limitations](#️-limitations)
- [See Also](#-see-also)

<a id="layout"></a>
## 🗂️ Layout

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

<a id="run-in-ci"></a>
## 🤖 Run In CI

[`.github/workflows/detection-lab.yml`](../../../../.github/workflows/detection-lab.yml) runs on `ubuntu-24.04`. The runner is pinned by name because `ubuntu-latest` now means 26.04. The workflow takes these steps:

1. Run the offline contract tests and generate the PCAPs with `gen_pcaps.py`.
2. Start `wazuh/wazuh-manager:4.14.11` pinned by index digest `sha256:3d0e5752…389a6d`. The lab rule file is mounted at `/wazuh-config-mount/etc/rules/`, which the image's `0-wazuh-init` script copies into `/var/ossec/etc/rules/`.
3. Install the exact available Suricata 8.0.9 package revision from `ppa:oisf/suricata-stable` (see workflow), plus the pinned Python packages.
4. Run `run_lab.py --require-complete` and upload `detection-lab-evidence.json` as an artifact.

<a id="run-locally"></a>
## 💻 Run Locally

```bash
cd IncidentResponse/DetectionEngineering/labs/wazuh-suricata
python3 tools/gen_pcaps.py            # writes fixtures/pcap/*.pcap
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-lab.txt
# Sigma and YARA-X only (no Docker or Suricata needed):
python3 run_lab.py --engines sigma,yara_x --evidence /tmp/lab-evidence.json
```

For the full run, install Suricata 8.0.9 and start the container the way the workflow does, with no `-p` port flags. Then run `python3 run_lab.py --require-complete --evidence /tmp/full-evidence.json`. The runner refuses to overwrite an existing evidence file.

<a id="expected-results"></a>
## 📊 Expected Results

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

<a id="observed-ci-evidence"></a>
## 🧾 Observed CI Evidence

Source: [`evidence/ci-run-46219831976.json`](./evidence/ci-run-46219831976.json), written by [CI run 46219831976](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46219831976) at commit `5e15729` (the pull-request merge ref of `8698df2`, with the Wazuh container on `--network none`) on 2026-11-29T03:21:01+00:00. Summary: 20 pass, 0 fail, 0 error, 0 not run, and every input hash matched. `tools/tests/test_detection_lab.py` fails if a row here disagrees with that file, or if the file goes stale against the current fixture and rule hashes.

Engines recorded in that run:

- **Suricata:** `This is Suricata version 8.0.8 RELEASE`, run via `sudo -n` because the packaged `/etc/suricata/suricata.yaml` was not readable by the runner user. `suricata -T` returned 0.
- **Wazuh:** `wazuh-control info` reported WAZUH_VERSION `v4.14.11` and WAZUH_REVISION `rc2`. The pulled digest was `wazuh/wazuh-manager@sha256:3d0e5752ea98cb3b036530074cd9851dce6ab1fa01122e0d939226b766389a6d`, and the rule file in the container matched the committed one (`lab_rules_loaded_match: true`).
- **Python packages:** sigma-cli 4.0.1, pySigma 2.1.2 and yara-x 1.25.0, on Python 3.12.16.

| Fixture | Engine | Kind | Observed output | Observed |
| --- | --- | --- | --- | --- |
| `suricata-http-positive` | Suricata | positive | sids [1007001], rc 0 | observed pass |
| `suricata-http-negative` | Suricata | negative | sids [], rc 0 | observed pass |
| `suricata-dns-positive` | Suricata | positive | sids [1007002], rc 0 | observed pass |
| `suricata-dns-negative` | Suricata | negative | sids [], rc 0 | observed pass |
| `suricata-http-malformed-checksum` | Suricata | malformed | sids [], rc 0 | observed pass |
| `suricata-http-duplicate` | Suricata | duplicate | sids [1007001], rc 0 | observed pass |
| `wazuh-http-positive` | Wazuh | positive | 100601/L10/alert=true | observed pass |
| `wazuh-dns-positive` | Wazuh | positive | 100602/L10/alert=true | observed pass |
| `wazuh-negative-other-sid` | Wazuh | negative | 86601/L3/alert=true | observed pass |
| `wazuh-malformed-truncated` | Wazuh | malformed | no rule/L-/alert=false | observed pass |
| `wazuh-http-duplicate` | Wazuh | duplicate | 100601/L10/alert=true; 100603/L12/alert=true | observed pass |
| `chain-suricata-http-to-wazuh` | Wazuh | positive | 100601/L10/alert=true | observed pass |
| `sigma-check-valid` | Sigma | positive | rc 0 | observed pass |
| `sigma-convert-splunk` | Sigma | positive | rc 0 | observed pass |
| `sigma-convert-without-pipeline` | Sigma | negative | rc 2 | observed pass |
| `sigma-check-malformed` | Sigma | malformed | rc 1 | observed pass |
| `yara-positive` | YARA-X | positive | rules ['PNWC_Lab_Canary_Text'], counts {'$marker': 1} | observed pass |
| `yara-negative` | YARA-X | negative | rules [], counts {} | observed pass |
| `yara-duplicate` | YARA-X | duplicate | rules ['PNWC_Lab_Canary_Text'], counts {'$marker': 2} | observed pass |
| `yara-malformed-rule` | YARA-X | malformed | CompileError E025 | observed pass |

What this run also showed:

- **Wazuh rule IDs:** logtest returned `output.rule.id` as a JSON string.
- **Wazuh malformed line:** the truncated line was still attributed to the `json` decoder, but no rule matched and no alert was generated.
- **Suricata malformed checksum:** the replay logged one `anomaly` and one `http` EVE record with no alert. The evidence stores event-type counts only, not the content of those records.
- **Suricata duplicate:** the replay logged two `http` records and one alert, which matches the threshold `limit` setting.

<a id="evidence-interpretation"></a>
## 🔍 Evidence Interpretation

- `status: pass` means the engine output equalled the manifest expectation for that synthetic input. `summary.input_hashes_match` confirms that every rule and fixture file, including the generated PCAPs, matched its pinned SHA-256.
- `engines.wazuh.lab_rules_loaded_match` confirms that the rule file inside the container is byte-identical to the committed one. `repo_digests` records the image digest actually pulled.
- `evidence_origin` is `ci-observed` only when `GITHUB_RUN_ID` was set. Local runs are `local-observed` and are never committed as CI evidence.

<a id="limitations"></a>
## ⚠️ Limitations

- Wazuh is exercised through `wazuh-logtest` only. Agents, `<localfile>` collection, Filebeat, the indexer and the dashboard are not part of the lab.
- Sigma is checked by validation and conversion only. No Splunk instance runs the converted query, so Sigma has no event-level positive or negative match.
- The Suricata PPA publishes only its latest build. When OISF replaces the required upstream release, the pinned install step fails loudly instead of silently testing a different version.
- The Python packages are pinned by version, not by hash.
- One malformed case per engine is covered, not every parser failure mode.

<a id="see-also"></a>
## 📎 See Also

- [Wazuh synthetic rule validation](../../../../Documentation/WAZUH-SYNTHETIC-RULE-VALIDATION.md)
- [Lab verification matrix](../../../../Documentation/LAB-VERIFICATION-MATRIX.md)
- [YARA-X rule lab](../../../../ReverseEngineering/yara-x-rule-lab.md)
- **Companion extension:** [STN packet and detection lab](../../../../CaseStudies/Stealing-the-Network/packet-detection-lab.md) uses this workflow's pinned manager and detection tools with a separate rule file, fixture set and evidence artifact. Existing 20-case results below do not establish the new lab's engine behavior.
- **Dependency maintenance:** [Version constraints and retained archives](../../../../CaseStudies/Stealing-the-Network/dependency-maintenance.md) explains the updated workflow, inventory and remaining offline restore requirements.

---

<!-- section-footer -->
[Networking Hub](../../../../Networking/README.md) | [Parent Section](../../README.md) | [Master Index](../../../../README.md) | [Start Here](../../../../START_HERE.md) | [Documentation Index](../../../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../../../LEGAL.md)
<!-- /section-footer -->
