# 🧪 Synthetic Packet Capture & Complementary Detection Lab

<!-- networking-navigation -->
[Networking Hub](../../Networking/README.md) · [Parent Section](./README.md)
<!-- /networking-navigation -->

_Reviewed: 2026-12-16. Five offline fixture tests executed; native engine checks are configured in CI but have not yet been observed for this new lab._

**Expanded lab:** [Protocol, detection & forensic evidence](./expanded-evidence-labs.md) adds protocol capture subsets, TLS and wireless fixtures, Zeek policy and a second complementary rule suite.

[Companion](./README.md) · [Purple-team exercise](./purple-team-exercise.md) · [Canonical detection engineering](../../IncidentResponse/DetectionEngineering/README.md)

## 🎯 Purpose

Generate synthetic packet captures and compare what Wireshark, TShark, Zeek and detection rules find in them.

<a id="scope--safety"></a>
## ⚠️ Scope & Safety

All data is invented. The generator writes Ethernet, IPv4, UDP and DNS bytes to files only. It does not open a socket, perform DNS resolution, send packets, execute a canary executable or modify a firewall. Documentation IPv4 addresses and reserved test names are used. The text and JSON fixtures are inert. Never replay these packets onto a network; analyze the files offline. Use the disposable Wazuh manager in the canonical lab, not a production manager.

<a id="generate-the-captures"></a>
## 🌐 Generate The Captures

From the repository root, with Python 3.10 or newer:

```bash
python -B CaseStudies/Stealing-the-Network/labs/packet-detection/verify_fixtures.py
python -B CaseStudies/Stealing-the-Network/labs/packet-detection/fixtures.py stn-output
```

Choose a new output directory; the generator refuses an existing one. Its six inputs and hash manifest are deterministic; binary captures are generated rather than tracked because the repository ignores PCAP files. [Generator](./labs/packet-detection/fixtures.py), [tests](./labs/packet-detection/verify_fixtures.py), [expected hashes](./labs/packet-detection/expected-hashes.json). CI publishes the generated files as an artifact.

| File | Frames / records | Expected content |
|---|---:|---|
| positive.pcap | 2 | DNS A request and response for stn-lab-42.example.test |
| negative.pcap | 4 | A request and response for stn-lab-42.example.test.invalid and ordinary.example.test |
| positive.json / negative.json | 1 each | Fictional process creation events, differing in marker |
| positive.txt / negative.txt | 1 each | Inert marker PNWC-STN-LAB-42 versus PNWC-STN-LAB-43 |

### Network Evidence Map

```mermaid
flowchart LR
    A[Documentation client 192.0.2.10] -->|UDP 53042 to 53 DNS request| B[Documentation resolver 198.51.100.53]
    B -->|DNS response A 203.0.113.42| A
    C[Offline PCAP] --> D[Wireshark or TShark]
    C --> E[Zeek DNS and connection logs]
    C --> F[Suricata alert]
    F --> G[Wazuh logtest]
```

The first two nodes describe synthetic packet fields, not running hosts. The response is a synthetic successful reply; it is not a statement that a real DNS resolver or domain exists. No link to a live host is needed.

<a id="wireshark--tshark-analysis"></a>
## 🌐 Wireshark & TShark Analysis

Open each PCAP in Wireshark with name resolution disabled. Inspect the Ethernet II, IPv4, UDP and DNS layers; compare source/destination, ports, DNS transaction ID, QR flag, question type, answer and TTL. The positive request has transaction ID 0x4200, the paired response has the same ID, and the second negative transaction uses 0x4201. All responses carry the documentation address 203.0.113.42 with TTL 60 seconds.

| Display filter | Positive expected frames | Negative expected frames |
|---|---|---|
| dns | 1, 2 | 1, 2, 3, 4 |
| dns.flags.response == 0 | 1 | 1, 3 |
| dns.flags.response == 1 | 2 | 2, 4 |
| dns.flags.response == 0 && dns.qry.name == "stn-lab-42.example.test" | 1 | none |

The last filter checks the exact request name. Filtering only on a substring would also select the near miss. A query alone does not establish compromise, intent or an actual connection to an answer address.

```bash
tshark -n -r stn-output/positive.pcap -Y 'dns' -T fields -e frame.number -e ip.src -e ip.dst -e dns.id -e dns.flags.response -e dns.qry.name -e dns.a
tshark -n -r stn-output/negative.pcap -Y 'dns.flags.response == 0 && dns.qry.name == "stn-lab-42.example.test"' -T fields -e frame.number
```

Expected results above are fixture-derived; do not label them TShark-observed until the tool executes. The CI runner checks the last filter on both files. See [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) and [Wireshark display filter reference](https://www.wireshark.org/docs/man-pages/wireshark-filter.html).

<a id="zeek-analysis"></a>
## 📊 Zeek Analysis

With a supported installed Zeek, use two new output directories so their logs never overwrite one another. The commands below are Bash, from the same directory that contains stn-output:

```bash
mkdir stn-zeek-positive stn-zeek-negative
(cd stn-zeek-positive && zeek -r ../stn-output/positive.pcap LogAscii::use_json=T)
(cd stn-zeek-negative && zeek -r ../stn-output/negative.pcap LogAscii::use_json=T)
```

Inspect dns.log for query, trans_id, id.orig_h, id.resp_h, qtype_name, rcode_name and answers; join with conn.log using uid within the same run. Expect one positive query and two negative queries, all A with NOERROR replies. Zeek UIDs and runtime metadata need not be identical between runs; compare semantic fields rather than whole log hashes. A single UDP flow can contain multiple DNS transactions.

The optional runner validates the query names using actual Zeek logs:

```bash
python -B CaseStudies/Stealing-the-Network/labs/packet-detection/run_engines.py --zeek --evidence stn-zeek-evidence.json
```

Zeek was not available locally and is not installed by this CI workflow; this branch does not yet establish Zeek engine results. References: [Zeek 8.2.1 offline invocation](https://docs.zeek.org/en/v8.2.1/tutorial/invoking-zeek.html), [DNS log reference](https://docs.zeek.org/en/v7.1.1/logs/dns.html).

<a id="four-complementary-detection-rules"></a>
## 🚨 Four Complementary Detection Rules

| Rule | Input | Positive expectation | Negative expectation |
|---|---|---|---|
| [Sigma](./labs/packet-detection/rules/stn-process.yml) | Fictional process JSON | Converted SQLite query selects positive | Does not select near-miss marker |
| [YARA](./labs/packet-detection/rules/stn-file.yar) | Inert marker file | PNWC_STN_Lab_Marker | No match |
| [Suricata](./labs/packet-detection/rules/stn-dns.rules) | Offline DNS PCAP | Local SID 1007101 once | No alert |
| [Wazuh](./labs/packet-detection/rules/stn-wazuh.xml) | Actual Suricata EVE alert in CI | Rule 100611, level 5 | Other-SID synthetic copy must not trigger 100611 |

The Sigma and YARA fixtures are separate evidence channels, not real endpoint events arising from the capture. Wazuh consumes the actual Suricata alert line in the planned run. The negative Wazuh input is an explicit synthetic mutation of that alert, not an observed event. A Wazuh generic Suricata rule may still match. The rules detect intentionally benign canaries, not malware or a named ATT&CK technique. Local IDs must be checked against a destination ruleset before installation. Wazuh XML targets the 4.14.11 manager used in the canonical lab, not the newer indexer Sigma format.

### Native Engine Execution

The [existing pinned CI workflow](../../.github/workflows/detection-lab.yml) starts a disposable manager with no network and no published ports; it requires Suricata 8.0.9 (updated December 16 after the stable PPA removed the 8.0.8 package), sigma-cli 4.0.1, pySigma 2.1.2, SQLite backend 2.1.1, YARA-X 1.25.0 and Ubuntu 24.04's TShark package. The exact Suricata Debian package revision is resolved from the signed OISF PPA index, logged and explicitly installed; the engine version is checked. The TShark package version is recorded at run time, not pinned. Prior 8.0.8 engine results remain historical; the 8.0.9 rerun has not yet been observed. It runs the existing engine suite first, then the new [runner](./labs/packet-detection/run_engines.py). No historical evidence is overwritten.

For local engine runs, use the same package versions and disposable container configuration in the [canonical canary lab](../../IncidentResponse/DetectionEngineering/labs/wazuh-suricata/README.md) and workflow; include the additional STN rule mount and run the canonical runner first so the logtest client is available. From the repository root:

```bash
python -B CaseStudies/Stealing-the-Network/labs/packet-detection/run_engines.py --engines --tshark --suricata-sudo --evidence stn-detection-evidence.json
```

Omit the sudo flag when the Suricata config and log directory are readable without it. The runner exits nonzero on error or unexpected matches, writes a separate evidence manifest (including versions, input hashes, observed selections and unrun tools), and does not overwrite an existing record. It uses temporary directories and the canonical container, which the workflow removes. Add the Zeek flag only when Zeek is installed; absence or failure must not be silently interpreted as a pass.

Primary references: [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), [YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html), [Suricata 8.0.9 payload keywords](https://docs.suricata.io/en/suricata-8.0.9/rules/payload-keywords.html), [Suricata 8.0.9 rules](https://docs.suricata.io/en/suricata-8.0.9/rules/), [Wazuh JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html), [Wazuh logtest](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html).

<a id="evidence--limitations"></a>
## ⚠️ Evidence & Limitations

| Evidence | Status |
|---|---|
| Python 3.13.5 local fixture verification | PASS: 5 tests, including pinned hashes, request/response fields, near miss and checksum corruption rejection |
| Generator Git blob SHA-1 | 5cd3a30fc132c88e94bad988745040fef851c14f (matches locally executed source) |
| Verifier Git blob SHA-1 | a7a1e68353fd0d6d5823b6f80108e3bf036ef103 (matches locally executed source) |
| Native engine tests on these new fixtures | NOT_RUN locally; CI configured, result not yet observed |
| Live sensor, endpoint, collection, delivery and analyst response | NOT_RUN |

The verifier and generator share checksum code; this is structural/model validation, not an independent protocol engine. The original canary lab has separate recorded engine results that do not certify these new rules. A successful replay would show engine behavior for these exact inputs only. The expected hash manifest also makes changes to the fixtures explicit.

## 📎 See Also

- [Expanded Protocol, Detection & Forensic Evidence Labs](expanded-evidence-labs.md)
- [Purple Team: From Assessment To Recovery](purple-team-exercise.md)
- [Reproducible Offline Defensive Labs](reproducible-labs.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
