"""Additional native regressions: inert data, malformed rules and duplicates."""
import argparse
import hashlib
import json
import re
import sqlite3
import struct
import subprocess
import tempfile
from pathlib import Path

import capture_library as lab
import run_expanded as native

HERE = Path(__file__).resolve().parent
RULES = HERE / "rules"
SNORT_IMAGE = "ciscotalos/snort3@sha256:f15f714fd61ade114b1039687dd43352cae26cd6401b89f2b03404e0d21e322f"
EXPECTED = {"positive": 1, "near": 0, "short": 0, "wrong_port": 0, "duplicate": 2}


def inputs():
    marker = lab.MARKER
    frame = lab.marker_frame(marker)
    src, dst = "192.0.2.10", "198.51.100.20"
    udp = lab.net.udp(src, dst, 53042, 40421, marker)
    wrong = lab.net.eth(lab.net.R1, lab.net.HOST, 0x0800,
                        lab.net.ipv4(src, dst, 17, udp, ident=0x7101))
    return {
        "positive": lab.pcap([frame]),
        "near": lab.pcap([lab.marker_frame(lab.NEAR)]),
        "short": lab.pcap([lab.marker_frame(marker[:-1])]),
        "wrong_port": lab.pcap([wrong]),
        "duplicate": lab.pcap([frame, frame]),
    }


def snort(work):
    # Use vendor training image and its installed configuration. No network.
    base = ["docker", "run", "--pull", "never", "--rm", "--network", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--mount", f"type=bind,src={work},dst=/input,readonly",
            "--mount", f"type=bind,src={RULES},dst=/rules,readonly",
            "--entrypoint", "/bin/sh", SNORT_IMAGE, "-ec"]
    shell = ('export PATH="/home/snorty/snort3/bin:$PATH"; '
             'export LD_LIBRARY_PATH="/home/snorty/snort3/lib:/home/snorty/snort3/lib64:${LD_LIBRARY_PATH:-}"; '
             'for c in /home/snorty/snort3/etc/snort/snort.lua /home/snorty/snort3/etc/snort.lua '
             '/usr/local/etc/snort/snort.lua /etc/snort/snort.lua; do '
             'if [ -r "$c" ]; then config="$c"; break; fi; done; '
             'test -n "$config"; cd "$(dirname "$config")"; '
             'exec /home/snorty/snort3/bin/snort -q -c "$config" -r "$1" -R /rules/health-snort.rules '
             '-A alert_fast --lua "alert_fast = {file = false}"')
    result = {}
    version = native.run(base + ['export LD_LIBRARY_PATH="/home/snorty/snort3/lib:/home/snorty/snort3/lib64:${LD_LIBRARY_PATH:-}"; /home/snorty/snort3/bin/snort -V']).strip()
    native.require(re.search(r"\b3\.\d+\.\d+", version), "not a Snort 3 binary")
    for name in EXPECTED:
        out = native.run(base + [shell, "snort-lab", "/input/"+name+".pcap"])
        result[name] = len(re.findall(r"\[1:1007201:1\]", out))
    native.require(result == EXPECTED, f"Snort results {result}")
    return {"matches": result, "version": version, "image": SNORT_IMAGE}


def suricata(work, sudo):
    prefix = ["sudo", "-n"] if sudo else []
    counts = {}
    for name in EXPECTED:
        out = work / ("suri-"+name)
        out.mkdir()
        native.run(prefix + ["suricata", "-r", work/(name+".pcap"),
                             "-c", "/etc/suricata/suricata.yaml", "-S",
                             RULES/"health-suricata.rules", "-l", out, "-k", "all", "--runmode", "single"])
        if sudo:
            native.run(prefix + ["chmod", "-R", "a+rX", out])
        rows = [row for row in native.read_jsonl(out/"eve.json") if row.get("event_type") == "alert"]
        native.require(all(row["alert"]["signature_id"] == native.SID for row in rows), "unexpected Suricata SID")
        counts[name] = len(rows)
    native.require(counts == EXPECTED, f"Suricata results {counts}")
    return {"matches": counts, "version": native.run(["suricata", "-V"]).strip()}


def sigma(work):
    rule = RULES/"health-sigma.yml"
    query = native.run(["sigma", "convert", "-t", "sqlite", "-O", "collate_nocase=true", rule]).strip()
    image, command = r"C:\Lab\health.exe", "health.exe PNWC-STN-HEALTH-01"
    events = [("positive", image, command), ("duplicate", image, command),
              ("wrong_image", r"C:\Lab\other.exe", command),
              ("missing_field", image, None), ("near", image, command[:-1]+"2")]
    with sqlite3.connect(":memory:") as con:
        con.execute("CREATE TABLE logs (fixture_id TEXT, Image TEXT, CommandLine TEXT)")
        con.executemany("INSERT INTO logs VALUES (?, ?, ?)", events)
        cursor = con.execute(query)
        index = [col[0] for col in cursor.description].index("fixture_id")
        matched = sorted(row[index] for row in cursor.fetchall())
    native.require(matched == ["duplicate", "positive"], f"Sigma results {matched}")
    malformed = work/"malformed.yml"
    malformed.write_text(rule.read_text(encoding="utf-8").replace("condition: selection", "condition: missing_selection"), encoding="utf-8")
    check = subprocess.run(["sigma", "check", "--fail-on-error", "--fail-on-issues", str(malformed)],
                           capture_output=True, text=True, timeout=60)
    native.require(check.returncode != 0, "malformed Sigma rule accepted")
    return {"matched": matched, "malformed_returncode": check.returncode, "query": query}


def yara():
    import yara_x
    rule = yara_x.compile((RULES/"health.yar").read_text(encoding="utf-8"))
    cases = {"positive": lab.MARKER, "duplicate": lab.MARKER+b" "+lab.MARKER,
             "near": lab.NEAR, "short": lab.MARKER[:-1], "empty": b"",
             "benign_collision": b"training notes: "+lab.MARKER}
    counts = {}
    for name, data in cases.items():
        matches = rule.scan(data).matching_rules
        counts[name] = sum(len(pattern.matches) for match in matches for pattern in match.patterns)
    native.require(counts == {"positive": 1, "duplicate": 2, "near": 0,
                             "short": 0, "empty": 0, "benign_collision": 1}, f"YARA results {counts}")
    try:
        yara_x.compile("rule broken { condition: }")
    except yara_x.CompileError:
        rejected = True
    else:
        rejected = False
    native.require(rejected, "malformed YARA rule accepted")
    return {"pattern_counts": counts, "malformed_rejected": rejected}


def wazuh():
    # Synthetic logtest events only; original suite independently checks real EVE chaining.
    positive = json.dumps({"timestamp": "2026-01-01T00:00:00.000000+0000",
        "event_type": "alert", "src_ip": "192.0.2.10", "dest_ip": "198.51.100.20",
        "alert": {"signature_id": native.SID, "signature": "PNWC synthetic health marker", "severity": 3}})
    other = json.loads(positive)
    other["alert"]["signature_id"] = 1007999
    cases = {"positive": [positive], "duplicate": [positive, positive],
             "other_sid": [json.dumps(other)], "malformed": [positive[:-4]]}
    spec = {"location": "/var/log/suricata/eve.json", "log_format": "json",
            "cases": [{"id": name, "events": events} for name, events in cases.items()]}
    reply = json.loads(native.run(["docker", "exec", "-i", native.CONTAINER,
                 "/var/ossec/framework/python/bin/python3", "/tmp/pnwc_logtest_client.py"],
                 input=json.dumps(spec)))
    counts = {}
    for case in reply["cases"]:
        name = case["id"]
        native.require(len(case["replies"]) == len(cases[name]), "Wazuh reply count")
        count = 0
        for result in case["replies"]:
            data = result["data"]
            native.require(result.get("error") == 0 and data.get("codemsg", -1) >= 0, "Wazuh logtest error")
            rule = data.get("output", {}).get("rule", {})
            if str(rule.get("id")) == native.WID:
                native.require(data.get("alert") is True, "Wazuh alert flag")
                count += 1
        counts[name] = count
    native.require(counts == {"positive": 1, "duplicate": 2, "other_sid": 0, "malformed": 0}, f"Wazuh results {counts}")
    return {"lab_rule_matches": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--snort", action="store_true")
    group.add_argument("--core", action="store_true")
    parser.add_argument("--suricata-sudo", action="store_true")
    args = parser.parse_args()
    with args.evidence.open("x", encoding="utf-8") as handle:
        evidence = {"status": "error", "results": {}}
        try:
            with tempfile.TemporaryDirectory(prefix="stn-regression-") as directory:
                work = Path(directory)
                work.chmod(0o755)
                files = inputs()
                for name, data in files.items():
                    (work/(name+".pcap")).write_bytes(data)
                evidence["fixture_sha256"] = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
                evidence["rule_sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in RULES.iterdir()}
                if args.snort:
                    evidence["results"]["snort"] = snort(work)
                else:
                    evidence["results"]["sigma"] = sigma(work)
                    evidence["results"]["yara_x"] = yara()
                    evidence["results"]["suricata"] = suricata(work, args.suricata_sudo)
                    evidence["results"]["wazuh"] = wazuh()
                evidence["status"] = "pass"
        except Exception as exc:
            evidence["error"] = str(exc)
            if isinstance(exc, subprocess.CalledProcessError):
                evidence["stderr"] = (exc.stderr or "")[-4000:]
            raise
        finally:
            json.dump(evidence, handle, indent=2, sort_keys=True)
            handle.write("\n")


if __name__ == "__main__":
    main()
