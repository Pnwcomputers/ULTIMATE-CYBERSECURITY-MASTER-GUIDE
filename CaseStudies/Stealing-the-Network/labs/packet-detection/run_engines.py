"""Run native detection engines on generated, inert lab fixtures only."""
import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import fixtures

HERE = Path(__file__).resolve().parent
RULES = HERE / "rules"
SID, WID = 1007101, "100611"
CONTAINER_RULE = "/var/ossec/etc/rules/stn-wazuh.xml"


def command(args, **kwargs):
    result = subprocess.run([str(x) for x in args], capture_output=True,
                            text=True, timeout=180, check=True, **kwargs)
    return result.stdout


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sigma_case(work):
    rule = RULES / "stn-process.yml"
    command(["sigma", "check", "--fail-on-error", "--fail-on-issues", rule])
    query = command(["sigma", "convert", "-t", "sqlite", "-O", "collate_nocase=true", rule]).strip()
    with sqlite3.connect(":memory:") as con:
        con.execute('CREATE TABLE logs (fixture_id TEXT, Image TEXT, CommandLine TEXT)')
        for name in ("positive", "negative"):
            event = json.loads((work / (name + ".json")).read_text(encoding="utf-8"))
            con.execute("INSERT INTO logs VALUES (?, ?, ?)", (name, event["Image"], event["CommandLine"]))
        cursor = con.execute(query)
        index = [col[0] for col in cursor.description].index("fixture_id")
        matched = [row[index] for row in cursor.fetchall()]
    require(matched == ["positive"], "Sigma sqlite positive/negative mismatch")
    return {"query": query, "matched": matched, "sigma_cli": importlib.metadata.version("sigma-cli"),
            "pysigma": importlib.metadata.version("pySigma"),
            "backend": importlib.metadata.version("pySigma-backend-sqlite")}


def yara_case(work):
    import yara_x
    compiled = yara_x.compile((RULES / "stn-file.yar").read_text(encoding="utf-8"))
    matches = {}
    for name in ("positive", "negative"):
        matches[name] = [rule.identifier for rule in compiled.scan((work / (name + ".txt")).read_bytes()).matching_rules]
    require(matches == {"positive": ["PNWC_STN_Lab_Marker"], "negative": []}, "YARA-X match mismatch")
    return {"matches": matches, "version": importlib.metadata.version("yara-x")}


def suricata_case(work, use_sudo):
    prefix = ["sudo", "-n"] if use_sudo else []
    version = command(["suricata", "-V"]).strip()
    alerts = {}
    for name in ("positive", "negative"):
        out = work / ("suricata-" + name)
        out.mkdir()
        command(prefix + ["suricata", "-r", work / (name + ".pcap"), "-c", "/etc/suricata/suricata.yaml",
                          "-S", RULES / "stn-dns.rules", "-l", out, "-k", "all", "--runmode", "single"])
        if use_sudo:
            command(prefix + ["chmod", "-R", "a+rX", out])
        alerts[name] = [event for event in read_jsonl(out / "eve.json") if event.get("event_type") == "alert"]
    sids = {name: [event["alert"]["signature_id"] for event in rows] for name, rows in alerts.items()}
    require(sids == {"positive": [SID], "negative": []}, "Suricata alert SID mismatch")
    return {"version": version, "sids": sids}, alerts["positive"][0]


def wazuh_case(alert):
    # This exact container and its logtest client are prepared by the canonical CI lab.
    container = "pnwc-wazuh-lab"
    digest = hashlib.sha256((RULES / "stn-wazuh.xml").read_bytes()).hexdigest()
    loaded = command(["docker", "exec", container, "sha256sum", CONTAINER_RULE]).split()[0]
    require(digest == loaded, "Wazuh loaded rule hash mismatch")
    other = json.loads(json.dumps(alert))
    other["alert"]["signature_id"] = 1007999
    spec = {"location": "stn-synthetic", "log_format": "json",
            "cases": [{"id": "positive", "events": [json.dumps(alert)]},
                      {"id": "negative", "events": [json.dumps(other)]}]}
    raw = command(["docker", "exec", "-i", container, "/var/ossec/framework/python/bin/python3",
                   "/tmp/pnwc_logtest_client.py"], input=json.dumps(spec))
    ids = {}
    for case in json.loads(raw)["cases"]:
        require(len(case["replies"]) == 1, "Wazuh reply count mismatch")
        reply = case["replies"][0]
        require(reply.get("error") == 0, "Wazuh logtest error")
        data = reply["data"]
        require(data.get("codemsg", -1) >= 0, "Wazuh logtest codemsg error")
        rule = data.get("output", {}).get("rule", {})
        ids[case["id"]] = str(rule.get("id", ""))
        if case["id"] == "positive":
            require(data.get("alert") is True and rule.get("level") == 5, "Wazuh positive alert/level mismatch")
    require(set(ids) == {"positive", "negative"} and ids["positive"] == WID and ids["negative"] != WID,
            "Wazuh rule ID mismatch")
    return {"rule_ids": ids, "loaded_sha256": loaded, "negative_origin": "synthetic other-SID copy",
            "version": command(["docker", "exec", container, "/var/ossec/bin/wazuh-control", "info"]).strip()}


def tshark_case(work):
    expression = 'dns.flags.response == 0 && dns.qry.name == "' + fixtures.NAME + '"'
    frames = {}
    for name in ("positive", "negative"):
        output = command(["tshark", "-n", "-r", work / (name + ".pcap"), "-Y", expression,
                          "-T", "fields", "-e", "frame.number"])
        frames[name] = [int(line) for line in output.split()]
    require(frames == {"positive": [1], "negative": []}, "TShark frame mismatch")
    return {"frames": frames, "version": command(["tshark", "--version"]).splitlines()[0]}


def zeek_case(work):
    names = {}
    for name in ("positive", "negative"):
        out = work / ("zeek-" + name)
        out.mkdir()
        command(["zeek", "-r", work / (name + ".pcap"), "LogAscii::use_json=T"], cwd=out)
        names[name] = sorted(row["query"] for row in read_jsonl(out / "dns.log"))
    require(names == {"positive": [fixtures.NAME], "negative": sorted([fixtures.NEAR, "ordinary.example.test"])},
            "Zeek query mismatch")
    return {"queries": names, "version": command(["zeek", "--version"]).strip()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--engines", action="store_true", help="require all four detection engines")
    parser.add_argument("--suricata-sudo", action="store_true")
    parser.add_argument("--tshark", action="store_true")
    parser.add_argument("--zeek", action="store_true")
    args = parser.parse_args()
    # Exclusive output; never overwrite an evidence record.
    with args.evidence.open("x", encoding="utf-8") as output:
        record = {"python": platform.python_version(), "github_sha": os.getenv("GITHUB_SHA"),
                  "github_run_id": os.getenv("GITHUB_RUN_ID"), "results": {},
                  "rule_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(RULES.iterdir())},
                  "status": "error"}
        try:
            with tempfile.TemporaryDirectory(prefix="pnwc-stn-") as directory:
                work = Path(directory)
                inputs = fixtures.evidence()
                hashes = {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()}
                require(hashes == json.loads((HERE / "expected-hashes.json").read_text(encoding="utf-8")),
                        "fixture hash mismatch")
                record["fixture_sha256"] = hashes
                for name, data in inputs.items():
                    (work / name).write_bytes(data)
                if args.engines:
                    record["results"]["sigma"] = sigma_case(work)
                    record["results"]["yara_x"] = yara_case(work)
                    record["results"]["suricata"], alert = suricata_case(work, args.suricata_sudo)
                    record["results"]["wazuh"] = wazuh_case(alert)
                if args.tshark:
                    record["results"]["tshark"] = tshark_case(work)
                if args.zeek:
                    record["results"]["zeek"] = zeek_case(work)
                record["status"] = "pass"
        except Exception as exc:
            record["error"] = str(exc)
            if isinstance(exc, subprocess.CalledProcessError):
                record["stderr"] = (exc.stderr or "")[-4000:]
            raise
        finally:
            record["not_run"] = sorted(set(["sigma", "yara_x", "suricata", "wazuh", "tshark", "zeek"]) - set(record["results"]))
            json.dump(record, output, indent=2, sort_keys=True)
            output.write("\n")


if __name__ == "__main__":
    main()
