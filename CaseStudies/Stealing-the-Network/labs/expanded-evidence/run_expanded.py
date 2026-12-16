"""Native regression checks for generated captures and benign detection fixtures."""
import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from pathlib import Path

import capture_library as lab

HERE = Path(__file__).resolve().parent
RULES = HERE / "rules"
SID = 1007201
WID = "100621"
CONTAINER = "pnwc-wazuh-lab"


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True,
                          check=True, timeout=180, **kwargs).stdout


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sigma(work):
    rule = RULES / "health-sigma.yml"
    run(["sigma", "check", "--fail-on-error", "--fail-on-issues", rule])
    query = run(["sigma", "convert", "-t", "sqlite", "-O", "collate_nocase=true", rule]).strip()
    with sqlite3.connect(":memory:") as con:
        con.execute("CREATE TABLE logs (fixture_id TEXT, Image TEXT, CommandLine TEXT)")
        for name in ("positive", "negative"):
            event = json.loads((work / ("health-"+name+".json")).read_text(encoding="utf-8"))
            con.execute("INSERT INTO logs VALUES (?, ?, ?)", (name, event["Image"], event["CommandLine"]))
        cursor = con.execute(query)
        index = [item[0] for item in cursor.description].index("fixture_id")
        matches = [row[index] for row in cursor.fetchall()]
    require(matches == ["positive"], "Sigma match mismatch")
    return {"matches": matches, "query": query,
            "version": importlib.metadata.version("sigma-cli"),
            "backend": importlib.metadata.version("pySigma-backend-sqlite")}


def yara(work):
    import yara_x
    rule = yara_x.compile((RULES / "health.yar").read_text(encoding="utf-8"))
    matches = {name: [m.identifier for m in rule.scan((work / ("health-"+name+".txt")).read_bytes()).matching_rules]
               for name in ("positive", "negative")}
    require(matches == {"positive": ["PNWC_STN_Health_Marker"], "negative": []}, "YARA-X match mismatch")
    return {"matches": matches, "version": importlib.metadata.version("yara-x")}


def suricata(work, sudo):
    prefix = ["sudo", "-n"] if sudo else []
    alerts = {}
    for name in ("positive", "negative"):
        out = work / ("suricata-"+name)
        out.mkdir()
        run(prefix + ["suricata", "-r", work / ("health-"+name+".pcap"), "-c", "/etc/suricata/suricata.yaml",
                      "-S", RULES / "health-suricata.rules", "-l", out, "-k", "all", "--runmode", "single"])
        if sudo:
            run(prefix + ["chmod", "-R", "a+rX", out])
        alerts[name] = [row for row in read_jsonl(out / "eve.json") if row.get("event_type") == "alert"]
    ids = {name: [row["alert"]["signature_id"] for row in rows] for name, rows in alerts.items()}
    require(ids == {"positive": [SID], "negative": []}, "Suricata SID mismatch")
    return {"sids": ids, "version": run(["suricata", "-V"]).strip()}, alerts["positive"][0]


def wazuh(alert):
    expected = hashlib.sha256((RULES / "health-wazuh.xml").read_bytes()).hexdigest()
    loaded = run(["docker", "exec", CONTAINER, "sha256sum", "/var/ossec/etc/rules/health-wazuh.xml"]).split()[0]
    require(expected == loaded, "Wazuh rule hash mismatch")
    negative = json.loads(json.dumps(alert))
    negative["alert"]["signature_id"] = 1007999
    spec = {"location": "/var/log/suricata/eve.json", "log_format": "json", "cases": [
        {"id": "positive", "events": [json.dumps(alert)]},
        {"id": "negative", "events": [json.dumps(negative)]}]}
    reply = json.loads(run(["docker", "exec", "-i", CONTAINER, "/var/ossec/framework/python/bin/python3",
                           "/tmp/pnwc_logtest_client.py"], input=json.dumps(spec)))
    ids = {}
    for case in reply["cases"]:
        require(len(case["replies"]) == 1, "Wazuh reply count")
        result = case["replies"][0]
        data = result["data"]
        require(result.get("error") == 0 and data.get("codemsg", -1) >= 0, "Wazuh error")
        rule = data.get("output", {}).get("rule", {})
        ids[case["id"]] = str(rule.get("id", ""))
        if case["id"] == "positive":
            require(data.get("alert") is True and rule.get("level") == 5, "Wazuh alert/level")
    require(set(ids) == {"positive", "negative"} and ids["positive"] == WID and ids["negative"] != WID,
            "Wazuh ID mismatch")
    return {"ids": ids, "loaded_sha256": loaded, "negative_origin": "other-SID synthetic copy",
            "version": run(["docker", "exec", CONTAINER, "/var/ossec/bin/wazuh-control", "info"]).strip()}


def tshark(work):
    selected = {}
    for name, expression, expected in (
        ("tls", "tls.handshake.type == 1", ["4"]),
        ("wireless", "wlan.fc.type_subtype == 8", ["1", "2"]),
    ):
        output = run(["tshark", "-n", "-r", work / (name+".pcap"), "-Y", expression,
                      "-T", "fields", "-e", "frame.number"]).split()
        require(output == expected, "TShark frame mismatch: "+name)
        selected[name] = output
    return {"frames": selected, "version": run(["tshark", "--version"]).splitlines()[0]}


def snort(work, config):
    matches = {}
    for name in ("positive", "negative"):
        output = run(["snort", "-q", "-c", config, "-r", work / ("health-"+name+".pcap"),
                      "-R", RULES / "health-snort.rules", "-A", "alert_fast"])
        matches[name] = len(re.findall(r"\[1:1007201:1\]", output))
    require(matches == {"positive": 1, "negative": 0}, "Snort SID mismatch")
    return {"matches": matches, "version": run(["snort", "-V"]).strip()}


def zeek(work, image=None):
    # Use the prior deterministic DNS fixture pair, not the new UDP health marker.
    import importlib.util
    source = HERE.parent / "packet-detection" / "fixtures.py"
    spec = importlib.util.spec_from_file_location("dns_fixtures", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    results = {}
    for name in ("positive", "negative"):
        out = work / ("zeek-"+name)
        out.mkdir()
        capture = out / "input.pcap"
        capture.write_bytes(module.evidence()[name+".pcap"])
        if image:
            output = run(["docker", "run", "--pull", "never", "--rm", "--network", "none", "--cap-drop", "ALL",
                          "--user", f"{os.getuid()}:{os.getgid()}", "--workdir", "/work",
                          "--mount", f"type=bind,src={out},dst=/work",
                          "--mount", f"type=bind,src={RULES},dst=/rules,readonly",
                          "--entrypoint", "/usr/local/zeek/bin/zeek", image,
                          "-r", "/work/input.pcap", "LogAscii::use_json=T", "/rules/stn-dns.zeek"])
        else:
            output = run(["zeek", "-r", capture, "LogAscii::use_json=T", RULES / "stn-dns.zeek"], cwd=out)
        count = output.splitlines().count("PNWC_STN_DNS_MATCH")
        rows = read_jsonl(out / "dns.log")
        conns = {row["uid"] for row in read_jsonl(out / "conn.log")}
        require(all(row["uid"] in conns for row in rows), "Zeek UID join mismatch")
        names = sorted(row["query"] for row in rows)
        require(count == (1 if name == "positive" else 0), "Zeek marker mismatch")
        require(names == ([module.NAME] if name == "positive" else sorted([module.NEAR, "ordinary.example.test"])),
                "Zeek DNS query mismatch")
        results[name] = {"matches": count, "queries": names, "joined_rows": len(rows),
                         "pcap_sha256": hashlib.sha256(capture.read_bytes()).hexdigest()}
    version_cmd = (["docker", "run", "--pull", "never", "--rm", "--network", "none", "--cap-drop", "ALL",
                    "--entrypoint", "/usr/local/zeek/bin/zeek", image, "--version"]
                   if image else ["zeek", "--version"])
    return {"results": results, "version": run(version_cmd).strip(), "image": image}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--suricata-sudo", action="store_true")
    parser.add_argument("--tshark", action="store_true")
    parser.add_argument("--snort-config", type=Path)
    parser.add_argument("--zeek", action="store_true")
    parser.add_argument("--zeek-image", choices=["zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"])
    args = parser.parse_args()
    if not any((args.core, args.tshark, args.snort_config, args.zeek, args.zeek_image)):
        parser.error("select at least one engine group")
    with args.evidence.open("x", encoding="utf-8") as handle:
        record = {"github_sha": os.getenv("GITHUB_SHA"), "status": "error", "results": {},
                  "rule_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in RULES.iterdir()}}
        try:
            with tempfile.TemporaryDirectory(prefix="stn-expanded-") as directory:
                work = Path(directory)
                files, _ = lab.build()
                record["fixture_sha256"] = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
                for name, data in files.items():
                    (work / name).write_bytes(data)
                if args.core:
                    record["results"]["sigma"] = sigma(work)
                    record["results"]["yara_x"] = yara(work)
                    record["results"]["suricata"], alert = suricata(work, args.suricata_sudo)
                    record["results"]["wazuh"] = wazuh(alert)
                if args.tshark:
                    record["results"]["tshark"] = tshark(work)
                if args.snort_config:
                    record["results"]["snort"] = snort(work, args.snort_config.resolve())
                if args.zeek or args.zeek_image:
                    record["results"]["zeek"] = zeek(work, args.zeek_image)
                record["status"] = "pass"
        except Exception as exc:
            record["error"] = str(exc)
            if isinstance(exc, subprocess.CalledProcessError):
                record["stderr"] = (exc.stderr or "")[-4000:]
            raise
        finally:
            record["not_run"] = sorted(set(("sigma", "yara_x", "suricata", "wazuh", "tshark", "snort", "zeek")) - set(record["results"]))
            json.dump(record, handle, indent=2, sort_keys=True)
            handle.write("\n")


if __name__ == "__main__":
    main()
