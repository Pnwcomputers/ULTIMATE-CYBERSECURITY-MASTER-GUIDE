#!/usr/bin/env python3
"""Minimal wazuh-logtest socket client, run INSIDE the lab manager container.

Speaks the same framing as Wazuh 4.14.11 framework/scripts/wazuh_logtest.py:
a 4-byte little-endian length header followed by a JSON request
{"version":1,"origin":{...},"command":"log_processing","parameters":{...}}
to the AF_UNIX stream socket /var/ossec/queue/sockets/logtest.

stdin : {"location": str, "log_format": str, "cases": [{"id": str, "events": [str, ...]}]}
        or {"probe": true} for a readiness check.
stdout: one JSON document with the raw per-event replies (no interpretation).

Each case gets a fresh logtest session (first request has no token); later
events in the same case reuse the returned token so frequency rules can see
earlier events. The session is removed afterwards.
"""
import json
import socket
import struct
import sys

LOGTEST_SOCKET = "/var/ossec/queue/sockets/logtest"
ORIGIN = {"name": "pnwc-detection-lab", "module": "pnwc-detection-lab"}


def send(payload):
    raw = json.dumps(payload).encode("utf-8")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.connect(LOGTEST_SOCKET)
        conn.sendall(struct.pack("<I", len(raw)) + raw)
        header = conn.recv(4, socket.MSG_WAITALL)
        size = struct.unpack("<I", header)[0]
        body = conn.recv(size, socket.MSG_WAITALL)
    finally:
        conn.close()
    return json.loads(body.decode("utf-8"))


def request(command, parameters):
    return send({"version": 1, "origin": ORIGIN, "command": command,
                 "parameters": parameters})


def main():
    spec = json.load(sys.stdin)
    if spec.get("probe"):
        reply = request("log_processing", {"location": "dummy", "log_format": "syslog",
                                           "event": "Hello"})
        token = (reply.get("data") or {}).get("token")
        if token:
            request("remove_session", {"location": "dummy", "log_format": "syslog",
                                       "event": "", "token": token})
        json.dump({"probe": reply}, sys.stdout)
        return 0
    out = {"cases": []}
    for case in spec["cases"]:
        token = None
        replies = []
        for event in case["events"]:
            params = {"location": spec["location"], "log_format": spec["log_format"],
                      "event": event}
            if token:
                params["token"] = token
            try:
                reply = request("log_processing", params)
            except Exception as exc:  # recorded, never hidden
                reply = {"client_error": repr(exc)}
            replies.append(reply)
            token = (reply.get("data") or {}).get("token") or token
        if token:
            try:
                request("remove_session", {"location": spec["location"],
                                           "log_format": spec["log_format"],
                                           "event": "", "token": token})
            except Exception:
                pass
        out["cases"].append({"id": case["id"], "replies": replies})
    json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
