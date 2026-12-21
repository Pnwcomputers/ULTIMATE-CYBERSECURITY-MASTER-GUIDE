#!/usr/bin/env python3
"""
bench_mail.py — PNWC Bench report mailer v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Emails a finished bench session: the summary in the message body, the
reports (SUMMARY, FINDINGS_REPORT, per-test reports) as attachments, and
a zip of the whole session folder (logs, telemetry CSVs) when it fits.

It sends through any SMTP server. For a Proton Mail address it sends
through Proton Mail Bridge running on this PC (127.0.0.1:1025, STARTTLS,
the Bridge password - not the Proton account password).

  python3 bench_mail.py --setup              # sender, recipient, SMTP details
  python3 bench_mail.py --test               # send a test message
  python3 bench_mail.py --send ~/Documents/bench_sessions/<folder>
  python3 bench_mail.py --send-latest        # the newest session

Settings live in ~/.config/pnwc-bench/mail.json (mode 600) of the desktop
user, also when run with sudo. bench_menu.py uses this module for its
"Email the report" item and the automatic email after each run.

Uses only the Python standard library.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import io
import ipaddress
import json
import mimetypes
import os
import pwd
import shutil
import smtplib
import socket
import ssl
import sys
import zipfile
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

SCRIPT = "bench_mail.py v1.0"

DEFAULTS = {
    "from": "",
    "to": "",
    "host": "127.0.0.1",
    "port": 1025,
    "security": "starttls",      # starttls | ssl | none
    "username": "",
    "password": "",
    "auto_send": True,            # email the session after each menu run
    "attach_zip": True,           # zip of the whole session folder, if it fits
    "max_mb": 20,                 # Proton accepts 25 MB per message, encoding adds ~35%
}

# Report files attached on their own (zip carries everything else).
REPORT_PREFIXES = ("SUMMARY", "FINDINGS_REPORT", "CPU_Report", "RAM_Report", "NVIDIA_GPU_Report",
                   "AMD_GPU_Report", "GPU_Report", "Soak_Report", "Inventory", "Storage_Health")
REPORT_EXTS = (".md", ".html", ".txt")


# ── Settings ───────────────────────────────────────────────────────────────────

def desktop_home() -> str:
    """Home of the person at the desk, also under sudo."""
    name = os.environ.get("SUDO_USER") or os.environ.get("PKEXEC_UID")
    if name and os.geteuid() == 0:
        try:
            ent = pwd.getpwuid(int(name)) if name.isdigit() else pwd.getpwnam(name)
            return ent.pw_dir
        except (KeyError, ValueError):
            pass
    return os.path.expanduser("~")


def config_path() -> str:
    return os.path.join(desktop_home(), ".config", "pnwc-bench", "mail.json")


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(config_path()) as fh:
            cfg.update(json.load(fh))
    except (OSError, json.JSONDecodeError):
        pass
    return cfg


def configured(cfg: dict | None = None) -> bool:
    cfg = cfg or load_config()
    return bool(cfg.get("from") and cfg.get("to") and cfg.get("host"))


def save_config(cfg: dict) -> str:
    path = config_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(cfg, fh, indent=2)
    os.chmod(path, 0o600)
    # Under sudo, keep the folder and file owned by the desktop user.
    sudo_user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and sudo_user:
        try:
            ent = pwd.getpwnam(sudo_user)
            for p in (os.path.dirname(os.path.dirname(path)), os.path.dirname(path), path):
                if p.startswith(ent.pw_dir):
                    shutil.chown(p, ent.pw_name, ent.pw_gid)
        except (KeyError, OSError):
            pass
    return path


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        print()
        raise KeyboardInterrupt from None
    return val or default


def setup(interactive_password: bool = True) -> dict:
    """Ask for the mail settings and save them."""
    cfg = load_config()
    print("\nEmail settings for bench reports (Enter keeps the value in brackets).")
    print("Proton Mail: install and sign in to Proton Mail Bridge first, then use")
    print("host 127.0.0.1, port 1025, STARTTLS, and the Bridge password it shows.\n")
    cfg["from"] = _ask("  Send from (your sending address)", cfg["from"])
    cfg["to"] = _ask("  Send reports to (commas for several)", cfg["to"])
    cfg["host"] = _ask("  SMTP host", cfg["host"])
    port = _ask("  SMTP port", str(cfg["port"]))
    cfg["port"] = int(port) if port.isdigit() else cfg["port"]
    sec = _ask("  Security: starttls / ssl / none", cfg["security"]).lower()
    cfg["security"] = sec if sec in ("starttls", "ssl", "none") else cfg["security"]
    cfg["username"] = _ask("  SMTP username", cfg["username"] or cfg["from"])
    if interactive_password:
        have = " (Enter keeps the saved one)" if cfg["password"] else ""
        pw = getpass.getpass(f"  SMTP password / Bridge password{have}: ").strip()
        if pw:
            cfg["password"] = pw
    auto = _ask("  Email each session automatically after a run? y/n", "y" if cfg["auto_send"] else "n")
    cfg["auto_send"] = auto.lower().startswith("y")
    path = save_config(cfg)
    print(f"\n  Saved to {path} (readable only by you).")
    return cfg


# ── Building the message ───────────────────────────────────────────────────────

def _read(path: str) -> str:
    try:
        with open(path, errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _session_info(session: str) -> dict:
    try:
        with open(os.path.join(session, "session.json")) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {}


def report_files(session: str) -> list[str]:
    out = []
    for name in sorted(os.listdir(session)):
        path = os.path.join(session, name)
        if os.path.isfile(path) and name.startswith(REPORT_PREFIXES) and name.endswith(REPORT_EXTS):
            out.append(path)
    return out


def zip_session(session: str) -> bytes:
    buf = io.BytesIO()
    base = os.path.basename(os.path.normpath(session))
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for root, _dirs, files in os.walk(session):
            for name in sorted(files):
                full = os.path.join(root, name)
                try:
                    zf.write(full, os.path.join(base, os.path.relpath(full, session)))
                except OSError:
                    pass
    return buf.getvalue()


def subject_for(session: str, info: dict) -> str:
    job = info.get("job") or {}
    who = job.get("client") or info.get("client") or "bench"
    ticket = f" #{job['ticket']}" if job.get("ticket") else ""
    verdict = info.get("verdict") or "?"
    stages = ", ".join(info.get("planned") or list(info.get("stages") or {})) or "no tests"
    return f"[PNWC Bench] {who}{ticket} - {verdict} - {stages}"


def build_message(cfg: dict, session: str, note: str = "") -> tuple[EmailMessage, list[str]]:
    """Return the message and a list of warnings (things left out)."""
    session = os.path.abspath(session)
    info = _session_info(session)
    warnings: list[str] = []
    msg = EmailMessage()
    msg["From"] = cfg["from"]
    msg["To"] = cfg["to"]
    msg["Subject"] = subject_for(session, info)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(cfg["from"].split("@")[-1] or "localhost"))

    job = info.get("job") or {}
    lines = [
        f"Bench session: {os.path.basename(session)}",
        f"Host: {socket.gethostname()}    Sent: {datetime.datetime.now():%Y-%m-%d %H:%M}",
        f"Client: {job.get('client') or '-'}    Ticket: {job.get('ticket') or '-'}",
        f"Device: {job.get('device') or '-'}    Technician: {job.get('technician') or '-'}",
        f"Overall verdict: {info.get('verdict') or '?'}",
    ]
    if note:
        lines += ["", note]
    summary = _read(os.path.join(session, "FINDINGS_REPORT.md")) or _read(os.path.join(session, "SUMMARY.md"))
    if summary:
        lines += ["", "-" * 70, "", summary.strip()]
    else:
        lines += ["", "(No SUMMARY.md in this session yet.)"]
    lines += ["", "-" * 70, f"Session folder on the bench: {session}", f"Sent by {SCRIPT}"]
    msg.set_content("\n".join(lines) + "\n")

    limit = int(cfg.get("max_mb") or 20) * 1024 * 1024
    used = 0
    for path in report_files(session):
        data = open(path, "rb").read()
        if used + len(data) > limit:
            warnings.append(f"left out {os.path.basename(path)} (size limit)")
            continue
        ctype = mimetypes.guess_type(path)[0] or "text/plain"
        if ctype == "text/markdown":
            ctype = "text/plain"
        maintype, subtype = ctype.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=os.path.basename(path))
        used += len(data)

    if cfg.get("attach_zip", True):
        blob = zip_session(session)
        if used + len(blob) <= limit:
            msg.add_attachment(blob, maintype="application", subtype="zip",
                               filename=f"{os.path.basename(session)}.zip")
        else:
            warnings.append(f"left out the session zip ({len(blob) / 1048576:.1f} MB, over the "
                            f"{cfg.get('max_mb')} MB limit); the reports are attached")
    return msg, warnings


# ── Sending ────────────────────────────────────────────────────────────────────

def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _tls_context(host: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if _is_local(host):
        # Proton Mail Bridge listens on loopback with its own self-signed
        # certificate; the connection never leaves this PC.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send(cfg: dict, msg: EmailMessage, timeout: int = 60) -> None:
    host, port, sec = cfg["host"], int(cfg["port"]), cfg.get("security", "starttls")
    if sec == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout, context=_tls_context(host))
    else:
        server = smtplib.SMTP(host, port, timeout=timeout)
    with server:
        server.ehlo()
        if sec == "starttls":
            server.starttls(context=_tls_context(host))
            server.ehlo()
        if cfg.get("username") and cfg.get("password"):
            server.login(cfg["username"], cfg["password"])
        server.send_message(msg)


def explain(exc: Exception, cfg: dict) -> str:
    if isinstance(exc, ConnectionRefusedError) or "Connection refused" in str(exc):
        hint = " Is Proton Mail Bridge running and signed in?" if _is_local(cfg["host"]) else ""
        return f"could not reach {cfg['host']}:{cfg['port']}.{hint}"
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return ("the server refused the login. For Proton Mail Bridge use the Bridge password "
                "(Bridge > account > Mailbox details), not the Proton account password.")
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return f"the server refused the recipient {cfg['to']}."
    return f"{type(exc).__name__}: {exc}"


def send_session(session: str, note: str = "", cfg: dict | None = None, quiet: bool = False) -> bool:
    """Email one session folder. Returns True when it was sent."""
    cfg = cfg or load_config()
    if not configured(cfg):
        if not quiet:
            print("[!] Email is not set up yet: run  python3 bench_mail.py --setup")
        return False
    if not os.path.isdir(session):
        print(f"[!] No session folder at {session}")
        return False
    try:
        msg, warnings = build_message(cfg, session, note)
        send(cfg, msg)
    except Exception as exc:  # noqa: BLE001 - report any failure, never crash the bench
        print(f"[!] Email not sent: {explain(exc, cfg)}")
        return False
    for w in warnings:
        print(f"    note: {w}")
    print(f"  Emailed to {cfg['to']}: {msg['Subject']}")
    return True


def send_test(cfg: dict | None = None) -> bool:
    cfg = cfg or load_config()
    if not configured(cfg):
        print("[!] Email is not set up yet: run  python3 bench_mail.py --setup")
        return False
    msg = EmailMessage()
    msg["From"], msg["To"] = cfg["from"], cfg["to"]
    msg["Subject"] = f"[PNWC Bench] Test message from {socket.gethostname()}"
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(cfg["from"].split("@")[-1] or "localhost"))
    msg.set_content(f"Bench report email works.\n\nSent {datetime.datetime.now():%Y-%m-%d %H:%M} by {SCRIPT} "
                    f"through {cfg['host']}:{cfg['port']} ({cfg['security']}).\n")
    try:
        send(cfg, msg)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] Test email not sent: {explain(exc, cfg)}")
        return False
    print(f"  Test email sent to {cfg['to']}.")
    return True


def latest_session() -> str:
    parent = os.path.join(desktop_home(), "Documents", "bench_sessions")
    try:
        dirs = sorted(d for d in os.listdir(parent) if os.path.isfile(os.path.join(parent, d, "session.json")))
    except OSError:
        dirs = []
    return os.path.join(parent, dirs[-1]) if dirs else ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Email PNWC bench session reports")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--setup", action="store_true", help="Set sender, recipient and SMTP details")
    g.add_argument("--test", action="store_true", help="Send a test message")
    g.add_argument("--send", metavar="DIR", help="Email one session folder")
    g.add_argument("--send-latest", action="store_true", help="Email the newest session")
    g.add_argument("--show", action="store_true", help="Print the settings (password hidden)")
    ap.add_argument("--note", default="", help="Extra line for the message body")
    args = ap.parse_args()

    try:
        if args.setup:
            cfg = setup()
            if _ask("\n  Send a test message now? y/n", "y").lower().startswith("y"):
                return 0 if send_test(cfg) else 1
            return 0
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    if args.show:
        cfg = load_config()
        cfg["password"] = "(set)" if cfg["password"] else "(not set)"
        print(f"{config_path()}\n{json.dumps(cfg, indent=2)}")
        return 0
    if args.test:
        return 0 if send_test() else 1
    session = args.send or latest_session()
    if not session:
        print("[!] No bench sessions found.")
        return 1
    return 0 if send_session(session, args.note) else 1


if __name__ == "__main__":
    sys.exit(main())
