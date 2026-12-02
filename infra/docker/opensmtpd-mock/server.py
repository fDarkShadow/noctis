#!/usr/bin/env python3
"""OpenSMTPD SMTP mock for CVE-2020-7247 (smtp_mailaddr sender injection).

Models the SMTP envelope of OpenSMTPD 6.6.1 (vuln) and 6.6.2 (patched):

vuln:    smtp_mailaddr() accepts a MAIL FROM whose local part is invalid as long
         as the domain part is empty (`<;cmd;>`). On delivery the sender is
         expanded into the MDA command line, which OpenSMTPD runs with
         `/bin/sh -c`, the message (prepended headers + body) on stdin. The mock
         does the same — with /bin/true standing in for mail.local — so a real
         exploit payload genuinely executes inside the container.
patched: an invalid local part is rejected (553 5.1.0 Sender address syntax
         error); only the null sender `<>` may have an empty local part.
         Nothing is ever executed.
"""
import os
import re
import select
import socket
import subprocess
import threading
import time
import uuid

VULN = os.environ.get("OPENSMTPD_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SMTP_PORT", "25"))
# Optional delay before the greeting (reverse DNS on a real server); a command
# sent before the greeting gets 503, as smtp_check_ehlo() does (!banner_sent).
GREETING_DELAY = int(os.environ.get("SMTP_GREETING_DELAY_MS", "0")) / 1000
HOSTNAME = "mail.noctis-mock"

# RFC 5322 atext + '.', as OpenSMTPD's valid_localpart()
LOCALPART_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]+$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-.]*[A-Za-z0-9])?$")


def parse_addr(arg):
    """Return the text between '<' and '>' of a MAIL FROM / RCPT TO argument."""
    m = re.match(r"^\s*<(.*)>", arg)
    return m.group(1) if m else None


def smtp_mailaddr(addr, mailfrom):
    """True when the address is accepted (OpenSMTPD smtp_mailaddr semantics)."""
    user, _, domain = addr.rpartition("@") if "@" in addr else (addr, "", "")
    if LOCALPART_RE.match(user or "") and (not domain or DOMAIN_RE.match(domain)):
        return True
    if VULN:
        # 6.6.1: "accept empty domain part" — the local part is never re-checked.
        return domain == ""
    # 6.6.2: only the null sender may be empty.
    return mailfrom and user == "" and domain == ""


def deliver(sender, rcpt, body):
    """Vuln-only: emulate the MDA — `sh -c "<mda> -f <sender> -- <user>"`."""
    now = time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime())
    msgid = uuid.uuid4().hex[:8]
    headers = (
        f"Return-Path: <{sender}>\n"
        f"Delivered-To: {rcpt}@{HOSTNAME}\n"
        f"Received: from noctis.test (scanner [127.0.0.1])\n"
        f"\tby {HOSTNAME} (OpenSMTPD) with ESMTP id {msgid}\n"
        f"\tfor <{rcpt}@{HOSTNAME}>;\n"
        f"\t{now}\n"
        f"Message-ID: <{msgid}@{HOSTNAME}>\n"
        f"Date: {now}\n"
    )
    # %{mbox.from} is user@smtpname; the user name follows it.
    cmd = f"/bin/true -f {sender}@{HOSTNAME} {rcpt}"
    try:
        subprocess.run(["/bin/sh", "-c", cmd], input=(headers + body).encode(),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    except Exception:
        pass


def handle(conn):
    early = False
    if GREETING_DELAY:
        time.sleep(GREETING_DELAY)
        early = bool(select.select([conn], [], [], 0)[0])
    conn.sendall(f"220 {HOSTNAME} ESMTP OpenSMTPD\r\n".encode())
    f = conn.makefile("rb")
    helo = False
    sender = None
    rcpts = []
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            upper = cmd.upper()
            if early:
                early = False
                conn.sendall(b"503 5.5.1 Invalid command: Command not allowed at this point.\r\n")
            elif upper.startswith("EHLO") or upper.startswith("HELO"):
                helo = True
                sender, rcpts = None, []
                conn.sendall(
                    f"250-{HOSTNAME} Hello noctis.test [127.0.0.1], pleased to meet you\r\n"
                    "250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-SIZE 36700160\r\n"
                    "250-DSN\r\n250 HELP\r\n".encode())
            elif upper.startswith("MAIL FROM:"):
                addr = parse_addr(cmd[10:])
                if not helo or sender is not None:
                    conn.sendall(b"503 5.5.1 Invalid command: Command not allowed at this point.\r\n")
                elif addr is None or not smtp_mailaddr(addr, True):
                    conn.sendall(b"553 5.1.0 Sender address syntax error\r\n")
                else:
                    sender = addr
                    conn.sendall(b"250 2.0.0 Ok\r\n")
            elif upper.startswith("RCPT TO:"):
                addr = parse_addr(cmd[8:])
                if sender is None:
                    conn.sendall(b"503 5.5.1 Invalid command: No MAIL FROM\r\n")
                elif addr is None or not smtp_mailaddr(addr, False):
                    conn.sendall(b"553 5.1.0 Recipient address syntax error\r\n")
                else:
                    rcpts.append(addr.split("@", 1)[0])
                    conn.sendall(b"250 2.1.5 Destination address valid: Recipient ok\r\n")
            elif upper == "DATA":
                if not rcpts:
                    conn.sendall(b"503 5.5.1 Invalid command: No recipient specified\r\n")
                    continue
                conn.sendall(b"354 Enter mail, end with \".\" on a line by itself\r\n")
                lines = []
                while True:
                    dl = f.readline()
                    if not dl:
                        return
                    dl = dl.decode("utf-8", "replace").rstrip("\r\n")
                    if dl == ".":
                        break
                    lines.append(dl[1:] if dl.startswith("..") else dl)
                body = "\n".join(lines) + "\n"
                conn.sendall(f"250 2.0.0 {uuid.uuid4().hex[:8]} Message accepted for delivery\r\n".encode())
                if VULN:
                    for r in rcpts:
                        threading.Thread(target=deliver, args=(sender, r, body), daemon=True).start()
                sender, rcpts = None, []
            elif upper == "RSET":
                sender, rcpts = None, []
                conn.sendall(b"250 2.0.0 Reset state\r\n")
            elif upper == "NOOP":
                conn.sendall(b"250 2.0.0 Ok\r\n")
            elif upper == "QUIT":
                conn.sendall(b"221 2.0.0 Bye\r\n")
                break
            else:
                conn.sendall(b"500 5.5.1 Invalid command: Command unrecognized\r\n")
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
