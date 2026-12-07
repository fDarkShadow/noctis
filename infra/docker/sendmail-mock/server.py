#!/usr/bin/env python3
"""Sendmail SMTP mock for CVE-1999-0095 (DEBUG command enabled).

vuln:    Sendmail 5.x — HELO only (no ESMTP), DEBUG answers "200 Debug set" and
         switches the session to debug mode, in which a program recipient
         RCPT TO:<"|cmd"> is accepted from a remote client. On delivery the mock
         does what Sendmail does: it prepends its headers and pipes the message
         into `/bin/sh -c cmd`, so a real exploit payload genuinely executes
         inside the container.
patched: Sendmail 8.x — DEBUG is "500 5.5.1 Command unrecognized" and a
         program recipient is refused ("550 5.7.1 Cannot mail directly to
         programs"). Nothing is ever executed.
wiz:     Sendmail 5.x with WIZ enabled: WIZ answers
         "250 Please pass, oh mighty wizard" (CVE-1999-0145).
relay:   Sendmail 8.x that accepts any external RCPT and answers DATA 354
         (CVE-2002-1278 / CVE-2003-0285). A body is read but never delivered.
wizall:  relay that answers 250 to every command — must produce no finding.
smtpdebug: Sendmail 8.x built with -DSMTPDEBUG — DEBUG answers
         "200 2.0.0 Debug set" but program recipients are still refused.
         Must produce no finding (inventory host *_smtpdebug).
"""
import os
import re
import socket
import subprocess
import threading
import time
import uuid

MODE = os.environ.get("SENDMAIL_MODE", "patched")
VULN = MODE == "vuln"
SMTPDEBUG = MODE == "smtpdebug"
WIZ = MODE == "wiz"          # CVE-1999-0145: WIZ answers 250, no ESMTP
RELAY = MODE == "relay"      # CVE-2002-1278 / CVE-2003-0285: Sendmail 8.x relaying for anyone
WIZALL = MODE == "wizall"    # relay answering 250 to every line (control must reject it)
PORT = int(os.environ.get("SMTP_PORT", "25"))
HOSTNAME = "mail.noctis-mock"


def parse_addr(arg):
    m = re.match(r"^\s*<(.*)>\s*$", arg)
    return m.group(1) if m else arg.strip()


def deliver(sender, prog, body_lines):
    """Vuln-only: Sendmail's program mailer — `sh -c prog`, message on stdin."""
    now = time.strftime("%a, %d %b %y %H:%M:%S GMT", time.gmtime())
    qid = uuid.uuid4().hex[:6].upper()
    # The client's own header block ends at its first blank line.
    try:
        split = body_lines.index("")
        client_headers, body = body_lines[:split], body_lines[split + 1:]
    except ValueError:
        client_headers, body = [], body_lines
    msg = (
        f"Received: from noctis.test by {HOSTNAME} (5.61/1.2)\n"
        f"\tid AA{qid}; {now}\n"
        f"Date: {now}\n"
        f"From: {sender}\n"
        f"Message-Id: <8812030000.AA{qid}@{HOSTNAME}>\n"
        + "".join(h + "\n" for h in client_headers)
        + "Apparently-To: program\n"
        + "\n"
        + "".join(b + "\n" for b in body)
    )
    try:
        subprocess.run(["/bin/sh", "-c", prog], input=msg.encode(),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    except Exception:
        pass


def handle(conn):
    if VULN or WIZ or WIZALL:
        greeting = f"220 {HOSTNAME} Sendmail 5.61/1.2 ready at Sat, 3 Dec 88 00:00:00 GMT\r\n"
    else:
        greeting = f"220 {HOSTNAME} ESMTP Sendmail 8.18.1/8.18.1; Fri, 4 Dec 2026 00:00:00 GMT\r\n"
    conn.sendall(greeting.encode())
    f = conn.makefile("rb")
    debug = False
    sender = None
    progs = []
    relay_rcpts = []
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            upper = cmd.upper()
            verb = upper.split(" ", 1)[0]
            if WIZALL and verb != "QUIT":
                conn.sendall(b"250 OK\r\n")
            elif WIZ and verb == "WIZ":
                conn.sendall(b"250 Please pass, oh mighty wizard\r\n")
            elif verb == "HELO":
                conn.sendall(f"250 {HOSTNAME} Hello noctis.test, pleased to meet you\r\n".encode())
            elif verb == "EHLO":
                if VULN:
                    conn.sendall(b"500 Command unrecognized\r\n")
                else:
                    conn.sendall(f"250-{HOSTNAME} Hello noctis.test [127.0.0.1], pleased to meet you\r\n"
                                 "250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 HELP\r\n".encode())
            elif verb == "DEBUG":
                if SMTPDEBUG:
                    conn.sendall(b"200 2.0.0 Debug set\r\n")
                elif VULN:
                    debug = True
                    conn.sendall(b"200 Debug set\r\n")
                else:
                    conn.sendall(b"500 5.5.1 Command unrecognized: \"DEBUG\"\r\n")
            elif upper.startswith("MAIL FROM:"):
                sender = parse_addr(cmd[10:])
                progs = []
                relay_rcpts = []
                conn.sendall(f"250 <{sender}>... Sender ok\r\n".encode())
            elif upper.startswith("RCPT TO:"):
                addr = parse_addr(cmd[8:])
                if sender is None:
                    conn.sendall(b"503 Need MAIL before RCPT\r\n")
                    continue
                if RELAY:
                    relay_rcpts.append(addr)
                    conn.sendall(f"250 2.1.5 <{addr}>... Recipient ok\r\n".encode())
                    continue
                unq = addr[1:-1] if addr.startswith('"') and addr.endswith('"') else addr
                if unq.startswith("|"):
                    if VULN and debug:
                        progs.append(unq[1:])
                        conn.sendall(f"250 {addr}... Recipient ok\r\n".encode())
                    else:
                        conn.sendall(f"550 5.7.1 {addr}... Cannot mail directly to programs\r\n".encode())
                else:
                    conn.sendall(f"550 5.1.1 <{addr}>... User unknown\r\n".encode())
            elif verb == "DATA" and RELAY:
                if not relay_rcpts:
                    conn.sendall(b"503 5.0.0 Need RCPT (recipient)\r\n")
                    continue
                conn.sendall(b"354 Enter mail, end with \".\" on a line by itself\r\n")
                while True:
                    dl = f.readline()
                    if not dl:
                        return
                    if dl.rstrip(b"\r\n") == b".":
                        break
                conn.sendall(b"250 2.0.0 Message accepted for delivery\r\n")
                sender, relay_rcpts = None, []
            elif verb == "DATA":
                if not progs:
                    conn.sendall(b"503 Need RCPT (recipient)\r\n")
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
                # Sendmail 5.x delivers (runs the program mailer) before it
                # answers the end of DATA — reproduce that ordering.
                for p in progs:
                    deliver(sender, p, lines)
                conn.sendall(f"250 AA{uuid.uuid4().hex[:6].upper()} Message accepted for delivery\r\n".encode())
                sender, progs = None, []
            elif verb == "RSET":
                sender, progs = None, []
                conn.sendall(b"250 Reset state\r\n")
            elif verb == "NOOP":
                conn.sendall(b"250 OK\r\n")
            elif verb == "QUIT":
                conn.sendall(f"221 {HOSTNAME} closing connection\r\n".encode())
                break
            else:
                conn.sendall(b"500 Command unrecognized\r\n")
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
