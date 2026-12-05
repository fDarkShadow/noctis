#!/usr/bin/env python3
"""Sendmail + spamass-milter SMTP mock for CVE-2010-1132.

spamass-milter run with -x (alias expansion) asks Sendmail to expand every
envelope recipient in mlfi_envrcpt(). Version 0.3.1 builds a shell command
line around the raw recipient and runs it with popen():

    snprintf(buf, sizeof(buf), "%s -bv \"%s\" 2>&1", SENDMAIL, envrcpt[0]);
    p = popen(buf, "r");      /* then reads it to EOF before answering */

so a recipient carrying a double quote breaks out of the quoted argument and
runs shell commands as the milter user, and Sendmail only answers the RCPT
once the milter returns.

vuln:    reproduces that popen(): the recipient goes through `/bin/sh -c`, the
         milter reads the pipe to EOF, then Sendmail answers 250.
patched: spamass-milter >= 0.3.2 runs sendmail through popenv() (fork/exec,
         argv array, no shell): the recipient is a single argv entry and
         nothing it contains is executed.
tarpit:  a patched server that delays EVERY recipient by 9 s (anti-spam
         tarpitting). Must produce no finding: the feed's same-shape control
         recipient is slow too.
"""
import os
import re
import socket
import stat
import subprocess
import threading
import time

MODE = os.environ.get("SPAMASS_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))
HOSTNAME = "mail.noctis-mock"
SENDMAIL = "/tmp/noctis-sendmail"

# Stub for `sendmail -bv <addr>`: prints what Sendmail prints for a local user.
STUB = """#!/bin/sh
echo "$2... deliverable: mailer local, user root"
"""


def install_stub():
    with open(SENDMAIL, "w") as fh:
        fh.write(STUB)
    os.chmod(SENDMAIL, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def parse_addr(arg):
    m = re.match(r"^\s*<(.*)>\s*$", arg)
    return m.group(1) if m else arg.strip()


def expand(rcpt):
    """mlfi_envrcpt() with -x: expand the recipient through `sendmail -bv`."""
    try:
        if MODE == "vuln":
            # 0.3.1: popen() of a shell command line built around the recipient.
            cmd = '%s -bv "%s" 2>&1' % (SENDMAIL, rcpt)
            subprocess.run(["/bin/sh", "-c", cmd], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=60)
        else:
            # 0.3.2+: popenv() — fork/exec with an argv array, no shell.
            subprocess.run([SENDMAIL, "-bv", rcpt], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=60)
    except Exception:
        pass


def handle(conn):
    conn.sendall(f"220 {HOSTNAME} ESMTP Sendmail 8.14.3/8.14.3/Debian-9; "
                 "Thu, 4 Mar 2010 12:00:00 +0100; (No UCE/UBE) logging access from: "
                 "localhost(OK)-localhost [127.0.0.1]\r\n".encode())
    f = conn.makefile("rb")
    sender = None
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            upper = cmd.upper()
            verb = upper.split(" ", 1)[0]
            if verb == "HELO":
                conn.sendall(f"250 {HOSTNAME} Hello localhost [127.0.0.1], pleased to meet you\r\n".encode())
            elif verb == "EHLO":
                conn.sendall(f"250-{HOSTNAME} Hello localhost [127.0.0.1], pleased to meet you\r\n"
                             "250-ENHANCEDSTATUSCODES\r\n250-PIPELINING\r\n250-8BITMIME\r\n"
                             "250-SIZE\r\n250-DSN\r\n250-DELIVERBY\r\n250 HELP\r\n".encode())
            elif upper.startswith("MAIL FROM:"):
                sender = parse_addr(cmd[10:])
                conn.sendall(f"250 2.1.0 {sender}... Sender ok\r\n".encode())
            elif upper.startswith("RCPT TO:"):
                if sender is None:
                    conn.sendall(b"503 5.0.0 Need MAIL before RCPT\r\n")
                    continue
                rcpt = parse_addr(cmd[8:])
                if MODE == "tarpit":
                    time.sleep(9)
                # Sendmail calls the milter (mlfi_envrcpt) before it checks the
                # local user, so the expansion runs even for a recipient it then
                # refuses: canonify strips the "root+:" group prefix and the
                # quoted rest is no local user -> 550 User unknown.
                expand(rcpt)
                if '"' in rcpt:
                    conn.sendall(f"550 5.1.1 {rcpt}... User unknown\r\n".encode())
                else:
                    conn.sendall(f"250 2.1.5 {rcpt}... Recipient ok\r\n".encode())
            elif verb == "RSET":
                sender = None
                conn.sendall(b"250 2.0.0 Reset state\r\n")
            elif verb == "NOOP":
                conn.sendall(b"250 2.0.0 OK\r\n")
            elif verb == "QUIT":
                conn.sendall(f"221 2.0.0 {HOSTNAME} closing connection\r\n".encode())
                break
            else:
                conn.sendall(b"500 5.5.1 Command unrecognized\r\n")
    except OSError:
        pass
    finally:
        conn.close()


def main():
    install_stub()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
