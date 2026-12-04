#!/usr/bin/env python3
"""Cisco Prime LAN Management Solution rsh mock — CVE-2012-6392 (CSCuc79779).

The LMS 4.1–4.2.2 virtual appliance runs a BSD rshd on 514/tcp that trusts
remote root: a client that connects from a reserved source port and sends the
rsh frames "<stderr port>\\0<local user>\\0<remote user>\\0<command>\\0" with
remote user "root" gets the command run as root, without any password. rshd
answers a NUL byte, then the command's output (stderr shares the socket when
the stderr port is "0"); a refused request gets byte 0x01 + an error line.

This mock speaks that protocol and runs a tiny shell: commands split on ";",
`echo` with $((a+b)) / $((a*b)) arithmetic expansion, `cat` of the LMS
install record /opt/CSCOpx/setup/lms.info, and "command not found" otherwise.

LMS_MODE
  vuln     LMS 4.2.2: root -> root is trusted, the command runs.
  patched  LMS with the CSCuc79779 fix (4.2.3 / patch): root trust removed.
           Answers like a real netkit in.rshd whose PAM check fails: the NUL
           status byte, then "Authentication failure" (observed on Ubuntu's
           rsh-server) — so only the computed sum separates it from vuln.
  static   a honeypot that answers NUL + a canned LMS banner to any request
           without running anything (no arithmetic result) -> must stay clean.
  generic  a plain Linux rshd that trusts root but is not LMS: the command
           runs, lms.info does not exist.

RSH_OUTPUT_DELAY=<seconds> waits between the NUL status byte and the command
output (a slow shell start), so the output misses the scanner's first read.

RSH_STATUS_DELAY=<seconds> waits before rshd's NUL status byte (slow reverse
DNS / PAM on the appliance), so nothing arrives in the scanner's first read.

RSH_STRICT_PORT=1 drops connections whose source port is not 512-1023, like
a real rshd ("connection from ... on illegal port"). Off by default because
the e2e role's port forwarding rewrites the client's source port.
"""
import os
import re
import socket
import threading
import time

MODE = os.environ.get("LMS_MODE", "patched")
STRICT_PORT = os.environ.get("RSH_STRICT_PORT", "0") == "1"
PORT = int(os.environ.get("RSH_PORT", "514"))
OUTPUT_DELAY = float(os.environ.get("RSH_OUTPUT_DELAY", "0"))
STATUS_DELAY = float(os.environ.get("RSH_STATUS_DELAY", "0"))

# Illustrative content of the appliance's install record.
LMS_INFO = (
    b"PRODUCT=Cisco Prime LAN Management Solution\n"
    b"PRODUCT_NAME=LAN Management Solution\n"
    b"VERSION=4.2.2\n"
    b"PLATFORM=Linux (Virtual Appliance)\n"
)
LMS_INFO_PATH = "/opt/CSCOpx/setup/lms.info"


def read_str(conn, limit=4096):
    """Read one NUL-terminated rsh field."""
    buf = bytearray()
    while len(buf) < limit:
        b = conn.recv(1)
        if not b:
            return None
        if b == b"\0":
            return buf.decode("latin-1")
        buf += b
    return None


def expand(word):
    def arith(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a + b if op == "+" else a * b)

    return re.sub(r"\$\(\(\s*(\d+)\s*([+*])\s*(\d+)\s*\)\)", arith, word)


def run(command):
    out = bytearray()
    for part in command.split(";"):
        part = part.strip()
        if not part:
            continue
        argv = part.split()
        if argv[0] == "echo":
            out += (expand(" ".join(argv[1:])) + "\n").encode()
        elif argv[0] == "cat" and len(argv) == 2:
            if argv[1] == LMS_INFO_PATH and MODE == "vuln":
                out += LMS_INFO
            else:
                out += f"cat: {argv[1]}: No such file or directory\n".encode()
        else:
            out += f"sh: {argv[0]}: command not found\n".encode()
    return bytes(out)


def handle(conn, peer):
    try:
        if STRICT_PORT and not 512 <= peer[1] <= 1023:
            return  # real rshd: syslog "illegal port" and exit
        conn.settimeout(10)
        stderr_port = read_str(conn)
        locuser = read_str(conn)
        remuser = read_str(conn)
        command = read_str(conn, limit=65536)
        if None in (stderr_port, locuser, remuser, command):
            return
        if STATUS_DELAY:
            time.sleep(STATUS_DELAY)
        if MODE == "static":
            conn.sendall(b"\0" + LMS_INFO)
            return
        if MODE == "patched" or remuser != "root":
            conn.sendall(b"\0Authentication failure\n")
            return
        conn.sendall(b"\0")
        if OUTPUT_DELAY:
            time.sleep(OUTPUT_DELAY)
        conn.sendall(run(command))
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, peer = srv.accept()
        threading.Thread(target=handle, args=(c, peer), daemon=True).start()
