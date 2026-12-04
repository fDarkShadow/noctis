#!/usr/bin/env python3
"""Lutron Telnet integration interface mock — CVE-2018-11629 / -11681 / -11682.

HomeWorks QS processors, RadioRA 2 main repeaters and QSE-CI-NWK-E interfaces
speak the Lutron integration protocol over Telnet (TCP/23): "login: ", then
"password: ", then the integration prompt. The built-in accounts
lutron:integration and nwk:nwk2 cannot be changed. A wrong login answers
"bad login" and asks again.

LUTRON_MODE
  vuln       the product's built-in account logs in.
  patched    a controller without the fixed accounts: every login is rejected.
  acceptall  a honeypot / broken login that accepts ANY password — not this
             vulnerability; the feed's random-password control must suppress
             the finding.

LUTRON_PRODUCT (which built-in account and prompt)
  hwqs       lutron:integration, prompt "QNET> " (default)
  radiora2   lutron:integration, prompt "GNET> "
  nwk        nwk:nwk2 only (lutron:integration is rejected), prompt "QSE>"

LUTRON_NOHELP=1: the prompt comes back but `?HELP` is never answered — the
feed must fall back to the prompt evidence (QoD 75).

LUTRON_SLOW_GREETING=1: "login: " is only sent ~1.5 s after the connect, so it
misses the scanner's first read.

LUTRON_SLOW_DEVICE=1: "password: " comes ~1 s after the user name and the
`?HELP` answer ~2 s after the query (busy embedded processor), so both miss
the scanner's first read of that reply.

LUTRON_ONE_CONNECTION=1: only the first Telnet session that sends a user name
is served, every later one is closed right after its user name (single-session controller / rate limit) — the
feed's random-password control cannot run, so the finding drops to QoD 75.
Restart the mock between scans.

LUTRON_SLOW_SHELL=<seconds>: the integration prompt only comes that long after
the password (slow accept-any login — the control must wait as long as the
default login before calling the random password rejected).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("LUTRON_MODE", "patched")
PRODUCT = os.environ.get("LUTRON_PRODUCT", "hwqs")
NOHELP = os.environ.get("LUTRON_NOHELP", "0") == "1"
SLOW_GREETING = os.environ.get("LUTRON_SLOW_GREETING", "0") == "1"
SLOW_DEVICE = os.environ.get("LUTRON_SLOW_DEVICE", "0") == "1"
ONE_CONNECTION = os.environ.get("LUTRON_ONE_CONNECTION", "0") == "1"
SLOW_SHELL = float(os.environ.get("LUTRON_SLOW_SHELL", "0"))
SERVED = threading.Semaphore(1)
PORT = int(os.environ.get("TELNET_PORT", "23"))

ACCOUNTS = {
    "hwqs": ({"lutron": "integration"}, b"QNET> "),
    "radiora2": ({"lutron": "integration"}, b"GNET> "),
    "nwk": ({"nwk": "nwk2"}, b"QSE>"),
}[PRODUCT]

HELP = {
    "#ETHERNET": (
        b"#ETHERNET,<Config Number>,<Parameters>\r\n"
        b"  Configures the IP address, subnet mask, gateway and multicast address\r\n"
        b"  of the processor's Ethernet interface.\r\n"
        b"  1 = IP Address, 2 = Gateway, 3 = Subnet Mask, 5 = Multicast Address\r\n"
    ),
}


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0x0A:
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    return buf.decode("latin-1")


def login_ok(user, password):
    if MODE == "acceptall":
        return True
    accounts, _ = ACCOUNTS
    return MODE == "vuln" and accounts.get(user) == password


def answer(cmd):
    cmd = cmd.strip()
    if not cmd:
        return b""
    if cmd.upper().startswith("?HELP"):
        if NOHELP:
            return None
        topic = cmd.split(",", 1)[1].strip().upper() if "," in cmd else ""
        return HELP.get(topic, b"~ERROR,6\r\n")
    return b"~ERROR,1\r\n"


def handle(conn):
    prompt = ACCOUNTS[1]
    try:
        if SLOW_GREETING:
            time.sleep(1.5)
        conn.sendall(b"login: ")
        first = True
        while True:
            user = read_line(conn)
            if user is None:
                return
            # The slot is only taken by a client that sends a user name, so a
            # bare port probe (the role's wait_for) does not use it up.
            if first and ONE_CONNECTION and not SERVED.acquire(blocking=False):
                return
            first = False
            if SLOW_DEVICE:
                time.sleep(1.0)
            conn.sendall(b"password: ")
            password = read_line(conn)
            if password is None:
                return
            if login_ok(user.strip(), password.strip()):
                break
            time.sleep(0.3)
            conn.sendall(b"bad login\r\nlogin: ")
        if SLOW_SHELL:
            time.sleep(SLOW_SHELL)
        conn.sendall(b"\r\n" + prompt)
        while True:
            line = read_line(conn)
            if line is None:
                return
            out = answer(line)
            if out is None:
                continue
            if SLOW_DEVICE:
                time.sleep(2.0)
            conn.sendall(out + prompt)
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
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
