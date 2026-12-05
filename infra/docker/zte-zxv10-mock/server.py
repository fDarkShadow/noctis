#!/usr/bin/env python3
"""ZTE ZXV10 W300 router mock — CVE-2014-0329.

Telnet (TCP 23) + SNMP agent (UDP 161) of the ZTE ZXV10 W300 ADSL router
(firmware 2.1.0, same OEM firmware as Asus DSL-N12E, Digicom DG-5524T, Observa
RTA01N, PLDT SpeedSurf 504AN). The Telnet account "admin" takes the hardcoded
password "<last 4 MAC hex digits, upper case>airocon"; the MAC is readable
over SNMP (community "public", ifPhysAddress.10000 = 1.3.6.1.2.1.2.2.1.6.10000).

After login the prompt is "$"; `sh` opens the "ADSL#" shell whose read-only
`login show` prints the account table (Username / Password / Priority).

ZTE_MODE
  vuln       admin / <MAC4>airocon logs in.
  patched    fixed firmware: the derived password is rejected (every login
             fails), SNMP still answers with the MAC.
  acceptall  honeypot / broken login accepting ANY password — the feed's
             random-password control must suppress the finding.

ZTE_MAC            MAC address (default 00:26:ED:4A:3B:C9 → password 3BC9airocon)
ZTE_SNMP           on (default) | off (no SNMP reply) | nosuch (the agent answers
                   noSuchName / no ifIndex 10000 — the feed must not guess a MAC)
                   | v2only (SNMPv1 requests are ignored, v2c is answered)
ZTE_SLOW=1         the greeting, the "$" prompt and the `login show` table each
                   come ~1.5-2 s late (they miss the scanner's first read).
ZTE_NOTABLE=1      `login show` prints nothing → prompt-only finding (QoD 75).
ZTE_ONE_CONNECTION=1  only the first Telnet session that sends a user name is
                   served, later ones are closed → the random-password control
                   cannot run → QoD 75.
ZTE_SNMP_PORT / ZTE_TELNET_PORT  listening ports (default 161 / 23).
"""
import os
import socket
import threading
import time

MODE = os.environ.get("ZTE_MODE", "patched")
MAC = bytes.fromhex(os.environ.get("ZTE_MAC", "00:26:ED:4A:3B:C9").replace(":", ""))
SNMP_MODE = os.environ.get("ZTE_SNMP", "on")
SLOW = os.environ.get("ZTE_SLOW", "0") == "1"
NOTABLE = os.environ.get("ZTE_NOTABLE", "0") == "1"
ONE_CONNECTION = os.environ.get("ZTE_ONE_CONNECTION", "0") == "1"
SERVED = threading.Semaphore(1)
TELNET_PORT = int(os.environ.get("ZTE_TELNET_PORT", "23"))
SNMP_PORT = int(os.environ.get("ZTE_SNMP_PORT", "161"))

PASSWORD = MAC.hex()[-4:].upper() + "airocon"
OID_IFPHYS_10000 = bytes.fromhex("2b0601020102020106ce10")

# Cisco-style greeting of the router's Telnet daemon (IAC WILL ECHO, WILL SGA).
BANNER = b"\xff\xfb\x01\xff\xfb\x03\r\n\r\nUser Access Verification\r\n\r\nUsername:"
TABLE = (
    b"Username        Password        Priority\r\n"
    b"admin           " + PASSWORD.encode() + b"     2\r\n"
    b"support         supportpw       1\r\n"
    b"user            userpw          0\r\n"
)


# ------------------------------------------------------------------- SNMP
def ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def read_tlv(buf, i):
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def snmp_reply(req):
    """Answer a GET of ifPhysAddress.10000, community 'public' only."""
    try:
        tag, msg, _ = read_tlv(req, 0)
        if tag != 0x30:
            return None
        _, ver, i = read_tlv(msg, 0)
        _, community, i = read_tlv(msg, i)
        pdu_tag, pdu, _ = read_tlv(msg, i)
        if pdu_tag != 0xA0 or community != b"public":
            return None
        if SNMP_MODE == "v2only" and ver == b"\x00":
            return None
        _, reqid, j = read_tlv(pdu, 0)
        _, _, j = read_tlv(pdu, j)
        _, _, j = read_tlv(pdu, j)
        _, vbl, _ = read_tlv(pdu, j)
        _, vb, _ = read_tlv(vbl, 0)
        _, oid, _ = read_tlv(vb, 0)
    except (IndexError, ValueError):
        return None
    if SNMP_MODE == "nosuch" or oid != OID_IFPHYS_10000:
        # SNMPv1 noSuchName (error-status 2, index 1), varbind echoed with NULL.
        status, index, value = b"\x02", b"\x01", b"\x05\x00"
    else:
        status, index, value = b"\x00", b"\x00", tlv(0x04, MAC)
    varbind = tlv(0x30, tlv(0x06, oid) + value)
    pdu = tlv(0xA2, tlv(0x02, reqid) + tlv(0x02, status) + tlv(0x02, index) + tlv(0x30, varbind))
    return tlv(0x30, tlv(0x02, ver) + tlv(0x04, community) + pdu)


def snmp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", SNMP_PORT))
    while True:
        data, addr = s.recvfrom(4096)
        if SNMP_MODE == "off":
            continue
        rep = snmp_reply(data)
        if rep:
            s.sendto(rep, addr)


# ----------------------------------------------------------------- Telnet
def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == 0xFF:  # IAC: swallow the 2-byte option answer
            conn.recv(2)
            continue
        if c == 0x0A:
            break
        if c in (0x0D, 0x00):
            continue
        buf.append(c)
    return buf.decode("latin-1")


def login_ok(user, password):
    if MODE == "acceptall":
        return True
    return MODE == "vuln" and user == "admin" and password == PASSWORD


def handle(conn):
    first = True
    try:
        if SLOW:
            time.sleep(1.5)
        conn.sendall(BANNER)
        while True:
            user = read_line(conn)
            if user is None:
                return
            # The slot is taken on the first user name, not on accept: the
            # test role's TCP readiness probe must not use it up.
            if first and ONE_CONNECTION and not SERVED.acquire(blocking=False):
                return
            first = False
            conn.sendall(b"\r\nPassword:")
            password = read_line(conn)
            if password is None:
                return
            if login_ok(user.strip(), password.strip()):
                break
            time.sleep(0.3)
            conn.sendall(b"\r\n% Login invalid\r\n\r\nUsername:")
        if SLOW:
            time.sleep(2.0)
        prompt = b"$ "
        conn.sendall(b"\r\n" + prompt)
        while True:
            line = read_line(conn)
            if line is None:
                return
            cmd = line.strip().lower()
            if cmd == "exit":
                return
            if cmd == "sh" and prompt == b"$ ":
                prompt = b"ADSL# "
                conn.sendall(b"\r\n" + prompt)
                continue
            if cmd == "login show" and prompt == b"ADSL# ":
                if SLOW:
                    time.sleep(2.0)
                out = b"" if NOTABLE else b"\r\n" + TABLE
                conn.sendall(out + b"\r\n" + prompt)
                continue
            if cmd:
                conn.sendall(b"\r\n% Unknown command.\r\n" + prompt)
            else:
                conn.sendall(b"\r\n" + prompt)
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    threading.Thread(target=snmp_server, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", TELNET_PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
