#!/usr/bin/env python3
"""Minimal IPMI 2.0 RMCP+ BMC mock (UDP 623) for the cipher suite 0 check.

Implements just enough of RMCP+ for the feed: Open Session Request/Response,
RAKP 1-4 and, inside an active session, Get Device ID, Set Session Privilege
Level and Close Session. Sessions are keyed by session ID, not by source port
(as on real BMCs), so each datagram may come from a new socket.

IPMI_MODE:
  vuln       cipher suite 0 accepted; user "ADMIN" exists and logs in with any
             password (RAKP 3 carries no auth code with cipher 0)
  open_only  cipher suite 0 accepted, but none of the scanned user names exist
             (RAKP 2 status 0x0d, unauthorized name)
  algo_swap  Open Session Response status 0 but with HMAC-SHA1 / HMAC-SHA1-96 /
             AES-CBC-128 algorithms instead of none (non-compliant reply) — not
             a cipher-zero session
  patched    cipher suite 0 refused (status 0x11, no cipher suite match with the proposed algorithms)
"""
import os
import socket
import struct

MODE = os.environ.get("IPMI_MODE", "patched")
PORT = int(os.environ.get("IPMI_PORT", "623"))
USERS = {"vuln": {b"ADMIN"}}.get(MODE, set())
RMCP = bytes.fromhex("0600ff07")

sessions = {}  # managed SID -> {"console": int, "active": bool, "priv": int}
next_sid = [0x0A0B0C01]


def frame(ptype, sid, seq, data):
    return RMCP + bytes([0x06, ptype]) + struct.pack("<IIH", sid, seq, len(data)) + data


def osr(data):
    tag, priv = data[0], data[1]
    console = struct.unpack("<I", data[4:8])[0]
    algos = (data[12], data[20], data[28]) if len(data) >= 32 else (1, 1, 1)
    if MODE == "patched" and algos == (0, 0, 0):
        return frame(0x11, 0, 0, bytes([tag, 0x11, 0, 0]) + struct.pack("<I", console))
    sid = next_sid[0]
    next_sid[0] += 1
    sessions[sid] = {"console": console, "active": False, "priv": 2, "user": False}
    a, i, c = (1, 1, 1) if MODE == "algo_swap" else algos
    body = bytes([tag, 0, 4, 0]) + struct.pack("<II", console, sid)
    body += bytes([0, 0, 0, 8, a, 0, 0, 0, 1, 0, 0, 8, i, 0, 0, 0, 2, 0, 0, 8, c, 0, 0, 0])
    return frame(0x11, 0, 0, body)


def rakp1(data):
    tag = data[0]
    sid = struct.unpack("<I", data[4:8])[0]
    s = sessions.get(sid)
    if s is None:
        return frame(0x13, 0, 0, bytes([tag, 0x02, 0, 0]) + b"\0" * 4)
    ulen = data[27]
    user = data[28:28 + ulen]
    console = struct.pack("<I", s["console"])
    if user not in USERS:
        sessions.pop(sid, None)
        return frame(0x13, 0, 0, bytes([tag, 0x0D, 0, 0]) + console)
    s["user"] = True
    return frame(0x13, 0, 0, bytes([tag, 0, 0, 0]) + console + os.urandom(16) + b"NOCTISMOCKGUID01")


def rakp3(data):
    tag = data[0]
    sid = struct.unpack("<I", data[4:8])[0]
    s = sessions.get(sid)
    if s is None or not s["user"]:
        return frame(0x15, 0, 0, bytes([tag, 0x02, 0, 0]) + b"\0" * 4)
    s["active"] = True
    return frame(0x15, 0, 0, bytes([tag, 0, 0, 0]) + struct.pack("<I", s["console"]))


def ipmi(sid, seq, msg):
    s = sessions.get(sid)
    if s is None or not s["active"] or len(msg) < 7:
        return None
    netfn, rqseq, cmd, req = msg[1] >> 2, msg[4], msg[5], msg[6:-1]
    if netfn != 0x06:
        cc, out = 0xC1, b""
    elif cmd == 0x01:  # Get Device ID
        cc, out = 0, bytes([0x20, 0x01, 0x03, 0x45, 0x02, 0xBF, 0x7C, 0x2A, 0x00, 0x34, 0x12])
    elif cmd == 0x3B:  # Set Session Privilege Level
        lvl = req[0] if req else 0
        s["priv"] = lvl or s["priv"]
        cc, out = 0, bytes([s["priv"]])
    elif cmd == 0x3C:  # Close Session
        sessions.pop(sid, None)
        cc, out = 0, b""
    else:
        cc, out = 0xC1, b""
    hdr = bytes([0x81, (netfn + 1) << 2])
    body = bytes([0x20, rqseq, cmd, cc]) + out
    m = hdr + bytes([(-sum(hdr)) & 0xFF]) + body + bytes([(-sum(body)) & 0xFF])
    return frame(0x00, s["console"], seq, m)


def handle(pkt):
    if len(pkt) < 16 or pkt[:4] != RMCP or pkt[4] != 0x06:
        return None
    ptype = pkt[5] & 0x3F
    sid, seq, ln = struct.unpack("<IIH", pkt[6:16])
    data = pkt[16:16 + ln]
    if ptype == 0x10 and len(data) >= 8:
        return osr(data)
    if ptype == 0x12 and len(data) >= 28:
        return rakp1(data)
    if ptype == 0x14 and len(data) >= 8:
        return rakp3(data)
    if ptype == 0x00:
        return ipmi(sid, seq, data)
    return None


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        pkt, addr = s.recvfrom(65535)
        try:
            out = handle(pkt)
        except Exception:  # malformed datagram: stay silent like a BMC
            out = None
        if out:
            s.sendto(out, addr)


if __name__ == "__main__":
    main()
