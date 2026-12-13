#!/usr/bin/env python3
"""Minimal IPMI v1.5 (RMCP, UDP 623) BMC mock for the predictable session ID check.

Implements Get Channel Authentication Capabilities, Get Session Challenge, Activate
Session (MD5 or straight-password authentication, verified) and Close Session for the
single account admin / Noct1s-pw.

IPMI15_MODE:
  vuln         MD5 authentication, session IDs count up by a small random step
  vuln_pw      same, but the BMC offers straight-password authentication only
  patched      MD5 authentication, session IDs are random 32-bit values
  bad_password vuln IDs, but the account's password differs from the scanner's
"""
import hashlib
import os
import socket
import struct
import random

MODE = os.environ.get("IPMI15_MODE", "patched")
PORT = int(os.environ.get("IPMI_PORT", "623"))
USER = b"admin"
PW = b"Noct1s-pw" if MODE != "bad_password" else b"another-pass"
PW16 = PW.ljust(16, b"\0")
RMCP = bytes.fromhex("0600ff07")
challenges = {}  # temporary session id -> challenge
sessions = set()
counter = [random.randrange(0x01000000, 0x70000000)]


def tc(b):
    return (-sum(b)) & 0xFF


def reply_msg(netfn, rqseq, cmd, data):
    a = bytes([0x81, (netfn | 1) << 2])
    b = bytes([0x20, rqseq, cmd]) + data
    return a + bytes([tc(a)]) + b + bytes([tc(b)])


def frame(atype, seq, sid, msg):
    code = b""
    if atype == 2:
        code = hashlib.md5(PW16 + struct.pack("<I", sid) + msg + struct.pack("<I", seq) + PW16).digest()
    elif atype == 4:
        code = PW16
    return RMCP + bytes([atype]) + struct.pack("<II", seq, sid) + code + bytes([len(msg)]) + msg


def auth_ok(atype, code, sid_b, seq_b, msg):
    if atype == 2:
        return code == hashlib.md5(PW16 + sid_b + msg + seq_b + PW16).digest()
    return atype == 4 and code == PW16


def handle(d):
    if len(d) < 14 or d[:4] != RMCP:
        return None
    atype = d[4]
    seq_b, sid_b = d[5:9], d[9:13]
    p = 13
    code = b""
    if atype != 0:
        code, p = d[13:29], 29
    ln = d[p]
    msg = d[p + 1:p + 1 + ln]
    if len(msg) < 8:
        return None
    netfn, rqseq, cmd, data = msg[1] >> 2, msg[4], msg[5], msg[6:-1]
    if cmd == 0x38:
        sup = 0x10 if MODE == "vuln_pw" else 0x04
        return frame(0, 0, 0, reply_msg(netfn, rqseq, cmd, bytes([0, 0x0E, sup, 0x14, 0, 0, 0, 0, 0])))
    if cmd == 0x39:
        if data[1:17].rstrip(b"\0") != USER:
            return frame(0, 0, 0, reply_msg(netfn, rqseq, cmd, bytes([0x81])))
        tsid = random.getrandbits(32) or 1
        chal = os.urandom(16)
        challenges[tsid] = chal
        return frame(0, 0, 0, reply_msg(netfn, rqseq, cmd, bytes([0]) + struct.pack("<I", tsid) + chal))
    if cmd == 0x3A:
        tsid = struct.unpack("<I", sid_b)[0]
        chal = challenges.pop(tsid, None)
        if chal is None or not auth_ok(atype, code, sid_b, seq_b, msg) or data[2:18] != chal:
            return frame(0, 0, 0, reply_msg(netfn, rqseq, cmd, bytes([0x85])))
        if MODE == "patched":
            sid = random.getrandbits(32) | 0x10000000
        else:
            counter[0] += random.randrange(1, 40)
            sid = counter[0]
        sessions.add(sid)
        body = bytes([0, atype]) + struct.pack("<II", sid, 0x1000) + bytes([4])
        return frame(atype, 0, sid, reply_msg(netfn, rqseq, cmd, body))
    if cmd == 0x3C:
        sid = struct.unpack("<I", sid_b)[0]
        if sid not in sessions or not auth_ok(atype, code, sid_b, seq_b, msg):
            return None
        sessions.discard(sid)
        return frame(atype, struct.unpack("<I", seq_b)[0], sid, reply_msg(netfn, rqseq, cmd, bytes([0])))
    return None


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", PORT))
while True:
    d, a = s.recvfrom(2048)
    try:
        r = handle(d)
    except Exception:
        r = None
    if r:
        s.sendto(r, a)
