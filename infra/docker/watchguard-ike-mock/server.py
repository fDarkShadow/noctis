#!/usr/bin/env python3
"""WatchGuard Fireware IKEv2 responder mock on UDP 500 (CVE-2026-1498): IKE_SA_INIT reply with the WatchGuard vendor ID.

IKE_MODE: vuln / patched (announce IKE_VERSION) / novid (IKEv2 reply without the vendor ID) / dh2 (asks for DH group 2
first with INVALID_KE_PAYLOAD) / natt (answers only datagrams with the non-ESP marker) / echo (reflects datagrams).
"""
import base64
import os
import socket
import struct

MODE = os.environ.get("IKE_MODE", "patched")
VERSION = os.environ.get("IKE_VERSION", "12.11.3" if MODE != "patched" else "12.11.7")
BUILD = os.environ.get("IKE_BUILD", "700000")
MARK = bytes.fromhex("bfc22e9856ba9936") + bytes(24)


def message(ispi, payloads):
    body = b""
    for i, (_, data) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        body += struct.pack(">BBH", nxt, 0, 4 + len(data)) + data
    head = ispi + os.urandom(8) + bytes([payloads[0][0], 0x20, 34, 0x20]) + bytes(4) + struct.pack(">I", 28 + len(body))
    return head + body


def dh_group(pkt):
    nxt, off = pkt[16], 28
    while nxt and off + 4 <= len(pkt):
        cur, nxt, length = nxt, pkt[off], struct.unpack(">H", pkt[off + 2:off + 4])[0]
        if cur == 34:
            return struct.unpack(">H", pkt[off + 4:off + 6])[0]
        off += max(length, 4)
    return 0


def reply(pkt):
    ispi = pkt[:8]
    if MODE == "dh2" and dh_group(pkt) != 2:
        return message(ispi, [(41, struct.pack(">BBHH", 0, 0, 17, 2))])
    payloads = [(33, bytes(8)), (34, bytes(36)), (40, os.urandom(32))]
    if MODE != "novid":
        payloads.append((43, MARK + base64.b64encode(("VN=%s BN=%s" % (VERSION, BUILD)).encode())))
    return message(ispi, payloads)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 500))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "echo":
            s.sendto(data, addr)
            continue
        marker = data[:4] == bytes(4)
        pkt = data[4:] if marker else data
        if len(pkt) < 28 or pkt[17] != 0x20 or pkt[18] != 34 or marker != (MODE == "natt"):
            continue
        s.sendto((bytes(4) if marker else b"") + reply(pkt), addr)


if __name__ == "__main__":
    main()
