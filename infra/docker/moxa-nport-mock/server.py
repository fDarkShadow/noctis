#!/usr/bin/env python3
"""Moxa NPort management protocol mock — UDP 4800 (function-code datagrams).

Layout (as in the Metasploit moxa_credentials_recovery module):
  identify  01 00 00 08 00 00 00 00  ->  81 00 00 14 | 00000000 | model(6) | MAC(6) | 4 bytes  (24 bytes)
  other     fc 00 00 14 | the 20 bytes of the identify reply from byte 4 on
  reply     (fc | 0x80) 00 .. ; byte 1 = 0x04 when the request is refused
  0x28      SNMP read community, NUL-terminated, at byte 24
  0x29      admin password, NUL-terminated, at byte 200

MOXA_MODE:
  vuln       unlock (0x16 / 0x1e) from the source address, then 0x28 / 0x29 answer with the credentials
  vuln_snmp  as vuln, but the admin password is empty (only the community leaks)
  nopw       as vuln, but both values are empty (no password configured, no community)
  patched    fixed firmware: identify answers, every credential function is refused (byte 1 = 0x04)
  silent     no answer at all (service closed)
  echo       sends every datagram back unchanged (UDP echo service)
"""
import os
import socket

MODE = os.environ.get("MOXA_MODE", "patched")
PORT = int(os.environ.get("MOXA_PORT", "4800"))
MODEL = bytes.fromhex("005101801a51")  # NPort 5110A
MAC = bytes.fromhex("0090e8123456")
IDENT = bytes([0x81, 0, 0, 0x14]) + b"\0\0\0\0" + MODEL + MAC + b"\0\0\0\0"
COMMUNITY = b"moxa-ro-9"
PASSWORD = b"Adm1nS3cret"

unlocked = set()


def refuse(fc):
    return bytes([fc | 0x80, 0x04, 0, 0x14]) + b"\0" * 20


def handle(pkt, addr):
    if MODE == "silent":
        return None
    if MODE == "echo":
        return pkt
    if pkt == bytes.fromhex("0100000800000000"):
        return IDENT
    if len(pkt) != 24 or pkt[1:4] != b"\x00\x00\x14" or pkt[4:] != IDENT[4:]:
        return None
    fc = pkt[0]
    if fc in (0x16, 0x1E):
        if MODE != "patched":
            unlocked.add(addr[0])
        return bytes([fc | 0x80, 0, 0, 0x14]) + IDENT[4:]
    if fc in (0x28, 0x29):
        if MODE == "patched" or addr[0] not in unlocked:
            return refuse(fc)
        head = bytes([fc | 0x80, 0, 0, 0x14]) + IDENT[4:]
        if fc == 0x28:
            val = b"" if MODE == "nopw" else COMMUNITY
            return head + val + b"\0" * (64 - len(head) - len(val))
        val = b"" if MODE in ("nopw", "vuln_snmp") else PASSWORD
        return head + b"\0" * (200 - len(head)) + val + b"\0" * 32
    return refuse(fc)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        pkt, addr = s.recvfrom(65535)
        try:
            out = handle(pkt, addr)
        except Exception:
            out = None
        if out:
            s.sendto(out, addr)


if __name__ == "__main__":
    main()
