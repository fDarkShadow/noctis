#!/usr/bin/env python3
"""Lantronix remote configuration protocol (UDP 30718) detection mock.

LTX_MODE:
  vuln     / answers 00 00 00 F8 with a 124-byte configuration reply (00 00 00 F9 prefix)
  short    / same reply cut to 123 bytes
  prefix   / 124 bytes but with the 00 00 00 F8 prefix (not a configuration reply)
  patched  / answers nothing
  other    / echoes every datagram back
"""
import os
import socket

MODE = os.environ.get("LTX_MODE", "patched")
PORT = int(os.environ.get("LTX_PORT", "30718"))


def conf_reply():
    # 00 00 00 F9, IP 192.0.2.10, host bits, password field (all zero = none), gateway 192.0.2.1, rest zero
    r = bytearray(124)
    r[0:4] = b"\x00\x00\x00\xf9"
    r[4:8] = bytes([192, 0, 2, 10])
    r[16:20] = bytes([192, 0, 2, 1])
    return bytes(r)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif data != b"\x00\x00\x00\xf8":
            continue
        elif MODE == "vuln":
            s.sendto(conf_reply(), addr)
        elif MODE == "short":
            s.sendto(conf_reply()[:123], addr)
        elif MODE == "prefix":
            s.sendto(b"\x00\x00\x00\xf8" + conf_reply()[4:], addr)


if __name__ == "__main__":
    main()
