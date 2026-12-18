#!/usr/bin/env python3
"""KNXnet/IP (UDP 3671) mock.

KNX_MODE:
  vuln     answers the DESCRIPTION_REQUEST with a 0204 DESCRIPTION_RESPONSE (>= 60 bytes)
  patched  answers nothing
  other    answers every datagram with "NO"
  short    0204 header but only 30 bytes (below the 60-byte minimum)
  badtype  60+ bytes but service type 0x0206 (not a description response)
  echo     echoes the request back
"""
import os
import socket

MODE = os.environ.get("KNX_MODE", "patched")
PORT = int(os.environ.get("KNX_PORT", "3671"))


def reply(stype=b"\x02\x04"):
    body = (
        b"\x36\x01\x02\x00"          # DIB length 54, device info, KNX medium TP1, status
        + b"\x11\x05"                # KNX individual address 1.1.5
        + b"\x00\x00"                # project installation id
        + bytes.fromhex("00c5a1b2c3d4")  # serial number
        + bytes([224, 0, 23, 12])    # routing multicast
        + bytes.fromhex("001122334455")  # MAC
        + b"NOCTIS KNX IP Router".ljust(30, b"\x00")
    )
    pkt = b"\x06\x10" + stype + b"\x00\x3c" + body  # 6-byte header + 54-byte DIB = 60 bytes
    return pkt


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "vuln" and data[:4] == b"\x06\x10\x02\x03":
            s.sendto(reply(), addr)
        elif MODE == "short" and data[:4] == b"\x06\x10\x02\x03":
            s.sendto(reply()[:30], addr)
        elif MODE == "badtype" and data[:4] == b"\x06\x10\x02\x03":
            s.sendto(reply(b"\x02\x06"), addr)
        elif MODE == "other":
            s.sendto(b"NO", addr)
        elif MODE == "echo":
            s.sendto(data, addr)


if __name__ == "__main__":
    main()
