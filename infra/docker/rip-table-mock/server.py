#!/usr/bin/env python3
"""RIP (UDP) routing table mock.

RIP_MODE:
  vuln     / answers a whole-table request with a RIPv2 response of 2 route entries
  v1only   / RIPv1 response, only to requests whose source port is 520 (the second probe)
  patched  / answers nothing
  other    / echoes every datagram back (command stays 1, so it is not a RIP response)
  short    / answers with a response holding a partial (non-20-byte) entry
"""
import os
import socket

MODE = os.environ.get("RIP_MODE", "patched")
PORT = int(os.environ.get("RIP_PORT", "520"))


def entry(addr, metric, ver):
    mask = b"\xff\xff\xff\x00" if ver == 2 else b"\x00" * 4
    return b"\x00\x02" + b"\x00\x00" + bytes(addr) + mask + b"\x00" * 4 + metric.to_bytes(4, "big")


def is_table_request(d):
    return len(d) == 24 and d[0] == 1 and d[4:6] == b"\x00\x00" and d[20:24] == b"\x00\x00\x00\x10"


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        if MODE == "other":
            s.sendto(data, addr)
        elif not is_table_request(data):
            continue
        elif MODE == "vuln":
            s.sendto(b"\x02\x02\x00\x00" + entry((10, 0, 1, 0), 1, 2) + entry((192, 168, 5, 0), 2, 2), addr)
        elif MODE == "v1only" and addr[1] == 520:
            s.sendto(b"\x02\x01\x00\x00" + entry((10, 0, 1, 0), 1, 1), addr)
        elif MODE == "short":
            s.sendto(b"\x02\x02\x00\x00" + entry((10, 0, 1, 0), 1, 2)[:15], addr)


if __name__ == "__main__":
    main()
