#!/usr/bin/env python3
"""DNS SOA host name mock (UDP 53).

DNSHOST_MODE:
  vuln       answers an SOA query with an SOA record whose primary name server is dc01.corp.example (compressed
             rname labels and a pointer back to the owner)
  authority  same SOA record, placed in the authority section (ANCOUNT 0, NSCOUNT 1)
  patched    answers NXDOMAIN without records
  localhost  answers with an SOA whose primary name server is localhost
  echo       echoes the query back (a reflector must not be reported)
"""
import os
import socket
import struct

MODE = os.environ.get("DNSHOST_MODE", "patched")
PORT = int(os.environ.get("DNSHOST_PORT", "53"))


def labels(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"


def soa_rr(mname):
    rdata = labels(mname) + b"\xc0\x0c" + struct.pack(">IIIII", 1, 900, 600, 86400, 3600)
    return b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 3600, len(rdata)) + rdata


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(1024)
        if len(data) < 17:
            continue
        q = data[12:]
        if MODE == "echo":
            s.sendto(data, peer)
        elif MODE in ("vuln", "authority", "localhost"):
            host = "localhost" if MODE == "localhost" else "dc01.corp.example"
            an, ns = (0, 1) if MODE == "authority" else (1, 0)
            s.sendto(data[:2] + b"\x85\x80" + struct.pack(">HHHH", 1, an, ns, 0) + q + soa_rr(host), peer)
        elif MODE == "patched":
            s.sendto(data[:2] + b"\x81\x83" + struct.pack(">HHHH", 1, 0, 0, 0) + q, peer)


if __name__ == "__main__":
    main()
