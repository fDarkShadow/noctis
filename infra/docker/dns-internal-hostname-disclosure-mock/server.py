#!/usr/bin/env python3
"""DNS SOA host name mock (UDP 53).

DNSHOST_MODE:
  vuln       answers an SOA query with an SOA record whose primary name server is dc01.corp.example (compressed
             rname labels and a pointer back to the owner)
  authority  same SOA record, placed in the authority section (ANCOUNT 0, NSCOUNT 1)
  compressed same as vuln but the primary name server is dc02 + a pointer to a suffix elsewhere in the message
  iana       SOA with the public blackhole-1.iana.org primary name server (a resolver without local zones, must not be reported)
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
        elif MODE == "compressed":
            # message: header(12) + question + SOA rr; MNAME = "dc02" + pointer to the suffix stored in the RNAME
            hdr = data[:2] + b"\x85\x80" + struct.pack(">HHHH", 1, 1, 0, 0)
            base = 12 + len(q)
            # layout of rdata: MNAME(dc02 + ptr 2 bytes) + RNAME(admin + suffix labels) + 20 bytes
            rdata_off = base + 12  # owner ptr(2) type(2) class(2) ttl(4) rdlen(2)
            suffix_off = rdata_off + 7 + 6  # after MNAME (1+4+2) and the RNAME's "admin" label (1+5)
            mname = b"\x04dc02" + bytes([0xC0 | (suffix_off >> 8), suffix_off & 0xFF])
            rname = b"\x05admin" + labels("corp.example")
            rdata = mname + rname + struct.pack(">IIIII", 1, 900, 600, 86400, 3600)
            rr = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 3600, len(rdata)) + rdata
            s.sendto(hdr + q + rr, peer)
        elif MODE in ("vuln", "authority", "localhost", "iana"):
            host = {"localhost": "localhost", "iana": "blackhole-1.iana.org"}.get(MODE, "dc01.corp.example")
            an, ns = (0, 1) if MODE == "authority" else (1, 0)
            s.sendto(data[:2] + b"\x85\x80" + struct.pack(">HHHH", 1, an, ns, 0) + q + soa_rr(host), peer)
        elif MODE == "patched":
            s.sendto(data[:2] + b"\x81\x83" + struct.pack(">HHHH", 1, 0, 0, 0) + q, peer)


if __name__ == "__main__":
    main()
