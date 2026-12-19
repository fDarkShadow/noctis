#!/usr/bin/env python3
"""mDNS responder mock (UDP 5353).

MDNS_MODE:
  vuln     answers a DNS query with a response (same ID, QR set, RCODE 0, 1 PTR answer)
  patched  ignores the datagram
  echo     echoes the query back (a reflector must not be reported)
  noanswer well-formed response with RCODE 0 but zero answers
  badid    well-formed response with an unrelated ID
"""
import os
import socket

MODE = os.environ.get("MDNS_MODE", "patched")
PORT = int(os.environ.get("MDNS_PORT", "5353"))


def response(query, ident, answers):
    question = query[12:]
    out = ident + b"\x84\x00" + b"\x00\x01" + answers.to_bytes(2, "big") + b"\x00\x00\x00\x00" + question
    if answers:
        target = b"\x05_http\x04_tcp\x05local\x00"
        out += b"\xc0\x0c\x00\x0c\x00\x01\x00\x00\x11\x94" + len(target).to_bytes(2, "big") + target
    return out


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(1024)
        if len(data) < 17:
            continue
        ident = data[:2]
        if MODE == "vuln":
            s.sendto(response(data, ident, 1), peer)
        elif MODE == "echo":
            s.sendto(data, peer)
        elif MODE == "noanswer":
            s.sendto(response(data, ident, 0), peer)
        elif MODE == "badid":
            s.sendto(response(data, bytes([ident[0] ^ 0xFF, ident[1] ^ 0xFF]), 1), peer)


if __name__ == "__main__":
    main()
