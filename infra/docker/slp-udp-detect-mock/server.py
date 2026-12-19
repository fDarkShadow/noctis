#!/usr/bin/env python3
"""SLPv2 (UDP 427) mock.

SLP_MODE:
  vuln     answers the service request with a SrvRply (same XID, no URL entries)
  patched  ignores the datagram
  echo     echoes the request back (a reflector must not be reported)
  badxid   well-formed SrvRply but with an unrelated XID
  other    answers with an unrelated text reply
"""
import os
import socket

MODE = os.environ.get("SLP_MODE", "patched")
PORT = int(os.environ.get("SLP_PORT", "427"))


def srvrply(xid):
    body = (0).to_bytes(2, "big") + (0).to_bytes(2, "big")  # error code 0, 0 URL entries
    tail = b"\x00\x00" + b"\x00\x00\x00" + xid + b"\x00\x02en"
    n = 5 + len(tail) + len(body)
    return b"\x02\x02" + n.to_bytes(3, "big") + tail + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(1024)
        if len(data) < 16 or data[0] != 2:
            continue
        xid = data[10:12]
        if MODE == "vuln":
            s.sendto(srvrply(xid), peer)
        elif MODE == "echo":
            s.sendto(data, peer)
        elif MODE == "badxid":
            s.sendto(srvrply(bytes([xid[0] ^ 0xFF, xid[1] ^ 0xFF])), peer)
        elif MODE == "other":
            s.sendto(b"HTTP/1.1 400 Bad Request\r\n\r\n", peer)


if __name__ == "__main__":
    main()
