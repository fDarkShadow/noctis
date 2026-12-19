#!/usr/bin/env python3
"""RADIUS (UDP 1812) mock.

RADIUS_MODE:
  vuln     answers an Access-Request with an Access-Reject (same identifier)
  patched  ignores the datagram (unknown client, as a real server does)
  echo     echoes the request back (a reflector must not be reported)
  badid    well-formed Access-Reject but with another identifier
  other    answers with an unrelated text reply
"""
import hashlib
import os
import socket

MODE = os.environ.get("RADIUS_MODE", "patched")
PORT = int(os.environ.get("RADIUS_PORT", "1812"))


def reject(ident, auth):
    n = 20
    resp_auth = hashlib.md5(b"\x03" + bytes([ident]) + n.to_bytes(2, "big") + auth + b"secret").digest()
    return b"\x03" + bytes([ident]) + n.to_bytes(2, "big") + resp_auth


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(4096)
        if len(data) < 20 or data[0] != 1:
            continue
        ident, auth = data[1], data[4:20]
        if MODE == "vuln":
            s.sendto(reject(ident, auth), peer)
        elif MODE == "echo":
            s.sendto(data, peer)
        elif MODE == "badid":
            s.sendto(reject(ident ^ 0xFF, auth), peer)
        elif MODE == "other":
            s.sendto(b"HTTP/1.1 400 Bad Request\r\n\r\n", peer)


if __name__ == "__main__":
    main()
