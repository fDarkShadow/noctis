#!/usr/bin/env python3
"""STUN (UDP 3478) mock.

STUN_MODE:
  vuln     answers a Binding Request with a Binding Response (same transaction ID, MAPPED-ADDRESS)
  patched  ignores the datagram
  echo     echoes the request back (a reflector must not be reported)
  badtid   well-formed Binding Response but with an unrelated transaction ID
  other    answers with an unrelated text reply
"""
import os
import socket

MODE = os.environ.get("STUN_MODE", "patched")
PORT = int(os.environ.get("STUN_PORT", "3478"))


def response(tid, peer):
    ip = bytes(int(x) for x in peer[0].split("."))
    attr = b"\x00\x01\x00\x08\x00\x01" + peer[1].to_bytes(2, "big") + ip
    return b"\x01\x01" + len(attr).to_bytes(2, "big") + tid + attr


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(1024)
        if len(data) < 20 or data[0:2] != b"\x00\x01":
            continue
        tid = data[4:20]
        if MODE == "vuln":
            s.sendto(response(tid, peer), peer)
        elif MODE == "echo":
            s.sendto(data, peer)
        elif MODE == "badtid":
            s.sendto(response(bytes(b ^ 0xFF for b in tid), peer), peer)
        elif MODE == "other":
            s.sendto(b"HTTP/1.1 400 Bad Request\r\n\r\n", peer)


if __name__ == "__main__":
    main()
