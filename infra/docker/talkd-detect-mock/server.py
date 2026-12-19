#!/usr/bin/env python3
"""BSD talkd (ntalk, UDP 518) mock.

TALKD_MODE:
  vuln     answers a LOOK_UP with a 24-byte CTL_RESPONSE (answer NOT_HERE)
  patched  ignores the datagram
  echo     echoes the request back (a reflector must not be reported)
  badver   control response with protocol version 2
  other    answers with an unrelated text reply
"""
import os
import socket

MODE = os.environ.get("TALKD_MODE", "patched")
PORT = int(os.environ.get("TALKD_PORT", "518"))


def response(req, vers=1):
    # vers, type (echoed), answer NOT_HERE (1), pad, id_num, 16-byte sockaddr
    return bytes([vers, req[1], 1, 0]) + b"\x00\x00\x00\x01" + b"\x00\x02" + b"\x00" * 14


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, peer = s.recvfrom(1024)
        if len(data) != 84 or data[0] != 1 or data[1] != 2:  # only LOOK_UP (2)
            continue
        if MODE == "vuln":
            s.sendto(response(data), peer)
        elif MODE == "echo":
            s.sendto(data, peer)
        elif MODE == "badver":
            s.sendto(response(data, 2), peer)
        elif MODE == "other":
            s.sendto(b"HTTP/1.1 400 Bad Request\r\n\r\n", peer)


if __name__ == "__main__":
    main()
