#!/usr/bin/env python3
"""Microsoft SQL Server TDS PRELOGIN (TCP 1433) detection mock (no CVE).

MSSQLD_MODE:
  vuln     answers a PRELOGIN packet with a TDS response (type 4) carrying VERSION 16.0.4095.0
  badlen   same reply with a wrong TDS length word (must not be reported)
  echo     sends the request back unchanged (honeypot; packet type 0x12 is not a response)
  short    VERSION option announcing fewer than 6 bytes (must not be reported)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("MSSQLD_MODE", "patched")
PORT = int(os.environ.get("MSSQLD_PORT", "1433"))


def prelogin_reply(version_len=6, length_delta=0):
    ver = bytes([16, 0]) + struct.pack(">H", 4095) + struct.pack(">H", 0)
    # option list: VERSION, ENCRYPTION, INSTOPT, terminator; data follows (offsets relative to the payload)
    opts_len = 5 * 3 + 1
    data = ver + b"\x02" + b"\x00"
    payload = (
        bytes([0]) + struct.pack(">HH", opts_len, version_len)
        + bytes([1]) + struct.pack(">HH", opts_len + 6, 1)
        + bytes([2]) + struct.pack(">HH", opts_len + 7, 1)
        + bytes([0xFF])
    )
    # opts_len counts 3 options of 5 bytes each = 15 + terminator
    payload = payload[: opts_len] + data
    return bytes([4, 1]) + struct.pack(">H", len(payload) + 8 + length_delta) + b"\x00\x00\x01\x00" + payload


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(4096)
        if not data or data[0] != 0x12:
            return
        if MODE == "vuln":
            c.sendall(prelogin_reply())
        elif MODE == "badlen":
            c.sendall(prelogin_reply(length_delta=3))
        elif MODE == "short":
            c.sendall(prelogin_reply(version_len=4))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello TDS\r\n")
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
