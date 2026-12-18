#!/usr/bin/env python3
"""Logitech SqueezeCenter / Media Server SlimProto mock (TCP, no CVE). Listens on SLIMD_PORT (default 3483).

SLIMD_MODE:
  vuln     answers the HELO frame with a 2-byte length + "vers7.9.2"
  vuln_nov answers with length + "vers" only (version unknown)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
  short    announces a longer frame than it sends (length guard)
  nohelo   same reply as vuln, but only for a client that sent no valid HELO (must not be reported)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SLIMD_MODE", "patched")
PORT = int(os.environ.get("SLIMD_PORT", "3483"))


def frame(payload):
    return struct.pack(">H", len(payload)) + payload


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        helo = data[:4] == b"HELO" and len(data) >= 8 and struct.unpack(">I", data[4:8])[0] == len(data) - 8
        if MODE == "vuln" and helo:
            c.sendall(frame(b"vers7.9.2"))
        elif MODE == "vuln_nov" and helo:
            c.sendall(frame(b"vers"))
        elif MODE == "nohelo" and data and not helo:
            c.sendall(frame(b"vers7.9.2"))
        elif MODE == "other" and data:
            c.sendall(frame(b"220 hello"))
        elif MODE == "short" and data:
            c.sendall(struct.pack(">H", 40) + b"vers7.9.2")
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
