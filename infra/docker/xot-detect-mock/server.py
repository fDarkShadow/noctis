#!/usr/bin/env python3
"""XOT (X.25 over TCP) mock (TCP 1998, no CVE). Listens on XOT_PORT (default 1998).

XOT_MODE:
  vuln     answers an XOT message with an XOT RESTART-style reply (header + 5-byte X.25 packet)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
  short    announces a longer XOT message than it sends (length guard)
  echo     echoes the request back (must not be reported)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("XOT_MODE", "patched")
PORT = int(os.environ.get("XOT_PORT", "1998"))


def frame(payload):
    return struct.pack(">HH", 0, len(payload)) + payload


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        ok = len(data) >= 4 and data[:2] == b"\x00\x00" and struct.unpack(">H", data[2:4])[0] == len(data) - 4
        if MODE == "vuln" and ok:
            c.sendall(frame(b"\x10\x00\xfb\x00\x11"))
        elif MODE == "echo" and data:
            c.sendall(data)
        elif MODE == "other" and data:
            c.sendall(b"220 hello\r\n")
        elif MODE == "short" and data:
            c.sendall(struct.pack(">HH", 0, 40) + b"\x10\x00\xfb")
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
