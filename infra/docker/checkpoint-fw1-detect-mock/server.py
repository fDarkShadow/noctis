#!/usr/bin/env python3
"""Check Point FireWall-1 SecureRemote (fw1-topology) service mock, raw TCP.

Consumer: checkpoint/checkpoint-fw1-secureremote-detect.

A SecuRemote listener answers the 8-byte hello (41 00 00 00 | 02 59 05 21) with
"Q\\0\\0\\0\\0" (or "A\\0\\0\\0"), and the follow-up "securemote" query
(51 .. + "securemote\\0") with a text holding "CN=<firewall>, O=<smartcenter>".

FW1_MODE=vuln      answers both frames the way a SecuRemote service does.
FW1_MODE=patched   nothing speaks on the port: connection closed, no reply.
FW1_MODE=echo      sends every byte back unchanged (an echo listener).
FW1_MODE=other     a generic service answering anything with a text banner.
FW1_PORT           listening port (default 264).
"""
import os
import socket
import threading

MODE = os.environ.get("FW1_MODE", "patched")
PORT = int(os.environ.get("FW1_PORT", "264"))
INFO = b"\x59\x00\x00\x00\x00\x00\x00\x00CN=fw1-gw.example.net, O=smartcenter.example.net\x00"


def handle(c):
    try:
        c.settimeout(10)
        while True:
            data = c.recv(4096)
            if not data:
                return
            if MODE == "vuln":
                if data.startswith(b"\x41\x00\x00\x00"):
                    c.sendall(b"\x51\x00\x00\x00\x00")
                elif data.startswith(b"\x51") and b"securemote" in data:
                    c.sendall(INFO)
                else:
                    return
            elif MODE == "echo":
                c.sendall(data)
            elif MODE == "other":
                c.sendall(b"220 hello\r\n")
            else:
                return
    except OSError:
        pass
    finally:
        c.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
