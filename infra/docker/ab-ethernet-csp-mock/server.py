#!/usr/bin/env python3
"""Allen-Bradley Ethernet (CSP, TCP 2222) mock.

CSP_MODE:
  vuln     / answers the 28-byte register request with a register-session reply holding a session ID
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("CSP_MODE", "patched")
PORT = int(os.environ.get("CSP_PORT", "2222"))


def register_reply():
    # 02 01, status 0, session ID (little endian), 20 more header bytes
    return b"\x02\x01\x00\x00" + struct.pack("<I", 0x00c0ffee) + b"\x00" * 20


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and len(data) == 28 and data[:2] == b"\x01\x01":
            c.sendall(register_reply())
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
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
