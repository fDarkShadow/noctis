#!/usr/bin/env python3
"""OpenVPN (TCP 1194) mock.

OPENVPN_MODE:
  vuln     / answers a client hard reset with a server hard reset (acks packet 0, echoes the session id)
  patched  / reads the request and closes without a reply
  echo     / echoes the request back (a reflector must not be reported)
  wrongsid / valid-looking server reset whose remote session id is not the one sent
  other    / answers with an unrelated text reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("OPENVPN_MODE", "patched")
PORT = int(os.environ.get("OPENVPN_PORT", "1194"))


def reset_reply(sid):
    body = bytes([8 << 3]) + os.urandom(8) + b"\x01" + bytes(4) + sid + bytes(4)
    return struct.pack(">H", len(body)) + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if len(data) < 16 or data[2] >> 3 != 7:
            return
        sid = data[3:11]
        if MODE == "vuln":
            c.sendall(reset_reply(sid))
        elif MODE == "wrongsid":
            c.sendall(reset_reply(os.urandom(8)))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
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
