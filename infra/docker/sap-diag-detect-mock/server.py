#!/usr/bin/env python3
"""SAP DIAG dispatcher (TCP 3200) mock.

SAPDIAG_MODE:
  vuln     / answers the DIAG connect request with an NI-framed reply naming UnicodeLittleUnmarked
  patched  / accepts the connection, reads the request and closes without a reply
  partial  / NI-framed reply without the code-page name (must not be reported)
  echo     / reflects the request back (honeypot, must not be reported)
  other    / answers with an HTTP error (another service, must not be reported)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SAPDIAG_MODE", "patched")
PORT = int(os.environ.get("SAPDIAG_PORT", "3200"))


def item(sid, value, area=0x06):
    return bytes([0x10, area, sid]) + struct.pack(">H", len(value)) + value


def reply(with_codepage=True):
    body = b"\x00" * 8 + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    body += item(0x02, b"DEV") + item(0x03, b"SERVER2") + item(0x29, b"731.7200.515")
    if with_codepage:
        body += item(0x01, b"UnicodeLittleUnmarked", 0x04)
    return struct.pack(">I", len(body)) + body


def read_exact(c, n):
    buf = b""
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            break
        buf += d
    return buf


def handle(c):
    try:
        c.settimeout(5)
        head = read_exact(c, 4)
        if len(head) < 4:
            return
        req = read_exact(c, struct.unpack(">I", head)[0])
        if MODE == "vuln":
            c.sendall(reply())
        elif MODE == "partial":
            c.sendall(reply(False))
        elif MODE == "echo":
            c.sendall(head + req)
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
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
