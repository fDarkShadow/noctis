#!/usr/bin/env python3
"""TLS_FALLBACK_SCSV mock (TCP 443, no CVE). Raw TCP, answers a TLS ClientHello with an alert or a server flight.

SCSV_MODE
  vuln     ClientHello offering a version below TLS 1.2 with the 0x5600 value -> fatal alert inappropriate_fallback (86)
  patched  same hello -> fatal alert protocol_version (70), the fallback value is not implemented
  noscsv   same hello -> a ServerHello record (the downgrade is accepted)
  other    not TLS: answers an HTTP 400 line
  silent   accepts the connection and sends nothing
SCSV_PORT  listening port (default 443)
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("SCSV_MODE", "patched")
PORT = int(os.environ.get("SCSV_PORT", "443"))


def alert(desc):
    return b"\x15\x03\x03\x00\x02\x02" + bytes([desc])


def server_hello():
    body = b"\x03\x01" + b"N" * 32 + b"\x00" + b"\xc0\x13" + b"\x00"
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def has_scsv(data):
    # record header (5) + handshake header (4) + version (2) + random (32) + session id length (1) + ...
    try:
        sid = data[43]
        pos = 44 + sid
        clen = struct.unpack(">H", data[pos:pos + 2])[0]
        return b"\x56\x00" in [data[pos + 2 + i:pos + 4 + i] for i in range(0, clen, 2)]
    except (IndexError, struct.error):
        return False


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "silent":
            time.sleep(7)
            return
        data = c.recv(4096)
        if len(data) < 6 or data[0] != 0x16:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        elif MODE == "vuln" and has_scsv(data):
            c.sendall(alert(86))
        elif MODE == "noscsv":
            c.sendall(server_hello())
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        else:
            c.sendall(alert(70))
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
