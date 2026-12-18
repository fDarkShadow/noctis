#!/usr/bin/env python3
"""SAP Message Server (TCP 3900) mock.

SAPMS_MODE:
  vuln     / answers the MS_LOGIN_2 message with a **MESSAGE** reply carrying the server name
  patched  / accepts the connection, reads the request and closes without a reply
  partial  / reply without the **MESSAGE** marker (must not be reported)
  echo     / reflects the request back (honeypot: no 112-byte reply, must not be reported)
  other    / answers with an HTTP error (another service, must not be reported)
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SAPMS_MODE", "patched")
PORT = int(os.environ.get("SAPMS_PORT", "3900"))
NAME = b"ms-host_DEV_00".ljust(40)


def reply(marker=b"**MESSAGE**"):
    body = marker + b"\x00" + b"\x04\x00"        # bytes 4-17
    body += b" " * 40                             # to name (bytes 18-57)
    body += b"\x00" * 10                          # bytes 58-67
    body = body.ljust(68)
    body += NAME                                  # bytes 72-111 once the 4-byte length is prepended
    return struct.pack(">I", len(body)) + body


def handle(c):
    try:
        c.settimeout(5)
        req = b""
        while len(req) < 114:
            d = c.recv(114 - len(req))
            if not d:
                break
            req += d
        if len(req) < 114:
            return
        if MODE == "vuln":
            c.sendall(reply())
        elif MODE == "partial":
            c.sendall(reply(b"NOTMESSAGE!"))
        elif MODE == "echo":
            c.sendall(req)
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
