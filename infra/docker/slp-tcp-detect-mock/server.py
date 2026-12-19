#!/usr/bin/env python3
"""SLPv2 (TCP 427) mock.

SLP_MODE:
  vuln     answers the service request with a SrvRply (same XID, no URL entries)
  patched  reads the request and closes without a reply
  echo     echoes the request back (a reflector must not be reported)
  badxid   well-formed SrvRply but with an unrelated XID
  other    answers with an unrelated text reply
"""
import os
import socket
import threading

MODE = os.environ.get("SLP_MODE", "patched")
PORT = int(os.environ.get("SLP_PORT", "427"))


def srvrply(xid):
    body = (0).to_bytes(2, "big") + (0).to_bytes(2, "big")  # error code 0, 0 URL entries
    tail = b"\x00\x00" + b"\x00\x00\x00" + xid + b"\x00\x02en"
    n = 5 + len(tail) + len(body)
    return b"\x02\x02" + n.to_bytes(3, "big") + tail + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if len(data) < 16 or data[0] != 2:
            return
        xid = data[10:12]
        if MODE == "vuln":
            c.sendall(srvrply(xid))
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "badxid":
            c.sendall(srvrply(bytes([xid[0] ^ 0xFF, xid[1] ^ 0xFF]) if xid != b"\xff\xff" else b"\x12\x34"))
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
