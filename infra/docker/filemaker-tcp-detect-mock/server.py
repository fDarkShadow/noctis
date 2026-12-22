#!/usr/bin/env python3
"""Minimal FileMaker server mock on TCP 5003.

FMP_MODE:
  vuln     - answers a GIOP request with a 64-byte GIOP reply
  patched  - no FileMaker behind the port: reads the request, sends nothing
  echo     - echoes everything it receives (must not be reported)
  other    - answers with a text line (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("FMP_MODE", "patched")
PORT = int(os.environ.get("FMP_PORT", "5003"))


def handle(c):
    try:
        c.settimeout(5)
        req = c.recv(4096)
        if MODE == "vuln" and req[:4] == b"GIOP":
            body = b"\x00" * 52
            c.sendall(b"GIOP\x01\x02\x01\x01" + len(body).to_bytes(4, "little") + body)
        elif MODE == "echo" and req:
            c.sendall(req)
        elif MODE == "other" and req:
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
