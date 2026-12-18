#!/usr/bin/env python3
"""Minimal AMQP broker mock on TCP 5672.

AMQP_MODE:
  vuln     - answers any protocol header with the AMQP 0-9-1 header "AMQP" 00 00 09 01
  patched  - no broker behind the port: reads the header, sends nothing
  echo     - answers with a longer text banner that starts with AMQP (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("AMQP_MODE", "patched")
PORT = int(os.environ.get("AMQP_PORT", "5672"))


def handle(c):
    try:
        c.settimeout(5)
        req = c.recv(8)
        if MODE == "vuln" and req.startswith(b"AMQP"):
            c.sendall(b"AMQP\x00\x00\x09\x01")
        elif MODE == "echo":
            # a non-AMQP service answering with a longer banner that merely starts with the same letters
            c.sendall(b"AMQP-gateway: go away\r\n")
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
