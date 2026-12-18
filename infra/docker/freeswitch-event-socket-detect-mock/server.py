#!/usr/bin/env python3
"""FreeSWITCH mod_event_socket (TCP 8021) mock.

FSES_MODE:
  vuln     greets with Content-Type: auth/request
  reject   greets with Content-Type: text/rude-rejection (ACL refusal)
  patched  accepts the connection and closes it without a greeting
  other    unrelated text greeting (FP guard)
"""
import os
import socket
import threading

MODE = os.environ.get("FSES_MODE", "patched")
PORT = int(os.environ.get("FSES_PORT", "8021"))


def handle(c):
    try:
        if MODE == "vuln":
            c.sendall(b"Content-Type: auth/request\n\n")
        elif MODE == "reject":
            body = b"Access Denied, go away.\n"
            c.sendall(b"Content-Type: text/rude-rejection\nContent-Length: %d\n\n" % len(body) + body)
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        c.settimeout(1)
        try:
            c.recv(64)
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
