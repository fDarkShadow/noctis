#!/usr/bin/env python3
"""Netstat service (TCP 15) mock.

NETSTAT_MODE:
  vuln     / answers with a netstat listing
  patched  / closes the connection without a reply
  other    / answers with a fixed banner (another service, must not be reported)
  echo     / sends back what it receives (a reflector must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("NETSTAT_MODE", "patched")
PORT = int(os.environ.get("NETSTAT_PORT", "15"))
LISTING = (
    b"Active Internet connections (w/o servers)\r\n"
    b"Proto Recv-Q Send-Q Local Address           Foreign Address         State\r\n"
    b"tcp        0      0 10.0.0.5:22             10.0.0.9:50122          ESTABLISHED\r\n"
)


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln":
            c.sendall(LISTING)
        elif MODE == "echo" and data:
            c.sendall(data)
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
