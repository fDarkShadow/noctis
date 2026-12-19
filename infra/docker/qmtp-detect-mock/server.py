#!/usr/bin/env python3
"""QMTP (TCP 209) / QMQP (TCP 628) mock.

QMTP_MODE:
  vuln     parses one netstring message and answers "<len>:K<text>,"
  patched  accepts the connection and sends nothing
  echo     echoes what it receives (must not match)
  other    answers with an unrelated text line
"""
import os
import socket
import threading

MODE = os.environ.get("QMTP_MODE", "patched")
PORT = int(os.environ.get("QMTP_PORT", "209"))


def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(4096)
        if not d:
            return
        if MODE == "vuln":
            body = b"Kok 1234567890 qp 1234"
            c.sendall(str(len(body)).encode() + b":" + body + b",")
        elif MODE == "other":
            c.sendall(b"500 not a mail server\r\n")
        elif MODE == "echo":
            c.sendall(d)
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
