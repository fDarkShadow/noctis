#!/usr/bin/env python3
"""Yahoo Messenger peer-to-peer listener (TCP 5101) detection mock (no CVE).

YMSG_MODE:
  vuln     answers a YMSG request with a YMSG packet
  slow     like vuln, the reply is 5.5 s late (after the 4 s read timeout)
  patched  accepts the connection and answers nothing
  echo     sends the received bytes back (honeypot, must not be reported)
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("YMSG_MODE", "patched")
PORT = int(os.environ.get("YMSG_PORT", "5101"))

REPLY = b"YMSG\x00\x10\x00\x00\x00\x00\x00\x4d\x00\x00\x00\x00\x00\x00\x00\x00"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data:
            return
        if MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        elif MODE in ("vuln", "slow") and data[:4] == b"YMSG":
            if MODE == "slow":
                time.sleep(5.5)
            c.sendall(REPLY)
        time.sleep(0.5)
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
