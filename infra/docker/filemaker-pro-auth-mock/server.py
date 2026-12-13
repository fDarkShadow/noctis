#!/usr/bin/env python3
"""FileMaker Pro server authentication mock (raw TCP, one thread per connection, port 5003).

FILEMAKER_MODE
  vuln     the first authentication frame 00 04 13 00 is answered with 00 06 14; other frames get nothing
  patched  no answer to the frame
  echo     honeypot: every frame is answered with 00 06 14
"""
import os
import socket
import threading

MODE = os.environ.get("FILEMAKER_MODE", "patched")
PORT = int(os.environ.get("FILEMAKER_PORT", "5003"))


def handle(conn):
    try:
        conn.settimeout(5)
        d = conn.recv(256)
        if d and (MODE == "echo" or (MODE == "vuln" and d == bytes.fromhex("00041300"))):
            conn.sendall(bytes.fromhex("000614"))
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
