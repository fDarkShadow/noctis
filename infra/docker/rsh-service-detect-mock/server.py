#!/usr/bin/env python3
"""rsh service detected mock (TCP 514).

RSH_MODE:
  vuln     / answers with the error status byte (01) and "Permission denied."
  trusted  / answers with the NUL status byte (00) and the output of id
  patched  / closes the connection without a reply
  other    / answers with a fixed banner (another service, must not be reported)
  nostatus / answers "Permission denied." without a status byte (must not be reported)
  echo     / sends back what it receives (a reflector must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("RSH_MODE", "patched")
PORT = int(os.environ.get("RSH_PORT", "514"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(1024)
        if MODE == "vuln":
            c.sendall(b"\x01Permission denied.\n")
        elif MODE == "trusted":
            c.sendall(b"\x00uid=0(root) gid=0(root) groups=0(root)\n")
        elif MODE == "nostatus":
            c.sendall(b"Permission denied.\n")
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
