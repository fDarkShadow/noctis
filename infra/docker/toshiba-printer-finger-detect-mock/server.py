#!/usr/bin/env python3
"""Toshiba printer finger service mock (TCP 79, no CVE). Listens on TOSHIBA_FINGER_PORT (default 79).

TOSHIBA_FINGER_MODE:
  vuln     answers the empty finger query with a "Printer Type: TOSHIBA e-STUDIO..." page
  vuln_nov same page without a model
  patched  accepts the connection and closes it without a reply
  other    a regular finger daemon: lists logged-in users
  echo     echoes the request back (must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("TOSHIBA_FINGER_MODE", "patched")
PORT = int(os.environ.get("TOSHIBA_FINGER_PORT", "79"))


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and data:
            c.sendall(b"Printer Type: TOSHIBA e-STUDIO2505AC\r\nPrinter Name: noctis\r\n")
        elif MODE == "vuln_nov" and data:
            c.sendall(b"Printer Type: TOSHIBA\r\n")
        elif MODE == "other" and data:
            c.sendall(b"Login     Name       Tty      Idle  Login Time\r\nroot      root       tty1     1d    Dec 18 10:00\r\n")
        elif MODE == "echo" and data:
            c.sendall(data)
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
