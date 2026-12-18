#!/usr/bin/env python3
"""HP / JetDirect Generic Scan Gateway (TCP 9220) mock, raw TCP.

Consumer: hp-printers/hp-ggw-detect.

GGW_MODE:
  vuln     greets "220 HP GGW server ready" and answers "devi" with device info
  patched  accepts the connection and closes it without a word
  ftp      another service on the port: greets "220 FTP server ready" (must not match)
  silent   accepts the connection and sends nothing
"""
import os
import socket
import threading
import time

MODE = os.environ.get("GGW_MODE", "patched")
PORT = int(os.environ.get("GGW_PORT", "9220"))


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "vuln":
            c.sendall(b"220 HP GGW server ready\r\n")
            data = c.recv(256)
            if data.strip() == b"devi":
                c.sendall(b"200 devi MODEL=HP LaserJet MFP M426fdw SN=NOCTIS0001\r\n")
        elif MODE == "ftp":
            c.sendall(b"220 FTP server ready\r\n")
            c.recv(256)
        elif MODE == "silent":
            time.sleep(1)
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
