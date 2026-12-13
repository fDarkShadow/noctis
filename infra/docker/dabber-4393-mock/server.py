#!/usr/bin/env python3
"""W32.Dabber worm mock: Sasser FTP port 5554 and a backdoor port (default 9898).

DABBER_MODE:
  vuln     5554 accepts; the backdoor port answers "C" with a shell-like banner
  patched  5554 accepts; the backdoor port does not exist
  nosasser backdoor port answers but 5554 is closed
  silent   5554 accepts; the backdoor port accepts but never answers
DABBER_SASSER_PORT (default 5554), DABBER_BACKDOOR_PORT (default 9898)
"""
import os
import socket
import threading
import time

MODE = os.environ.get("DABBER_MODE", "patched")
SASSER = int(os.environ.get("DABBER_SASSER_PORT", "5554"))
BACKDOOR = int(os.environ.get("DABBER_BACKDOOR_PORT", "9898"))


def sasser(conn):
    try:
        conn.sendall(b"220 Sasser Ftpd 1.0 ready.\r\n")
        time.sleep(2)
    except OSError:
        pass
    finally:
        conn.close()


def backdoor(conn):
    try:
        if MODE == "vuln" or MODE == "nosasser":
            conn.recv(16)
            conn.sendall(b"Microsoft Windows XP [Version 5.1.2600]\r\n")
        else:
            time.sleep(3)
    except OSError:
        pass
    finally:
        conn.close()


def listen(port, handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def main():
    if MODE != "nosasser":
        threading.Thread(target=listen, args=(SASSER, sasser), daemon=True).start()
    if MODE != "patched":
        threading.Thread(target=listen, args=(BACKDOOR, backdoor), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
