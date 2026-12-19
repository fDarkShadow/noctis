#!/usr/bin/env python3
"""SAP DB vserver (x_server, TCP 7210) detection mock (no CVE). Pure byte-string simulation.

SAPDBV_MODE:
  vuln     answers the session request with the x_server reply header 40000000035c00
  slow     like vuln, the reply is 6.5 s late (after the 5 s read timeout)
  patched  accepts the connection and answers nothing
  echo     sends the received bytes back (honeypot, must not be reported)
  other    answers with an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("SAPDBV_MODE", "patched")
PORT = int(os.environ.get("SAPDBV_PORT", "7210"))

REPLY = bytes.fromhex("40000000035c00000100000000000000") + b"\x00" * 48


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data:
            return
        if MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"220 hello pdbmsrv\r\n")
        elif MODE in ("vuln", "slow") and data[:2] == b"\x51\x00":
            if MODE == "slow":
                time.sleep(6.5)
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
