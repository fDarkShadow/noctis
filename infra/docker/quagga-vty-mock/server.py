#!/usr/bin/env python3
"""Quagga VTY mock (no password, no CVE).

QUAGGA_MODE:
  vuln     the shell is open: "?" lists the VTY commands
  patched  the daemon asks "Password:"
  unset    "Vty password is not set." and the connection is closed
  echo     an echo server (returns every line unchanged)
"""
import os
import socket
import threading

MODE = os.environ.get("QUAGGA_MODE", "patched")
PORT = int(os.environ.get("VTY_PORT", "2601"))

NEGOTIATION = bytes([0xFF, 0xFB, 0x01, 0xFF, 0xFB, 0x03, 0xFF, 0xFD, 0x22])
HELP = (
    b"  echo      Echo a message back to the vty\r\n"
    b"  enable    Turn on privileged mode command\r\n"
    b"  exit      Exit current mode and down to previous mode\r\n"
    b"  help      Description of the interactive help system\r\n"
    b"  list      Print command list\r\n"
    b"  quit      Exit current mode and down to previous mode\r\n"
    b"  show      Show running system information\r\n"
    b"  terminal  Set terminal line parameters\r\n"
    b"  who       Display who is on vty\r\n"
)


def handle(conn):
    try:
        conn.sendall(NEGOTIATION)
        if MODE == "patched":
            conn.sendall(b"\r\nHello, this is Quagga (version 0.99.24.1).\r\n\r\nUser Access Verification\r\n\r\nPassword: ")
            conn.settimeout(10)
            while conn.recv(1024):
                pass
        elif MODE == "unset":
            conn.sendall(b"Vty password is not set.\r\n")
        elif MODE == "echo":
            conn.settimeout(10)
            while True:
                d = conn.recv(1024)
                if not d:
                    break
                conn.sendall(d)
        else:
            conn.sendall(b"\r\nHello, this is Quagga (version 0.99.24.1).\r\n\r\nrouter> ")
            conn.settimeout(10)
            while True:
                d = conn.recv(1024)
                if not d:
                    break
                if b"?" in d:
                    conn.sendall(b"?\r\n" + HELP + b"router> ")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
