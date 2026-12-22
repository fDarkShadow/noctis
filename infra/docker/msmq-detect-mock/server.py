#!/usr/bin/env python3
"""Minimal Microsoft Message Queuing (MSMQ) mock on TCP 1801.

MSMQ_MODE:
  vuln     - answers an EstablishConnection packet with its own 572-byte EstablishConnection reply
  patched  - no MSMQ behind the port: reads the packet, sends nothing
  echo     - echoes everything it receives (must not be reported)
  other    - answers with a 600-byte text blob (must not be reported)
"""
import os, socket, threading
MODE = os.environ.get("MSMQ_MODE", "patched")
PORT = int(os.environ.get("MSMQ_PORT", "1801"))
SERVER_GUID = bytes.fromhex("0789cd434c39118f44459078909ea0fc")


def handle(c):
    try:
        c.settimeout(5)
        req = c.recv(4096)
        if MODE == "vuln" and len(req) >= 572 and req[0] == 0x10 and req[4:8] == b"LIOR":
            rep = bytearray(req[:572])
            rep[1] = 0x5A                     # reserved byte of the base header
            rep[36:52] = SERVER_GUID[::-1]    # a different server GUID than the one we were sent
            rep[60:] = b"\x5a" * (572 - 60)   # padding filled with 0x5A in a server response
            c.sendall(bytes(rep))
        elif MODE == "echo" and req:
            c.sendall(req)
        elif MODE == "other" and req:
            c.sendall(b"X" * 600)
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
