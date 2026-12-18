#!/usr/bin/env python3
"""OPC UA (TCP 4840) mock.

OPCUA_MODE:
  vuln     / answers the Hello message with an Acknowledge (ACKF)
  patched  / reads the request and closes without a reply
  echo     / echoes the request back (a reflector must not be reported)
  other    / answers with an unrelated text reply
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("OPCUA_MODE", "patched")
PORT = int(os.environ.get("OPCUA_PORT", "4840"))

ACK = b"ACKF" + struct.pack("<IIIIII", 28, 0, 65536, 65536, 0, 0)


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if not data.startswith(b"HELF"):
            return
        if MODE == "vuln":
            c.sendall(ACK)
        elif MODE == "echo":
            c.sendall(data)
        elif MODE == "other":
            c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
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
