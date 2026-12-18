#!/usr/bin/env python3
"""Omron FINS/TCP (TCP 9600) mock.

FINS_MODE:
  vuln     / answers the node address request with a FINS frame (server node 0x02 at byte 23) and the controller data
             read with a reply holding the model and version
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("FINS_MODE", "patched")
PORT = int(os.environ.get("FINS_PORT", "9600"))
NODE = 2


def node_reply():
    # "FINS", length 16, command 1, error 0, client node 1, server node NODE (byte 23)
    return struct.pack(">4sIIIII", b"FINS", 16, 1, 0, 1, NODE)


def controller_reply():
    body = b"FINS" + struct.pack(">III", 0, 2, 0)
    body += b"\xc0\x00\x02\x00" + bytes([1, 0, 0, NODE, 0, 0]) + b"\x05\x01\x00\x00"
    body += b"CJ2M-CPU31".ljust(20, b" ") + b" " * 10 + b"02.01"
    return body[:4] + struct.pack(">I", len(body) - 8) + body[8:]


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(256)
        if MODE == "vuln" and data.startswith(b"FINS") and len(data) >= 20:
            c.sendall(node_reply())
            data = c.recv(256)
            if data.startswith(b"FINS") and len(data) >= 29 and data[20] == NODE:
                c.sendall(controller_reply())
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
