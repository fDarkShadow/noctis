#!/usr/bin/env python3
"""DCE/RPC endpoint mapper (TCP 135) mock.

DCE_MODE:
  vuln     / answers a connection-oriented bind PDU with a bind_ack
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("DCE_MODE", "patched")
PORT = int(os.environ.get("DCE_PORT", "135"))
NDR = bytes.fromhex("045d888aeb1cc9119fe808002b104860")


def bind_ack(call_id):
    body = struct.pack("<HHI", 4280, 4280, 0x1234)
    body += struct.pack("<H", 4) + b"135\x00" + b"\x00\x00"
    body += b"\x01\x00\x00\x00" + struct.pack("<HH", 0, 0) + NDR + struct.pack("<I", 2)
    frag = 16 + len(body)
    head = bytes([5, 0, 12, 3, 0x10, 0, 0, 0]) + struct.pack("<HHI", frag, 0, call_id)
    return head + body


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(4096)
        if MODE == "vuln" and len(data) >= 16 and data[0] == 5 and data[2] == 11:
            c.sendall(bind_ack(struct.unpack("<I", data[12:16])[0]))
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
