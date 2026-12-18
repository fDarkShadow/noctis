#!/usr/bin/env python3
"""DNP3 outstation (TCP 20000) mock.

DNP3_MODE:
  vuln     / answers a request link status frame addressed to link address DNP3_ADDR with a link status frame
  patched  / accepts the connection and closes it without a reply
  other    / answers with an unrelated text greeting
"""
import os
import socket
import threading

MODE = os.environ.get("DNP3_MODE", "patched")
PORT = int(os.environ.get("DNP3_PORT", "20000"))
ADDR = int(os.environ.get("DNP3_ADDR", "1000"))


def crc(data):
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1
    return ~c & 0xFFFF


def link_status(dst, src):
    h = bytes([5, 0x64, 5, 0x0B, dst & 255, dst >> 8, src & 255, src >> 8])
    c = crc(h)
    return h + bytes([c & 255, c >> 8])


def reply(data):
    """Walk the 10-byte link frames in `data`; answer the one addressed to ADDR."""
    for i in range(0, len(data) - 9, 10):
        f = data[i:i + 10]
        if f[:2] == b"\x05\x64" and f[3] == 0xC9 and f[4] | f[5] << 8 == ADDR:
            return link_status(f[6] | f[7] << 8, ADDR)
    return b""


def handle(c):
    try:
        c.settimeout(5)
        data = b""
        while len(data) < 10240:
            chunk = c.recv(65535)
            if not chunk:
                break
            data += chunk
            if len(data) >= 10240:
                break
        if MODE == "vuln":
            r = reply(data)
            if r:
                c.sendall(r)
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
