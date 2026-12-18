#!/usr/bin/env python3
"""CODESYS runtime mock (TCP, no CVE). Listens on CODESYS_PORT (default 2455).

CODESYS_MODE:
  vuln     V2 runtime answering the little-endian hello (bb bb ..., 160 bytes)
  vuln_be  V2 runtime answering only the big-endian hello
  vuln_v3  V3 runtime answering the V3 hello (00 01 17 e8 ..., 80 bytes)
  patched  accepts the connection and closes it without a reply
  other    answers with an unrelated text greeting
  short    answers with bb bb and only 20 bytes (length guard)
"""
import os
import socket
import threading

MODE = os.environ.get("CODESYS_MODE", "patched")
PORT = int(os.environ.get("CODESYS_PORT", "2455"))


def v2_reply():
    return b"\xbb\xbb" + b"\x00" * 62 + b"Linux".ljust(32, b"\x00") + b"3.5.1".ljust(32, b"\x00") + b"PLC".ljust(32, b"\x00")


def v3_reply():
    return b"\x00\x01\x17\xe8" + b"\x00" * 76


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(512)
        if MODE == "vuln" and data[:7] == b"\xbb\xbb\x01\x00\x00\x00\x01":
            c.sendall(v2_reply())
        elif MODE == "vuln_be" and data[:7] == b"\xbb\xbb\x01\x00\x00\x01\x01":
            c.sendall(v2_reply())
        elif MODE == "vuln_v3" and data[:4] == b"\x00\x01\x17\xe8":
            c.sendall(v3_reply())
        elif MODE == "other":
            c.sendall(b"220 hello\r\n")
        elif MODE == "short" and data:
            c.sendall(b"\xbb\xbb" + b"\x00" * 18)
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
