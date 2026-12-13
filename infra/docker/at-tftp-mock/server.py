#!/usr/bin/env python3
"""UDP TFTP mock. AT_TFTP_MODE: vuln (path traversal serves boot.ini), patched
(rejects '..' with an access-violation error), blanket (answers every read with boot.ini)."""
import os
import socket
import struct

MODE = os.environ.get("AT_TFTP_MODE", "patched")
PORT = int(os.environ.get("TFTP_PORT", "69"))
BOOT_INI = b"[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"


def error(code, msg):
    return struct.pack("!HH", 5, code) + msg.encode() + b"\x00"


def handle(data):
    if len(data) < 4 or struct.unpack("!H", data[:2])[0] != 1:
        return None
    parts = data[2:].split(b"\x00")
    if len(parts) < 2:
        return None
    name = parts[0].decode("latin-1")
    data_pkt = struct.pack("!HH", 3, 1) + BOOT_INI
    if MODE == "blanket":
        return data_pkt
    if ".." in name:
        if MODE == "vuln" and name.lower().endswith("boot.ini"):
            return data_pkt
        return error(2, "Access violation")
    return error(1, "File not found")


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        resp = handle(data)
        if resp:
            s.sendto(resp, addr)


if __name__ == "__main__":
    main()
