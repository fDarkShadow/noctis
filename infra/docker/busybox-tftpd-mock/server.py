#!/usr/bin/env python3
"""UDP mock of BusyBox tftpd. BUSYBOX_TFTPD_MODE: vuln (no directory argument: /etc/passwd is served),
patched (absolute paths stay under the served directory), blanket (answers every read with data),
other (another TFTP server that serves /etc/passwd but does not use the BusyBox error texts)."""
import os
import socket
import struct

MODE = os.environ.get("BUSYBOX_TFTPD_MODE", "patched")
PORT = int(os.environ.get("TFTP_PORT", "69"))
PASSWD = b"root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"


def error(code, msg):
    return struct.pack("!HH", 5, code) + msg.encode() + b"\x00"


def handle(data):
    if len(data) < 4 or struct.unpack("!H", data[:2])[0] != 1:
        return None
    parts = data[2:].split(b"\x00")
    if len(parts) < 2:
        return None
    name, mode = parts[0].decode("latin-1"), parts[1].decode("latin-1").lower()
    packet = struct.pack("!HH", 3, 1) + PASSWD
    if MODE == "blanket":
        return error(0, "dot in file name") if name.startswith(".") else packet
    if name.startswith(".") or "/." in name:
        return error(1, "File not found") if MODE == "other" else error(0, "dot in file name")
    if mode != "octet":
        return error(0, "mode is not 'octet'")
    if name == "/etc/passwd" and MODE in ("vuln", "other"):
        return packet
    return error(1, "can't open file")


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
