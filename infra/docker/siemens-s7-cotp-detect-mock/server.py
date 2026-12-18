#!/usr/bin/env python3
"""Siemens SIMATIC S7 (ISO-on-TCP, TCP 102) mock.

S7COTP_MODE:
  vuln     COTP confirm, S7comm setup ack, SZL 0x001c reply with "Original Siemens Equipment"
  patched  reads the request and closes without a reply
  echo     echoes every frame back (a reflector must not be reported)
  generic  ISO-on-TCP responder that is not a Siemens controller (no identification entry)
"""
import os
import socket
import threading

MODE = os.environ.get("S7COTP_MODE", "patched")
PORT = int(os.environ.get("S7COTP_PORT", "102"))

CC = bytes.fromhex("0300001611d000020001" + "00c0010ac1020100c2020102")
SETUP_ACK = bytes.fromhex("0300001b02f080320300000000000800000000f0000001000101e0")


def szl(entry):
    body = bytes.fromhex("ff09") + (len(entry) + 8).to_bytes(2, "big") + bytes.fromhex("001c0000") + entry
    data = bytes.fromhex("02f080") + bytes.fromhex("3207000000000008") + len(body).to_bytes(2, "big") + bytes.fromhex("000112084183000100") + body
    return b"\x03\x00" + (len(data) + 4).to_bytes(2, "big") + data


def handle(c):
    try:
        c.settimeout(5)
        step = 0
        while True:
            data = c.recv(512)
            if not data:
                return
            if MODE == "patched":
                return
            if MODE == "echo":
                c.sendall(data)
                continue
            if step == 0:
                c.sendall(CC)
            elif step == 1:
                c.sendall(SETUP_ACK)
            else:
                entry = b"Original Siemens Equipment\x00" if MODE == "vuln" else b"Generic ISO device\x00"
                c.sendall(szl(entry))
            step += 1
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
