#!/usr/bin/env python3
"""Java RMI (JRMP, TCP 1099) detection mock (no CVE). Pure byte-string simulation.

Replies are the bytes a real JDK 21 registry sent for the JRMP handshake and for the Registry.list() call.

JRMID_MODE:
  registry  ProtocolAck, then the list() reply holding two names
  rmi       ProtocolAck, then a ReturnData reply that is not a String[] (an RMI server that is not a registry)
  slow      like registry, with the ProtocolAck 1.2 s late
  noack     accepts the connection and answers nothing (patched)
  badack    0x4e followed by a host length that does not fit the frame (must not be reported)
  echo      sends the received bytes back (honeypot)
  other     answers with an unrelated text greeting
"""
import os
import socket
import threading
import time

MODE = os.environ.get("JRMID_MODE", "noack")
PORT = int(os.environ.get("JRMID_PORT", "1099"))

ACK = bytes.fromhex("4e0009") + b"127.0.0.1" + bytes.fromhex("000096a6")
LIST = bytes.fromhex(
    "51aced0005770f010a27923a000001a28b4af6e18002757200135b4c6a6176612e6c616e672e537472696e673b"
    "add256e7e91d7b470200007078700000000274000b6e6f637469732d64656d6f7400056f74686572")
OTHER = bytes.fromhex("51aced0005770f010a27923a000001a28b4af6e18002") + b"sr\x00\x13java.lang.Integer"


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"JRMI\x00\x02K"):
            return
        if MODE == "echo":
            c.sendall(data)
            return
        if MODE == "other":
            c.sendall(b"220 hello JRMI\r\n")
            return
        if MODE == "badack":
            c.sendall(bytes.fromhex("4e00ff") + b"x")
            return
        if MODE == "noack":
            return
        if MODE == "slow":
            time.sleep(1.2)
        c.sendall(ACK)
        c.settimeout(5)
        call = c.recv(4096)
        if b"P\xac\xed\x00\x05" in call:
            c.sendall(LIST if MODE in ("registry", "slow") else OTHER)
        time.sleep(0.5)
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
