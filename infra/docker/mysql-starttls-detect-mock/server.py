#!/usr/bin/env python3
"""MySQL / MariaDB SSL request mock (TCP 3306, no CVE). Listens on MYSQL_PORT (default 3306).

MYSQL_MODE
  vuln     sends a protocol-10 handshake advertising CLIENT_SSL; after the 32-byte SSL request and a TLS ClientHello it
           answers with a TLS ServerHello + ServerHelloDone
  patched  protocol-10 handshake without CLIENT_SSL; after the SSL request it sends a MySQL error packet
  bare     a plain TLS server: no MySQL handshake, answers any bytes with a ServerHello + ServerHelloDone
  other    sends a text greeting and a TLS-looking reply (not MySQL)
  silent   accepts the connection and sends nothing
"""
import os
import socket
import struct
import threading
import time

MODE = os.environ.get("MYSQL_MODE", "patched")
PORT = int(os.environ.get("MYSQL_PORT", "3306"))


def greeting(ssl):
    caps = 0xF7FF if ssl else 0xF7FF & ~0x0800
    payload = (b"\x0a" + b"8.0.30-mock\x00" + struct.pack("<I", 7) + b"abcdefgh\x00" + struct.pack("<H", caps)
               + b"\x21\x02\x00\xff\xff" + b"\x15" + b"\x00" * 10 + b"ijklmnopqrst\x00" + b"mysql_native_password\x00")
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


def server_flight():
    body = b"\x03\x03" + b"N" * 32 + b"\x00" + b"\xc0\x2f" + b"\x00"
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    done = b"\x0e\x00\x00\x00"
    rec = lambda d: b"\x16\x03\x03" + struct.pack(">H", len(d)) + d
    return rec(hs) + rec(done)


def handle(c):
    try:
        c.settimeout(5)
        if MODE == "silent":
            time.sleep(7)
            return
        if MODE == "vuln":
            c.sendall(greeting(True))
        elif MODE == "patched":
            c.sendall(greeting(False))
        elif MODE == "other":
            c.sendall(b"220 hello world\r\n")
        c.recv(4096)
        time.sleep(0.2)
        if MODE in ("vuln", "bare", "other"):
            c.sendall(server_flight())
        elif MODE == "patched":
            msg = b"\xff\x15\x04#08S01Bad handshake"
            c.sendall(struct.pack("<I", len(msg))[:3] + b"\x02" + msg)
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
