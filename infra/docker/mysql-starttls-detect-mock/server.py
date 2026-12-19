#!/usr/bin/env python3
"""MySQL / MariaDB SSL request mock (TCP 3306, no CVE).

MYSQLTLS_MODE
  vuln     protocol-10 greeting with the SSL capability; after the 36-byte SSL request a TLS handshake follows
  patched  protocol-10 greeting without SSL support; the SSL request closes the connection
  other    another service: SMTP-style 220 line
  silent   accepts the connection and sends nothing
MYSQLTLS_PORT      listening port (default 3306)
MYSQLTLS_CERT_DIR  directory holding server.crt / server.key (default /certs, from the base image)
"""
import os
import socket
import ssl
import struct
import threading
import time

MODE = os.environ.get("MYSQLTLS_MODE", "patched")
PORT = int(os.environ.get("MYSQLTLS_PORT", "3306"))
CERT_DIR = os.environ.get("MYSQLTLS_CERT_DIR", "/certs")


def greeting(ssl_cap):
    caps = 0xFFFF if ssl_cap else 0xF7FF  # 0x0800 is the CLIENT_SSL capability bit
    payload = b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 7) + b"abcdefgh" + b"\x00"
    payload += struct.pack("<H", caps) + b"\x08" + struct.pack("<H", 2) + struct.pack("<H", 0x81FF)
    payload += b"\x15" + bytes(10) + b"ijklmnopqrst\x00" + b"mysql_native_password\x00"
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


def handle(conn):
    try:
        conn.settimeout(10)
        if MODE == "silent":
            time.sleep(8)
            return
        if MODE == "other":
            conn.sendall(b"220 mail.example.org ESMTP ready\r\n")
            conn.recv(4096)
            return
        conn.sendall(greeting(MODE == "vuln"))
        req = conn.recv(4096)
        if MODE == "vuln" and len(req) >= 36:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(os.path.join(CERT_DIR, "server.crt"), os.path.join(CERT_DIR, "server.key"))
            tls = ctx.wrap_socket(conn, server_side=True)
            tls.settimeout(3)
            try:
                tls.recv(4096)
            except OSError:
                pass
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
