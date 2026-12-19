#!/usr/bin/env python3
"""Symantec Encryption Management Server LDAP (TCP 389) mock for the cn=pgpServerInfo detection (no CVE).

SYMENC_MODE:
  vuln     searchResEntry for cn=PGPServerInfo with pgpSoftware "PGP Universal Server" and pgpVersion
           "3.3.2 (Build 856)", then searchResultDone success
  patched  searchResultDone insufficientAccessRights only
  other    searchResEntry of another product (pgpSoftware "Example Directory"), must not be reported
  echo     sends the received frame back unchanged (honeypot, must not be reported)
"""
import os
import socket
import threading

MODE = os.environ.get("SYMENC_MODE", "patched")
PORT = int(os.environ.get("SYMENC_PORT", "389"))


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    return bytes([tag, 0x81, n]) + content


def attr(name, value):
    return tlv(0x30, tlv(0x04, name) + tlv(0x31, tlv(0x04, value)))


def entry(software, version):
    dn = b"cn=PGPServerInfo"
    attrs = tlv(0x30, attr(b"pgpSoftware", software) + attr(b"pgpVersion", version))
    op = tlv(0x64, tlv(0x04, dn) + attrs)
    return tlv(0x30, bytes([0x02, 0x01, 0x02]) + op)


def done(code):
    op = tlv(0x65, bytes([0x0A, 0x01, code]) + tlv(0x04, b"") + tlv(0x04, b""))
    return tlv(0x30, bytes([0x02, 0x01, 0x02]) + op)


REPLY = {
    "vuln": entry(b"PGP Universal Server", b"3.3.2 (Build 856)") + done(0),
    "other": entry(b"Example Directory", b"1.0 (Build 1)") + done(0),
}.get(MODE, done(50))


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(1024)
        if data:
            conn.sendall(data if MODE == "echo" else REPLY)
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
