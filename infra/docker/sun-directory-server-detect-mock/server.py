#!/usr/bin/env python3
"""Sun Java System Directory Server (LDAP) detection mock.

Answers one searchRequest on the empty base with a searchResultEntry whose attributes include the
"Sun-Directory-Server/<version>" vendor string, then a searchResultDone.

SUNDS_MODE
  vuln     entry carries "Sun-Directory-Server/6.3.1"
  patched  entry carries another vendor ("OpenLDAP")
  nosearch the server refuses the search (searchResultDone operationsError, no entry)
"""
import os
import socket
import threading

MODE = os.environ.get("SUNDS_MODE", "patched")
PORT = int(os.environ.get("SUNDS_PORT", "389"))


def tlv(tag, value):
    assert len(value) < 128
    return bytes([tag, len(value)]) + value


def entry(vendor):
    attr = tlv(0x30, tlv(0x04, b"vendorName") + tlv(0x31, tlv(0x04, vendor)))
    body = tlv(0x04, b"") + tlv(0x30, attr)
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x64, body))


def done(code):
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x65, tlv(0x0A, bytes([code])) + tlv(0x04, b"") + tlv(0x04, b"")))


if MODE == "vuln":
    REPLY = entry(b"Sun-Directory-Server/6.3.1") + done(0)
elif MODE == "nosearch":
    REPLY = done(1)
else:
    REPLY = entry(b"OpenLDAP") + done(0)


def handle(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(1024)
        if data[:2] == b"\x30\x25":
            conn.sendall(REPLY)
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
