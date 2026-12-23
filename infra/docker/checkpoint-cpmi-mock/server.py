#!/usr/bin/env python3
"""Check Point FWM/CPMI (SIC, TCP 18190) as seen by the CVE-2026-16232 bind check.

Speaks the cleartext greeting on the port, upgrades the same socket to TLS and answers the CPMI frames.
CPMI_MODE: vuln (accepts the bind), patched (refuses it), other (not a SIC server).
"""
import os
import socket
import ssl
import struct
import threading
from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("CPMI_MODE", "patched")
DN = b"cn=cp_mgmt,o=gw-mgmt..x3kq9a"


def read(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def read_lp(sock):
    return read(sock, struct.unpack(">I", read(sock, 4))[0])


def lp(data):
    return struct.pack(">I", len(data)) + data


def frame(text):
    payload = text + b"\0"
    return struct.pack(">III", 12 + len(payload), 0x01010E02, 3) + payload


def read_frame(sock):
    length = struct.unpack(">I", read(sock, 12)[:4])[0]
    return read(sock, length - 12)


def expected_name():
    """Reversed DER of DN, as the CRL request must carry it."""
    def rdn(oid, tag, value):
        seq = bytes([6, 3]) + oid + bytes([tag, len(value)]) + value
        seq = bytes([0x30, len(seq)]) + seq
        return bytes([0x31, len(seq)]) + seq
    cn, o = [p.split(b"=", 1)[1] for p in DN.split(b",")]
    rdns = rdn(bytes.fromhex("55040a"), 0x13, o) + rdn(bytes.fromhex("550403"), 0x0C, cn)
    der = bytes([0x30, len(rdns)]) + rdns
    return der[::-1].hex().encode(), struct.pack("<I", len(der)).hex().encode()


def handle(conn):
    conn.settimeout(20)
    try:
        if MODE == "other":
            conn.recv(64)
            conn.sendall(b"220 ready\r\n")
            return
        if read(conn, 8) != b"Y\0\0\0\0\0\0A":
            return
        conn.sendall(b"Y\0\0\0")
        if read_lp(conn) != b"CN=Gui_Client\0" or read(conn, 5) != b"\0\0\0\x01\0":
            return
        conn.sendall(lp(DN + b"\0") + struct.pack(">I", 1) + lp(b"sslca\0"))
        if read_lp(conn) != b"asym_sslca\0" or b"client_ca_cert_req" not in read_lp(conn):
            return
        conn.sendall(lp(b"ca_cert_reply"))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            crl = read_lp(tls)
            name, length = expected_name()
            if name not in crl or length not in crl:
                return
            tls.sendall(lp(b"crl_reply"))
            if b"client_crl_answer" not in read_lp(tls):
                return
            tls.sendall(struct.pack(">I", 1))
            if read(tls, 12) != struct.pack(">III", 12, 0x01010001, 3):
                return
            tls.sendall(frame(b"hello"))
            if b"SmartView Reporter Client" not in read_frame(tls):
                return
            tls.sendall(frame(b"(\n\t:status (ok)\n)"))
            bind = read_frame(tls)
            forged = b':DN ("' + DN + b'")' in bind and b":certificate_bind (1)" in bind
            if MODE == "vuln" and forged:
                tls.sendall(frame(b"(\n\t:status (ok)\n)"))
            else:
                tls.sendall(frame(b'(\n\t:status (failed)\n\t:reason ("Remote authentication failed")\n)'))
    except (OSError, ssl.SSLError, ConnectionError, struct.error):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", int(os.environ.get("CPMI_PORT", "18190"))))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
