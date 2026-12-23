#!/usr/bin/env python3
"""RDP server mock for the FreeRDP pre-activation input feed (CVE-2026-137457).

Speaks enough of MS-RDPBCGR for a client to reach Demand Active over TLS, then
reads fast-path input PDUs sent before activation.

FREERDP_MODE
  vuln     parses them: a reserved event code is skipped, an announced event
           with no data closes the connection (FreeRDP 3.0.0 to 3.32.0).
  patched  ignores them (FreeRDP 3.33.0 and later).

FREERDP_VARIANT
  (empty)  FreeRDP
  nla      requires Network Level Authentication
  other    another stack: same parsing as vuln, but its Demand Active lists the
           Share capability set first
  strict   FreeRDP-like Demand Active, closes on any fast-path PDU before
           activation

HTTP:80/443 (base image) only say "RDP mock".
"""
import os
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import CERT_FILE, KEY_FILE, serve

VULN = os.environ.get("FREERDP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FREERDP_VARIANT", "")
RDP_PORT = int(os.environ.get("FREERDP_RDP_PORT", "3389"))
USER_ID = 6  # MCS initiator: user channel 1007


def tpkt(payload):
    return b"\x03\x00" + struct.pack(">H", len(payload) + 4) + payload


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def read_pdu(conn):
    """One TPKT or fast-path PDU: (first byte, bytes after the header)."""
    first = read_exact(conn, 1)[0]
    if first == 3:
        _, length = struct.unpack(">BH", read_exact(conn, 3))
        return first, read_exact(conn, length - 4)
    length = read_exact(conn, 1)[0]
    header = 2
    if length & 0x80:
        length = ((length & 0x7F) << 8) | read_exact(conn, 1)[0]
        header = 3
    return first, read_exact(conn, length - header)


def demand_active():
    first_set = 9 if VARIANT == "other" else 1
    caps = struct.pack("<HHI", first_set, 8, 0) if VARIANT == "other" else struct.pack("<HH", 1, 24) + bytes(20)
    body = struct.pack("<IHH", 0x000103EA, 4, len(caps) + 4) + b"RDP\x00" + struct.pack("<HH", 1, 0) + caps
    share = struct.pack("<HHH", len(body) + 6, 0x0011, 1002) + body
    mcs = b"\x68\x00\x01\x03\xeb\x70" + struct.pack(">H", 0x8000 | len(share)) + share
    return tpkt(b"\x02\xf0\x80" + mcs)


def fastpath_input(header, body):
    """False when the server drops the connection."""
    if VARIANT == "strict":
        return False
    if not VULN:
        return True
    count = (header >> 2) & 0x0F
    if count == 0:
        if not body:
            return False
        count, body = body[0], body[1:]
    for _ in range(count):
        if not body:
            return False
        body = body[1:]  # only event codes without data are sent here
    return True


def session(conn):
    conn.settimeout(60)
    _, request = read_pdu(conn)
    if len(request) < 2 or request[1] != 0xE0:
        return
    failure = VARIANT == "nla"
    negotiation = struct.pack("<BBHI", 3 if failure else 2, 0, 8, 5 if failure else 1)
    conn.sendall(tpkt(b"\x0e\xd0\x00\x00\x12\x34\x00" + negotiation))
    if failure:
        return
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT_FILE, KEY_FILE)
    conn = context.wrap_socket(conn, server_side=True)
    while True:
        first, body = read_pdu(conn)
        if first != 3:
            if not fastpath_input(first, body):
                return
            continue
        mcs = body[3:]
        if mcs[:2] == b"\x7f\x65":  # Connect Initial
            conn.sendall(tpkt(b"\x02\xf0\x80\x7f\x66\x03\x0a\x01\x00"))
        elif mcs[:1] == b"\x28":  # Attach User Request
            conn.sendall(tpkt(b"\x02\xf0\x80\x2e\x00" + struct.pack(">H", USER_ID)))
        elif mcs[:1] == b"\x38":  # Channel Join Request
            user, channel = mcs[1:3], mcs[3:5]
            conn.sendall(tpkt(b"\x02\xf0\x80\x3e\x00" + user + channel + channel))
        elif mcs[:1] == b"\x64":  # Client Info
            conn.sendall(demand_active())


def handle(conn):
    try:
        session(conn)
    except (OSError, ssl.SSLError, ConnectionError, struct.error):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def rdp_server():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", RDP_PORT))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"RDP mock\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    threading.Thread(target=rdp_server, daemon=True).start()
    serve(Handler, HTTPServer,
          int(os.environ.get("FREERDP_HTTP_PORT", "80")),
          int(os.environ.get("FREERDP_HTTPS_PORT", "443")))
