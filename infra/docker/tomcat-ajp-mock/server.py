#!/usr/bin/env python3
"""AJP13 connector mock for CVE-2020-1938 (Apache Tomcat "Ghostcat").

Listens on AJP port 8009 (raw binary protocol, no HTTP) and answers one
FORWARD_REQUEST per connection, the way a Tomcat AJP connector does:

  vuln:    the connector trusts the javax.servlet.include.* request attributes
           (Tomcat < 7.0.100 / 8.5.51 / 9.0.31). When servlet_path points at
           /WEB-INF/web.xml, the DefaultServlet streams back the descriptor:
           SEND_HEADERS 200 + SEND_BODY_CHUNK(<web-app ...>) + END_RESPONSE.
           A plain request (no include attributes) gets the ROOT welcome page.
  patched: Tomcat 9.0.31+ default (secretRequired=true / unknown request
           attribute rejected): SEND_HEADERS 403 + END_RESPONSE for every
           forwarded request.

Server → client packets are "AB" + u16be length + payload; strings are
u16be length + bytes + NUL.
"""
import os
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

VULN_MODE = os.environ.get("TOMCAT_AJP_MODE", "patched") == "vuln"
PORT = int(os.environ.get("AJP_PORT", "8009"))

WEB_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b"<!--\n Licensed to the Apache Software Foundation (ASF) under one or more\n"
    b"  contributor license agreements.  See the NOTICE file distributed with\n"
    b"  this work for additional information regarding copyright ownership.\n-->\n"
    b'<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0" metadata-complete="true">\n'
    b"  <display-name>Welcome to Tomcat</display-name>\n"
    b"</web-app>\n"
)
INDEX_HTML = b"<!DOCTYPE html><html><head><title>Apache Tomcat/9.0.30</title></head><body></body></html>\n"

INCLUDE_SERVLET_PATH = b"javax.servlet.include.servlet_path"


def ajp_string(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b + b"\x00"


def packet(payload: bytes) -> bytes:
    return b"AB" + struct.pack(">H", len(payload)) + payload


def send_headers(status: int, msg: bytes, ctype: bytes, length: int) -> bytes:
    payload = (
        b"\x04"
        + struct.pack(">H", status)
        + ajp_string(msg)
        + struct.pack(">H", 2)
        + b"\xa0\x01" + ajp_string(ctype)            # Content-Type
        + b"\xa0\x03" + ajp_string(str(length).encode())  # Content-Length
    )
    return packet(payload)


def body_chunk(data: bytes) -> bytes:
    return packet(b"\x03" + struct.pack(">H", len(data)) + data + b"\x00")


def end_response() -> bytes:
    return packet(b"\x05\x01")


def read_exact(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def include_servlet_path(body: bytes):
    """Value of the javax.servlet.include.servlet_path attribute, if present.

    Attributes are `0x0a <string name> <string value>`; a substring search on
    the encoded name is enough for the mock.
    """
    needle = b"\x0a" + ajp_string(INCLUDE_SERVLET_PATH)
    i = body.find(needle)
    if i < 0:
        return None
    j = i + len(needle)
    if j + 2 > len(body):
        return None
    (n,) = struct.unpack(">H", body[j:j + 2])
    return body[j + 2:j + 2 + n]


def respond(body: bytes) -> bytes:
    if not VULN_MODE:
        return send_headers(403, b"Forbidden", b"text/plain", 0) + end_response()
    path = include_servlet_path(body)
    if path == b"/WEB-INF/web.xml":
        data = WEB_XML
        ctype = b"application/xml"
    elif path is None:
        data = INDEX_HTML
        ctype = b"text/html"
    else:
        return send_headers(404, b"Not Found", b"text/plain", 0) + end_response()
    return send_headers(200, b"OK", ctype, len(data)) + body_chunk(data) + end_response()


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(10)
        head = read_exact(conn, 4)
        if len(head) < 4 or head[:2] != b"\x12\x34":
            return
        (n,) = struct.unpack(">H", head[2:4])
        body = read_exact(conn, n)
        if not body or body[0] != 0x02:  # FORWARD_REQUEST only
            return
        conn.sendall(respond(body))
    except OSError:
        pass
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    """HTTP:80/HTTPS:443 side (repo convention); the detection only uses AJP."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(INDEX_HTML)))
        self.end_headers()
        self.wfile.write(INDEX_HTML)


def serve_ajp() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=serve_ajp, daemon=True).start()
    if os.environ.get("AJP_ONLY") != "1":
        from mocklib import serve  # provided by noctis/py-mock-base
        serve(Handler, HTTPServer)
    else:
        threading.Event().wait()
