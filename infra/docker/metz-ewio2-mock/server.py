#!/usr/bin/env python3
"""EWIO2 /appmanager websocket (CVE-2026-113473), modelled on the appManager
binaries of firmware 2.3.1 (vuln) and 3.0.0 (patched). The first message is the
session token. 2.3.1 formats it into the SELECT, and on a row deletes that
session with the same text. EWIO2_MODE=other answers "failed" to anything."""
import base64
import hashlib
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("EWIO2_MODE", "patched")


class WebSocketHandler(BaseHTTPRequestHandler):
    """Just enough of RFC 6455 for short text messages."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _plain(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _upgrade(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

    def _recv(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] & 0x0F != 1:
            return None
        n = head[1] & 0x7F
        if n == 126:
            n = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4) if head[1] & 0x80 else bytes(4)
        data = self.rfile.read(n)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data)).decode("utf-8", "replace")

    def _send_text(self, text):
        data = text.encode()
        head = bytes([0x81, len(data)]) if len(data) < 126 else b"\x81\x7e" + len(data).to_bytes(2, "big")
        self.wfile.write(head + data)
        self.wfile.flush()


def check(token):
    if MODE == "other":
        return "failed"
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE Session (token TEXT, id TEXT, active TEXT, time TEXT, level INTEGER)")
    if MODE != "vuln":
        row = db.execute("SELECT token,id,active,level from session where token=?", (token,)).fetchone()
        return "read" if row else "unauthorized"
    try:
        row = db.execute("SELECT token,id,active,level from session where token='%s'" % token).fetchone()
    except (sqlite3.Error, sqlite3.Warning):
        return "unauthorized"
    if not row:
        return "unauthorized"
    try:
        db.execute("DELETE from session where token='%s'" % token)
    except (sqlite3.Error, sqlite3.Warning):
        return "failed"
    return "read"


class Handler(WebSocketHandler):
    def do_GET(self):
        if self.path != "/appmanager" or self.headers.get("Upgrade", "").lower() != "websocket":
            return self._plain(200, b"<html><head><title>EWIO2</title></head></html>")
        self._upgrade()
        while True:
            token = self._recv()
            if token is None:
                return
            answer = check(token)
            self._send_text(answer)
            if answer == "failed" and MODE != "other":
                return


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
