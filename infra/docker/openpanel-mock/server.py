#!/usr/bin/env python3
"""OpenPanel API mock (CVE-2026-116818): the root message and the live WebSockets.

OPENPANEL_MODE: vuln (/live/visitors stays open), patched (it answers "No active session" and closes, like the
other live routes), other (an application that upgrades every WebSocket and keeps it open), proxied (vuln, with the
API under /api behind a dashboard).
"""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("OPENPANEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if MODE == "proxied":
            if not self.path.startswith("/api/"):
                return self._send(200, "<title>Dashboard</title>")
            self.path = self.path[4:]
        if self.headers.get("Upgrade", "").lower() == "websocket" and self.path.startswith("/live/"):
            self.send_response_only(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.end_headers()
            refuse = MODE == "patched" or (MODE in ("vuln", "proxied") and not self.path.startswith("/live/visitors/"))
            if refuse:
                time.sleep(0.05)
                self.wfile.write(b"\x81\x11No active session\x88\x00")
            else:
                self.wfile.flush()
                self.connection.settimeout(8)
                try:
                    self.connection.recv(1)
                except OSError:
                    pass
            self.close_connection = True
            return
        if self.path == "/":
            name = "another API" if MODE == "other" else "OpenPanel.dev API"
            return self._send(200, '{"status":"ok","message":"Successfully running %s"}' % name, "application/json")
        self._send(404, "Not found")

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
