#!/usr/bin/env python3
"""Jupyter Server with jupyter-server-proxy, for CVE-2024-28179. Answers copied from jupyter-server 2.21.3.
Modes: vuln (proxy 4.1.0), patched (4.1.1), noauth (login disabled), noproxy (no extension),
catchall (upgrades every path)."""
import base64
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JSP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _switch(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        self.protocol_version = "HTTP/1.1"
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-Websocket-Accept", accept)
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        upgrade = self.headers.get("Upgrade", "").lower() == "websocket"
        if upgrade and MODE == "catchall":
            self._switch()
        elif self.path == "/api":
            self._send(200, '{"version": "2.21.3"}')
        elif self.path == "/api/contents":
            if MODE == "noauth":
                self._send(200, '{"name": "", "path": "", "type": "directory"}')
            else:
                self._send(403, '{"message": "Forbidden", "reason": null}')
        elif self.path.startswith("/proxy/") and MODE != "noproxy":
            if upgrade and MODE in ("vuln", "noauth"):
                self._switch()
            elif upgrade:
                self._send(403, "<title>Jupyter Server</title>", "text/html")
            else:
                self.send_response(302)
                self.send_header("Location", "/login?next=%2Fproxy%2F1%2F")
                self.send_header("Content-Length", "0")
                self.end_headers()
        else:
            self._send(404, '{"message": "Not Found", "reason": null}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
