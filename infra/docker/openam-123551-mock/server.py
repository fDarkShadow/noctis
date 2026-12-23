#!/usr/bin/env python3
"""OpenAM notification WebSocket (CVE-2026-123551).

/openam/notifications refuses an anonymous upgrade with 401. On a vulnerable server the same upgrade
is accepted through /openam/postLogin?metaAlias=...&RelayState=<same host>/openam/notifications;
a patched one answers its error page. OPENAM_VARIANT=catchall accepts every upgrade (not OpenAM).
"""
import base64
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("OPENAM_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("OPENAM_VARIANT", "") == "catchall"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _upgrade(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        url = urlsplit(self.path)
        websocket = self.headers.get("Upgrade", "").lower() == "websocket"
        if CATCHALL and websocket:
            return self._upgrade()
        if url.path == "/openam/notifications":
            return self._send(401)
        if url.path == "/openam/postLogin":
            query = parse_qs(url.query)
            target = urlsplit(query.get("RelayState", [""])[0])
            if (VULN and websocket and query.get("metaAlias") and target.netloc == self.headers.get("Host")
                    and target.path == "/openam/notifications"):
                return self._upgrade()
            return self._send(200, b"<html><title>Error</title>Request refused</html>")
        return self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
