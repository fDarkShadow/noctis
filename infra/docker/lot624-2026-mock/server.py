#!/usr/bin/env python3
"""Mock for Signal K Server, FTS3 Web Monitoring, Zombify and Branda 2026 tests.

LOT624_PRODUCT selects the product, LOT624_MODE (vuln or patched) its behaviour.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT624_PRODUCT", "none")
VULN = os.environ.get("LOT624_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT624_VARIANT", "")


def frame(obj):
    data = json.dumps(obj, separators=(",", ":")).encode()
    if len(data) < 126:
        return bytes([0x81, len(data)]) + data
    return bytes([0x81, 126]) + len(data).to_bytes(2, "big") + data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    # ── Signal K ─────────────────────────────────────────────────────────
    def _websocket(self, query):
        self.wfile.write(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        )
        self.wfile.write(frame({"name": "signalk-server", "version": "2.18.0" if VULN else "2.19.0"}))
        self.wfile.flush()
        if VULN and "serverevent" in query.get("events", [""])[0].split(","):
            time.sleep(5)
            self.wfile.write(frame({"event": "serverevent", "data": {"type": "SERVERSTATISTICS", "data": {}}}))
            self.wfile.flush()
        self.connection.settimeout(20)
        try:
            if self.rfile.read(6):
                self.wfile.write(b"\x8a\x00")
        except OSError:
            pass
        self.close_connection = True

    def _signalk(self, url):
        if self.command == "GET" and url.path == "/signalk":
            version = "2.18.0" if VULN else "2.19.0"
            return self._json(200, {"endpoints": {"v1": {"version": version}},
                                    "server": {"id": "signalk-server-node", "version": version}})
        if url.path == "/skServer/loginStatus":
            secured = VARIANT != "nosecurity"
            return self._json(200, {"status": "notLoggedIn", "readOnlyAccess": secured,
                                    "authenticationRequired": secured})
        if self.command == "POST" and url.path == "/skServer/validateBackup":
            if VULN or VARIANT == "nosecurity":
                return self._send(500, "<pre>Error: Unsupported content type: text/plain</pre>")
            return self._send(401, "Validate backup not allowed")
        if url.path == "/signalk/v1/stream" and self.headers.get("Upgrade", "").lower() == "websocket":
            return self._websocket(parse_qs(url.query))
        return self._send(404, "Cannot " + self.command)

    # ── FTS3 Web Monitoring ──────────────────────────────────────────────
    def _fts(self, url):
        if url.path == "/ftsmon/version":
            patch = 0 if VULN else 1
            return self._send(200, json.dumps({"major": 3, "minor": 14, "patch": patch}, indent=2), "application/json")
        if url.path == "/ftsmon/linkinfo":
            source = parse_qs(url.query).get("source_se", [""])[0]
            m = re.search(r"'\s*OR\s*\(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)a\)=2-- -", source)
            if VULN and m and VARIANT != "nodelay":
                time.sleep(3 * min(int(m.group(1)), 5))
            return self._send(500, "A server error occurred.  Please contact the administrator.")
        return self._send(404, "Not Found")

    # ── WordPress ────────────────────────────────────────────────────────
    def _zombify(self, url):
        version = "1.7.5" if VULN else "1.7.6"
        if url.path == "/wp-content/plugins/zombify/readme.txt":
            if VARIANT in ("noreadme", "libsonly"):
                return self._send(404, "Not Found")
            return self._send(200, f"=== Zombify ===\nContributors: px-lab\nStable tag: {version}\n", "text/plain")
        if url.path == "/":
            base = "/wp-content/plugins/zombify/assets"
            html = f'<html><head><script src="{base}/js/libs/swiper.min.js?ver=1.6.4"></script>'
            html += f'<script src="{base}/js/select2.min.js?ver=1.0.0"></script>'
            if VARIANT != "libsonly":
                html += f'<link rel="stylesheet" href="{base}/css/zombify.min.css?ver={version}">'
            return self._send(200, html + "</head><body>Blog</body></html>")
        return self._send(404, "Not Found")

    def _branda(self, url):
        version = "3.4.24" if VULN else "3.4.25"
        if url.path == "/wp-content/plugins/branda-white-labeling/readme.txt":
            return self._send(200, f"=== Branda - White Labeling ===\nStable tag: {version}\n", "text/plain")
        return self._send(404, "Not Found")

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        handler = {"signalk": self._signalk, "fts": self._fts,
                   "zombify": self._zombify, "branda": self._branda}.get(PRODUCT)
        if handler:
            return handler(url)
        return self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(length, 65536))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
