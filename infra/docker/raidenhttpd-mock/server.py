#!/usr/bin/env python3
"""RaidenHTTPD mock: a request path without a leading slash escapes the document root (<1.1.31).
RAIDEN_MODE: vuln (traversal works), patched (1.1.31, rejects), honeypot (serves win.ini for any path),
other (no RaidenHTTPD banner, still serves win.ini),
w2026 / w2027 (announce RaidenHTTPD/2.0.26 resp. 2.0.27, version-check feed, no traversal)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RAIDEN_MODE", "patched")
WININI = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        if MODE == "other":
            return "Apache"
        if MODE in ("w2026", "w2027"):
            return "RaidenHTTPD/2.0." + MODE[3:] + " (Shareware)"
        return "RaidenHTTPD/1.1.27 (Shareware)" if MODE != "patched" else "RaidenHTTPD/1.1.31 (Shareware)"

    def do_GET(self):
        p = self.path
        if MODE == "honeypot":
            return self._send(200, WININI, "text/plain")
        if MODE in ("vuln", "other") and not p.startswith("/") and p.lower() in ("windows/win.ini", "winnt/win.ini"):
            return self._send(200, WININI, "text/plain")
        if p == "/":
            return self._send(200, "<html>RaidenHTTPD</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
