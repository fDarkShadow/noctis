#!/usr/bin/env python3
"""TP-Link TD-W8951ND RomPager mock. TDW_MODE: vuln (Referer printed into the 404 page, status 200) |
patched (Referer HTML-escaped) | echo (every request prints the raw Referer plus a fixed script tag -> the plain-Referer
control suppresses it) | norom (no RomPager banner)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TDW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server="RomPager/4.07 UPnP/1.0"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ref = self.headers.get("Referer") or ""
        server = "Boa/0.94" if MODE == "norom" else "RomPager/4.07 UPnP/1.0"
        if MODE == "echo":
            return self._send(200, "<html><script>x</script>" + ref + "</html>", server)
        shown = ref if MODE in ("vuln", "norom") else html.escape(ref)
        self._send(200 if MODE in ("vuln", "norom") else 404, "<html><body>Page not found<br>Referer: " + shown + "</body></html>", server)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
