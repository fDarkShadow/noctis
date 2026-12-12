#!/usr/bin/env python3
"""Mock CUPS web interface — CVE-2010-1748.

Vuln mode (CUPS < 1.4.4): cgi_initialize_string() mishandles a '%' that is not
followed by two hex digits, so /admin?OP=redirect&URL=% answers with a Location
header that carries bytes of cupsd process memory (percent-encoded, here %FF) in
front of /cups/cgi-bin/admin.cgi. Patched mode: the redirect is built from the
literal value only.
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CUPS1748_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "CUPS/1.4.3")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/admin":
            raw = parts.query
            q = parse_qs(raw, keep_blank_values=True)
            if q.get("OP", [""])[0] == "redirect":
                url = q.get("URL", [""])[0]
                if VULN_MODE and "URL=%" in raw and url.endswith("%"):
                    loc = "http://127.0.0.1/%FF%FF%FF%FF/cups/cgi-bin/admin.cgi"
                else:
                    loc = "http://127.0.0.1/" + (url.lstrip("/") or "admin")
                self._send(302, "", {"Location": loc})
                return
            self._send(200, "<html><title>Administration - CUPS 1.4.3</title></html>")
            return
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
