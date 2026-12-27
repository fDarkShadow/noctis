#!/usr/bin/env python3
"""Kerio Control /nonauth redirect mock (CVE-2024-52875). Modes: vuln, patched, other."""
import base64, os, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KERIO_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response_only(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        if url.path not in ("/nonauth/expiration.cs",):
            return self._send(404, "Not found")
        try:
            dest = base64.b64decode(urllib.parse.parse_qs(url.query).get("dest", [""])[0]).decode("latin-1")
        except ValueError:
            dest = ""
        if MODE == "patched":
            dest = dest.replace("\r", "").replace("\n", "")
        server = "nginx" if MODE == "other" else "Kerio Control Embedded Web Server"
        # Written raw: the point of the flaw is the bare LF inside the Location value.
        body = '<a href="%s">%s</a>' % (dest, dest)
        head = ("HTTP/1.0 302 Found\r\nContent-Type: text/html\r\nLocation: %s\r\n"
                "Pragma: no-cache\r\nServer: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                % (dest, server, len(body)))
        self.wfile.write((head + body).encode("latin-1"))
        self.close_connection = True

if __name__ == "__main__":
    serve(Handler, HTTPServer)
